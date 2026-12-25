// language: C, file: ocean_ctl.c, output: ocean_ctl.exe, target: Windows 10/11 x64 (zig/mingw, console)
// Usermode controller for ocean_shield.sys (SHROUD_ALLOW_IOCTL=1 build). Run elevated.
// Arms the OceanGraper filter (secret memory ranges), manages hidden helper processes, reports
// hook telemetry, and scrubs Ocean's on-disk/service artifacts after a scan.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <tlhelp32.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include "config.h"
#include "ocean_ioctl.h"

#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x00000040
#endif

typedef struct _SHROUD_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} SHROUD_UNICODE_STRING, *PSHROUD_UNICODE_STRING;

typedef struct _SHROUD_OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    PSHROUD_UNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} SHROUD_OBJECT_ATTRIBUTES, *PSHROUD_OBJECT_ATTRIBUTES;

typedef struct _SHROUD_IO_STATUS_BLOCK {
    union {
        LONG Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} SHROUD_IO_STATUS_BLOCK, *PSHROUD_IO_STATUS_BLOCK;

LONG NTAPI NtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, PSHROUD_OBJECT_ATTRIBUTES ObjectAttributes,
                      PSHROUD_IO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions);
LONG NTAPI NtDeviceIoControlFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                 PSHROUD_IO_STATUS_BLOCK IoStatusBlock, ULONG IoControlCode,
                                 PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength);
LONG NTAPI NtClose(HANDLE Handle);

static void print_usage(void) {
    wprintf(L"ocean_ctl - controller for ocean_shield.sys (OceanGraper filter + process hider)\n");
    wprintf(L"usage:\n");
    wprintf(L"  ocean_ctl status                        shield + OceanGraper hook state, counters, ranges, hidden pids\n");
    wprintf(L"  ocean_ctl arm <base> <size> [opts]      arm secret range [base, base+size); zero-fill overlapping reads\n");
    wprintf(L"  ocean_ctl arm --pe <file> [opts]        arm a module image; clean shadow = file mapped at its image base\n");
    wprintf(L"      opts: [--pid <pid>]                 mirror the range's pages into the physical map (0x222018/0x22201c)\n");
    wprintf(L"            [--raw <file>]              clean shadow bytes from a raw file (arm <base> <size>)\n");
    wprintf(L"            [--image-base <base>]       override runtime base for --pe\n");
    wprintf(L"            [--flags <n>]               opaque range flags\n");
    wprintf(L"  ocean_ctl disarm <base>                 drop a secret range by base\n");
    wprintf(L"  ocean_ctl clear-ranges                  drop every secret range\n");
    wprintf(L"  ocean_ctl phys <pid> <va>               query the physical address of a VA in <pid>\n");
    wprintf(L"  ocean_ctl protect <pid>                 OPTIONAL: strip VM/thread rights from non-allowed openers of <pid>.\n");
    wprintf(L"                                          Do NOT protect the game PID by default: arm ranges + helper\n");
    wprintf(L"                                          guards cover every OceanGraper read, while a protected PID also\n");
    wprintf(L"                                          denies the client's own PROCESS_VM_READ open (a scan-time flag).\n");
    wprintf(L"                                          Use it only when a trace shows the scanner never opens the PID.\n");
    wprintf(L"  ocean_ctl unprotect <pid>               remove process handle protection\n");
    wprintf(L"  ocean_ctl allow <pid>                   let <pid> keep full access to protected processes\n");
    wprintf(L"  ocean_ctl clear-allowed                 clear the handle-protection allow list\n");
    wprintf(L"  ocean_ctl hide <pid>                    unlink helper pid from list, CID table and image name\n");
    wprintf(L"  ocean_ctl unhide <pid>                  restore a hidden pid\n");
    wprintf(L"  ocean_ctl unhide-all                    restore every hidden pid\n");
    wprintf(L"  ocean_ctl hide-name <name>              hide running processes matching basename\n");
    wprintf(L"  ocean_ctl hash <name>                   FNV-1a 64 of lowercase ASCII basename\n");
    wprintf(L"  ocean_ctl launch <exe> [args...]        start suspended, hide pid, resume\n");
    wprintf(L"  ocean_ctl watch [seconds]               poll hook state; prints transitions (default 120s)\n");
    wprintf(L"  ocean_ctl scrub [--trace <exe>] [--keep-prefetch]\n");
    wprintf(L"                                          remove Ocean service(s), .oceancache, driver copies, OCEAN-*.exe,\n");
    wprintf(L"                                          BAM values, prefetch (plus --trace <exe> BAM/prefetch entries)\n");
}

static int hash_name(const wchar_t* input, ULONGLONG* out_hash) {
    if (input == NULL || out_hash == NULL) return 0;
    const wchar_t* base = input;
    for (const wchar_t* p = input; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') base = p + 1;
    }
    ULONGLONG hash = SHROUD_FNV_OFFSET_BASIS;
    unsigned int count = 0;
    for (const wchar_t* p = base; *p != L'\0'; ++p) {
        unsigned int c = (unsigned int)*p;
        if (c > 0x7F) return 0;
        if (c >= 'A' && c <= 'Z') c += (unsigned int)('a' - 'A');
        hash ^= (ULONGLONG)c;
        hash *= SHROUD_FNV_PRIME;
        ++count;
    }
    if (count == 0) return 0;
    *out_hash = hash;
    return 1;
}

static HANDLE open_shield_device(int report_error) {
    static const wchar_t device_path[] = SHROUD_DEVICE_NAME;
    SHROUD_UNICODE_STRING name;
    name.Buffer = (PWSTR)device_path;
    name.Length = (USHORT)(wcslen(device_path) * sizeof(WCHAR));
    name.MaximumLength = (USHORT)((wcslen(device_path) + 1) * sizeof(WCHAR));

    SHROUD_OBJECT_ATTRIBUTES oa;
    ZeroMemory(&oa, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &name;
    oa.Attributes = 0x00000040;     // OBJ_CASE_INSENSITIVE

    SHROUD_IO_STATUS_BLOCK iosb;
    ZeroMemory(&iosb, sizeof(iosb));
    HANDLE handle = NULL;
    LONG status = NtOpenFile(&handle, GENERIC_READ | GENERIC_WRITE, &oa, &iosb,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_NON_DIRECTORY_FILE);
    if (status < 0) {
        if (report_error) {
            fwprintf(stderr, L"open %ls failed: NTSTATUS 0x%08lX (ocean_shield.sys loaded? elevated?)\n",
                     device_path, (unsigned long)status);
        }
        return INVALID_HANDLE_VALUE;
    }
    return handle;
}

static int device_ioctl(HANDLE device, ULONG code, void* input, ULONG input_len,
                        void* output, ULONG output_len, LONG* out_status) {
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (event == NULL) {
        fprintf(stderr, "CreateEventW failed: %lu\n", (unsigned long)GetLastError());
        return 0;
    }
    SHROUD_IO_STATUS_BLOCK iosb;
    ZeroMemory(&iosb, sizeof(iosb));
    LONG status = NtDeviceIoControlFile(device, event, NULL, NULL, &iosb, code,
                                        input, input_len, output, output_len);
    if (status >= 0) {
        DWORD wait = WaitForSingleObject(event, 5000);
        if (wait != WAIT_OBJECT_0) {
            fprintf(stderr, "IOCTL 0x%08lX: wait failed (%lu)\n", (unsigned long)code, (unsigned long)wait);
            CloseHandle(event);
            return 0;
        }
        status = iosb.Status;
    }
    CloseHandle(event);
    *out_status = status;
    return 1;
}

static int report_status(const char* what, LONG status) {
    if (status >= 0) return 0;
    fprintf(stderr, "%s failed: NTSTATUS 0x%08lX\n", what, (unsigned long)status);
    return 1;
}

static int parse_u64(const wchar_t* s, ULONGLONG* out) {
    if (s == NULL || out == NULL) return 0;
    wchar_t* end = NULL;
    unsigned long long v = wcstoull(s, &end, 0);
    if (end == s || end == NULL || *end != L'\0') return 0;
    *out = (ULONGLONG)v;
    return 1;
}

static int cmd_status(HANDLE device) {
    SHROUD_STATUS_RESPONSE shield;
    OCEAN_STATUS_RESPONSE ocean;
    ZeroMemory(&shield, sizeof(shield));
    ZeroMemory(&ocean, sizeof(ocean));
    LONG status = 0;
    if (!device_ioctl(device, IOCTL_SHROUD_STATUS, NULL, 0, &shield, sizeof(shield), &status)) return 1;
    if (report_status("status(shield)", status)) return 1;
    status = 0;
    if (!device_ioctl(device, IOCTL_OCEAN_STATUS, NULL, 0, &ocean, sizeof(ocean), &status)) return 1;
    if (report_status("status(ocean)", status)) return 1;

    printf("== shield ==\n");
    printf("hidden processes : %lu / %lu\n", (unsigned long)shield.HiddenCount, (unsigned long)shield.MaxHidden);
    printf("CID table        : %s\n", shield.CidTableResolved ? "resolved (PID lookups masked)" : "unresolved");
    printf("notify callback  : %s\n",
           shield.NotifyMode == SHROUD_NOTIFY_EX ? "PsSetCreateProcessNotifyRoutineEx" :
           shield.NotifyMode == SHROUD_NOTIFY_LEGACY ? "legacy fallback" : "none");
    printf("handle filter    : %s (ObStatus=0x%08lX)\n",
           shield.HandleProtection ? "active" : "inactive", (unsigned long)shield.ObStatus);
    for (ULONG i = 0; i < shield.HiddenCount && i < SHROUD_MAX_HIDDEN; i++) {
        ULONG flags = shield.Hidden[i].Flags;
        printf("  [%lu] pid=%lu hash=0x%016llX cid=%s image=%s\n", (unsigned long)i,
               (unsigned long)shield.Hidden[i].ProcessId,
               (unsigned long long)shield.Hidden[i].NameHash,
               (flags & SHROUD_HIDDEN_FLAG_CID_MASKED) ? "masked" : "visible",
               (flags & SHROUD_HIDDEN_FLAG_NAME_MASKED) ? "masked" : "visible");
    }

    printf("== OceanGraper filter ==\n");
    printf("device present   : %s\n", ocean.DevicePresent ? "yes (\\??\\facebook-media)" : "no");
    printf("resolver ready   : %s\n", ocean.GetDevResolved ? "yes" : "no");
    if (!ocean.DevicePresent && ocean.LastProbeStatus != 0) {
        printf("last probe fail  : NTSTATUS 0x%08lX\n", (unsigned long)ocean.LastProbeStatus);
    }
    printf("dispatch hooked  : %s\n", ocean.Hooked ? "yes" : "no");
    printf("hook installs    : %lu\n", (unsigned long)ocean.HookInstalls);
    printf("load worker      : notifies=%lu polls=%lu\n",
           (unsigned long)ocean.LoadNotifies, (unsigned long)ocean.LoadPolls);
    printf("pid guards       : hidden=%lu lookup_fault=%lu\n",
           (unsigned long)ocean.HiddenPidIntercepts, (unsigned long)ocean.LookupFaultIntercepts);
    printf("virtual channel  : reads=%lu scrubbed=%lu writes_blocked=%lu clean_bytes=%lu\n",
           (unsigned long)ocean.ReadRequests, (unsigned long)ocean.ReadRequestsScrubbed,
           (unsigned long)ocean.WriteRequestsBlocked, (unsigned long)ocean.ZeroedBytesLow);
    printf("physical channel : reads_scrubbed=%lu writes_blocked=%lu pages_mapped=%lu pages_missed=%lu on_demand=%lu\n",
           (unsigned long)ocean.PhysReadsScrubbed, (unsigned long)ocean.PhysWritesBlocked,
           (unsigned long)ocean.PhysPagesMapped, (unsigned long)ocean.PhysPagesMissed,
           (unsigned long)ocean.PhysOnDemandRefreshes);
    printf("helper surface   : calls=%lu blocked=%lu other=%lu (last=0x%lX)\n",
           (unsigned long)ocean.HelperIoctls, (unsigned long)ocean.HelperBlocks,
           (unsigned long)ocean.OtherIoctls, (unsigned long)ocean.LastOtherIoctl);
    printf("shadow bytes     : %lu bytes across %lu range(s) (cap %lu)\n",
           (unsigned long)ocean.ShadowBytesUsed, (unsigned long)ocean.ShadowRanges,
           (unsigned long)OCEAN_MAX_SHADOW_BYTES);
    printf("handle protect   : protected=%lu allowed=%lu\n",
           (unsigned long)ocean.ProtectedCount, (unsigned long)ocean.AllowedCount);
    printf("secret ranges    : %lu\n", (unsigned long)ocean.RangeCount);
    for (ULONG i = 0; i < ocean.RangeCount && i < OCEAN_MAX_RANGES; i++) {
        const OCEAN_RANGE_INFO* r = &ocean.Ranges[i];
        printf("  [%lu] base=0x%llX size=0x%llX flags=0x%lX pid=%lu shadow=%lu phys_pages=%lu\n", (unsigned long)i,
               (unsigned long long)r->Base, (unsigned long long)r->Size, (unsigned long)r->Flags,
               (unsigned long)r->ProcessId, (unsigned long)r->ShadowLen, (unsigned long)r->PhysPages);
    }
    return 0;
}

static int read_entire_file(const wchar_t* path, unsigned char** out_data, DWORD* out_size) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        fwprintf(stderr, L"cannot open '%ls' (err %lu)\n", path, (unsigned long)GetLastError());
        return 0;
    }
    LARGE_INTEGER li;
    if (!GetFileSizeEx(f, &li) || li.QuadPart <= 0 || li.QuadPart > (LONGLONG)OCEAN_MAX_SHADOW_BYTES) {
        fwprintf(stderr, L"'%ls': bad size (must be 1..%lu bytes)\n", path, (unsigned long)OCEAN_MAX_SHADOW_BYTES);
        CloseHandle(f);
        return 0;
    }
    DWORD size = (DWORD)li.QuadPart;
    unsigned char* data = (unsigned char*)malloc(size);
    if (data == NULL) { CloseHandle(f); fprintf(stderr, "out of memory\n"); return 0; }
    DWORD got = 0;
    BOOL ok = ReadFile(f, data, size, &got, NULL);
    CloseHandle(f);
    if (!ok || got != size) {
        fwprintf(stderr, L"read '%ls' failed (err %lu)\n", path, (unsigned long)GetLastError());
        free(data);
        return 0;
    }
    *out_data = data;
    *out_size = size;
    return 1;
}

// Map a PE file into a SizeOfImage buffer: headers plus each section at its VirtualAddress.
static int build_pe_image(const unsigned char* file, DWORD file_size, ULONGLONG* out_base, ULONGLONG* out_size,
                          unsigned char** out_buf) {
    if (file_size < sizeof(IMAGE_DOS_HEADER)) return 0;
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)file;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    if ((DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > file_size) return 0;
    const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)(file + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 0;
    ULONG size = nt->OptionalHeader.SizeOfImage;
    if (size == 0 || size > OCEAN_MAX_SHADOW_BYTES) return 0;
    unsigned char* img = (unsigned char*)calloc(1, size);
    if (img == NULL) return 0;
    ULONG hdr = nt->OptionalHeader.SizeOfHeaders;
    if (hdr > file_size) hdr = file_size;
    if (hdr > size) hdr = size;
    memcpy(img, file, hdr);
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD va = sec[i].VirtualAddress;
        DWORD raw = sec[i].PointerToRawData;
        DWORD rsz = sec[i].SizeOfRawData;
        if (raw >= file_size || va >= size) continue;
        if (raw + rsz > file_size) rsz = file_size - raw;
        if (va + rsz > size) rsz = size - va;
        memcpy(img + va, file + raw, rsz);
    }
    *out_base = nt->OptionalHeader.ImageBase;
    *out_size = size;
    *out_buf = img;
    return 1;
}

static int cmd_arm(HANDLE device, int argc, wchar_t** argv) {
    ULONGLONG base = 0, size = 0, image_base_override = 0, flags = 0, pid_arg = 0;
    int have_base = 0, have_size = 0, have_image_base = 0;
    const wchar_t* raw_file = NULL;
    const wchar_t* pe_file = NULL;
    for (int i = 2; i < argc; i++) {
        const wchar_t* a = argv[i];
        if (wcscmp(a, L"--raw") == 0 && i + 1 < argc) { raw_file = argv[++i]; }
        else if (wcscmp(a, L"--pe") == 0 && i + 1 < argc) { pe_file = argv[++i]; }
        else if (wcscmp(a, L"--image-base") == 0 && i + 1 < argc) {
            if (!parse_u64(argv[++i], &image_base_override) || image_base_override == 0) {
                fprintf(stderr, "arm: --image-base expects a nonzero address\n"); return 1;
            }
            have_image_base = 1;
        } else if (wcscmp(a, L"--pid") == 0 && i + 1 < argc) {
            if (!parse_u64(argv[++i], &pid_arg) || pid_arg == 0 || pid_arg > 0xFFFFFFFFULL) {
                fprintf(stderr, "arm: --pid expects a valid process id\n"); return 1;
            }
        } else if (wcscmp(a, L"--flags") == 0 && i + 1 < argc) {
            if (!parse_u64(argv[++i], &flags)) { fprintf(stderr, "arm: bad --flags value\n"); return 1; }
        } else if (a[0] == L'-') {
            fwprintf(stderr, L"arm: unknown option '%ls'\n", a); return 1;
        } else if (!have_base && parse_u64(a, &base) && base != 0) {
            have_base = 1;
        } else if (!have_size && parse_u64(a, &size) && size != 0) {
            have_size = 1;
        } else {
            fwprintf(stderr, L"arm: unexpected argument '%ls'\n", a); return 1;
        }
    }

    unsigned char* shadow = NULL;
    ULONG shadow_len = 0;
    unsigned char* file_data = NULL;
    if (pe_file != NULL) {
        if (have_base || have_size) { fprintf(stderr, "arm: --pe derives base/size from the image; drop positional values\n"); return 1; }
        DWORD fsz = 0;
        if (!read_entire_file(pe_file, &file_data, &fsz)) return 1;
        ULONGLONG pe_base = 0, pe_size = 0;
        unsigned char* img = NULL;
        if (!build_pe_image(file_data, fsz, &pe_base, &pe_size, &img)) {
            fwprintf(stderr, L"arm: '%ls' is not a 64-bit PE image within %lu bytes\n", pe_file, (unsigned long)OCEAN_MAX_SHADOW_BYTES);
            free(file_data);
            return 1;
        }
        free(file_data);
        if (have_image_base) pe_base = image_base_override;
        if (pe_base == 0) { fprintf(stderr, "arm: image base is zero; pass --image-base\n"); free(img); return 1; }
        base = pe_base;
        size = pe_size;
        shadow = img;
        shadow_len = (ULONG)pe_size;
    } else {
        if (!have_base || !have_size || base == 0 || size == 0) {
            fprintf(stderr, "arm: <base> <size> required (or --pe <file>)\n");
            return 1;
        }
        if (base + size < base) { fprintf(stderr, "arm: range wraps\n"); return 1; }
        if (raw_file != NULL) {
            DWORD fsz = 0;
            if (!read_entire_file(raw_file, &file_data, &fsz)) return 1;
            if ((ULONGLONG)fsz > size) {
                fwprintf(stderr, L"arm: '%ls' (%lu bytes) is larger than the range (%llu bytes)\n", raw_file,
                         (unsigned long)fsz, (unsigned long long)size);
                free(file_data);
                return 1;
            }
            shadow = file_data;
            shadow_len = fsz;
        }
    }

    OCEAN_RANGE_REQUEST req;
    ZeroMemory(&req, sizeof(req));
    req.Base = base;
    req.Size = size;
    req.Flags = (ULONG)flags;
    req.ProcessId = (ULONG)pid_arg;
    LONG status = 0;
    if (!device_ioctl(device, IOCTL_OCEAN_ADD_RANGE, &req, sizeof(req), NULL, 0, &status)) { free(shadow); return 1; }
    if (report_status("arm", status)) { free(shadow); return 1; }

    if (shadow != NULL && shadow_len > 0) {
        ULONG total = sizeof(OCEAN_SHADOW_REQUEST) + shadow_len;
        unsigned char* buf = (unsigned char*)malloc(total);
        if (buf == NULL) { fprintf(stderr, "out of memory\n"); free(shadow); return 1; }
        OCEAN_SHADOW_REQUEST hdr;
        ZeroMemory(&hdr, sizeof(hdr));
        hdr.Base = base;
        hdr.Size = shadow_len;
        memcpy(buf, &hdr, sizeof(hdr));
        memcpy(buf + sizeof(hdr), shadow, shadow_len);
        status = 0;
        BOOL sent = device_ioctl(device, IOCTL_OCEAN_SET_SHADOW, buf, total, NULL, 0, &status);
        free(buf);
        if (!sent || report_status("arm(shadow)", status)) {
            // Roll the range back so a failed shadow never leaves a zero-fill arm behind silently.
            LONG rb = 0;
            device_ioctl(device, IOCTL_OCEAN_DEL_RANGE, &req, sizeof(req), NULL, 0, &rb);
            free(shadow);
            return 1;
        }
    }
    if (shadow != NULL) free(shadow);

    if (pid_arg != 0) {
        printf("armed secret range [0x%llX, 0x%llX) pid=%llu shadow=%lu bytes (physical pages mirrored)\n",
               (unsigned long long)req.Base, (unsigned long long)(req.Base + req.Size),
               (unsigned long long)pid_arg, (unsigned long)shadow_len);
    } else if (shadow_len > 0) {
        printf("armed secret range [0x%llX, 0x%llX) shadow=%lu bytes\n",
               (unsigned long long)req.Base, (unsigned long long)(req.Base + req.Size), (unsigned long)shadow_len);
    } else {
        printf("armed secret range [0x%llX, 0x%llX) (zero-fill)\n",
               (unsigned long long)req.Base, (unsigned long long)(req.Base + req.Size));
    }
    return 0;
}

static int cmd_pid_ioctl(HANDLE device, ULONG code, const wchar_t* pid_arg, const char* what, const char* ok) {
    ULONGLONG pid = 0;
    if (!parse_u64(pid_arg, &pid) || pid <= 4 || pid > 0xFFFFFFFFULL) {
        fwprintf(stderr, L"%hs: invalid pid '%ls' (must be > 4)\n", what, pid_arg);
        return 1;
    }
    SHROUD_PID_REQUEST request;
    request.ProcessId = (ULONG)pid;
    LONG status = 0;
    if (!device_ioctl(device, code, &request, sizeof(request), NULL, 0, &status)) return 1;
    if (report_status(what, status)) return 1;
    printf("%s pid %lu\n", ok, (unsigned long)pid);
    return 0;
}

static int cmd_phys_query(HANDLE device, int argc, wchar_t** argv) {
    if (argc < 4) { print_usage(); return 1; }
    ULONGLONG pid = 0, va = 0;
    if (!parse_u64(argv[2], &pid) || pid == 0 || pid > 0xFFFFFFFFULL || !parse_u64(argv[3], &va)) {
        fprintf(stderr, "phys: <pid> <va>\n");
        return 1;
    }
    OCEAN_PHYS_QUERY q;
    ZeroMemory(&q, sizeof(q));
    q.ProcessId = (ULONG)pid;
    q.VirtualAddress = va;
    LONG status = 0;
    if (!device_ioctl(device, IOCTL_OCEAN_PHYS_QUERY, &q, sizeof(q), &q, sizeof(q), &status)) return 1;
    if (report_status("phys", status)) return 1;
    printf("pid=%lu va=0x%llX -> phys=0x%llX\n", (unsigned long)q.ProcessId,
           (unsigned long long)q.VirtualAddress, (unsigned long long)q.PhysicalAddress);
    return 0;
}

static int cmd_allow(HANDLE device, const wchar_t* pid_arg) {
    ULONGLONG pid = 0;
    if (!parse_u64(pid_arg, &pid) || pid == 0 || pid > 0xFFFFFFFFULL) {
        fwprintf(stderr, L"allow: invalid pid '%ls'\n", pid_arg);
        return 1;
    }
    SHROUD_PID_REQUEST request;
    request.ProcessId = (ULONG)pid;
    LONG status = 0;
    if (!device_ioctl(device, IOCTL_OCEAN_ALLOW_PID, &request, sizeof(request), NULL, 0, &status)) return 1;
    if (report_status("allow", status)) return 1;
    printf("allowed pid %lu\n", (unsigned long)pid);
    return 0;
}

static int cmd_clear_allowed(HANDLE device) {
    LONG status = 0;
    if (!device_ioctl(device, IOCTL_OCEAN_CLEAR_ALLOWED, NULL, 0, NULL, 0, &status)) return 1;
    if (report_status("clear-allowed", status)) return 1;
    printf("handle-protection allow list cleared\n");
    return 0;
}

static int cmd_disarm(HANDLE device, const wchar_t* base_arg) {
    OCEAN_RANGE_REQUEST req;
    ZeroMemory(&req, sizeof(req));
    if (!parse_u64(base_arg, &req.Base) || req.Base == 0) {
        fprintf(stderr, "disarm: invalid base\n");
        return 1;
    }
    LONG status = 0;
    if (!device_ioctl(device, IOCTL_OCEAN_DEL_RANGE, &req, sizeof(req), NULL, 0, &status)) return 1;
    if (report_status("disarm", status)) return 1;
    printf("disarmed range at 0x%llX\n", (unsigned long long)req.Base);
    return 0;
}

static int cmd_clear_ranges(HANDLE device) {
    LONG status = 0;
    if (!device_ioctl(device, IOCTL_OCEAN_CLEAR_RANGES, NULL, 0, NULL, 0, &status)) return 1;
    if (report_status("clear-ranges", status)) return 1;
    printf("all secret ranges cleared\n");
    return 0;
}

static int cmd_pid(HANDLE device, ULONG pid, int hide) {
    SHROUD_PID_REQUEST request;
    request.ProcessId = pid;
    LONG status = 0;
    if (!device_ioctl(device, hide ? IOCTL_SHROUD_HIDE_PID : IOCTL_SHROUD_UNHIDE_PID,
                      &request, sizeof(request), NULL, 0, &status)) return 1;
    if (report_status(hide ? "hide" : "unhide", status)) return 1;
    printf("%s pid %lu\n", hide ? "hidden" : "unhidden", (unsigned long)pid);
    return 0;
}

static int cmd_hide_name(HANDLE device, const wchar_t* name) {
    ULONGLONG hash = 0;
    if (!hash_name(name, &hash)) {
        fwprintf(stderr, L"cannot hash '%ls' (ASCII basename required)\n", name);
        return 1;
    }
    SHROUD_NAME_REQUEST request;
    request.NameHash = hash;
    LONG status = 0;
    if (!device_ioctl(device, IOCTL_SHROUD_HIDE_NAME, &request, sizeof(request), NULL, 0, &status)) return 1;
    if (report_status("hide-name", status)) return 1;
    printf("hidden processes matching %ls (hash 0x%016llX)\n", name, (unsigned long long)hash);
    return 0;
}

static int cmd_unhide_all(HANDLE device) {
    LONG status = 0;
    if (!device_ioctl(device, IOCTL_SHROUD_UNHIDE_ALL, NULL, 0, NULL, 0, &status)) return 1;
    if (report_status("unhide-all", status)) return 1;
    printf("all hidden processes reinserted\n");
    return 0;
}

static int cmd_launch(HANDLE device, int argc, wchar_t** argv) {
    if (argc < 3) { print_usage(); return 1; }
    size_t capacity = 1;
    for (int i = 2; i < argc; i++) capacity += wcslen(argv[i]) + 3;
    wchar_t* command_line = (wchar_t*)calloc(capacity, sizeof(wchar_t));
    if (command_line == NULL) { fprintf(stderr, "out of memory\n"); return 1; }
    for (int i = 2; i < argc; i++) {
        if (i > 2) wcscat_s(command_line, capacity, L" ");
        BOOL need_quotes = (wcschr(argv[i], L' ') != NULL || wcschr(argv[i], L'\t') != NULL);
        if (need_quotes) wcscat_s(command_line, capacity, L"\"");
        wcscat_s(command_line, capacity, argv[i]);
        if (need_quotes) wcscat_s(command_line, capacity, L"\"");
    }

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(NULL, command_line, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        fprintf(stderr, "CreateProcessW failed: %lu\n", (unsigned long)GetLastError());
        free(command_line);
        return 1;
    }

    if (device != INVALID_HANDLE_VALUE) {
        SHROUD_PID_REQUEST request;
        request.ProcessId = pi.dwProcessId;
        LONG status = 0;
        if (device_ioctl(device, IOCTL_SHROUD_HIDE_PID, &request, sizeof(request), NULL, 0, &status)) {
            if (status >= 0) printf("hidden pid %lu before first instruction\n", (unsigned long)pi.dwProcessId);
            else fprintf(stderr, "hide pid %lu failed: NTSTATUS 0x%08lX (resuming anyway)\n",
                         (unsigned long)pi.dwProcessId, (unsigned long)status);
        }
    } else {
        printf("no shield device: target started unhidden\n");
    }

    ResumeThread(pi.hThread);
    printf("launched pid %lu\n", (unsigned long)pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    free(command_line);
    return 0;
}

static int cmd_watch(HANDLE device, int argc, wchar_t** argv) {
    unsigned long seconds = 120;
    if (argc >= 3) {
        ULONGLONG v = 0;
        if (parse_u64(argv[2], &v) && v > 0) seconds = (unsigned long)v;
    }
    ULONG last_present = 0xFFFFFFFFu, last_hooked = 0xFFFFFFFFu, last_scrub = 0xFFFFFFFFu;
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)seconds * 1000ULL;
    printf("watching for %lu s (Ctrl+C to stop)\n", seconds);
    while (GetTickCount64() < deadline) {
        OCEAN_STATUS_RESPONSE ocean;
        ZeroMemory(&ocean, sizeof(ocean));
        LONG status = 0;
        if (device_ioctl(device, IOCTL_OCEAN_STATUS, NULL, 0, &ocean, sizeof(ocean), &status) && status >= 0) {
            if (ocean.DevicePresent != last_present || ocean.Hooked != last_hooked ||
                ocean.ReadRequestsScrubbed + ocean.PhysReadsScrubbed != last_scrub) {
                printf("[%llu ms] device=%lu hooked=%lu installs=%lu va_scrubbed=%lu phys_scrubbed=%lu "
                       "writes_blocked=%lu helper_blocks=%lu\n",
                       (unsigned long long)GetTickCount64(), (unsigned long)ocean.DevicePresent,
                       (unsigned long)ocean.Hooked, (unsigned long)ocean.HookInstalls,
                       (unsigned long)ocean.ReadRequestsScrubbed, (unsigned long)ocean.PhysReadsScrubbed,
                       (unsigned long)(ocean.WriteRequestsBlocked + ocean.PhysWritesBlocked),
                       (unsigned long)ocean.HelperBlocks);
                fflush(stdout);
                last_present = ocean.DevicePresent;
                last_hooked = ocean.Hooked;
                last_scrub = ocean.ReadRequestsScrubbed + ocean.PhysReadsScrubbed;
            }
        } else {
            printf("[%llu ms] shield device unreachable\n", (unsigned long long)GetTickCount64());
            fflush(stdout);
            break;
        }
        Sleep(250);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Post-scan artifact scrubber
// ---------------------------------------------------------------------------

static void delete_tree(const wchar_t* path) {
    wchar_t pattern[MAX_PATH * 2];
    swprintf(pattern, MAX_PATH * 2, L"%ls\\*", path);
    WIN32_FIND_DATAW fd;
    HANDLE find = FindFirstFileW(pattern, &fd);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            wchar_t child[MAX_PATH * 2];
            swprintf(child, MAX_PATH * 2, L"%ls\\%ls", path, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) delete_tree(child);
            else { SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL); DeleteFileW(child); }
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(path);
}

static void delete_file_report(const wchar_t* path) {
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    if (DeleteFileW(path)) { wprintf(L"removed  %ls\n", path); return; }
    DWORD e = GetLastError();
    if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return;
    // A running OceanGraper service keeps its .sys image locked until reboot; schedule removal
    // through PendingFileRenameOperations instead of leaving the dropped copy on disk.
    if ((e == ERROR_ACCESS_DENIED || e == ERROR_SHARING_VIOLATION) &&
        MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)) {
        wprintf(L"scheduled %ls (in use; removed on reboot)\n", path);
        return;
    }
    wprintf(L"FAILED   %ls (err %lu)\n", path, (unsigned long)e);
}

static void scrub_service(const wchar_t* name) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm == NULL) { wprintf(L"scrub: OpenSCManager failed (%lu)\n", (unsigned long)GetLastError()); return; }
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG | SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (svc == NULL) {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_DOES_NOT_EXIST) wprintf(L"scrub: open service %ls failed (%lu)\n", name, (unsigned long)e);
        CloseServiceHandle(scm);
        return;
    }

    // Capture ImagePath before deleting so the dropped driver copy can be removed too.
    DWORD needed = 0;
    QueryServiceConfigW(svc, NULL, 0, &needed);
    LPQUERY_SERVICE_CONFIGW cfg = NULL;
    if (needed > 0) {
        cfg = (LPQUERY_SERVICE_CONFIGW)malloc(needed);
        if (cfg != NULL && !QueryServiceConfigW(svc, cfg, needed, &needed)) { free(cfg); cfg = NULL; }
    }

    SERVICE_STATUS ss;
    ZeroMemory(&ss, sizeof(ss));
    if (ControlService(svc, SERVICE_CONTROL_STOP, &ss)) {
        for (int i = 0; i < 40; i++) {
            Sleep(100);
            SERVICE_STATUS_PROCESS ssp;
            DWORD bytes = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &bytes) &&
                ssp.dwCurrentState == SERVICE_STOPPED) break;
        }
        wprintf(L"stopped  service %ls\n", name);
    }
    if (DeleteService(svc)) wprintf(L"deleted  service %ls\n", name);
    else wprintf(L"FAILED   delete service %ls (err %lu)\n", name, (unsigned long)GetLastError());

    if (cfg != NULL && cfg->lpBinaryPathName != NULL) {
        wchar_t path[MAX_PATH * 2];
        wcsncpy(path, cfg->lpBinaryPathName, MAX_PATH * 2 - 1);
        path[MAX_PATH * 2 - 1] = 0;
        wchar_t* p = path;
        if (wcsncmp(p, L"\\??\\", 4) == 0) p += 4;
        else if (wcsncmp(p, L"\\SystemRoot\\", 12) == 0) {
            wchar_t expanded[MAX_PATH * 2];
            swprintf(expanded, MAX_PATH * 2, L"%ls\\%ls", _wgetenv(L"SystemRoot"), p + 12);
            wcscpy(path, expanded);
            p = path;
        }
        // Trim surrounding quotes.
        size_t len = wcslen(p);
        if (len >= 2 && p[0] == L'"') { p[len - 1] = 0; p++; }
        // Only delete driver copies outside the stock drivers directory or carrying "ocean" in the name.
        const wchar_t* low = p;
        BOOL looks_ocean = 0;
        for (const wchar_t* q = low; *q; ++q) {
            wchar_t c = (*q >= L'A' && *q <= L'Z') ? (wchar_t)(*q + 32) : *q;
            if (c == L'o' && (q[1] == L'c' || q[1] == L'C') && (q[2] == L'e' || q[2] == L'E') &&
                (q[3] == L'a' || q[3] == L'A') && (q[4] == L'n' || q[4] == L'N')) { looks_ocean = 1; break; }
        }
        if (looks_ocean) delete_file_report(p);
    }
    if (cfg != NULL) free(cfg);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
}

static void wide_lower(const wchar_t* src, wchar_t* dst, size_t cap) {
    size_t i = 0;
    for (; src != NULL && src[i] != L'\0' && i + 1 < cap; i++) dst[i] = towlower(src[i]);
    dst[i] = L'\0';
}

static const wchar_t* wide_basename(const wchar_t* path) {
    const wchar_t* base = path;
    for (const wchar_t* p = path; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') base = p + 1;
    }
    return base;
}

// Delete BAM registry values whose name references Ocean or the traced executable basename.
// Value names are full device paths (\Device\HarddiskVolumeN\...\OCEAN-XXXX.EXE), so matching is
// done on the lowercased value name.
static void scrub_bam_values(HKEY root, const wchar_t* subkey, const wchar_t* trace_lower, int* removed) {
    HKEY key = NULL;
    LONG r = RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_SET_VALUE, &key);
    if (r != ERROR_SUCCESS) {
        r = RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WRITE, &key);
        if (r != ERROR_SUCCESS) return;
    }
    DWORD idx = 0;
    int guard = 0;
    while (guard++ < 100000) {
        wchar_t name[2048];
        DWORD cch = 2048;
        r = RegEnumValueW(key, idx, name, &cch, NULL, NULL, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) { idx++; continue; }
        wchar_t low[2048];
        wide_lower(name, low, 2048);
        int match = (wcsstr(low, L"ocean") != NULL) ||
                    (trace_lower != NULL && *trace_lower != L'\0' && wcsstr(low, trace_lower) != NULL);
        if (match) {
            LONG d = RegDeleteValueW(key, name);
            if (d == ERROR_SUCCESS) {
                wprintf(L"removed  BAM value %ls\\%ls\n", subkey, name);
                (*removed)++;
                idx = 0;
                continue;
            }
            if (*removed == 0 && d == ERROR_ACCESS_DENIED) {
                wprintf(L"FAILED   BAM %ls\\%ls (access denied; run elevated as SYSTEM if protected)\n", subkey, name);
                (*removed)++;
            }
        }
        idx++;
    }
    RegCloseKey(key);
}

static void scrub_bam_root(const wchar_t* root_subkey, const wchar_t* trace_lower, int* removed) {
    HKEY root = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, root_subkey, 0, KEY_READ | KEY_ENUMERATE_SUB_KEYS, &root) != ERROR_SUCCESS) return;
    DWORD idx = 0;
    for (;;) {
        wchar_t sid[256];
        DWORD cch = 256;
        LONG r = RegEnumKeyExW(root, idx, sid, &cch, NULL, NULL, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) { idx++; continue; }
        wchar_t sub[1024];
        swprintf(sub, 1024, L"%ls\\%ls", root_subkey, sid);
        scrub_bam_values(HKEY_LOCAL_MACHINE, sub, trace_lower, removed);
        idx++;
    }
    RegCloseKey(root);
}

static void scrub_prefetch_pattern(const wchar_t* windir, const wchar_t* pattern, const wchar_t* trace_upper,
                                   int* removed) {
    wchar_t pat[MAX_PATH * 2];
    swprintf(pat, MAX_PATH * 2, L"%ls\\Prefetch\\%ls", windir, pattern);
    WIN32_FIND_DATAW fd;
    HANDLE find = FindFirstFileW(pat, &fd);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        int match = 1;
        if (trace_upper != NULL && *trace_upper != L'\0') {
            wchar_t name_upper[512];
            size_t i = 0;
            for (; fd.cFileName[i] != L'\0' && i + 1 < 512; i++) name_upper[i] = towupper(fd.cFileName[i]);
            name_upper[i] = L'\0';
            match = (wcsstr(name_upper, trace_upper) != NULL);
        }
        if (!match) continue;
        wchar_t child[MAX_PATH * 2];
        swprintf(child, MAX_PATH * 2, L"%ls\\Prefetch\\%ls", windir, fd.cFileName);
        SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileW(child)) { wprintf(L"removed  %ls\n", child); (*removed)++; }
    } while (FindNextFileW(find, &fd));
    FindClose(find);
}

static void scrub_dir_ocean_files(const wchar_t* dir, const wchar_t* pattern, const wchar_t* self_path, int* removed) {
    if (dir == NULL || *dir == L'\0') return;
    wchar_t pat[MAX_PATH * 2];
    swprintf(pat, MAX_PATH * 2, L"%ls\\%ls", dir, pattern);
    WIN32_FIND_DATAW fd;
    HANDLE find = FindFirstFileW(pat, &fd);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        wchar_t child[MAX_PATH * 2];
        swprintf(child, MAX_PATH * 2, L"%ls\\%ls", dir, fd.cFileName);
        if (self_path != NULL && _wcsicmp(child, self_path) == 0) continue;      // never delete ourselves
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            delete_tree(child);
            wprintf(L"removed  %ls (recursive)\n", child);
            (*removed)++;
        } else {
            delete_file_report(child);
            (*removed)++;
        }
    } while (FindNextFileW(find, &fd));
    FindClose(find);
}

static int is_local_system(void) {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 0;
    UCHAR buf[256];
    DWORD len = 0;
    int is_sys = 0;
    if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &len)) {
        TOKEN_USER* tu = (TOKEN_USER*)buf;
        LPWSTR sidstr = NULL;
        if (ConvertSidToStringSidW(tu->User.Sid, &sidstr)) {
            is_sys = (wcscmp(sidstr, L"S-1-5-18") == 0);
            LocalFree(sidstr);
        }
    }
    CloseHandle(tok);
    return is_sys;
}

static DWORD find_process_by_name(const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static int enable_privilege(const wchar_t* name) {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return 0;
    LUID luid;
    TOKEN_PRIVILEGES tp;
    int ok = 0;
    if (LookupPrivilegeValueW(NULL, name, &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

// Run the BAM-only scrub pass under a SYSTEM token cloned from winlogon.exe. BAM UserSettings
// keys grant Administrators ReadKey only, so value deletion requires SYSTEM. The child writes its
// output to a temp log (CreateProcessWithTokenW has no handle inheritance); the log is echoed and
// the removed-value count is parsed back into *out_removed. Returns -1 when escalation fails.
static int run_bam_as_system(const wchar_t* trace_exe, int* out_removed, DWORD* out_err) {
    if (!enable_privilege(SE_DEBUG_NAME)) { *out_err = 1001; return -1; }
    DWORD pid = find_process_by_name(L"winlogon.exe");
    if (pid == 0) { *out_err = 1002; return -1; }
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (proc == NULL) { *out_err = GetLastError(); return -1; }
    HANDLE tok = NULL;
    if (!OpenProcessToken(proc, TOKEN_DUPLICATE | TOKEN_QUERY, &tok)) {
        *out_err = GetLastError();
        CloseHandle(proc);
        return -1;
    }
    CloseHandle(proc);
    HANDLE dup = NULL;
    if (!DuplicateTokenEx(tok, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &dup)) {
        *out_err = GetLastError();
        CloseHandle(tok);
        return -1;
    }
    CloseHandle(tok);

    wchar_t log_path[MAX_PATH * 2];
    wchar_t tmp_dir[MAX_PATH];
    DWORD tmp_len = GetTempPathW(MAX_PATH, tmp_dir);
    if (tmp_len == 0 || tmp_len >= MAX_PATH) { CloseHandle(dup); *out_err = 1003; return -1; }
    _snwprintf(log_path, MAX_PATH * 2, L"%lsocean_bam_%lu_%llu.log", tmp_dir,
               (unsigned long)GetCurrentProcessId(), (unsigned long long)GetTickCount64());
    DeleteFileW(log_path);

    wchar_t self[MAX_PATH * 2];
    DWORD self_len = GetModuleFileNameW(NULL, self, MAX_PATH * 2);
    if (self_len == 0 || self_len >= MAX_PATH * 2) { CloseHandle(dup); *out_err = 1004; return -1; }
    wchar_t cmdline[8192];
    int pos = _snwprintf(cmdline, 8192, L"\"%ls\" scrub --as-system --bam-only --log \"%ls\"", self, log_path);
    if (pos > 0 && pos < 7600 && trace_exe != NULL) {
        pos += _snwprintf(cmdline + pos, 8192 - pos, L" --trace \"%ls\"", trace_exe);
    }
    if (pos <= 0 || pos >= 8192) { CloseHandle(dup); *out_err = 1005; return -1; }

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessWithTokenW(dup, 0, self, cmdline, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        *out_err = GetLastError();
        CloseHandle(dup);
        return -1;
    }
    CloseHandle(dup);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    HANDLE log = CreateFileW(log_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (log != INVALID_HANDLE_VALUE) {
        char buf[8192];
        DWORD got = 0;
        while (ReadFile(log, buf, sizeof(buf) - 1, &got, NULL) && got > 0) {
            buf[got] = '\0';
            fwrite(buf, 1, got, stdout);
            const char* tag = strstr(buf, "BAM values removed: ");
            if (tag != NULL) *out_removed += atoi(tag + 20);
        }
        CloseHandle(log);
    }
    DeleteFileW(log_path);
    fflush(stdout);
    return (int)code;
}

static int cmd_scrub(int argc, wchar_t** argv) {
    int keep_prefetch = 0;
    int bam_only = 0;
    const wchar_t* trace_exe = NULL;
    const wchar_t* log_file = NULL;
    for (int i = 2; i < argc; i++) {
        if (wcscmp(argv[i], L"--keep-prefetch") == 0) keep_prefetch = 1;
        else if (wcscmp(argv[i], L"--bam-only") == 0) bam_only = 1;
        else if (wcscmp(argv[i], L"--log") == 0 && i + 1 < argc) log_file = argv[++i];
        else if (wcscmp(argv[i], L"--trace") == 0 && i + 1 < argc) trace_exe = argv[++i];
    }
    if (log_file != NULL) {
        _wfreopen(log_file, L"a", stdout);
        _wfreopen(log_file, L"a", stderr);
    }
    wchar_t trace_lower[512] = L"";
    wchar_t trace_upper[512] = L"";
    if (trace_exe != NULL) {
        wide_lower(wide_basename(trace_exe), trace_lower, 512);
        size_t i = 0;
        for (; trace_lower[i] != L'\0' && i + 1 < 512; i++) trace_upper[i] = towupper(trace_lower[i]);
        trace_upper[i] = L'\0';
        if (!bam_only) wprintf(L"trace target: %ls\n", trace_lower);
    }
    if (bam_only) {
        int only_removed = 0;
        scrub_bam_root(L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings", trace_lower, &only_removed);
        scrub_bam_root(L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings", trace_lower, &only_removed);
        if (only_removed == 0) wprintf(L"no matching BAM values\n");
        printf("BAM values removed: %d\n", only_removed);
        fflush(stdout);
        return 0;
    }

    printf("== scrub: services + driver images ==\n");
    scrub_service(L"OceanGraper");
    scrub_service(L"OceanDrv");

    wchar_t windir[MAX_PATH];
    int have_windir = GetWindowsDirectoryW(windir, MAX_PATH) > 0;
    if (have_windir) {
        wchar_t pat[MAX_PATH * 2];
        swprintf(pat, MAX_PATH * 2, L"%ls\\System32\\drivers\\*ocean*", windir);
        WIN32_FIND_DATAW fd;
        HANDLE find = FindFirstFileW(pat, &fd);
        if (find != INVALID_HANDLE_VALUE) {
            do {
                wchar_t child[MAX_PATH * 2];
                swprintf(child, MAX_PATH * 2, L"%ls\\System32\\drivers\\%ls", windir, fd.cFileName);
                delete_file_report(child);
            } while (FindNextFileW(find, &fd));
            FindClose(find);
        }
    }

    printf("== scrub: client cache + copied scan executables ==\n");
    wchar_t path[MAX_PATH * 2];
    const wchar_t* profile = _wgetenv(L"USERPROFILE");
    const wchar_t* localapp = _wgetenv(L"LOCALAPPDATA");
    const wchar_t* temp = _wgetenv(L"TEMP");
    if (profile != NULL) {
        swprintf(path, MAX_PATH * 2, L"%ls\\.oceancache", profile);
        if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
            delete_tree(path);
            wprintf(L"removed  %ls (recursive)\n", path);
        }
    }
    wchar_t self_path[MAX_PATH * 2];
    DWORD self_len = GetModuleFileNameW(NULL, self_path, MAX_PATH * 2);
    if (self_len == 0 || self_len >= MAX_PATH * 2) self_path[0] = L'\0';

    int removed = 0;
    // Temp folders: anything carrying "ocean" (dropped driver copies, scan exes, staging dirs).
    wchar_t temp_dirs[3][MAX_PATH * 2];
    int temp_count = 0;
    if (temp != NULL) { wcsncpy(temp_dirs[temp_count], temp, MAX_PATH * 2 - 1); temp_dirs[temp_count][MAX_PATH * 2 - 1] = 0; temp_count++; }
    if (localapp != NULL) { swprintf(temp_dirs[temp_count], MAX_PATH * 2, L"%ls\\Temp", localapp); temp_count++; }
    if (have_windir) { swprintf(temp_dirs[temp_count], MAX_PATH * 2, L"%ls\\Temp", windir); temp_count++; }
    for (int i = 0; i < temp_count; i++) scrub_dir_ocean_files(temp_dirs[i], L"*ocean*", self_path, &removed);
    // Profile folders: only Ocean's copied scan executables (OCEAN-<PIN>.EXE).
    wchar_t user_dirs[3][MAX_PATH * 2];
    int user_count = 0;
    if (profile != NULL) {
        swprintf(user_dirs[user_count], MAX_PATH * 2, L"%ls\\Downloads", profile); user_count++;
        swprintf(user_dirs[user_count], MAX_PATH * 2, L"%ls\\Desktop", profile); user_count++;
        swprintf(user_dirs[user_count], MAX_PATH * 2, L"%ls\\Documents", profile); user_count++;
    }
    for (int i = 0; i < user_count; i++) scrub_dir_ocean_files(user_dirs[i], L"ocean-*.exe", self_path, &removed);

    printf("== scrub: prefetch ==\n");
    if (!keep_prefetch && have_windir) {
        scrub_prefetch_pattern(windir, L"OCEAN*.pf", NULL, &removed);
        if (trace_exe != NULL) scrub_prefetch_pattern(windir, L"*.pf", trace_upper, &removed);
    }

    printf("== scrub: BAM (UserSettings) ==\n");
    int bam_removed = 0;
    if (is_local_system()) {
        scrub_bam_root(L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings", trace_lower, &bam_removed);
        scrub_bam_root(L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings", trace_lower, &bam_removed);
        if (bam_removed == 0) wprintf(L"no matching BAM values\n");
    } else {
        DWORD esc_err = 0;
        int elevated = run_bam_as_system(trace_exe, &bam_removed, &esc_err);
        if (elevated < 0) {
            printf("(SYSTEM escalation unavailable: err %lu; BAM cleanup may be denied)\n", (unsigned long)esc_err);
            scrub_bam_root(L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings", trace_lower, &bam_removed);
            scrub_bam_root(L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings", trace_lower, &bam_removed);
            if (bam_removed == 0) wprintf(L"no matching BAM values\n");
        }
    }

    printf("scrub complete (files touched: %d, BAM values: %d)\n", removed, bam_removed);
    fflush(stdout);
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) { print_usage(); return 1; }
    const wchar_t* command = argv[1];

    if (wcscmp(command, L"hash") == 0) {
        if (argc < 3) { print_usage(); return 1; }
        ULONGLONG hash = 0;
        if (!hash_name(argv[2], &hash)) { fwprintf(stderr, L"cannot hash '%ls'\n", argv[2]); return 1; }
        printf("0x%016llX\n", (unsigned long long)hash);
        return 0;
    }
    if (wcscmp(command, L"scrub") == 0) return cmd_scrub(argc, argv);

    HANDLE device = open_shield_device(wcscmp(command, L"launch") != 0);
    if (wcscmp(command, L"launch") == 0) {
        int rc = cmd_launch(device, argc, argv);
        if (device != INVALID_HANDLE_VALUE) NtClose(device);
        return rc;
    }
    if (device == INVALID_HANDLE_VALUE) return 1;

    int rc = 1;
    if (wcscmp(command, L"status") == 0) {
        rc = cmd_status(device);
    } else if (wcscmp(command, L"arm") == 0) {
        rc = cmd_arm(device, argc, argv);
    } else if (wcscmp(command, L"disarm") == 0) {
        if (argc < 3) print_usage(); else rc = cmd_disarm(device, argv[2]);
    } else if (wcscmp(command, L"clear-ranges") == 0) {
        rc = cmd_clear_ranges(device);
    } else if (wcscmp(command, L"phys") == 0) {
        rc = cmd_phys_query(device, argc, argv);
    } else if (wcscmp(command, L"protect") == 0) {
        if (argc < 3) print_usage(); else rc = cmd_pid_ioctl(device, IOCTL_OCEAN_PROTECT_PID, argv[2], "protect", "protected");
    } else if (wcscmp(command, L"unprotect") == 0) {
        if (argc < 3) print_usage(); else rc = cmd_pid_ioctl(device, IOCTL_OCEAN_UNPROTECT_PID, argv[2], "unprotect", "unprotected");
    } else if (wcscmp(command, L"allow") == 0) {
        if (argc < 3) print_usage(); else rc = cmd_allow(device, argv[2]);
    } else if (wcscmp(command, L"clear-allowed") == 0) {
        rc = cmd_clear_allowed(device);
    } else if (wcscmp(command, L"hide") == 0 || wcscmp(command, L"unhide") == 0) {
        if (argc < 3) print_usage();
        else {
            ULONGLONG pid = 0;
            if (!parse_u64(argv[2], &pid) || pid <= 4) fwprintf(stderr, L"invalid pid '%ls' (must be > 4)\n", argv[2]);
            else rc = cmd_pid(device, (ULONG)pid, wcscmp(command, L"hide") == 0);
        }
    } else if (wcscmp(command, L"hide-name") == 0) {
        if (argc < 3) print_usage(); else rc = cmd_hide_name(device, argv[2]);
    } else if (wcscmp(command, L"unhide-all") == 0) {
        rc = cmd_unhide_all(device);
    } else if (wcscmp(command, L"watch") == 0) {
        rc = cmd_watch(device, argc, argv);
    } else {
        print_usage();
    }
    NtClose(device);
    return rc;
}
