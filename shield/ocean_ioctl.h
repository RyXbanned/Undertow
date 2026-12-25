// language: C, file: ocean_ioctl.h, shared by ocean_shield.c (kernel) and ocean_ctl.c (usermode)
// Control ABI for the Ocean shield build. Extends the shroud hiding ABI with the OceanGraper
// filter surface (secret memory ranges, clean shadow bytes, physical mirroring, handle protection,
// hook telemetry, OceanGraper IOCTL counters).

#ifndef OCEAN_IOCTL_H
#define OCEAN_IOCTL_H

#define SHROUD_MAX_HIDDEN 32
#define SHROUD_MAX_PROTECTED 8
#define SHROUD_MAX_ALLOWED 16
#define OCEAN_MAX_RANGES  64
#define OCEAN_MAX_SHADOW_BYTES (4u * 1024u * 1024u)
#define OCEAN_MAX_PHYS_PAGES 1024

// Control device identity. No symbolic link is created; usermode opens this NT path directly.
#define SHROUD_DEVICE_NAME   L"\\Device\\Oc7b3e5d1"
#define SHROUD_DEVICE_TYPE   0x8F30u

#define SHROUD_CTL_CODE(function) ((SHROUD_DEVICE_TYPE << 16) | ((function) << 2))

// --- inherited shroud hiding surface ---
#define IOCTL_SHROUD_HIDE_PID    SHROUD_CTL_CODE(0x800)
#define IOCTL_SHROUD_UNHIDE_PID  SHROUD_CTL_CODE(0x801)
#define IOCTL_SHROUD_HIDE_NAME   SHROUD_CTL_CODE(0x802)
#define IOCTL_SHROUD_UNHIDE_ALL  SHROUD_CTL_CODE(0x803)
#define IOCTL_SHROUD_STATUS      SHROUD_CTL_CODE(0x804)

// --- OceanGraper filter surface ---
#define IOCTL_OCEAN_ADD_RANGE    SHROUD_CTL_CODE(0x810)
#define IOCTL_OCEAN_DEL_RANGE    SHROUD_CTL_CODE(0x811)
#define IOCTL_OCEAN_CLEAR_RANGES SHROUD_CTL_CODE(0x812)
#define IOCTL_OCEAN_STATUS       SHROUD_CTL_CODE(0x813)
#define IOCTL_OCEAN_SET_SHADOW   SHROUD_CTL_CODE(0x814)
#define IOCTL_OCEAN_PHYS_QUERY   SHROUD_CTL_CODE(0x815)
#define IOCTL_OCEAN_PROTECT_PID  SHROUD_CTL_CODE(0x817)
#define IOCTL_OCEAN_UNPROTECT_PID SHROUD_CTL_CODE(0x818)
#define IOCTL_OCEAN_ALLOW_PID    SHROUD_CTL_CODE(0x819)
#define IOCTL_OCEAN_CLEAR_ALLOWED SHROUD_CTL_CODE(0x81a)

#define SHROUD_HIDDEN_FLAG_CID_MASKED   0x00000001u
#define SHROUD_HIDDEN_FLAG_NAME_MASKED  0x00000002u

#define SHROUD_NOTIFY_NONE   0u
#define SHROUD_NOTIFY_LEGACY 1u
#define SHROUD_NOTIFY_EX     2u

// OceanGraper IOCTLs (reversed from OceanGraper.sys 4f412f9a...; real device \DosDevices\facebook-m,
// symlink \??\facebook-media).
#define OCEAN_GR_IOCTL_READ          0x222000u   // VA read via explicit DTB walk  -> scrubbed
#define OCEAN_GR_IOCTL_WRITE         0x222004u   // VA write via explicit DTB walk -> blocked on overlap
#define OCEAN_GR_IOCTL_DTB           0x222008u   // {pid} -> DTB at out+8; handles lookup failure
#define OCEAN_GR_IOCTL_MODULE        0x22200cu   // module lookup by pid/name
#define OCEAN_GR_IOCTL_BASE          0x222010u   // {pid} -> base at out+8; fragile on failed lookup
#define OCEAN_GR_IOCTL_INDIRECT      0x222014u   // {addr@0, flag@8} indirect-call helper -> blocked on overlap
#define OCEAN_GR_IOCTL_PHYS_READ     0x222018u   // {pad, phys@8, dst@0x10, size@0x18} via MmCopyMemory -> scrubbed
#define OCEAN_GR_IOCTL_PHYS_WRITE    0x22201cu   // {pad, phys@8, src@0x10, size@0x18} via MmMapIoSpaceEx -> blocked on overlap
#define OCEAN_GR_IOCTL_TARGET_ALLOC  0x222020u   // attach + ZwAllocateVirtualMemory + pool copy (no data returned)
#define OCEAN_GR_IOCTL_TARGET_PROTECT 0x222024u  // attach + ZwProtectVirtualMemory
#define OCEAN_GR_IOCTL_TARGET_QUERY  0x222040u   // attach + ZwQueryVirtualMemory
#define OCEAN_GR_REQUEST_SIZE        0x28u
#define OCEAN_GR_PHYS_REQUEST_SIZE   0x20u
#define OCEAN_GR_LOOKUP_REQUEST_SIZE 0x10u

typedef struct _SHROUD_PID_REQUEST {
    ULONG ProcessId;
} SHROUD_PID_REQUEST, *PSHROUD_PID_REQUEST;

typedef struct _SHROUD_NAME_REQUEST {
    ULONGLONG NameHash;
} SHROUD_NAME_REQUEST, *PSHROUD_NAME_REQUEST;

typedef struct _SHROUD_HIDDEN_INFO {
    ULONG ProcessId;
    ULONG Flags;
    ULONGLONG NameHash;
} SHROUD_HIDDEN_INFO, *PSHROUD_HIDDEN_INFO;

typedef struct _SHROUD_STATUS_RESPONSE {
    ULONG HiddenCount;
    ULONG MaxHidden;
    ULONG LinksOffset;
    ULONG HandleProtection;
    ULONG NotifyMode;
    ULONG CidTableResolved;
    ULONG ImageNameOffset;
    ULONG Reserved;
    ULONG ObStatus;
    SHROUD_HIDDEN_INFO Hidden[SHROUD_MAX_HIDDEN];
} SHROUD_STATUS_RESPONSE, *PSHROUD_STATUS_RESPONSE;

// Virtual address window inside the protected host process (e.g. the injected cheat module and
// its data pages). OceanGraper reads overlapping this window are replaced with the clean shadow
// bytes (or zero-filled when no shadow was supplied); writes overlapping it are dropped.
// ProcessId != 0 makes the driver translate the range pages to physical addresses so the
// physical read/write IOCTLs (0x222018 / 0x22201c) see the same protection.
typedef struct _OCEAN_RANGE_REQUEST {
    ULONGLONG Base;
    ULONGLONG Size;
    ULONG Flags;
    ULONG ProcessId;
} OCEAN_RANGE_REQUEST, *POCEAN_RANGE_REQUEST;

typedef struct _OCEAN_RANGE_INFO {
    ULONGLONG Base;
    ULONGLONG Size;
    ULONG Flags;
    ULONG ProcessId;
    ULONG InUse;
    ULONG ShadowLen;
    ULONG PhysPages;
    ULONG Reserved;
} OCEAN_RANGE_INFO, *POCEAN_RANGE_INFO;

// METHOD_BUFFERED: this 16-byte header followed by exactly Size shadow bytes.
typedef struct _OCEAN_SHADOW_REQUEST {
    ULONGLONG Base;
    ULONG Size;
    ULONG Reserved;
} OCEAN_SHADOW_REQUEST, *POCEAN_SHADOW_REQUEST;

typedef struct _OCEAN_PHYS_QUERY {
    ULONG ProcessId;
    ULONG Reserved;
    ULONGLONG VirtualAddress;
    ULONGLONG PhysicalAddress;
} OCEAN_PHYS_QUERY, *POCEAN_PHYS_QUERY;

typedef struct _OCEAN_STATUS_RESPONSE {
    ULONG Hooked;               // 1 while our dispatch replaced OceanGraper's IRP_MJ_DEVICE_CONTROL
    ULONG DevicePresent;        // 1 if the OceanGraper device was openable on the last probe
    ULONG HookInstalls;         // hook installations since load (re-arms after driver reloads)
    ULONG RangeCount;
    ULONG ReadRequests;         // 0x222000 total seen on the hooked path
    ULONG ReadRequestsScrubbed; // virtual reads that overlapped a secret range
    ULONG WriteRequestsBlocked; // 0x222004 requests overlapping a secret range (dropped)
    ULONG ZeroedBytesLow;       // total bytes overwritten in scrubbed reads (shadow or zero), low 32 bits
    ULONG GetDevResolved;       // 1 if IoGetDeviceObjectPointer was resolved at load
    ULONG LastProbeStatus;      // NTSTATUS of the last probe failure (0 = ok)
    ULONG HiddenPidIntercepts;  // pid lookups short-circuited because the pid is hidden
    ULONG LookupFaultIntercepts;// 0x222010 lookups short-circuited to avoid OceanGraper's stale-pointer bug
    ULONG ShadowBytesUsed;      // total shadow bytes held in pool
    ULONG ShadowRanges;         // ranges with a clean-bytes shadow
    ULONG PhysPagesMapped;      // secret pages translated to physical addresses
    ULONG PhysPagesMissed;      // secret pages that failed translation
    ULONG PhysReadsScrubbed;    // 0x222018 physical reads that overlapped a secret page
    ULONG PhysWritesBlocked;    // 0x22201c physical writes overlapping a secret page (dropped)
    ULONG OtherIoctls;          // IOCTLs outside the known OceanGraper set (unexpected surface)
    ULONG LastOtherIoctl;
    ULONG ProtectedCount;       // processes with handle protection (no usermode VM access)
    ULONG AllowedCount;         // caller PIDs allowed to open protected processes
    ULONG HelperIoctls;         // attach/indirect helpers seen (0x222014/20/24/40)
    ULONG HelperBlocks;         // helper calls dropped because they targeted an armed range
    ULONG PhysOnDemandRefreshes;// physical reads/writes that refreshed the page map before scrubbing
    ULONG LoadNotifies;         // kernel-image load notifications that woke the fast hook worker
    ULONG LoadPolls;            // tight-loop probes issued by the load worker
    OCEAN_RANGE_INFO Ranges[OCEAN_MAX_RANGES];
} OCEAN_STATUS_RESPONSE, *POCEAN_STATUS_RESPONSE;

#endif // OCEAN_IOCTL_H
