// language: C, file: config.h, shared by shroud.c (kernel) and shroud_ctl.c (usermode)
// Compile-time configuration. Override any value with a /D define; no target strings are stored in the binary.

#ifndef SHROUD_CONFIG_H
#define SHROUD_CONFIG_H

// FNV-1a 64 over the lowercase ASCII basename (full basename, no length cap).
// Compute values with: shroud_ctl hash <name>
#define SHROUD_FNV_OFFSET_BASIS 14695981039346656037ULL
#define SHROUD_FNV_PRIME        1099511628211ULL

// EPROCESS.ImageFileName is a 15-byte inline field. It is masked while a process is hidden
// and restored on unhide/exit; target matching uses the full path basename instead.
#define SHROUD_IMAGE_NAME_BYTES 15

// Production default: hash("cheat.exe"). Replace per target.
#ifndef SHROUD_TARGET_HASH
#define SHROUD_TARGET_HASH 0x925229962C6BA122ULL
#endif

// 0 = production: no device, no symbolic link, no IOCTL surface. 1 = research/test build: \Device\Sh4e9c2d.
#ifndef SHROUD_ALLOW_IOCTL
#define SHROUD_ALLOW_IOCTL 0
#endif

// ObRegisterCallbacks process-handle filter (strips access rights to hidden targets).
// Stealth default 0: ObRegisterCallbacks allocates an 'ObFl' filter entry in PsProcessType's object
// type, which object-type scanners (Kdrill cktypes) flag as a non-Microsoft callback. PID-based opens
// are already denied by CID masking; enable (/D SHROUD_PROTECT_HANDLES=1) only to also strip
// DuplicateHandle access from handles that existed before the process was hidden.
#ifndef SHROUD_PROTECT_HANDLES
#define SHROUD_PROTECT_HANDLES 0
#endif

// 0 = keep status quo; 1 = erase own PE header page when the image is not in PsLoadedModuleList
// (manual-mapped loads: defeats kernel PE scanners; SCM loads are left byte-identical for PatchGuard).
#ifndef SHROUD_ERASE_HEADERS
#define SHROUD_ERASE_HEADERS 1
#endif

// 1 = DbgPrint diagnostics (debugger only).
#ifndef SHROUD_DEBUG_PRINT
#define SHROUD_DEBUG_PRINT 0
#endif

// Ex notify: retries when the new EPROCESS is not yet linked into PsActiveProcessHead.
#ifndef SHROUD_HIDE_RETRY_COUNT
#define SHROUD_HIDE_RETRY_COUNT 100
#endif
#ifndef SHROUD_HIDE_RETRY_MS
#define SHROUD_HIDE_RETRY_MS 5
#endif

// Legacy notify fallback: retries while resolving PID -> EPROCESS -> image name.
#ifndef SHROUD_LEGACY_RETRY_COUNT
#define SHROUD_LEGACY_RETRY_COUNT 50
#endif
#ifndef SHROUD_LEGACY_RETRY_MS
#define SHROUD_LEGACY_RETRY_MS 10
#endif

#endif // SHROUD_CONFIG_H
