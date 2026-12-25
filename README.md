# Undertow — kernel-side Ocean Anti-Cheat bypass

*ocean-bypass, v1.0. Ocean scans the surface; the current moves beneath it.*

Bypass for Ocean Anti-Cheat's one-shot forensic scan on PC emulators (BlueStacks /
MSI `HD-Player.exe`). It hides the cheat helpers, scrubs the scanner driver's view of
protected memory across every read channel the driver exposes (virtual, physical,
helper calls), blocks writes and target-memory helpers, optionally strips usermode VM
access from protected helper processes, and cleans the scan artifacts afterward — including
SYSTEM-only BAM history.

Reverse details for the scanner and its driver live in [OCEAN_REVERSE.md](OCEAN_REVERSE.md).

*Kernel-side research on the Ocean Anti-Cheat scanner driver (`OceanGraper.sys`) for lab and self-owned environments. MIT licensed.*

---

## Architecture

```
        Ocean client (Ocean-<PIN>.exe, admin)
                 │  DeviceIoControl
                 ▼
        OceanGraper.sys  ── \??\facebook-media ──► \DosDevices\facebook-m
                 ▲  IRP_MJ_DEVICE_CONTROL
                 │  (dispatch slot swapped while shield is loaded)
        ocean_shield.sys
          ├─ Ocean filter layer
          │    ├─ 0x222000 VA read        → original handler, then scrub overlap with shadow/zeros
          │    ├─ 0x222004 VA write       → dropped if overlapping a secret range
          │    ├─ 0x222008/0c/10 lookups  → hidden or unresolvable pid → STATUS_UNSUCCESSFUL
          │    ├─ 0x222014 indirect call  → blocked if addr overlaps a secret range
          │    ├─ 0x222018 phys read      → original handler, then scrub per mirrored secret page
          │    ├─ 0x22201c phys write     → blocked if phys overlaps a mirrored secret page
          │    ├─ 0x222020/24/40 helpers  → blocked if base/size overlaps a secret range
          │    └─ unknown IOCTLs          → counted as unexpected surface
          ├─ shroud hiding core (fork of shroud.c)
          │    ├─ CID-table masking, list unlink, image-name masking for helper PIDs
          │    └─ handle protection: strip VM/thread/handle rights on protected PIDs
          ├─ guard: load-image notify → fast hook worker (hook installed before StartService
          │         returns) + timer/DPC 8 ms fallback; physical map refreshed on demand inside
          │         the 0x222018/0x22201c handler
          └─ control device \Device\Oc7b3e5d1 (no symlink, IOCTL-only)
                 ▲
        ocean_ctl.exe
          ├─ arm / disarm / clear-ranges  → secret VA ranges + clean shadow + physical mirror
          ├─ protect / unprotect / allow / clear-allowed
          ├─ hide / unhide / hide-name / launch / watch / status / phys
          └─ scrub → Ocean services, driver copies, .oceancache, OCEAN-*.exe, prefetch,
                     BAM values (SYSTEM pass), optional --trace <exe>
```

### Why the memory scrub lives at the driver dispatch

OceanGraper is the only source of process memory for the client: `0x222000` reads through
the target's DTB, `0x222004` writes; `0x222018`/`0x22201c` are the physical read/write
equivalents; `0x222014`/`0x222020`/`0x222024`/`0x222040` are helpers that can inspect or
modify the target. Patching the driver's dispatch (`DRIVER_OBJECT.
MajorFunction[IRP_MJ_DEVICE_CONTROL]`) intercepts every channel with a plain data-pointer
swap — no code patching, no inline hooks, no pool modifications:

- **VA read (`0x222000`)**: call the original handler so the IOCTL completes normally,
  then walk the overlapping armed ranges and write the clean shadow slice (or zeros when
  no shadow was supplied) into only the bytes that fall inside the range. Snapshot under
  the range spinlock, release, then `ProbeForWrite` + SEH + `RtlCopyMemory` at PASSIVE.
  Data outside the range stays untouched; the client sees a successful read.
- **VA write (`0x222004`)**: overlapping requests complete with `STATUS_SUCCESS` and
  `Information=0`; the target's memory is never modified.
- **Physical channel (`0x222018` / `0x22201c`)**: when a range is armed with `--pid`, the
  driver translates each range page to its physical address. The map is rebuilt on demand at
  the top of every `0x222018`/`0x22201c` request (PASSIVE, serialized by the phys mutex), so
  a page committed or remapped since the last timer refresh cannot slip through; the guard
  work item still refreshes every 32 polls (~256 ms) as a backstop. `0x222018` responses are
  scrubbed page-by-page from the same shadow (falling back to zeros for unmapped file pages);
  `0x22201c` is dropped on overlap. This closes the physical-read shortcut around the VA
  filter.
- **Helpers**: `0x222014` (indirect call) is blocked when `addr` overlaps a range;
  `0x222020` (alloc/probe), `0x222024` (protect) and `0x222040` (query) are blocked when
  `base`/`size` overlaps a range. Calls are counted (`helper surface`).
- **Reads outside ranges** pass through untouched (keeps the scan's normal findings intact
  and avoids incidental failures that would look odd in the report).

### Clean shadow bytes

Zero-filling an armed range is detectable if the client compares the bytes against the
original image on disk (PE header, known code). `ocean_ctl arm --pe <file> [--image-base
<base>] [--pid <pid>]` maps the clean file at its runtime image base and sends the exact
clean byte slice per page; `arm <base> <size> --raw <file>` takes raw bytes. The shield
stores shadows in nonpaged pool (cap 4 MB total across ranges, 64 ranges max) and serves
partial overlaps byte-accurately: real bytes before the range, shadow bytes inside,
real bytes after. Modified cheat pages therefore read as the original unmodified module.

### Hiding the cheat helpers + handle protection

`shroud`'s CID-table masking makes a helper PID invisible to `PsLookupProcessByProcessId`
and to Toolhelp/process snapshots. That exposed a fatal quirk in OceanGraper's `0x222010`
handler: it treats only `STATUS_UNSUCCESSFUL` as a failed lookup, and on any other failure
dereferences a stale stack pointer → guest bugcheck `0x3B`. The filter guards
`0x222010`, `0x222008`, and `0x22200c`: hidden PIDs and (for `0x222010`) any PID that fails
a quick `PsLookupProcessByProcessId` probe are completed with `STATUS_UNSUCCESSFUL` without
calling the original handler. `HD-Player.exe` itself is never hidden — the game must keep
running and be scannable; the injected cheat pages are covered by secret ranges instead.

`ocean_ctl protect <pid>` additionally strips `PROCESS_VM_READ` / `PROCESS_VM_WRITE` /
`PROCESS_VM_OPERATION` / thread-injection and duplicate-handle rights from non-allowed
openers of the process, while keeping query/synchronize opens alive. `ocean_ctl allow <pid>`
adds an allowlist entry (the game/cheat itself, if it needs to open the process).

**Default: do not protect `HD-Player.exe`.** Armed ranges plus the helper guards already cover
every OceanGraper read, and a protected game PID also makes the Ocean client's own
`PROCESS_VM_READ` open fail — which can itself look like tampering in the scan report. Leave
the game PID unprotected; use `protect` only for a cheat helper process that should reject
usermode inspection, and verify from a trace that the scanner never opens that PID (or add the
opener to `allow`).

### Device hook lifecycle

- **Arrival path (closes the start race)**: `PsSetLoadImageNotifyRoutine` (resolved through
  `MmGetSystemRoutineAddress` from an XOR-encoded name) fires when a kernel driver image is
  mapped, before its `DriverEntry` runs. The notify callback signals a dedicated system
  thread (`OceanLoadThread`, HIGH_PRIORITY) that probes `OceanTryHook()` back-to-back in a
  tight loop (no sleep, `YieldProcessor` only) for up to 500 ms after the load. Once the
  device appears the hook is installed; `StartService` cannot return until `DriverEntry`
  completes, so the dispatch is already swapped before the client can issue its first IOCTL.
  While already hooked on a live device, unrelated driver loads are ignored unless the image
  leaf is `oceangraper.sys` (reload).
- **Fallback**: a periodic timer/DPC (`OCEAN_HOOK_POLL_MS` 8 ms) queues a work item that
  probes the device and refreshes the physical page map every 32 polls (~256 ms). `status`
  reports `load worker: notifies=<n> polls=<n>` so the arrival path is observable.
- Probes try the XOR-encoded names `\??\facebook-media`, `\DosDevices\facebook-m`,
  `\Device\facebook-media` in that order (OceanGraper's DriverEntry decodes two names into
  one stack buffer, so the device is really `\DosDevices\facebook-m` with the
  `\??\facebook-media` symlink on top).
- `IoGetDeviceObjectPointer` provides a `FILE_OBJECT`/`DEVICE_OBJECT` pair per probe; the
  file reference is released immediately after each probe and the hook is installed on
  `dev->DriverObject->MajorFunction[...]`.
- If the device is absent for 4 consecutive timer polls (~32 ms), the stale hook state is
  dropped so a future reloading driver gets a fresh hook. OceanGraper itself has no unload
  routine and cannot be stopped — it stays loaded until reboot.
- On shield unload, the load-image notify is unregistered, the load worker is signalled and
  waited on, the timer is cancelled, the DPC is flushed, in-flight work is drained, the
  original dispatch pointer is restored with `InterlockedCompareExchangePointer` (only if it
  is still `OceanDispatchHook`), and all hidden PIDs, ranges, shadows and protected PIDs are
  cleared.
- The residual window is the few microseconds between OceanGraper's `IoCreateSymbolicLink`
  inside `DriverEntry` and our worker's next probe; a caller that opens the device inside that
  window with no scheduler delay can still beat the worker. A real client opens after
  `StartService` returns (covered), and no data-pointer-only hook can pre-empt `DriverEntry`
  itself; code patching the signed driver would close it but is HVCI-incompatible and was
  rejected.
- Control device is `\Device\Oc7b3e5d1` (renamed from `Sh4e9c2d` to avoid colliding with a
  leftover `shroudio` driver's device name).

### Post-scan scrubber

`ocean_ctl scrub [--trace <exe>] [--keep-prefetch]`:

- Deletes `OceanGraper` / `OceanDrv` services (deleting or marking for deletion if the
  driver is still running), removes `%USERPROFILE%\.oceancache`, Ocean-named files in temp
  dirs, `ocean-*.exe` in Downloads/Desktop/Documents, driver images `*ocean*` under
  `System32\drivers` (with `MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT)` if locked), and
  `OCEAN*.pf` prefetch entries (plus the traced image's `.pf` unless `--keep-prefetch`).
- **BAM**: `HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>` grants
  only `SYSTEM` delete rights, so the scrubber re-launches itself as SYSTEM
  (`--as-system --bam-only --log <temp>`) by cloning `winlogon.exe`'s token
  (`SeDebugPrivilege` + `CreateProcessWithTokenW`), removes Ocean + traced BAM values,
  appends its log to the parent's output and returns the removed count. If SYSTEM
  escalation fails (e.g. not elevated), it falls back to the local pass with a clear
  notice.

---

## Components

| Path | Role |
|---|---|
| `shield\ocean_shield.c` | Kernel driver: shroud hiding core + OceanGraper dispatch filter + load-image notify fast hook worker + timer/DPC fallback + on-demand physical refresh + IOCTL handlers. |
| `shield\ocean_ioctl.h` | Shared control ABI (shroud 0x800–0x804, Ocean 0x810–0x81a, shadow/phys/protect structs, status). |
| `shield\build.ps1` | Builds with zig cc + WDK 26100 headers, runs `pe_finalize.py`, test-signs with your `.pfx`. |
| `shield\pe_finalize.py` | Post-link PE fixups: `.dllchars` for signed-image flag, security directory cleared, debug directory stripped, checksum refreshed. |
| `ctl\ocean_ctl.c` | Usermode controller + scrubber (zig cc x86_64-windows-gnu). |
| `deploy\preflight.py` | Read-only pre-session audit (load path, artifacts, network, VM markers, raw `$MFT` scan). |
| `deploy\session_disk.ps1` | Throwaway VHDX mount/dismount for MFT-clean sessions. |
| `vmtest\ocean_vmtest.py` | End-to-end guest verification against the real signed driver (81 checks). |
| `vmtest\probe3.py` | Protocol probe used to confirm the IOCTL ABI against the live driver. |
| `vmtest\diag_read.py`, `diag_read2.py` | Focused `0x222000` scrub diagnostics used during bring-up. |
| `vmtest\ocean_mock_*.py` | Usermode mock device/scan harnesses used before the real driver was available. |
| `analysis\` | Reverse-engineering scripts and disassembly dumps for the scanner driver (bring your own sample in `analysis\vm_artifacts\`). |
| `build\` | Release outputs: `ocean_shield.sys`, `ocean_ctl.exe` (build intermediates are git-ignored). |

---

## Build

Prerequisites:
- A toolchain directory laid out as `zig\zig-x86_64-windows-0.17.1\zig.exe`,
  `wdk26100\c\Include\10.0.26100.0`, `wdk26100\c\Lib\10.0.26100.0\km\x64`,
  `sdk_hdr\c\Include\10.0.26100.0`, `sdk_hdr\c\bin\10.0.26100.0\x64\signtool.exe`
  (zig 0.17.1 + WDK/SDK 26100 headers and libs).
- Python 3.10+ with `pefile` (and `capstone` for `analysis\` scripts).
- A test-signing certificate `.pfx` (for the HVCI-off / Secure Boot-off path; see Deployment notes).

```powershell
$env:SHROUD_TOOLCHAIN = 'C:\toolchain'      # zig + WDK/SDK layout above
$env:SHROUD_PFX = 'C:\certs\MyTest.pfx'     # optional; add -SkipSign to build unsigned
$env:SHROUD_PFX_PASS = '...'

# driver
powershell -NoProfile -ExecutionPolicy Bypass -File .\shield\build.ps1

# controller
& "$env:SHROUD_TOOLCHAIN\zig\zig-x86_64-windows-0.17.1\zig.exe" cc `
  -target x86_64-windows-gnu -O2 -Wall -Wextra -Wno-unused-parameter -Wno-unknown-pragmas `
  -municode -I .\shield -o .\build\ocean_ctl.exe .\ctl\ocean_ctl.c -ladvapi32
```

Current build outputs:

| File | Size | SHA-256 |
|---|---|---|
| `build\ocean_shield.sys` | 39,280 | `8e93a42db651a54e78babe5b7b4aa2b7da7bcfbbcbfb010639a513475accf285` |
| `build\ocean_ctl.exe` | 252,928 | `86f9fa8d33880d067e30b7fa16d1f9588697cfd1a3efbb8e1bcbf71527d76bc8` |

---

## Usage

Load `ocean_shield.sys` (test-signed on the dev VM, Secure Boot/HVCI off; see Deployment
notes for the real-target load matrix), then:

```powershell
# 1. Arm the cheat pages in HD-Player.exe with the clean image as shadow + physical mirror
ocean_ctl arm --pe C:\cheat\module.dll --image-base 0x7FF697811080 --pid <hd-player-pid>
#    or a raw window: ocean_ctl arm 0x7FF697811080 0x1000 --raw clean_pages.bin --pid <pid>
#    or zero-fill only: ocean_ctl arm 0x7FF697811080 0x1000

# 2. Leave HD-Player.exe unprotected: arm ranges + helper guards cover every OceanGraper read,
#    and a protected game PID blocks the client's own PROCESS_VM_READ open (scan-time red flag).
#    protect is optional and only for a cheat helper that should reject usermode inspection:
# ocean_ctl protect <cheat-helper-pid>
ocean_ctl allow <cheat-helper-pid>

# 3. Bring up the cheat under the hider (hidden before the first instruction)
ocean_ctl launch C:\cheat\helper.exe --arg

# 4. Verify hook + telemetry
ocean_ctl status
ocean_ctl watch 120

# 5. After the scan: restore hidden PIDs, drop ranges, wipe Ocean's artifacts
ocean_ctl unhide-all
ocean_ctl clear-ranges
ocean_ctl scrub --trace C:\cheat\helper.exe
```

`ocean_ctl status` prints:

- Shield: hidden count, CID table state, notify callback mode, handle-filter status,
  hidden PID list.
- OceanGraper filter: `device present`, `resolver ready`, `dispatch hooked`, `hook
  installs`, `load worker` (`notifies`, `polls`), PID-guard counters (`hidden`,
  `lookup_fault`), virtual channel (`reads`, `scrubbed`, `writes_blocked`, `clean_bytes`),
  physical channel (`reads_scrubbed`, `writes_blocked`, `pages_mapped`, `pages_missed`,
  `on_demand`), helper surface (`calls`, `blocked`, `other`, `last`), shadow bytes, handle
  protection counts, armed ranges with `shadow=` and `phys_pages=` per range.

When arming ranges, use the *same virtual addresses the scanner will read*: the module's
loaded base plus offsets in `HD-Player.exe`. Reads of `HD-Player.exe` outside those ranges
remain intact. `--pe` derives base/size from the file's headers and maps the file at its
image base so the shadow bytes match what the client would expect from disk.

---

## Verification (VM, real OceanGraper.sys)

Guest: Windows 11 test VM with test signing enabled. Real WHCP-signed `OceanGraper.sys`
(`4f412f9a…`) registered as a kernel service; Python 3.12 driver harness opens
`\\.\facebook-media` and issues real IOCTLs. The target for baseline/scrub phases is a
one-off copy of `cmd.exe` (`vm_target.exe /c ping -n 900 127.0.0.1 >nul`) so its main image
base is unique — `0x222008`'s DTB finder ignores the querying PID and returns the first
physical PML4 mapping the image base.

Final run: **81 passed, 0 failed** (`vmtest\ocean_vmtest.py`):

| Phase | Checks |
|---|---|
| 0 Shield first + start race | Shield loaded before OceanGraper: device absent, not hooked; range armed before driver exists; OceanGraper started while a probe thread hammers `\\.\facebook-media` as soon as `StartService` returns; hook installed by `StartService` return (`installs=1`); `load worker: notifies=1 polls=777`; 848 opens, 848 scrubbed, 0 leaks. |
| 0 Baseline | Device open; `0x222010` base, `0x222008` DTB, `0x222000` PE header + `.text` + secret-window reads; `0x222000` via DTB matches in-process RPM. |
| 1 Arm + status | Range armed; status shows device present, resolver ready, dispatch hooked, handle filter active, installs=1, 1 range. |
| 2 Read scrub | In-range read zero-filled; out-of-range read byte-identical; partial overlap zeroes only the overlapping 0x80 bytes and preserves the prefix. |
| 3 Write block | `0x222004` into range returns success and leaves target memory unchanged. |
| 4 Shadow + disarm | Marker planted in target; `arm --raw` clean shadow returned instead of marker; partial overlap = real prefix + shadow slice; status reports 4096 shadow bytes; disarm returns the planted marker again; original bytes restored. |
| 5 PE shadow + physical mirror | `arm --pe --pid`; `ctl phys` resolves secret VA; `0x222018` physical read returns the clean shadow; `0x22201c` physical write dropped; page map (18 pages) + physical counters advance. |
| 5b On-demand physical refresh | Reserve scratch, arm one uncommitted page with `--pid`, commit + plant `FRESHPAGE-CHEAT` marker, immediately `0x222018` read that PFN (no sleep): returns zeros, not the marker; `on_demand` advances 2→3. |
| 6 Helper guards | `0x222024` protect, `0x222020` alloc/probe, `0x222040` query and `0x222014` indirect call blocked when targeting the armed range; telemetry counts 4 calls / 4 blocks. |
| 7 Handle protection | `protect` strips VM rights from a non-allowed opener (`NOREAD`) while allowlisted opener keeps RPM; `unprotect` / `clear-allowed` restore (`READ`). |
| 8 Telemetry | Virtual reads scrubbed and writes blocked totals advance. |
| 9 Hide | Helper visible before hide; hidden PID invisible to `0x222010` (guard intercept, no bugcheck) and to Toolhelp snapshot; `hidden=1`; bogus PID fails cleanly via lookup-fault guard (`lookup_fault=1`); unhide restores lookup. |
| 10 Persistence | `sc stop OceanGraper` rejected (1052, no unload routine); hook stays attached; fresh device handle still gets scrubbed. |
| 11 Unload | Shield stops; OceanGraper dispatch restored — real PE header and `.text` visible again. |
| 12 Scrub | `.oceancache` removed; `OCEAN-*.EXE` temp copy removed; prefetch entries removed; BAM planted via SYSTEM scheduled task and removed by the SYSTEM child (2 values); traced exe BAM/prefetch removed; OceanGraper service deleted (marked for deletion while loaded); in-use `.sys` scheduled for reboot removal; `OceanDrv` absent. |

Observed bring-up findings:
- DriverEntry bug: `last probe fail: NTSTATUS 0xC0000034` for `\Device\facebook-media`;
  after adding the symlink/real-name probe order the hook installs on the first poll.
- First load-image-notify attempt encoded the API name as UTF-16 pairs instead of
  `ShroudResolveEncoded`'s one-byte-per-char XOR, so resolution returned NULL silently and
  `load worker: notifies=0 polls=0` — the 8 ms timer installed the hook (before
  `StartService` returned) but the first opens after start leaked 6/103. With the encoding
  fixed the notify path fired (`notifies=1 polls=777`) and the post-start probe saw 0 leaks
  in 848 opens. Keep new encoded names in the one-byte-per-char form.
- The `start-race` probe models the real client: opens begin the moment `StartService`
  returns. A thread that opens during `DriverEntry` itself (before the symlink exists to the
  loader's return) can still beat any data-pointer-only hook in the few-microsecond window
  between `IoCreateSymbolicLink` and our worker's probe; see Device hook lifecycle.
- `0x222008` DTB finder scans physical memory for any PML4 mapping the queried image base
  and validates the PE header/ImageBase there — it does not verify the candidate belongs to
  the queried PID. A shared main image (`python.exe`) can resolve to a different process
  with the same base, which shows up as reads returning another process's bytes or zeros
  when that process exits. Use a unique main-image base per target in tests.

---

## Deployment notes

### Loading on a real target: HVCI / Secure Boot matrix

The shield is test-signed with `ShroudTest.pfx` (`CN=ShroudTest`, thumbprint
`B9D71B9BAAA420B6D39074C63A866D0C7704AC41`) and the dev VM runs with `testsigning` +
`nointegritychecks`, Secure Boot Off, VBS/HVCI off. That setup only loads where code
integrity is relaxed. The load path depends on the target's security state:

| Target state | Load path |
|---|---|
| Secure Boot Off, Memory Integrity (HVCI) Off | Test-signed SCM load works (steps below). |
| Secure Boot On and/or HVCI On | Only a Microsoft-signed driver (Hardware Dev Center attestation or WHQL) loads. An unsigned or test-signed `.sys` fails with `STATUS_INVALID_IMAGE_HASH` (577) before `DriverEntry`. |

**Option A — test-signed SCM load (current build, HVCI/Secure Boot off):**

1. UEFI/BIOS: disable Secure Boot (if the firmware offers the toggle).
2. Windows: Memory Integrity off (`Windows Security → Device security → Core isolation →
   Memory integrity`), confirm VBS off (`Win32_DeviceGuard.SecurityServicesRunning` empty,
   `VirtualizationBasedSecurityStatus = 0`).
3. Admin shell: `bcdedit /set testsigning on` and `bcdedit /set nointegritychecks on`, reboot.
4. Import the test cert into the machine root store (`ShroudTest.cer` exported from
   `Cert:\LocalMachine\Root\B9D71B9BAAA420B6D39074C63A866D0C7704AC41`):
   `Import-Certificate -FilePath ShroudTest.cer -CertStoreLocation Cert:\LocalMachine\Root`.
5. `sc create OceanShield type= kernel start= demand binPath= C:\vanish\ocean_shield.sys` then
   `sc start OceanShield`; verify `ocean_ctl status` shows `resolver ready: yes` and, once
   OceanGraper loads, `dispatch hooked: yes`.

Caveats: the driver is listed in `PsLoadedModuleList` and the SCM service database while
loaded. Headerless manual mapping (PE headers erased, unlinked from `PsLoadedModuleList`)
would hide it from module/service enumeration, but it is **not built or tested** here, it
requires a vulnerable signed driver to map, and it does not run under HVCI (KMCI rejects
unsigned executable pages). Use it only on an HVCI-off machine and if module enumeration is
in scope for the target client.

**Option B — HVCI + Secure Boot stay on:** the driver must be Microsoft-signed. Steps are
external to this repo: EV code-signing certificate → Windows Hardware Dev Center account →
driver package (INF + CAT) attestation signing (or WHQL). The shield is HVCI-conformant by
construction — it performs no code patching, allocates no executable pool, and its hook is a
plain `DRIVER_OBJECT.MajorFunction[]` data-pointer swap — so the signed build is the same
binary. Until that signing is done, a target with Memory Integrity or Secure Boot enabled
cannot load this shield. `ocean_ctl` and the Python test harness are unaffected (usermode).

### Pre-session preflight and throwaway session disk

`deploy/preflight.py` (Python 3.10+, elevated, read-only — loads no driver and deletes
nothing) audits a real target before an Ocean scan and exits non-zero on any FAIL:

```
python preflight.py --root C:\vanish          # or --no-mft / --json
```

Checks: Secure Boot state, `testsigning` + `nointegritychecks` (BCD, not just
`SystemStartOptions`), VBS/HVCI, `ShroudTest` cert in `LocalMachine\Root`, SHA-256 of
`ocean_shield.sys` / `ocean_ctl.exe`, leftover Ocean services, driver files, client copies
and `.oceancache`, prefetch, BAM UserSettings, hosts/proxy/default routes/VPN adapters,
static VM markers (SMBIOS/board/disk/video/registry/MAC OUI), running `HD-Player.exe`, and a
raw NTFS `$MFT` scan for in-use **and deleted** `OCEAN-*.EXE` / `OceanGraper.sys` /
`OceanDrv.*` / `.oceancache` names. On the dev guest post-reboot it reports 0 FAIL, 3 WARN
(only the Hyper-V VM markers, which are expected there).

`deploy/session_disk.ps1` manages the throwaway VHDX for MFT-clean sessions (default 512 MB
dynamic, drive `X:`):

```
powershell -ExecutionPolicy Bypass -File session_disk.ps1 -Action Mount -Path C:\Temp\ocean_session.vhdx -Letter X
powershell -ExecutionPolicy Bypass -File session_disk.ps1 -Action Dismount -Path C:\Temp\ocean_session.vhdx
```

Mount creates + attaches + formats an NTFS volume; run the Ocean client, its `.oceancache`
and any `OCEAN-<PIN>.EXE` download from that drive. Dismount detaches and deletes the VHDX so
the host volume's `$MFT` retains only the VHDX filename. Verified on the dev guest (mount,
write/read, detach, file and drive letter removed).

### MFT / artifact traces beyond the scrubber

`ocean_ctl scrub` removes files, services, prefetch, and BAM values (SYSTEM pass), but NTFS
keeps deleted file records in `$MFT` and USN journal entries until the record is reused or
the volume is reset. Prior `OCEAN-<PIN>.EXE` copies and `OceanGraper.sys` drop copies
therefore leave names in MFT history even after deletion; amcache and event logs (SCM
7045/7000, Security 4688 if auditing) are untouched.

Record reuse is aggressive: NTFS hands the most recently freed MFT record to the next file
created, so a deleted client name can disappear from the `$MFT` within seconds on an active
system (observed in the guest: a deleted `Ocean-*.exe` record was reused by the very next
file created). Treat a preflight MFT scan as a snapshot, not a guarantee of what a later
forensic scan sees — and never rely on reuse to erase history. `deploy/preflight.py` scans
the raw volume for these names so a dirty target is caught before a session starts.

- Strongest: run each Ocean session in a VM reverted to a clean snapshot afterward, so the
  scan never touches a long-lived volume.
- On bare metal: run the Ocean client from a throwaway VHDX or RAM disk (new volume per
  session, dismount + delete afterward) so `OCEAN-<PIN>.EXE` and its `.oceancache` never hit
  the host volume. If the client insists on dropping `OceanGraper.sys` to a fixed system
  path, the scrubber still deletes it; the MFT record of that one filename remains.
- Optional USN cleanup: `fsutil usn deletejournal /d C:` (admin; resets the journal, does not
  rewrite the MFT record itself).
- Raw `$MFT` surgery is not implemented — too much corruption risk for the gain.

### Guest environment checklist (outside the driver read path)

- **VM markers**: clean SMBIOS strings (Hyper-V/VirtualBox/VMware/QEMU), registry
  `HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters`, vendor services (`vmic*`,
  `VBox*`, `vmci`, `vmware*`), synthetic disk/video names, MAC OUI prefixes, and the CPUID
  hypervisor bit. On bare metal these are absent; if the game runs in a VM, expect BlueStacks'
  own Hyper-V/WHPX footprint to be normal for emulator players, while analysis-VM markers are
  not. Check AMIDEWIN/BIOS vendor, baseboard, and disk model strings as well.
- **Network**: no proxy, VPN, or tunnel that changes the egress IP between the game session
  and the Ocean upload, or mismatches the account's usual region; leave the default `hosts`
  file (no `api.anticheat.ac` entries), no firewall rule blocking the upload, and no custom
  route for `api.anticheat.ac`. Flush DNS after changing networks.
- **Time/locale**: clock synced, locale/keyboard/region consistent with the account.
- **Session hygiene**: do not run the client twice from the same install without a snapshot
  revert; prior scans' MFT records are the report's historical artifact check.

### Operational checklist

- Arm with `--pe` (clean disk image as shadow) whenever the scanner could compare against
  the on-disk module; zero-fill is a fallback for anonymous/heap pages.
- Attach helper processes before they run (`ocean_ctl launch`), or hide by name hash; keep
  `HD-Player.exe` visible and unprotected, arm ranges for the cheat pages only.
- OceanGraper cannot be unloaded without a reboot; the hook stays installed for the life of
  the shield. The scrubber schedules locked driver copies for reboot deletion.
- Residual gap that cannot be closed from the driver side: the VMProtect-packed client's
  report assembly and upload were not traced in a live PIN session. Any check that derives
  its verdict from something other than target memory, handle access, BAM/prefetch, or the
  scrubbed disk artifacts is unverified until the real client is run end-to-end. The real
  client was also not exercised against `HD-Player.exe` + an injected cheat in this bench; all
  verification is against the real WHCP `OceanGraper.sys` in the VM.

---

## License

MIT — see [LICENSE](LICENSE).
