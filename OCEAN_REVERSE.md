# Ocean Anti-Cheat — Reverse Dossier

Everything below comes from artifacts in this folder: the client binary in
`%USERPROFILE%\Downloads\Ocean-O4Q7Q5T3.exe`, the driver carved from a live memory dump
(`analysis\vm_artifacts\OceanGraper.sys`), disassembly in `analysis\driver_*.txt`, the
in-VM protocol probes (`vmtest\probe3.py`), and the public report captured in
`analysis\typical_ocean_article.txt`. Public-report claims are marked **public**.

---

## 1. What Ocean is

Ocean is not a live-running anticheat. It is a **one-shot forensic screenshare scanner**:

1. A moderator hands the player a session PIN.
2. The player runs `Ocean-<PIN>.exe` as administrator. The client drops `OceanGraper.sys`,
   registers it as `OceanGraper`, starts it, and opens `\\.\facebook-media`.
3. The client drives `OceanGraper` through IOCTLs to read the game process (`HD-Player.exe`
   on MSI/BlueStacks) and other processes: PEB, module list, mapped memory, sections, etc.
4. The client packages findings into a report and uploads it to `api.anticheat.ac` under the
   PIN session. Staff read the finished report; nothing in the report is re-verified live.

The whole scan happens on the player's machine, once, elevated. That is the entire attack
surface the bypass has to defeat: the driver's read path and the scan artifacts left on disk.

---

## 2. Client binary

| Property | Value |
|---|---|
| Path | `%USERPROFILE%\Downloads\Ocean-O4Q7Q5T3.exe` |
| Size | 44,196,664 bytes |
| SHA-256 | `7a989530b2a37921be98e10e8e1527535b01c745e461fa77e5efa98167c91fdc` |
| PE identity | `Ocean Anti-Cheat` v1.0.0.0, OriginalFilename `ocean.exe`, InternalName `ocean` |
| Company | `Ocean @ anticheat.ac` — Copyright (C) 2026 anticheat.ac |
| Authenticode | `CN=Gaston Dallavalle` (SSL.com code-signing chain) |
| Manifest | `requireAdministrator`, `autoElevate`, DPI aware |
| Toolchain | Go, obfuscated with garble; VMProtect-style packing on top |
| Overlay | 11,064 bytes, PKCS#7 signature blob |
| Import surface | `ntdll`, `kernel32`, `advapi32`, `bcryptprimitives`, `wintrust`, `setupapi`, `d3dcompiler_47`, `shell32`, `user32`, `VCRUNTIME140*` |

Notable embedded markers (ascii/wide scans in `analysis\strings_probe.txt`):
`ScanProcessToJson`, `scanCallbackFunc`, `authorizerTrampoline`, `preUpdateHookTrampoline`,
`updateHookTrampoline`, `AdjustTokenPrivileges`, `CryptCATAdminAcquireContext`, `ProcessPrng`,
`wintrust.dll`, `setupapi.dll`, `WebView2`-style assembly manifest for `Ocean` 10.0.0.0.

---

## 3. OceanGraper.sys

| Property | Value |
|---|---|
| Carved from | VM memory dump `analysis\vm_artifacts\ocean_mem.dmp` (client wrote the driver to `%USERPROFILE%\.oceancache\` before installing) |
| Size | 23,712 bytes |
| SHA-256 | `4f412f9aa89994cda45422d23d6d961809225de9a4f5a8bfbfb9ac0e8725917e` |
| Signature | WHCP (`Microsoft Windows Hardware Compatibility Publisher`), no third-party publisher |
| PDB path | `F:\Source Codes\IceCubes-Driver\x64\Release\Windows-Ice-Monitor.pdb` |
| Service | `OceanGraper`, kernel driver, demand start, binary path in `.oceancache` (client also references `OceanDrv`) |
| Device | `\DosDevices\facebook-m` (see DriverEntry bug below) |
| Symlink | `\??\facebook-media` → `\DosDevices\facebook-m`; Win32 clients open `\\.\facebook-media` |

### 3.1 String decryption

DriverEntry decodes two UTF-16 strings with a byte-wise rolling key
`key(i) = (i % 104) + 0x62`:

- `\Device\facebook-media` (from RVA `0x3140`)
- `\DosDevices\facebook-media` (from RVA `0x3170`)

### 3.2 DriverEntry stack-buffer bug

Both decoded names are written into the **same stack buffer** before either is consumed.
The second decode (`\DosDevices\facebook-media`, 27 chars) overwrites the first, but the
device-name creation uses a length that stops at 22 characters — so the device object
actually lands at **`\DosDevices\facebook-m`**, and the symbolic link is created pointing at
`\DosDevices\facebook-m`. Verified live in the guest:

```
\GLOBAL??\facebook-m     :: Device
\GLOBAL??\facebook-media :: SymbolicLink -> \DosDevices\facebook-m
CreateFileW \\.\facebook-media -> ok
NtOpenFile \Device\facebook-media -> 0xC0000034 (not found)
```

Consequences for the bypass: probe `\??\facebook-media` first (the path the client uses),
then `\DosDevices\facebook-m`, then `\Device\facebook-media` for a future build that fixes
the bug. The shield does this all three names XOR-encoded: a load-image notify callback
(`PsSetLoadImageNotifyRoutine`, resolved from an XOR-encoded name) wakes a fast worker at
driver map time and it tight-polls until the device appears and the dispatch is swapped; the
8 ms timer/DPC work item remains as the fallback.

### 3.3 IOCTL interface

Device `\DosDevices\facebook-m`, `IRP_MJ_DEVICE_CONTROL` only. Disassembly:
`analysis\driver_ioctl_disasm.txt`, `driver_handlers.txt`, `driver_helpers.txt`.

| IOCTL | Handler RVA | Input | Output | Meaning |
|---|---|---|---|---|
| `0x222000` | `0x204c` | 0x28 | status | Virtual read through an explicit DTB walk. Request: `pad@0`, `addr@8`, `dst@0x10` (caller user pointer), `size@0x18`, `dtb@0x20`. Per page: `0x21f0(addr, dtb)` 4-level page-table walk (reads entries via `0x2160`/`MmCopyMemory`) → `0x2160(phys, dst, chunk, 0)` → `0x27c0` copy. Any translation fault returns `0xC0000022` early, leaving the rest of `dst` unwritten. |
| `0x222004` | — | 0x28 | status | Virtual write, same request shape (`dst` = source). |
| `0x222008` | `0x1bec` | 0x10 `{pid}` | 0x28, `Information=16`, value at `out+8` | DTB lookup. Looks up the PID, takes its image base, then scans physical RAM (`0x1910`): for each PFN-DB page, walks the candidate PML4 for the image base, translates through it, and validates the PE header at `base`, `e_lfanew`, `PE\0\0`, `ImageBase`, `SizeOfImage`. Returns the DTB of the first candidate found — **it never checks that the candidate belongs to the queried PID**. |
| `0x22200c` | `0x1c24` | 0x20 `{pid, name_ptr/...}` | 0x28 | Module / name lookup. Safe on failed process lookup (`js`). |
| `0x222010` | `0x15c7` | 0x10 `{pid}` | 0x28, `Information=16`, base at `out+8` | Process image base lookup (`PsLookupProcessByProcessId` + `PsGetProcessSectionBaseAddress`). **Unsafe on failed lookup** — see 3.4. |
| `0x222014` | — | 0x10 `{addr@0, flag@8}` | 0x28 | Indirect-call helper: calls `[rip+0x1a03](0, addr, 1, flag)`, returns whether `rax > 0`; failure code `0xC0000001`. |
| `0x222018` | — | 0x20 `{pad@0, phys@8, dst@0x10, size@0x18}` | status | Physical read via `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)`. |
| `0x22201c` | — | 0x20 `{pad@0, phys@8, src@0x10, size@0x18}` | status | Physical write via `MmMapIoSpaceEx` / `MmUnmapIoSpace`. |
| `0x222020` | — | 0x28 `{pid@0, base@8, size@0x10, allocType@0x18, protect@0x20}` | status | Target alloc/probe: attaches, `ZwAllocateVirtualMemory` at `base`, copies via `MmCopyMemory` into pool, frees. No data returned. `0xC000000D` on pid lookup failure. |
| `0x222024` | — | 0x20 `{pid@0, base@8, size@0x10, newProtect@0x18, oldProtect@0x1c}` | status | Target protect: attaches, `ZwProtectVirtualMemory`, writes old protection. `0xC000000D` on pid failure. |
| `0x222040` | — | 0x14 `{pid@0, base@8, class@0x10, out@0x18, len@0x20, ret@0x28}` | 0x30 | Target query via `ZwQueryVirtualMemory`. `0xC000000D` on pid failure. |

Protocol confirmed against the live driver in the guest (`vmtest\probe3.py`):

- `0x222010` with 16-byte `{pid}` → `base = 0x7ff6ad910000`
- `0x222008` with 16-byte `{pid}` → `aux = 0xd700000`
- `0x222000` with `{0, 0, base, dst, 0x100, aux}` → real PE header `4d5a9000...`
- Wrong input length returns `ERROR_BAD_LENGTH` (24).

**DTB finder caveat (verified live):** `0x222008` resolves the DTB by scanning physical
memory for a PML4 that maps the queried image base and passes PE sanity checks, not by
reading the target's `DirectoryTableBase`. If two live processes share a main-image base
(e.g. two `python.exe` instances), either DTB can come back; if the queried process exits
first, its torn-down address space yields `dtb = 0`. Reads through a foreign DTB look like
another process's bytes, and reads against a dead DTB come back zero/unwritten. This is a
property of the driver, not the shield — tests use a unique-image target (one-off
`cmd.exe` copy).

### 3.4 The `0x222010` crash quirk

`0x222010` handler at `0x15c7`:

```
call PsLookupProcessByProcessId
cmp  eax, 0xC0000001        ; STATUS_UNSUCCESSFUL
jne  0x15fb                 ; everything else falls through
...                          ; safe path at 0x17a8
0x15fb:                      ; stale [rsp+0x58] used as PEPROCESS
call PsGetProcessSectionBaseAddress
call ObDereferenceObject    ; -> access violation
```

Only `STATUS_UNSUCCESSFUL` takes the handler's safe exit. Any other lookup failure —
including the status returned for PIDs the shroud hides (CID-table masking changes the
lookup result) — dereferences a stale stack pointer and bugchecks the guest with `0x3B`
(`0xC0000005` observed at `0xfffff806e1ed34b0`).

`0x222008` and `0x22200c` are safe (`test eax,eax; js` / null check), but the bypass guard
short-circuits all three uniformly so the scanner never sees a hidden PID.

**Rule:** the dispatch filter must never let `0x222010` reach the original handler for a
PID that is hidden or that currently does not resolve. It completes the IRP with
`STATUS_UNSUCCESSFUL`, `Information = 0` instead. The client treats that as a failed
lookup, and the driver's buggy path is never entered.

---

## 4. Public report intel (unverified by us — from `analysis\typical_ocean_article.txt`)

A public analysis of a captured Ocean session describes the content side of the scan. It
does not change the driver findings above, but it defines what the report is built from:

- **Report content:** Java/bytecode analysis (class names, `ldc_w`/`ldc2_w` constants, JVMTI,
  Mixin refmap filenames), module-name lists with fullwidth Unicode variants, regex
  alternations for cheat client names (meteorclient, LiquidBounce, Vape, Rise, Astolfo,
  Konas, …), combat/visual module labels (AimAssist, TriggerBot, KillAura, ESP variants, …),
  SSDEEP fuzzy hashes, DLL map / hook / IAT markers, an okhttp3 constant-pool dump.
- **Historical artifacts:** 2,846 unique BAM `.exe` paths, MFT filenames including earlier
  `OCEAN-<PIN>.EXE` scans, prefetch, event-log markers, volume-level reads through
  `\VOLUME{GUID}\`.
- **Environment checks:** VM/emulator markers (`qemu`, `VMware`, `prl_eth`, `Parallels`,
  `Xen`, `wsl.exe`, `IVM560A`, `FUS0000`, `VSC120A`, `VTX123X`), proxy/VPN lookup via
  `proxycheck.io`, hosts/routes/w32tm/Sysmon tamper checks.
- **Network:** status check-in `POST /pins/<PIN>/<HASH>/status` to `api.anticheat.ac`,
  `User-Agent: MAQUINADEARMADO`, encrypted `r` payload; `201 Created` JSON with the PIN in
  `scanning` state.
- **On-disk footprint:** `%USERPROFILE%\.oceancache\`, driver copies, services
  `OceanGraper` / `OceanDrv`, earlier scan executables `OCEAN-<PIN>.EXE`, prefetch entries.

The bypass addresses what the reverse engineering confirms is decisive — the driver's read
path and the artifacts we can see created on disk. The public list is the checklist the
scrubber and deployment notes follow (`.oceancache`, services, driver copies, prefetch,
earlier `OCEAN-*.exe` copies).

---

## 5. VM observations (real driver, Windows 11 test VM)

Setup: Windows 11 guest, test signing on, `C:\vanish\py\python.exe` 3.12.7. `OceanGraper.sys`
installed via `sc create OceanGraper type= kernel start= demand binPath= C:\vanish\OceanGraper.sys`
and started.

Confirmed behavior:

1. Device opens only after the driver starts; `\\.\facebook-media` works, `\Device\facebook-media`
   does not exist.
2. The driver cannot be stopped: `sc stop OceanGraper` → `1052` (`NOT_STOPPABLE`, no unload
   routine). It stays loaded until reboot. `DeleteService` only marks it for deletion
   (start type flips to `DISABLED`); the `.sys` image stays locked until reboot.
3. Baseline reads through `0x222000` return real PE headers and `.text` of a live process
   whose DTB/base were obtained through `0x222008` / `0x222010`; the `0x222000` output
   matches in-process `ReadProcessMemory` byte-for-byte once the target has a unique
   main-image base. `0x222008` ignores the requesting PID when picking the DTB (see 3.3).
4. A hidden PID queried via `0x222010` without the guard bugchecks the guest (`0x3B`).
5. With `ocean_shield.sys` loaded and hooked:
   - `0x222000` reads overlapping an armed range are replaced with the clean shadow bytes
     (or zeros without a shadow) exactly on the overlapping bytes; untouched bytes and
     existing destination memory outside the overlap are preserved; reads outside the
     range are byte-identical to baseline. Partial overlap keeps the real prefix and slices
     the shadow correctly.
   - `0x222004` writes into an armed range are dropped with `STATUS_SUCCESS` (memory is
     unchanged).
   - `0x222018` physical reads overlapping a mirrored page return the clean shadow;
     `0x22201c` physical writes are dropped; `ctl phys` resolves the VA to the mapped PFN.
     The page map is also rebuilt on demand at the top of each `0x222018`/`0x22201c` handler
     (PASSIVE, serialized by the phys mutex): a page committed into an armed range after the
     last timer refresh is scrubbed on the very next physical read (`on_demand` counter
     advances; verified with a freshly committed page whose marker must not leak).
   - `0x222014` / `0x222020` / `0x222024` / `0x222040` helpers targeting the armed range
     are blocked and counted.
   - `protect` strips VM/thread rights from non-allowed openers while query opens still
     work; allowlisted PIDs keep access. Default deployment leaves `HD-Player.exe`
     unprotected (ranges + helper guards cover OceanGraper reads); protecting the game PID
     can also make the client's own `PROCESS_VM_READ` open fail, so `protect` is reserved
     for a cheat helper PID that should reject usermode inspection.
   - `0x222010` on a hidden PID returns failure without a bugcheck; a bogus PID also fails
     cleanly via the lookup-fault guard; `unhide` restores normal lookup.
   - After `disarm`, reads see the planted target bytes again; unloading the shield
     restores OceanGraper's original dispatch and reads return real bytes again.
6. Guard diagnostics during bring-up: `resolver ready: yes`, `last probe fail: 0xC0000034`
   was the `\Device\facebook-media` miss that exposed the DriverEntry stack-buffer bug;
   after probing `\??\facebook-media`, `device present: yes`, `dispatch hooked: yes`,
   `hook installs: 1`. The control device was moved to `\Device\Oc7b3e5d1` after a
   leftover `shroudio` service collided on the old `\Device\Sh4e9c2d` name.
7. Scrubber: SYSTEM-only BAM keys cannot be deleted by an admin token; `ocean_ctl scrub`
   clones `winlogon.exe`'s token (`SeDebugPrivilege` + `CreateProcessWithTokenW`) and runs a
   `--as-system --bam-only` pass, removing both the Ocean and `--trace` BAM values and
   parsing the count back into the parent. Verified in the guest by planting BAM values via
   a SYSTEM scheduled task and watching the SYSTEM child remove them.
8. Start race (shield loaded first, range armed, OceanGraper service started while a probe
   thread opens the device the moment `StartService` returns): `load worker: notifies=1
   polls=777`; hook installed by `StartService` return (`installs=1`); 848 opens, 848
   scrubbed, 0 leaks. An earlier run with a mis-encoded API name (`notifies=0 polls=0`)
   showed the timer fallback installing the hook with 6 leaks in the first 103 opens —
   keep encoded names one byte per char (XOR 0x5A), matching `ShroudResolveEncoded`.
9. On-demand physical refresh: range armed over an uncommitted page, page committed and
   planted with a marker, immediate `0x222018` read of that PFN returns zeros (not the
   marker); `on_demand` goes 2 → 3.
10. Full end-to-end run: **81/81 checks pass** (`vmtest\ocean_vmtest.py`).

---

## 6. Gaps and deployment notes

- The client binary itself is VMProtect-wrapped; the driver and the public report carry the
  protocol. We did not unpack the client's Go payload or trace its report assembly at
  runtime. The bypass does not need it: the driver is the single source of process memory,
  and scrubbing at its dispatch covers every higher-level check that reads target memory.
- Reporting checks that do not read target memory through `OceanGraper` (BAM/MFT, prefetch,
  `.oceancache`, services, VM markers, network IP lookup) are handled by the scrubber and
  by the environment setup. BAM and `OCEAN*.pf` prefetch are removed by the scrubber's
  SYSTEM pass; MFT filename history, amcache and event logs are not modified — deleted
  `OCEAN-<PIN>.EXE` and driver copies leave `$MFT`/USN names until the volume is reset, so
  the practical options are a VM snapshot revert per session or running the client from a
  throwaway VHDX/RAM disk (see README "MFT / artifact traces beyond the scrubber").
- Load path on a real target: the current build is test-signed (`CN=ShroudTest`,
  `B9D71B9B…`) and loads via SCM only with Secure Boot off and VBS/HVCI off (testsigning +
  nointegritychecks). With Secure Boot and/or HVCI on, the driver must be Microsoft-signed
  (EV cert + Hardware Dev Center attestation/WHQL); the shield performs no code patching or
  executable-pool allocation, so the same binary is HVCI-conformant once signed. Headerless
  manual mapping is not built/tested and does not execute under HVCI (KMCI), so it is not a
  path for HVCI-on targets. Nothing here relies on the driver's on-disk file after load.
- OceanGraper cannot be unloaded once running; the load-image notify + timer/DPC guard
  tolerates it being absent (never loads) and tolerates a future build that does unload
  (stale-hook release after 4 missed probes; fresh hook on the next load). The only residual
  start window is the few microseconds between OceanGraper's `IoCreateSymbolicLink` inside
  `DriverEntry` and the fast worker's next probe; the real client opens after
  `StartService` returns, which is covered.
- `0x222008`'s DTB scan means the client itself can mis-read if two processes share a main
  image base — not a bypass weakness, just a driver quirk to keep in mind when reproducing
  client results.
- The client's VMProtect-packed Go payload was not unpacked or traced against a live PIN
  session. The bypass closes every memory, handle, and artifact path the driver and public
  report expose; checks computed purely inside the client from data it already holds before
  the driver call remain unverified.
