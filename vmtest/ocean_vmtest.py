# Guest-side end-to-end verification of ocean_shield.sys against the real OceanGraper.sys driver.
# Run elevated: python ocean_vmtest.py   (expects C:\vanish\OceanGraper.sys, ocean_shield.sys, ocean_ctl.exe)
import ctypes, ctypes.wintypes as wt, os, re, shutil, struct, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
VANISH = r'C:\vanish'
CTL = os.path.join(VANISH, 'ocean_ctl.exe')
GR_SYS = os.path.join(VANISH, 'OceanGraper.sys')
SHIELD_SYS = os.path.join(VANISH, 'ocean_shield.sys')
PROBE_PY = os.path.join(VANISH, 'probe_read.py')
TARGET_SRC = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'cmd.exe')
TARGET_EXE = os.path.join(VANISH, 'vm_target.exe')

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateFileW.restype = wt.HANDLE
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.restype = wt.BOOL
k32.WriteProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.restype = wt.BOOL
k32.VirtualProtectEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, ctypes.POINTER(wt.DWORD)]
k32.VirtualProtectEx.restype = wt.BOOL
k32.GetCurrentProcessId.restype = wt.DWORD
k32.VirtualAllocEx.restype = ctypes.c_void_p
k32.VirtualAllocEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
k32.VirtualFreeEx.restype = wt.BOOL
k32.VirtualFreeEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD]

psapi = ctypes.WinDLL('psapi', use_last_error=True)
psapi.EnumProcessModulesEx.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), wt.DWORD]
psapi.EnumProcessModulesEx.restype = wt.BOOL
psapi.GetModuleInformation.argtypes = [wt.HANDLE, wt.HMODULE, ctypes.c_void_p, wt.DWORD]
psapi.GetModuleInformation.restype = wt.BOOL

class MODULEINFO(ctypes.Structure):
    _fields_ = [('lpBaseOfDll', ctypes.c_void_p), ('SizeOfImage', wt.DWORD), ('EntryPoint', ctypes.c_void_p)]

def main_module_base(pid):
    h = k32.OpenProcess(0x0400 | 0x0010, False, pid)   # QUERY_INFORMATION | VM_READ
    if not h:
        return None
    mods = (wt.HMODULE * 32)()
    needed = wt.DWORD(0)
    base = None
    if psapi.EnumProcessModulesEx(h, mods, ctypes.sizeof(mods), ctypes.byref(needed), 3):   # LIST_MODULES_ALL
        mi = MODULEINFO()
        if psapi.GetModuleInformation(h, mods[0], ctypes.byref(mi), ctypes.sizeof(mi)):
            base = mi.lpBaseOfDll
    k32.CloseHandle(h)
    return base

RESULTS = []
LOG = []

def log(msg):
    print(msg, flush=True)
    LOG.append(msg)

def check(name, cond, detail=''):
    RESULTS.append((name, bool(cond)))
    if not isinstance(detail, str):
        detail = str(detail)
    log('%s %s%s' % ('PASS' if cond else 'FAIL', name, (' :: ' + detail) if detail else ''))

def run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors='replace')
        return p.returncode, (p.stdout or '') + (p.stderr or '')
    except subprocess.TimeoutExpired:
        return -999, 'TIMEOUT'

def sc(*args):
    return run(['sc.exe'] + list(args))

def ctl(*args, timeout=30):
    return run([CTL] + list(args), timeout=timeout)

def open_gr():
    return k32.CreateFileW(r'\\.\facebook-media', 0xC0000000, 0, None, 3, 0, None)

def gr_ioctl(h, code, inbuf, outlen):
    ib = ctypes.create_string_buffer(inbuf, len(inbuf))
    ob = ctypes.create_string_buffer(outlen)
    ret = wt.DWORD(0)
    ok = k32.DeviceIoControl(h, code, ctypes.cast(ib, ctypes.c_void_p), len(inbuf),
                             ctypes.cast(ob, ctypes.c_void_p), outlen, ctypes.byref(ret), None)
    return bool(ok), k32.GetLastError(), bytes(ob.raw[:outlen])

def gr_base(h, pid):
    ok, e, out = gr_ioctl(h, 0x222010, struct.pack('<IIII', pid, 0, 0, 0), 0x28)
    if not ok:
        return None
    return struct.unpack_from('<Q', out, 8)[0]

def gr_dtb(h, pid):
    ok, e, out = gr_ioctl(h, 0x222008, struct.pack('<IIII', pid, 0, 0, 0), 0x28)
    if not ok:
        return None
    return struct.unpack_from('<Q', out, 8)[0]

def gr_read(h, pid, dtb, addr, size):
    buf = ctypes.create_string_buffer(size)
    dst = ctypes.cast(buf, ctypes.c_void_p).value
    req = struct.pack('<IIQQQQ', 0, 0, addr, dst, size, dtb)
    ok, e, out = gr_ioctl(h, 0x222000, req, 0x28)
    return ok, bytes(buf.raw[:size])

def gr_write(h, addr, dtb, data):
    src = ctypes.create_string_buffer(data, len(data))
    src_addr = ctypes.cast(src, ctypes.c_void_p).value
    req = struct.pack('<IIQQQQ', 0, 0, addr, src_addr, len(data), dtb)
    ok, e, out = gr_ioctl(h, 0x222004, req, 0x28)
    return ok, e

def gr_phys_read(h, phys, size):
    buf = ctypes.create_string_buffer(size)
    dst = ctypes.cast(buf, ctypes.c_void_p).value
    req = struct.pack('<IIQQQ', 0, 0, phys, dst, size)
    ok, e, out = gr_ioctl(h, 0x222018, req, 0x20)
    return ok, bytes(buf.raw[:size]), e

def gr_phys_write(h, phys, data):
    src = ctypes.create_string_buffer(data, len(data))
    src_addr = ctypes.cast(src, ctypes.c_void_p).value
    req = struct.pack('<IIQQQ', 0, 0, phys, src_addr, len(data))
    ok, e, out = gr_ioctl(h, 0x22201c, req, 0x20)
    return ok, e

def gr_helper_indirect(h, addr):
    req = bytearray(0x10)
    struct.pack_into('<Q', req, 0, addr)
    req[8] = 1
    return gr_ioctl(h, 0x222014, bytes(req), 0x10)

def gr_helper_alloc(h, pid, addr, size):
    req = struct.pack('<IIQQII', pid, 0, addr, size, 0x1000, 0) + struct.pack('<I', 0x04) + b'\x00' * 4
    return gr_ioctl(h, 0x222020, req, 0x28)

def gr_helper_protect(h, pid, addr, size, newprot):
    req = struct.pack('<IIQQII', pid, 0, addr, size, newprot, 0)
    return gr_ioctl(h, 0x222024, req, 0x20)

def gr_helper_query(h, pid, addr):
    outbuf = ctypes.create_string_buffer(0x30)
    retlen = wt.ULONG(0)
    req = struct.pack('<IIQIIQQQ', pid, 0, addr, 0, 0, ctypes.cast(outbuf, ctypes.c_void_p).value, 0x30,
                      ctypes.addressof(retlen))
    return gr_ioctl(h, 0x222040, req, 0x30)

def valloc_ex(pid, addr, size, alloc_type, protect):
    h = k32.OpenProcess(0x0028, False, pid)      # VM_OPERATION | VM_WRITE
    if not h:
        return None
    r = k32.VirtualAllocEx(h, ctypes.c_void_p(addr), size, alloc_type, protect)
    k32.CloseHandle(h)
    return r

def rpm(pid, addr, size):
    h = k32.OpenProcess(0x0010, False, pid)
    if not h:
        return None
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got))
    k32.CloseHandle(h)
    return bytes(buf.raw[:size]) if ok else None

def wpm(pid, addr, data):
    h = k32.OpenProcess(0x0028, False, pid)      # VM_OPERATION | VM_WRITE
    if not h:
        return False
    old = wt.DWORD(0)
    ok1 = k32.VirtualProtectEx(h, ctypes.c_void_p(addr), len(data), 0x40, ctypes.byref(old))
    src = ctypes.create_string_buffer(data, len(data))
    got = ctypes.c_size_t(0)
    ok2 = k32.WriteProcessMemory(h, ctypes.c_void_p(addr), src, len(data), ctypes.byref(got))
    k32.VirtualProtectEx(h, ctypes.c_void_p(addr), len(data), old.value, ctypes.byref(old))
    k32.CloseHandle(h)
    return bool(ok1 and ok2)

def pid_in_snapshot(pid):
    TH32CS_SNAPPROCESS = 0x2
    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [('dwSize', wt.DWORD), ('cntUsage', wt.DWORD), ('th32ProcessID', wt.DWORD),
                    ('th32DefaultHeapID', ctypes.c_void_p), ('th32ModuleID', wt.DWORD),
                    ('cntThreads', wt.DWORD), ('th32ParentProcessID', wt.DWORD),
                    ('pcPriClassBase', ctypes.c_long), ('dwFlags', wt.DWORD),
                    ('szExeFile', wt.WCHAR * 260)]
    k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (None, wt.HANDLE(-1).value):
        return None
    pe = PROCESSENTRY32W(); pe.dwSize = ctypes.sizeof(pe)
    found = False
    ok = k32.Process32FirstW(snap, ctypes.byref(pe))
    while ok:
        if pe.th32ProcessID == pid:
            found = True; break
        ok = k32.Process32NextW(snap, ctypes.byref(pe))
    k32.CloseHandle(snap)
    return found

def wait_state(expected, timeout=10.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        rc, out = sc('query', 'OceanGraper')
        if expected in out:
            return True
        time.sleep(0.25)
    return False

def parse_status(out):
    d = {}
    for line in out.splitlines():
        if ':' in line:
            k, v = line.split(':', 1)
            d[k.strip()] = v.strip()
    return d

def spawn_sleeper():
    return subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(900)'])

def spawn_target():
    # Unique-image target. OceanGraper's 0x222008 DTB finder scans physical memory for any PML4
    # that maps the queried image base (it ignores the requesting PID), so a shared image like
    # python.exe can resolve to a different process with the same base. A one-off copy of cmd.exe
    # keeps its own image base; /c ping keeps the process alive for the whole run.
    run(['taskkill.exe', '/f', '/im', os.path.basename(TARGET_EXE)])
    shutil.copyfile(TARGET_SRC, TARGET_EXE)
    return subprocess.Popen([TARGET_EXE, '/c', 'ping -n 900 127.0.0.1 >nul'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)

def probe_read(target_pid, addr, size):
    if not os.path.exists(PROBE_PY):
        return 'MISSING'
    rc, out = run([sys.executable, PROBE_PY, str(target_pid), hex(addr), str(size)], timeout=20)
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    return lines[-1] if lines else 'ERR'

def write_probe_py():
    src = (
        "import ctypes, ctypes.wintypes as wt, sys\n"
        "k = ctypes.WinDLL('kernel32', use_last_error=True)\n"
        "k.OpenProcess.restype = wt.HANDLE\n"
        "k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]\n"
        "k.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]\n"
        "k.ReadProcessMemory.restype = wt.BOOL\n"
        "pid = int(sys.argv[1]); addr = int(sys.argv[2], 0); size = int(sys.argv[3])\n"
        "h = k.OpenProcess(0x0010, False, pid)\n"
        "if not h:\n"
        "    print('DENIED'); sys.exit(0)\n"
        "buf = ctypes.create_string_buffer(size); got = ctypes.c_size_t(0)\n"
        "ok = k.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got))\n"
        "print('READ' if ok else 'NOREAD')\n"
    )
    open(PROBE_PY, 'w', encoding='utf-8').write(src)

def status_ints(line):
    return [int(x) for x in re.findall(r'=(\d+)', line)]

def main():
    targets = []
    log('=== ocean_shield VM verification ===')
    log('python %s' % sys.version.split()[0])
    write_probe_py()
    test_pid = os.getpid()

    # --- phase 0: shield first, then OceanGraper starts while a tight probe hammers the device ---
    # A fresh boot (or a guest where OceanGraper was scrubbed on the previous run) is required:
    # OceanGraper has no unload routine.
    sc('stop', 'OceanShield'); sc('delete', 'OceanShield')
    sc('stop', 'OceanGraper'); sc('delete', 'OceanGraper')
    if not os.path.exists(GR_SYS):
        log('OceanGraper.sys missing in C:\\vanish'); return finish()
    sc('create', 'OceanGraper', 'type=', 'kernel', 'start=', 'demand', 'binPath=', GR_SYS)
    rc, out = sc('query', 'OceanGraper')
    check('OceanGraper service registered, not yet started', rc == 0 and 'RUNNING' not in out, out.replace('\n', ' ')[:80])

    target = spawn_target(); targets.append(target)
    time.sleep(0.8)
    tpid = target.pid
    base = main_module_base(tpid)
    check('target module base via EnumProcessModulesEx', bool(base and base > 0x10000), 'base=%#x' % (base or 0))
    if not base:
        return finish()
    secret_base = base + 0x1080

    rc, out = sc('create', 'OceanShield', 'type=', 'kernel', 'start=', 'demand', 'binPath=', SHIELD_SYS)
    rc, out = sc('start', 'OceanShield')
    time.sleep(0.8)
    rc, out = sc('query', 'OceanShield')
    check('ocean_shield.sys service running', 'RUNNING' in out, out.replace('\n', ' ')[:120])
    if 'RUNNING' not in out:
        log(out)
        return finish()
    rc, out = ctl('status')
    st = parse_status(out)
    check('shield loaded before OceanGraper: device absent, not hooked',
          st.get('device present', '').startswith('no') and st.get('dispatch hooked', '') == 'no',
          [l for l in out.splitlines() if 'device present' in l or 'dispatch hooked' in l])
    rc, out = ctl('arm', hex(secret_base), '0x1000')
    check('ctl arm secret range before OceanGraper exists', rc == 0 and 'armed' in out, out.strip())

    # Real-client sequence: StartService returns, then the client's first open + IOCTL fires
    # immediately (previously the 8 ms timer could leave that first IOCTL unhooked).
    race = {'go': False, 'stop': False, 'opens': 0, 'scrubbed': 0, 'leaks': 0, 'detail': []}
    def race_opener():
        while not race['go'] and not race['stop']:
            time.sleep(0.0001)
        while not race['stop']:
            hh = open_gr()
            if hh in (None, 0, wt.HANDLE(-1).value):
                continue
            race['opens'] += 1
            hb = gr_base(hh, tpid)
            if hb:
                dtb_e = gr_dtb(hh, tpid)
                if dtb_e:
                    ok_r, data = gr_read(hh, tpid, dtb_e, secret_base, 0x100)
                    if ok_r and data != b'\x00' * 0x100:
                        race['leaks'] += 1
                        if len(race['detail']) < 4:
                            race['detail'].append(data[:8].hex())
                    else:
                        race['scrubbed'] += 1
            k32.CloseHandle(hh)
    race_thread = threading.Thread(target=race_opener, daemon=True)
    race_thread.start()
    rc, out = sc('start', 'OceanGraper')
    race['go'] = True
    time.sleep(0.15)
    race['stop'] = True
    race_thread.join(timeout=5)
    rc_q, out_q = sc('query', 'OceanGraper')
    check('OceanGraper started after shield was already loaded', rc == 0 and 'RUNNING' in out_q, out.strip()[:100])
    rc, out = ctl('status')
    st = parse_status(out)
    check('hook installed by StartService return (dispatch hooked, single install)',
          st.get('dispatch hooked', '') == 'yes' and st.get('hook installs', '') == '1',
          'hooked=%s installs=%s' % (st.get('dispatch hooked', ''), st.get('hook installs', '')))
    lw = status_ints(st.get('load worker', ''))
    check('status: load-image notify drove the fast hook worker',
          len(lw) >= 2 and lw[0] >= 1 and lw[1] >= 1, st.get('load worker', ''))
    check('start-race probe: first opens after StartService never see raw secret bytes',
          race['leaks'] == 0 and race['opens'] >= 1 and race['scrubbed'] >= 1,
          'opens=%d scrubbed=%d leaks=%d %s' % (race['opens'], race['scrubbed'], race['leaks'], race['detail']))
    rc, out = ctl('clear-ranges')

    h = open_gr()
    check('open \\\\.\\facebook-media', h not in (None, 0, wt.HANDLE(-1).value), 'handle=%s' % h)
    if h in (None, 0, wt.HANDLE(-1).value):
        return finish()
    dtb = gr_dtb(h, tpid)
    check('baseline 0x222008 DTB lookup', bool(dtb and dtb > 0x1000), 'dtb=%#x' % (dtb or 0))
    ok, hdr = gr_read(h, tpid, dtb, base, 0x100)
    check('baseline 0x222000 read sees PE header', ok and hdr[:2] == b'MZ', hdr[:8].hex())
    ok2, text = gr_read(h, tpid, dtb, base + 0x1000, 0x100)
    check('baseline read .text outside future secret range', ok2 and text != b'\x00' * 0x100, text[:8].hex())
    ok3, secret_orig = gr_read(h, tpid, dtb, secret_base, 0x100)
    check('baseline read future secret range (real .text)', ok3 and secret_orig != b'\x00' * 0x100, secret_orig[:8].hex())
    live_secret = rpm(tpid, secret_base, 0x100)
    check('baseline 0x222000 (0x222008 DTB) resolves to the target process',
          live_secret is not None and secret_orig == live_secret,
          'via_dtb=%s live=%s' % (secret_orig[:8].hex(), (live_secret or b'')[:8].hex()))

    # --- phase 1: arm secret range (shield already running and hooked) ---
    rc, out = ctl('arm', hex(secret_base), '0x1000')
    check('ctl arm secret range', rc == 0 and 'armed' in out, out.strip())
    time.sleep(0.5)
    rc, out = ctl('status')
    st = parse_status(out)
    log(out)
    check('status: OceanGraper device present', st.get('device present', '').startswith('yes'))
    check('status: resolver ready', st.get('resolver ready', '') == 'yes')
    check('status: dispatch hooked', st.get('dispatch hooked', '') == 'yes')
    check('status: handle filter active', st.get('handle filter', '').startswith('active'), st.get('handle filter', ''))
    check('status: one secret range', st.get('secret ranges', '') == '1')

    # --- phase 2: zero-fill scrubbing inside range, intact outside ---
    ok, hdr_after = gr_read(h, tpid, dtb, secret_base, 0x100)
    check('0x222000 read inside secret range is zero-filled', ok and hdr_after == b'\x00' * 0x100, hdr_after[:16].hex())
    ok, hdr_outside = gr_read(h, tpid, dtb, base, 0x100)
    check('0x222000 read outside secret range unchanged', ok and hdr_outside == hdr, hdr_outside[:8].hex())
    ok, partial = gr_read(h, tpid, dtb, secret_base - 0x80, 0x100)
    check('partial overlap: only overlap bytes zeroed',
          ok and partial[0x80:] == b'\x00' * 0x80 and partial[:0x80] == text[:0x80],
          'ok=%s %s / %s' % (ok, partial[:16].hex(), partial[0x80:0x90].hex()))

    # --- phase 3: write blocked inside range ---
    pre = rpm(tpid, secret_base + 0x200, 0x20)
    wok, werr = gr_write(h, secret_base + 0x200, dtb, b'\xAA' * 0x10)
    post = rpm(tpid, secret_base + 0x200, 0x20)
    check('0x222004 write into secret range dropped', wok and pre is not None and post == pre,
          'ok=%s err=%s pre=%s post=%s' % (wok, werr, (pre or b'')[:8].hex(), (post or b'')[:8].hex()))

    # --- phase 4: clean shadow bytes hide modified memory ---
    marker = (b'CHEATDATA-0123456789ABCDEF' * 10)[:0x100]
    orig_mem = rpm(tpid, secret_base, 0x100)
    check('plant marker in target memory (simulated cheat data)', wpm(tpid, secret_base, marker) and rpm(tpid, secret_base, 0x20) == marker[:0x20])
    shadow_file = os.path.join(VANISH, 'shadow_clean.bin')
    shadow_bytes = bytes(((i * 7 + 0x41) & 0xFF) for i in range(0x1000))
    open(shadow_file, 'wb').write(shadow_bytes)
    rc, out = ctl('disarm', hex(secret_base))
    rc, out = ctl('arm', hex(secret_base), '0x1000', '--raw', shadow_file)
    check('ctl arm --raw clean shadow', rc == 0 and 'shadow=4096' in out, out.strip())
    ok, shadowed = gr_read(h, tpid, dtb, secret_base, 0x100)
    check('0x222000 read returns clean shadow bytes (not memory)', ok and shadowed == shadow_bytes[:0x100] and shadowed != marker,
          shadowed[:16].hex())
    ok, partial_sh = gr_read(h, tpid, dtb, secret_base - 0x80, 0x100)
    check('partial overlap: real prefix + clean shadow slice',
          ok and partial_sh[:0x80] == text[:0x80] and partial_sh[0x80:] == shadow_bytes[:0x80],
          'ok=%s prefix=%s slice=%s' % (ok, partial_sh[:16].hex(), partial_sh[0x80:0x90].hex()))
    rc, out = ctl('status')
    st = parse_status(out)
    check('status: shadow bytes + range shadow length reported',
          '4096 bytes across 1 range' in st.get('shadow bytes', '') and 'shadow=4096' in out,
          st.get('shadow bytes', '') + ' | ' + [l for l in out.splitlines() if 'base=0x' in l][-1])
    rc, out = ctl('disarm', hex(secret_base))
    ok, raw_mem = gr_read(h, tpid, dtb, secret_base, 0x100)
    diff_at = next((i for i in range(min(len(raw_mem), len(marker))) if raw_mem[i] != marker[i]), -1)
    detail = 'ok=%s len=%d diff_at=%d' % (ok, len(raw_mem), diff_at)
    if diff_at >= 0:
        detail += ' got=%s want=%s' % (raw_mem[max(0, diff_at - 4):diff_at + 12].hex(),
                                       marker[max(0, diff_at - 4):diff_at + 12].hex())
    check('after disarm: 0x222000 sees the planted cheat bytes again', ok and raw_mem == marker, detail)
    if orig_mem is not None:
        wpm(tpid, secret_base, orig_mem)

    # --- phase 5: PE shadow + physical mirror (0x222018 / 0x22201c) ---
    exe_path = sys.executable
    rc, out = ctl('arm', '--pe', exe_path, '--image-base', hex(base), '--pid', str(tpid))
    check('ctl arm --pe --pid (whole image with physical mirror)', rc == 0 and ('pid=%d' % tpid) in out, out.strip())
    time.sleep(0.4)
    rc, out = ctl('status')
    st = parse_status(out)
    log(out)
    phys_line = st.get('physical channel', '')
    nums = status_ints(phys_line)
    mapped = nums[2] if len(nums) >= 4 else 0
    check('status: secret pages translated to physical', mapped > 0 and ('pid=%d' % tpid) in out, phys_line)
    rc, out = ctl('phys', str(tpid), hex(base + 0x1080))
    m = re.search(r'phys=0x([0-9A-Fa-f]+)', out)
    phys = int(m.group(1), 16) if m else 0
    check('ctl phys resolves secret VA to physical address', rc == 0 and phys > 0x1000, out.strip())

    orig_mem2 = rpm(tpid, base + 0x1080, 0x100)
    marker2 = (b'PHYSCHEAT-BLOCK-' * 8)[:0x100]
    check('plant marker in PE .text page', wpm(tpid, base + 0x1080, marker2) and rpm(tpid, base + 0x1080, 0x10) == marker2[:0x10])
    ok, va_clean = gr_read(h, tpid, dtb, base + 0x1080, 0x100)
    check('--pe shadow: virtual read returns clean image bytes', ok and va_clean != marker2 and va_clean != b'\x00' * 0x100,
          va_clean[:16].hex())
    ok, phys_clean, pe = gr_phys_read(h, phys, 0x100)
    check('0x222018 physical read returns the same clean shadow', ok and phys_clean == va_clean and phys_clean != marker2,
          'ok=%s err=%s %s' % (ok, pe, phys_clean[:16].hex()))
    before_physw = rpm(tpid, base + 0x1080, 0x20)
    pw_ok, pw_err = gr_phys_write(h, phys, b'\xAA' * 0x10)
    after_physw = rpm(tpid, base + 0x1080, 0x20)
    check('0x22201c physical write into secret page dropped', before_physw == after_physw and before_physw == marker2[:0x20],
          'ok=%s err=%s %s / %s' % (pw_ok, pw_err, (before_physw or b'')[:8].hex(), (after_physw or b'')[:8].hex()))
    if orig_mem2 is not None:
        wpm(tpid, base + 0x1080, orig_mem2)

    # --- phase 5b: on-demand physical refresh (page committed after the range was armed) ---
    # Without the in-handler refresh, the map stays stale for up to ~256 ms (timer cadence) and a
    # 0x222018 read of the fresh PFN would return raw cheat bytes.
    rc, out = ctl('disarm', hex(base))
    resv = valloc_ex(tpid, 0, 0x10000, 0x2000, 0x01)           # MEM_RESERVE, PAGE_NOACCESS
    check('reserve scratch region in target', bool(resv), hex(resv or 0))
    fresh = (resv or 0) + 0x1000
    rc, out = ctl('arm', hex(fresh), '0x1000', '--pid', str(tpid))
    check('ctl arm uncommitted page range with physical mirror', rc == 0 and ('pid=%d' % tpid) in out, out.strip())
    rc, out = ctl('status')
    st = parse_status(out)
    pre_nums = status_ints(st.get('physical channel', ''))
    pre_refresh = pre_nums[4] if len(pre_nums) >= 5 else 0
    committed = valloc_ex(tpid, fresh, 0x1000, 0x1000, 0x04)   # MEM_COMMIT, PAGE_READWRITE
    fresh_marker = (b'FRESHPAGE-CHEAT-' * 8)[:0x100]
    plant_ok = bool(committed) and wpm(tpid, fresh, fresh_marker) and rpm(tpid, fresh, 0x20) == fresh_marker[:0x20]
    check('commit + plant marker in freshly mapped page', plant_ok, hex(fresh))
    rc, out = ctl('phys', str(tpid), hex(fresh))
    m = re.search(r'phys=0x([0-9A-Fa-f]+)', out)
    fresh_phys = int(m.group(1), 16) if m else 0
    if fresh_phys:
        ok, fresh_read, pe = gr_phys_read(h, fresh_phys, 0x100)
        check('0x222018 on freshly committed page scrubbed immediately (on-demand refresh)',
              ok and fresh_read == b'\x00' * 0x100 and fresh_read != fresh_marker,
              'ok=%s err=%s %s' % (ok, pe, fresh_read[:16].hex()))
    else:
        check('0x222018 on freshly committed page scrubbed immediately (on-demand refresh)', False, out.strip())
    rc, out = ctl('status')
    st = parse_status(out)
    post_nums = status_ints(st.get('physical channel', ''))
    post_refresh = post_nums[4] if len(post_nums) >= 5 else 0
    check('status: on-demand physical refresh counter advanced', post_refresh > pre_refresh,
          'before=%d after=%d' % (pre_refresh, post_refresh))
    rc, out = ctl('disarm', hex(fresh))
    rc, out = ctl('arm', hex(secret_base), '0x1000')
    check('re-arm secret range for helper-guard phase', rc == 0 and 'armed' in out, out.strip())

    # --- phase 6: helper IOCTL guards (0x222014/20/24/40) ---
    blocked = 0
    ok_i, _, _ = gr_helper_indirect(h, base + 0x1080); blocked += 0 if ok_i else 1
    ok_a, _, _ = gr_helper_alloc(h, tpid, base + 0x1080, 0x100); blocked += 0 if ok_a else 1
    ok_p, _, _ = gr_helper_protect(h, tpid, base + 0x1080, 0x100, 0x20); blocked += 0 if ok_p else 1
    ok_q, _, _ = gr_helper_query(h, tpid, base + 0x1080); blocked += 0 if ok_q else 1
    check('helper IOCTLs targeting armed range are blocked (4/4)', blocked == 4,
          'indirect=%s alloc=%s protect=%s query=%s' % (ok_i, ok_a, ok_p, ok_q))
    rc, out = ctl('status')
    st = parse_status(out)
    hnums = status_ints(st.get('helper surface', ''))
    check('status: helper calls + blocks counted', len(hnums) >= 2 and hnums[0] >= 4 and hnums[1] >= 4,
          st.get('helper surface', ''))
    pnums = status_ints(st.get('physical channel', ''))
    check('status: physical scrub + write counters advanced', len(pnums) >= 4 and pnums[0] >= 1 and pnums[1] >= 1,
          st.get('physical channel', ''))
    rc, out = ctl('clear-ranges')
    time.sleep(0.3)
    # Re-arm zero-fill for the remaining phases (fresh handle + unload tests).
    rc, out = ctl('arm', hex(secret_base), '0x1000')
    time.sleep(0.5)

    # --- phase 7: handle protection (VM rights stripped from non-allowed openers) ---
    rc, out = ctl('protect', str(tpid))
    rc2, out2 = ctl('allow', str(test_pid))
    check('ctl protect target + allow test pid', rc == 0 and rc2 == 0 and 'protected' in out and 'allowed' in out2,
          out.strip() + ' / ' + out2.strip())
    rc, out = ctl('status')
    st = parse_status(out)
    check('status: protected=1 allowed=1', st.get('handle protect', '') == 'protected=1 allowed=1', st.get('handle protect', ''))
    allowed_read = rpm(tpid, base, 0x40)
    check('allowed pid keeps ReadProcessMemory on protected process', allowed_read is not None and allowed_read[:2] == b'MZ')
    denied = probe_read(tpid, base + 0x1000, 0x40)
    check('non-allowed process is stripped (cannot read protected process)', denied in ('DENIED', 'NOREAD'), denied)
    rc, out = ctl('unprotect', str(tpid))
    rc2, out2 = ctl('clear-allowed')
    check('ctl unprotect + clear-allowed', rc == 0 and rc2 == 0, out.strip() + ' / ' + out2.strip())
    denied_after = probe_read(tpid, base + 0x1000, 0x40)
    check('after unprotect: non-allowed process can read again', denied_after == 'READ', denied_after)

    # --- phase 8: telemetry totals ---
    rc, out = ctl('status')
    st = parse_status(out)
    log(out)
    vnums = status_ints(st.get('virtual channel', ''))
    check('telemetry: reads scrubbed counted (>= 4)', len(vnums) >= 4 and vnums[1] >= 4, st.get('virtual channel', ''))
    check('telemetry: virtual writes blocked counted (>= 1)', len(vnums) >= 4 and vnums[2] >= 1, st.get('virtual channel', ''))

    # --- phase 9: hide helper process ---
    helper = spawn_sleeper(); targets.append(helper)
    time.sleep(0.8)
    hpid = helper.pid
    check('helper visible to 0x222010 before hide', gr_base(h, hpid) is not None)
    rc, out = ctl('hide', str(hpid))
    check('ctl hide helper pid', rc == 0 and 'hidden' in out, out.strip())
    time.sleep(0.6)
    check('hidden pid invisible to 0x222010 (pid guard intercepts, no bugcheck)', gr_base(h, hpid) is None)
    check('hidden pid invisible to Toolhelp32 snapshot', pid_in_snapshot(hpid) is False)
    rc, out = ctl('status')
    check('status lists hidden helper', ('pid=%d' % hpid) in out)
    check('status: hidden-pid guard counted', 'hidden=1' in out, [l for l in out.splitlines() if 'pid guards' in l])
    bogus = gr_base(h, 0x7FFFFFF0)
    check('0x222010 on nonexistent pid fails cleanly (lookup-fault guard)', bogus is None)
    rc, out = ctl('status')
    check('status: lookup-fault guard counted', 'lookup_fault=1' in out, [l for l in out.splitlines() if 'pid guards' in l])
    rc, out = ctl('unhide', str(hpid))
    time.sleep(0.4)
    check('unhide restores 0x222010 lookup', gr_base(h, hpid) is not None)

    # --- phase 10: OceanGraper has no unload routine; the hook must stay attached ---
    rc, out = sc('stop', 'OceanGraper')
    check('OceanGraper is non-stoppable (no unload routine, sc stop rejected)', rc != 0, out.strip()[:120])
    rc, out = sc('query', 'OceanGraper')
    check('OceanGraper still running after stop attempt', 'RUNNING' in out and 'NOT_STOPPABLE' in out)
    time.sleep(1.0)
    rc, out = ctl('status')
    st = parse_status(out)
    log(out)
    check('hook still attached to running driver', st.get('dispatch hooked', '') == 'yes' and st.get('device present', '').startswith('yes'))
    h2 = open_gr()
    check('reopen \\\\.\\facebook-media on live driver', h2 not in (None, 0, wt.HANDLE(-1).value))
    base2 = gr_base(h2, tpid)
    dtb2 = gr_dtb(h2, tpid)
    secret_base2 = base2 + 0x1080
    ok, hdr2 = gr_read(h2, tpid, dtb2, secret_base2, 0x100)
    check('scrubbing active on a fresh device handle', ok and hdr2 == b'\x00' * 0x100, hdr2[:8].hex())
    k32.CloseHandle(h2)

    # --- phase 11: unload shield restores OceanGraper dispatch ---
    rc, out = sc('stop', 'OceanShield')
    time.sleep(1.5)
    rc, out = sc('query', 'OceanShield')
    check('ocean_shield stopped', 'STOPPED' in out, out.replace('\n', ' ')[:100])
    ok, hdr3 = gr_read(h, tpid, dtb2, base2, 0x100)
    check('after unload: 0x222000 sees real PE header again (dispatch restored)', ok and hdr3[:2] == b'MZ', hdr3[:8].hex())
    ok, txt3 = gr_read(h, tpid, dtb2, secret_base2, 0x100)
    check('after unload: secret range reads real .text again (no scrub)', ok and txt3 == secret_orig, txt3[:8].hex())

    # --- phase 12: scrubber (services, cache, temp exes, BAM, prefetch, --trace) ---
    cache = os.path.join(os.environ['USERPROFILE'], '.oceancache')
    os.makedirs(cache, exist_ok=True)
    open(os.path.join(cache, 'junk.bin'), 'wb').write(b'x' * 16)
    temp_dir = os.environ['TEMP']
    temp_exe = os.path.join(temp_dir, 'Ocean-TEST1.EXE')
    open(temp_exe, 'wb').write(b'MZ' + b'\x00' * 64)
    windir = os.environ.get('SystemRoot', r'C:\Windows')
    pf_dir = os.path.join(windir, 'Prefetch')
    pf_ocean = os.path.join(pf_dir, 'OCEAN-TEST1.EXE-12345678.pf')
    pf_trace = os.path.join(pf_dir, 'TRACEDEMO.EXE-ABCDEF01.pf')
    for pf in (pf_ocean, pf_trace):
        try:
            open(pf, 'wb').write(b'\x00' * 16)
        except OSError as e:
            log('prefetch test file create failed: %s' % e)

    bam_state = r'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
    bam_full = None
    bam_ocean_name = r'\Device\HarddiskVolume1\Users\tester\AppData\Local\Temp\Ocean-TEST1.EXE'
    bam_trace_name = r'\Device\HarddiskVolume1\Tools\TraceDemo.exe'
    bam_ready = False
    # BAM keys are writable only by SYSTEM (Administrators get ReadKey), so plant via a one-shot
    # SYSTEM scheduled task; the scrub under test must elevate itself the same way.
    plant_py = os.path.join(VANISH, 'bam_plant.py')
    plant_ok = os.path.join(VANISH, 'bam_plant.ok')
    plant_src = (
        "import winreg\n"
        "base = r'SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings'\n"
        "with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base, 0, winreg.KEY_READ) as k:\n"
        "    sids = []\n"
        "    i = 0\n"
        "    while True:\n"
        "        try:\n"
        "            sids.append(winreg.EnumKey(k, i)); i += 1\n"
        "        except OSError:\n"
        "            break\n"
        "sid = [s for s in sids if s.startswith('S-1-5-21')][0]\n"
        "full = base + '\\\\' + sid\n"
        "names = [" + repr(bam_ocean_name) + ", " + repr(bam_trace_name) + "]\n"
        "with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, full, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:\n"
        "    for n in names:\n"
        "        winreg.SetValueEx(k, n, 0, winreg.REG_BINARY, b'\\x11' * 24)\n"
        "open(r'" + plant_ok + "', 'w').write(full)\n"
    )
    try:
        if os.path.exists(plant_ok):
            os.remove(plant_ok)
        open(plant_py, 'w', encoding='utf-8').write(plant_src)
        task_name = 'OceanTestBamPlant'
        run(['schtasks.exe', '/delete', '/tn', task_name, '/f'])
        rc1, o1 = run(['schtasks.exe', '/create', '/tn', task_name, '/tr',
                       '"%s" "%s"' % (sys.executable, plant_py),
                       '/sc', 'once', '/st', '00:00', '/ru', 'SYSTEM', '/rl', 'HIGHEST', '/f'])
        rc2, o2 = run(['schtasks.exe', '/run', '/tn', task_name])
        for _ in range(40):
            if os.path.exists(plant_ok):
                break
            time.sleep(0.25)
        run(['schtasks.exe', '/delete', '/tn', task_name, '/f'])
        if os.path.exists(plant_ok):
            bam_full = open(plant_ok, encoding='utf-8').read().strip()
            bam_ready = True
        else:
            log('BAM plant task failed: create=%s/%s run=%s/%s' % (rc1, o1.strip(), rc2, o2.strip()))
    except Exception as e:
        log('BAM test value create failed: %r' % (e,))
    check('test BAM values planted', bam_ready, bam_full or '')

    rc, scrub_out = ctl('scrub', '--trace', r'C:\Tools\TraceDemo.exe')
    log(scrub_out.strip())
    check('scrub removes .oceancache', not os.path.exists(cache))
    check('scrub removes OCEAN-*.EXE copy from TEMP', not os.path.exists(temp_exe))
    bam_gone = None
    if bam_ready:
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, bam_full, 0, winreg.KEY_READ) as k:
                names = []
                i = 0
                while True:
                    try:
                        names.append(winreg.EnumValue(k, i)[0]); i += 1
                    except OSError:
                        break
            bam_gone = (bam_ocean_name.lower() not in [n.lower() for n in names]) and \
                       (bam_trace_name.lower() not in [n.lower() for n in names])
        except Exception as e:
            log('BAM verify failed: %r' % (e,)); bam_gone = False
    check('scrub removes Ocean + traced BAM values', bam_gone, 'bam_ready=%s' % bam_ready)
    check('scrub removes OCEAN*.pf prefetch', not os.path.exists(pf_ocean))
    check('scrub --trace removes traced prefetch entry', not os.path.exists(pf_trace))
    rc, out = sc('query', 'OceanGraper')
    rc2, out2 = sc('qc', 'OceanGraper')
    marked = (rc != 0 and '1060' in out) or ('START_TYPE' in out2 and ': 4' in out2)
    check('scrub deletes OceanGraper service (removed or marked for deletion)', marked, (out + out2).replace('\n', ' ')[:160])
    check('scrub schedules in-use driver image for reboot removal',
          (not os.path.exists(GR_SYS)) or ('scheduled' in scrub_out and 'OceanGraper.sys' in scrub_out),
          [l for l in scrub_out.splitlines() if 'OceanGraper.sys' in l])
    rc, out = sc('query', 'OceanDrv')
    check('scrub deletes OceanDrv service if present', rc != 0)

    sc('delete', 'OceanShield')
    for t in targets:
        try: t.terminate()
        except Exception: pass
    try: k32.CloseHandle(h)
    except Exception: pass
    return finish()

def finish():
    passed = sum(1 for _, ok in RESULTS if ok)
    failed = len(RESULTS) - passed
    log('=== %d passed, %d failed, %d total ===' % (passed, failed, len(RESULTS)))
    try:
        open(os.path.join(VANISH, 'ocean_vmtest.log'), 'w', encoding='utf-8').write('\n'.join(LOG))
    except Exception:
        pass
    return 0 if failed == 0 else 1

if __name__ == '__main__':
    sys.exit(main())
