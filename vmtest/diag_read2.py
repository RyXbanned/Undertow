# Diagnostic v2: reproduce the partial-overlap / shadow / disarm sequence in isolation.
import ctypes, ctypes.wintypes as wt, os, struct, subprocess, sys, time

VANISH = r'C:\vanish'
CTL = os.path.join(VANISH, 'ocean_ctl.exe')
SHIELD_SYS = os.path.join(VANISH, 'ocean_shield.sys')
GR_SYS = os.path.join(VANISH, 'OceanGraper.sys')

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

def run(cmd, timeout=30):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors='replace')
    return p.returncode, (p.stdout or '') + (p.stderr or '')

def sc(*args): return run(['sc.exe'] + list(args))
def ctl(*args): return run([CTL] + list(args))

def open_gr(): return k32.CreateFileW(r'\\.\facebook-media', 0xC0000000, 0, None, 3, 0, None)

def gr_ioctl(h, code, inbuf, outlen):
    ib = ctypes.create_string_buffer(inbuf, len(inbuf))
    ob = ctypes.create_string_buffer(outlen)
    ret = wt.DWORD(0)
    ok = k32.DeviceIoControl(h, code, ctypes.cast(ib, ctypes.c_void_p), len(inbuf),
                             ctypes.cast(ob, ctypes.c_void_p), outlen, ctypes.byref(ret), None)
    return bool(ok), k32.GetLastError(), bytes(ob.raw[:outlen])

def gr_base(h, pid):
    ok, e, out = gr_ioctl(h, 0x222010, struct.pack('<IIII', pid, 0, 0, 0), 0x28)
    return struct.unpack_from('<Q', out, 8)[0] if ok else None

def gr_dtb(h, pid):
    ok, e, out = gr_ioctl(h, 0x222008, struct.pack('<IIII', pid, 0, 0, 0), 0x28)
    return struct.unpack_from('<Q', out, 8)[0] if ok else None

def gr_read(h, pid, dtb, addr, size):
    buf = ctypes.create_string_buffer(size)
    dst = ctypes.cast(buf, ctypes.c_void_p).value
    req = struct.pack('<IIQQQQ', 0, 0, addr, dst, size, dtb)
    ok, e, out = gr_ioctl(h, 0x222000, req, 0x28)
    return ok, e, bytes(buf.raw[:size])

def rpm(pid, addr, size):
    h = k32.OpenProcess(0x0010, False, pid)
    if not h: return None
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got))
    k32.CloseHandle(h)
    return bytes(buf.raw[:size]) if ok else None

def wpm(pid, addr, data):
    h = k32.OpenProcess(0x0028, False, pid)
    if not h: return False
    old = wt.DWORD(0)
    ok1 = k32.VirtualProtectEx(h, ctypes.c_void_p(addr), len(data), 0x40, ctypes.byref(old))
    src = ctypes.create_string_buffer(data, len(data))
    got = ctypes.c_size_t(0)
    ok2 = k32.WriteProcessMemory(h, ctypes.c_void_p(addr), src, len(data), ctypes.byref(got))
    k32.VirtualProtectEx(h, ctypes.c_void_p(addr), len(data), old.value, ctypes.byref(old))
    k32.CloseHandle(h)
    return bool(ok1 and ok2)

def fmt(b):
    if b is None: return 'NONE'
    return b[:16].hex()

def rd(tag, h, pid, dtb, addr, size):
    ok, e, b = gr_read(h, pid, dtb, addr, size)
    mem = rpm(pid, addr, size)
    first = b[:16].hex()
    mid = b[size//2:size//2+16].hex()
    print('[%s] addr=%#x size=%#x ok=%s @0=%s @mid=%s | rpm @0=%s @mid=%s' %
          (tag, addr, size, ok, first, mid, fmt(None if mem is None else mem[:16]),
           fmt(None if mem is None else mem[size//2:size//2+16])), flush=True)

def main():
    print('diag2 start ' + time.strftime('%H:%M:%S'), flush=True)
    sc('stop', 'OceanShield'); sc('delete', 'OceanShield')
    time.sleep(0.5)
    rc, out = sc('query', 'OceanGraper')
    if 'RUNNING' not in out:
        print('gr not running:', out.strip()); return
    h = open_gr()
    target = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'])
    time.sleep(0.8)
    tpid = target.pid
    base = gr_base(h, tpid); dtb = gr_dtb(h, tpid)
    secret = base + 0x1080
    print('tpid=%d base=%#x dtb=%#x' % (tpid, base, dtb), flush=True)
    rd('baseline base', h, tpid, dtb, base, 0x100)
    rd('baseline text', h, tpid, dtb, base + 0x1000, 0x100)
    rd('baseline part', h, tpid, dtb, secret - 0x80, 0x100)
    rd('baseline secr', h, tpid, dtb, secret, 0x100)

    print(sc('create', 'OceanShield', 'type=', 'kernel', 'start=', 'demand', 'binPath=', SHIELD_SYS))
    print(sc('start', 'OceanShield'))
    time.sleep(0.8)

    rc, out = ctl('arm', hex(secret), '0x1000')
    print('arm:', out.strip(), flush=True)
    time.sleep(0.5)
    rc, out = ctl('status'); print('--- status ---'); print(out, flush=True)
    rd('armed base', h, tpid, dtb, base, 0x100)
    rd('armed text', h, tpid, dtb, secret - 0x80, 0x100)
    rd('armed secr', h, tpid, dtb, secret, 0x100)

    marker = (b'CHEATDATA-0123456789ABCDEF' * 10)[:0x100]
    orig = rpm(tpid, secret, 0x100)
    print('wpm marker:', wpm(tpid, secret, marker), 'rpm:', fmt(rpm(tpid, secret, 0x100)), flush=True)
    shadow_file = os.path.join(VANISH, 'shadow_clean.bin')
    shadow_bytes = bytes(((i * 7 + 0x41) & 0xFF) for i in range(0x1000))
    open(shadow_file, 'wb').write(shadow_bytes)
    rc, out = ctl('disarm', hex(secret)); print('disarm1:', rc, out.strip(), flush=True)
    rd('after disarm1', h, tpid, dtb, secret, 0x100)
    rc, out = ctl('arm', hex(secret), '0x1000', '--raw', shadow_file); print('arm raw:', rc, out.strip(), flush=True)
    rd('shadow secr', h, tpid, dtb, secret, 0x100)
    rd('shadow part', h, tpid, dtb, secret - 0x80, 0x100)
    rc, out = ctl('status'); print('--- status2 ---'); print(out, flush=True)
    rc, out = ctl('disarm', hex(secret)); print('disarm2:', rc, out.strip(), flush=True)
    rd('after disarm2 secr', h, tpid, dtb, secret, 0x100)
    rd('after disarm2 part', h, tpid, dtb, secret - 0x80, 0x100)

    # restore and clean up
    if orig is not None:
        wpm(tpid, secret, orig)
    try: target.kill()
    except Exception: pass
    print(sc('stop', 'OceanShield'))
    print('diag2 done', flush=True)

main()
