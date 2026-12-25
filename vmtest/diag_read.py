# Focused diagnostic: does 0x222000 stop seeing pages after the shield arms a range,
# and is it OceanGraper's DTB walk or the shield scrub?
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
    if not k32.VirtualProtectEx(h, ctypes.c_void_p(addr), len(data), 0x40, ctypes.byref(old)):
        k32.CloseHandle(h); return False
    src = ctypes.create_string_buffer(data, len(data))
    got = ctypes.c_size_t(0)
    ok = k32.WriteProcessMemory(h, ctypes.c_void_p(addr), src, len(data), ctypes.byref(got))
    k32.VirtualProtectEx(h, ctypes.c_void_p(addr), len(data), old.value, ctypes.byref(old))
    k32.CloseHandle(h)
    return bool(ok)

def fmt(b):
    if b is None: return 'NONE'
    return b[:16].hex() + (' ZERO' if b == b'\x00' * len(b) else '')

def probe(tag, h, pid, dtb, base, secret):
    t0 = time.time()
    ok_b, e_b, b_base = gr_read(h, pid, dtb, base, 0x100)
    ok_t, e_t, b_text = gr_read(h, pid, dtb, base + 0x1000, 0x100)
    ok_s, e_s, b_sec  = gr_read(h, pid, dtb, secret, 0x100)
    mem_text = rpm(pid, base + 0x1000, 0x100)
    mem_sec  = rpm(pid, secret, 0x100)
    print('[%s] base ok=%s err=%#x %s' % (tag, ok_b, e_b, fmt(b_base)), flush=True)
    print('[%s] text ok=%s err=%#x %s | rpm %s' % (tag, ok_t, e_t, fmt(b_text), fmt(mem_text)), flush=True)
    print('[%s] secr ok=%s err=%#x %s | rpm %s' % (tag, ok_s, e_s, fmt(b_sec), fmt(mem_sec)), flush=True)

def main():
    print('diag start ' + time.strftime('%H:%M:%S'), flush=True)
    sc('stop', 'OceanShield'); sc('delete', 'OceanShield')
    rc, out = sc('query', 'OceanGraper')
    if 'RUNNING' not in out:
        sc('stop', 'OceanGraper'); sc('delete', 'OceanGraper')
        if not os.path.exists(GR_SYS):
            print('OceanGraper.sys missing'); return
        print(sc('create', 'OceanGraper', 'type=', 'kernel', 'start=', 'demand', 'binPath=', GR_SYS))
        print(sc('start', 'OceanGraper'))
        time.sleep(1.0)
    rc, out = sc('query', 'OceanGraper')
    print('gr running:', 'RUNNING' in out, flush=True)

    h = open_gr()
    print('gr handle:', h, flush=True)
    target = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'])
    time.sleep(0.8)
    tpid = target.pid
    base = gr_base(h, tpid); dtb = gr_dtb(h, tpid)
    print('tpid=%d base=%#x dtb=%#x' % (tpid, base, dtb), flush=True)
    secret = base + 0x1080
    probe('baseline', h, tpid, dtb, base, secret)

    print(sc('create', 'OceanShield', 'type=', 'kernel', 'start=', 'demand', 'binPath=', SHIELD_SYS))
    print(sc('start', 'OceanShield'))
    time.sleep(0.8)
    rc, out = sc('query', 'OceanShield')
    print('shield running:', 'RUNNING' in out, flush=True)

    # no ranges armed yet: does the hook alone change reads?
    probe('hooked-no-range', h, tpid, dtb, base, secret)

    rc, out = ctl('arm', hex(secret), '0x1000')
    print('arm:', out.strip(), flush=True)
    time.sleep(0.5)
    probe('armed', h, tpid, dtb, base, secret)

    # retry with a freshly won DTB
    dtb_new = gr_dtb(h, tpid)
    print('dtb_new=%#x (old %#x)' % (dtb_new, dtb), flush=True)
    probe('armed-dtb2', h, tpid, dtb_new, base, secret)

    # plant marker, then disarm and retry
    marker = (b'CHEATDATA-0123456789ABCDEF' * 10)[:0x100]
    print('wpm marker:', wpm(tpid, secret, marker), 'rpm:', fmt(rpm(tpid, secret, 0x100)), flush=True)
    rc, out = ctl('disarm', hex(secret))
    print('disarm:', rc, out.strip(), flush=True)
    time.sleep(0.3)
    probe('disarmed', h, tpid, dtb, base, secret)
    probe('disarmed-dtb2', h, tpid, dtb_new, base, secret)

    # network check: re-read base via the 0x222010 result
    b2 = gr_base(h, tpid)
    print('base again: %#x' % b2, flush=True)
    # raw read at another image page
    for off in (0x2000, 0x3000, 0x4000, 0x5000, 0x6000):
        ok, e, d = gr_read(h, tpid, dtb, base + off, 0x40)
        print('  off %#x: ok=%s %s' % (off, ok, fmt(d)), flush=True)

    print(sc('stop', 'OceanShield'))
    time.sleep(1.0)
    probe('unloaded', h, tpid, dtb, base, secret)
    probe('unloaded-dtb2', h, tpid, dtb_new, base, secret)

    try:
        target.kill()
    except Exception:
        pass
    print('diag done', flush=True)

main()
