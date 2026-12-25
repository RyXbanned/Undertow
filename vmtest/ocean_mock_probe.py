# Probe the real OceanGraper.sys IOCTL surface from usermode (run elevated in VM).
import ctypes, ctypes.wintypes as wt, struct, subprocess, sys, time, os

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateFileW.restype = wt.HANDLE
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]

def err(): return k32.GetLastError()

def open_dev(path=r'\\.\facebook-media'):
    h = k32.CreateFileW(path, 0x80000000 | 0x40000000, 0, None, 3, 0, None)
    return h

def ioctl(h, code, inbuf, outlen):
    ib = ctypes.create_string_buffer(inbuf, len(inbuf))
    ob = ctypes.create_string_buffer(outlen)
    ret = wt.DWORD(0)
    ok = k32.DeviceIoControl(h, code,
                             ctypes.cast(ib, ctypes.c_void_p), len(inbuf),
                             ctypes.cast(ob, ctypes.c_void_p), outlen,
                             ctypes.byref(ret), None)
    return ok, err(), ret.value, bytes(ob.raw[:outlen])

def main():
    target = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])
    time.sleep(1.0)
    pid = target.pid
    print('target pid', pid)
    h = open_dev()
    if h in (None, ctypes.c_void_p(-1).value, 0xFFFFFFFFFFFFFFFF):
        print('open failed', err()); return
    print('device handle ok')

    # 0x222010: {pid, out_base} size 0x10
    ok, e, ret, out = ioctl(h, 0x222010, struct.pack('<II', pid, 0), 0x10)
    base = struct.unpack_from('<Q', out, 8)[0]
    print(f'222010 ok={ok} err={e} ret={ret} base={base:#x}')

    # 0x222008: {pid, out} size 0x10
    ok, e, ret, out = ioctl(h, 0x222008, struct.pack('<II', pid, 0), 0x10)
    aux = struct.unpack_from('<Q', out, 8)[0]
    print(f'222008 ok={ok} err={e} ret={ret} aux={aux:#x}')

    # 0x222000 read: {?@0, addr@8, dst@0x10, size@0x18, dtb@0x20} 0x28 bytes
    if base and aux:
        buf = ctypes.create_string_buffer(0x100)
        dst = ctypes.cast(buf, ctypes.c_void_p).value
        req = struct.pack('<I4xQQQQ', 0, base, dst, 0x100, aux)
        ok, e, ret, out = ioctl(h, 0x222000, req, 0x28)
        data = bytes(buf.raw[:64])
        print(f'222000 read ok={ok} err={e} ret={ret} data={data[:32].hex()} [{data[:16]}]')

    target.terminate()
    k32.CloseHandle(h)

if __name__ == '__main__':
    main()
