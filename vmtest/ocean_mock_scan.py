import ctypes, ctypes.wintypes as wt, struct, subprocess, sys, time

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateFileW.restype = wt.HANDLE
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]

h = k32.CreateFileW(r'\\.\facebook-media', 0xC0000000, 0, None, 3, 0, None)
print('handle', hex(h if h is not None else 0))
target = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])
time.sleep(0.8)
pid = target.pid

def call(code, inbuf, outlen):
    ib = ctypes.create_string_buffer(inbuf, len(inbuf))
    ob = ctypes.create_string_buffer(outlen)
    ret = wt.DWORD(0)
    ok = k32.DeviceIoControl(h, code, ctypes.cast(ib, ctypes.c_void_p), len(inbuf),
                             ctypes.cast(ob, ctypes.c_void_p), outlen, ctypes.byref(ret), None)
    e = k32.GetLastError()
    return ok, e, ret.value, bytes(ob.raw[:outlen]), bytes(ib.raw[:len(inbuf)])

# scan sizes for the base-address IOCTLs
for code in (0x222008, 0x222010, 0x222000, 0x22200c):
    for inlen in (8, 12, 16, 20, 24, 32, 40):
        for outlen in (inlen, 0x40):
            buf = struct.pack('<I', pid) + b'\0' * (inlen - 4)
            ok, e, ret, out, inb = call(code, buf, outlen)
            if ok:
                print(f'code {code:#x} in={inlen} out={outlen} OK ret={ret} out={out[:0x28].hex()}')
                break
            elif e not in (24, 87):
                print(f'code {code:#x} in={inlen} out={outlen} err={e}')
    else:
        print(f'code {code:#x}: no length accepted (last err={e})')
target.terminate()
k32.CloseHandle(h)
