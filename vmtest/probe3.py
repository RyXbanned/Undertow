import ctypes, ctypes.wintypes as wt, struct, time

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateFileW.restype = wt.HANDLE
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]

h = k32.CreateFileW(r'\\.\facebook-media', 0xC0000000, 0, None, 3, 0, None)
print('handle', hex(h), flush=True)
pid = k32.GetCurrentProcessId()

def ioctl(code, inbuf, outlen):
    ib = ctypes.create_string_buffer(inbuf, len(inbuf))
    ob = ctypes.create_string_buffer(outlen)
    ret = wt.DWORD(0)
    ok = k32.DeviceIoControl(h, code, ctypes.cast(ib, ctypes.c_void_p), len(inbuf),
                             ctypes.cast(ob, ctypes.c_void_p), outlen, ctypes.byref(ret), None)
    return ok, k32.GetLastError(), ret.value, bytes(ob.raw[:outlen])

t0 = time.time()
ok, e, ret, out = ioctl(0x222010, struct.pack('<IIII', pid, 0, 0, 0), 0x28)
base = struct.unpack_from('<Q', out, 8)[0]
print(f'222010 ok={ok} err={e} ret={ret} base={base:#x} t={time.time()-t0:.2f}s', flush=True)

t0 = time.time()
ok, e, ret, out = ioctl(0x222008, struct.pack('<IIII', pid, 0, 0, 0), 0x28)
aux = struct.unpack_from('<Q', out, 8)[0]
print(f'222008 ok={ok} err={e} ret={ret} aux={aux:#x} t={time.time()-t0:.2f}s', flush=True)

buf = ctypes.create_string_buffer(0x100)
dst = ctypes.cast(buf, ctypes.c_void_p).value
t0 = time.time()
req = struct.pack('<IIQQQQ', 0, 0, base, dst, 0x100, aux)
ok, e, ret, out = ioctl(0x222000, req, 0x28)
print(f'222000 ok={ok} err={e} ret={ret} t={time.time()-t0:.2f}s data={bytes(buf.raw[:32])}', flush=True)
