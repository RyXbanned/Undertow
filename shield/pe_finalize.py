# language: Python 3.10+, file: shield/pe_finalize.py
# Post-link fixups for the shield driver:
#   1. Clear TERMINAL_SERVER_AWARE (0x8000), set FORCE_INTEGRITY (0x80) so the loader marks
#      the image signed (required by ObRegisterCallbacks / notify-Ex), drop the security
#      directory and refresh the checksum.
#   2. Zero the debug directory + CodeView payload (no PDB path in the shipped image).
# Usage: python pe_finalize.py <driver.sys> [<driver.sys> ...]
import os
import sys
import time

import pefile


def fix_dllchars(path):
    with open(path, 'rb') as f:
        raw = f.read()
    pe = pefile.PE(data=raw)
    oh = pe.OPTIONAL_HEADER
    old = oh.DllCharacteristics
    oh.DllCharacteristics = (old & ~0x8000) | 0x80
    sec = oh.DATA_DIRECTORY[4]
    sec.VirtualAddress = 0
    sec.Size = 0
    oh.CheckSum = 0
    data = pe.write()
    pe2 = pefile.PE(data=data)
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    new_path = path + '.new'
    with open(new_path, 'wb') as f:
        f.write(pe2.write())
        f.flush()
        os.fsync(f.fileno())
    last = None
    for _ in range(10):
        try:
            os.replace(new_path, path)
            last = None
            break
        except PermissionError as e:
            last = e
            time.sleep(0.2)
    if last is not None:
        raise last
    print('%s dllchars %#x -> %#x' % (path, old, pe2.OPTIONAL_HEADER.DllCharacteristics))


def strip_debug(path):
    raw = bytearray(open(path, 'rb').read())
    pe = pefile.PE(data=bytes(raw), fast_load=False)
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[6]
    if dd.VirtualAddress and dd.Size:
        off = pe.get_offset_from_rva(dd.VirtualAddress)
        size = dd.Size
        for i in range(0, size, 28):
            if i + 28 > size:
                break
            data_size = int.from_bytes(raw[off + i + 16:off + i + 20], 'little')
            data_ptr = int.from_bytes(raw[off + i + 24:off + i + 28], 'little')
            if data_size and data_ptr and data_ptr + data_size <= len(raw):
                raw[data_ptr:data_ptr + data_size] = b'\x00' * data_size
        raw[off:off + size] = b'\x00' * size
    pe = pefile.PE(data=bytes(raw), fast_load=False)
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[6]
    dd.VirtualAddress = 0
    dd.Size = 0
    pe.OPTIONAL_HEADER.CheckSum = 0
    out = bytearray(pe.write())
    pe2 = pefile.PE(data=bytes(out), fast_load=False)
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    out = bytearray(pe2.write())
    tmp = path + '.strip'
    with open(tmp, 'wb') as f:
        f.write(out)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    chk = pefile.PE(data=bytes(out), fast_load=False)
    assert chk.OPTIONAL_HEADER.DATA_DIRECTORY[6].VirtualAddress == 0
    assert b'RSDS' not in out and b'PDB' not in out
    print('%s debug stripped checksum=0x%08X' % (path, chk.OPTIONAL_HEADER.CheckSum))


if __name__ == '__main__':
    for p in sys.argv[1:]:
        fix_dllchars(p)
        strip_debug(p)
