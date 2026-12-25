import os
import pefile, struct, os, re, hashlib

DUMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts', 'ocean_mem.dmp')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts')
data = open(DUMP, 'rb').read()

for off in (0x80cbe50,):
    # parse directly with pefile from a byte slice big enough
    chunk = data[off:off + 0x40000]
    try:
        pe = pefile.PE(data=chunk, fast_load=False)
    except Exception as e:
        print('pefile parse fail', e)
        continue
    print('=== candidate at', hex(off), '===')
    print('Machine', hex(pe.FILE_HEADER.Machine), 'Subsys', pe.OPTIONAL_HEADER.Subsystem, 'EP', hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint), 'ImageBase', hex(pe.OPTIONAL_HEADER.ImageBase))
    print('SizeOfImage', hex(pe.OPTIONAL_HEADER.SizeOfImage), 'SizeOfHeaders', hex(pe.OPTIONAL_HEADER.SizeOfHeaders), 'TimeDateStamp', hex(pe.FILE_HEADER.TimeDateStamp))
    maxraw = 0
    for s in pe.sections:
        print(' ', s.Name.rstrip(b'\0'), hex(s.VirtualAddress), hex(s.Misc_VirtualSize), hex(s.PointerToRawData), hex(s.SizeOfRawData))
        maxraw = max(maxraw, s.PointerToRawData + s.SizeOfRawData)
    # dump bytes
    size = max(maxraw, pe.OPTIONAL_HEADER.SizeOfHeaders)
    blob = chunk[:size]
    p = os.path.join(OUT, 'OceanGraper.sys')
    open(p, 'wb').write(blob)
    print('wrote', p, len(blob), 'sha256', hashlib.sha256(blob).hexdigest())
    # strings
    asc = re.findall(rb'[\x20-\x7e]{5,}', blob)
    w = re.findall(rb'(?:[\x20-\x7e]\x00){5,}', blob)
    print('strings:')
    for s in asc[:120]:
        print('  ', s.decode(errors='replace'))
    for s in w[:40]:
        print('  W', s.decode('utf-16le', errors='replace'))
