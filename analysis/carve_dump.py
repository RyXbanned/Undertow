import os
import re, struct, sys, os, json, collections

DUMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts', 'ocean_mem.dmp')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts')
data = open(DUMP, 'rb').read()
print('dump size', len(data), 'sig', data[:16])

# Memory dump format: header + memory ranges. For carving, raw byte scan is enough.
# Carve embedded PE images: MZ with valid e_lfanew -> PE\0\0 with plausible section count.
hits = []
idx = 0
while True:
    i = data.find(b'MZ', idx)
    if i < 0:
        break
    if i + 0x40 < len(data):
        lf = struct.unpack_from('<I', data, i + 0x3c)[0]
        if 0x40 <= lf < 0x400 and i + lf + 0x18 < len(data) and data[i + lf:i + lf + 4] == b'PE\0\0':
            machine = struct.unpack_from('<H', data, i + lf + 4)[0]
            nsec = struct.unpack_from('<H', data, i + lf + 6)[0]
            optsz = struct.unpack_from('<H', data, i + lf + 20)[0]
            magic = struct.unpack_from('<H', data, i + lf + 24)[0]
            if machine in (0x8664, 0x14c) and 1 <= nsec <= 32 and optsz in (224, 240) and magic in (0x10b, 0x20b):
                hits.append((i, machine, nsec, optsz, magic))
    idx = i + 2
print('PE candidates:', len(hits))
for h in hits[:40]:
    print(hex(h[0]), hex(h[1]), h[2], h[3], hex(h[4]))

# Extract the embedded driver: look for 23,712-byte PE near "OceanGraper" strings; first, find references.
for pat in [b'OceanGraper', b'facebook-media', b'IceCubes', b'oceancache', b'OceanDrv', b'MAQUINADEARMADO', b'hor aarg', b'horaarg', b'validate-pin', b'api.anticheat.ac', b'POWERSHELL_HISTORY', b'EXEC_LIST', b'RAMDUMP', b'SysmonExpected', b'LDET']:
    locs = [m.start() for m in re.finditer(re.escape(pat), data)]
    print(pat, 'count', len(locs), 'first', [hex(x) for x in locs[:5]])
