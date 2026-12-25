import pefile, math, collections, struct, sys

p = sys.argv[1] if len(sys.argv) > 1 else 'C:/Users/m/Downloads/Ocean-O4Q7Q5T3.exe'
data = open(p, 'rb').read()
print('size', len(data))
pe = pefile.PE(p, fast_load=False)
print('EntryPoint RVA', hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint), 'ImageBase', hex(pe.OPTIONAL_HEADER.ImageBase))
print('DllCharacteristics', hex(pe.OPTIONAL_HEADER.DllCharacteristics))
print('Subsystem', pe.OPTIONAL_HEADER.Subsystem)
for s in pe.sections:
    d = s.get_data()
    ent = 0
    if d:
        c = collections.Counter(d)
        n = len(d)
        ent = -sum((v / n) * math.log2(v / n) for v in c.values())
    print(f"{s.Name!r:18} VA={s.VirtualAddress:#x} VS={s.Misc_VirtualSize:#x} RAW={s.PointerToRawData:#x} RS={s.SizeOfRawData:#x} ent={ent:.2f} chars={s.Characteristics:#x}")
print('--- imports ---')
try:
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        names = [i.name.decode() if i.name else f'ord{i.ordinal}' for i in e.imports]
        print(e.dll.decode(), names[:60])
except Exception as ex:
    print('imports err', ex)
print('--- exports ---')
try:
    for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        print(e.name, e.ordinal, hex(e.address))
except Exception as ex:
    print('no exports', ex)
print('--- resources ---')
try:
    for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        for i in t.directory.entries:
            for l in i.directory.entries:
                d = pe.get_data(l.data.struct.OffsetToData, l.data.struct.Size)
                print(t.name or t.id, i.name or i.id, l.name or l.id, 'size', len(d), d[:32].hex())
except Exception as ex:
    print('res err', ex)
print('--- overlay ---')
ov = pe.get_overlay_data_start_offset()
print('overlay offset', ov, 'len', len(data) - (ov or len(data)))
print('--- embedded MZ scan ---')
idx = 0
hits = []
while True:
    i = data.find(b'MZ', idx)
    if i < 0:
        break
    if i + 0x40 < len(data):
        lf = struct.unpack_from('<I', data, i + 0x3c)[0]
        if lf < 0x1000 and data[i + lf:i + lf + 4] == b'PE\0\0':
            hits.append(i)
    idx = i + 2
print('PE hits', len(hits), [hex(h) for h in hits[:20]])
