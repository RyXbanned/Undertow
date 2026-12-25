import os
import pefile, re, struct, hashlib, math, collections
p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts', 'OceanGraper.sys')
data = open(p, 'rb').read()
pe = pefile.PE(data=data)
print('size', len(data), 'checksum', hex(pe.OPTIONAL_HEADER.CheckSum), 'DllChars', hex(pe.OPTIONAL_HEADER.DllCharacteristics))
print('subsystem', pe.OPTIONAL_HEADER.Subsystem, 'ts', hex(pe.FILE_HEADER.TimeDateStamp))
print('--- imports ---')
for e in pe.DIRECTORY_ENTRY_IMPORT:
    print(e.dll.decode(), [i.name.decode() if i.name else i.ordinal for i in e.imports])
print('--- exports ---')
try:
    for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        print(e.name, hex(e.address))
except Exception as ex:
    print('none')
print('--- strings ascii/wide ---')
asc = re.findall(rb'[\x20-\x7e]{4,}', data)
seen = set()
for s in asc:
    t = s.decode(errors='replace')
    if t in seen: continue
    seen.add(t)
    if any(c.isalpha() for c in t) and len(t) >= 5 and not re.match(r'^[A-Za-z0-9$@?_.]{5,}$', t) or t.startswith('\\'):
        print('A', t)
for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', data):
    print('W', m.group().decode('utf-16le', errors='replace'))
# wide strings in rdata
for s in pe.sections:
    d = s.get_data()
    ws = re.findall(rb'(?:[\x20-\x7e]\x00){4,}', d)
    for w in ws:
        print('WS', s.Name.rstrip(b'\0').decode(errors='replace'), w.decode('utf-16le', errors='replace'))
# relocs / debug dir
for i, dd in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
    if dd.VirtualAddress or dd.Size:
        print(i, pefile.DIRECTORY_ENTRY[i], hex(dd.VirtualAddress), hex(dd.Size))
