import pefile, sys, re, struct, math, collections

p = sys.argv[1] if len(sys.argv) > 1 else 'C:/Users/m/Downloads/Ocean-O4Q7Q5T3.exe'
data = open(p, 'rb').read()
pe = pefile.PE(p, fast_load=True)
print('DOS stub:', data[0x40:0x80])
print('Rich present:', data.find(b'Rich'), 'at', hex(data.find(b'Rich')))
# section ./?n raw content stats
s = [x for x in pe.sections if b'?n' in x.Name][0]
d = data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
print('sec data head:', d[:64].hex())
print('sec data tail:', d[-64:].hex())
# entropy by 64k chunks
for off in range(0, len(d), 0x200000):
    chunk = d[off:off+0x200000]
    c = collections.Counter(chunk); n = len(chunk)
    ent = -sum((v/n)*math.log2(v/n) for v in c.values())
    print(f'  off {off:#x} ent {ent:.3f} zeros {c.get(0,0)/n:.3f}')
# search for common markers in whole file
for pat in [b'Go build', b'go1.', b'UPX', b'MPRESS', b'ASPack', b'Themida', b'VMProtect', b'.vmp', b'anticheat', b'http', b'gopclntab', b'golang', b'sqlite', b'lua']:
    i = data.find(pat)
    print(pat, hex(i) if i >= 0 else -1)
# .REp content
s2 = [x for x in pe.sections if b'REp' in x.Name][0]
d2 = data[s2.PointerToRawData:s2.PointerToRawData + s2.SizeOfRawData]
print('.REp:', d2[:256].hex())
print('.REp ascii:', re.sub(rb'[^\x20-\x7e]', b'.', d2[:640]))
# TLS / entry point disasm
ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
print('EP', hex(ep))
# check TLS directory
print('TLS dir:', pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].VirtualAddress, pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size)
for i, dd in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
    if dd.VirtualAddress or dd.Size:
        print(i, pefile.DIRECTORY_ENTRY[i], hex(dd.VirtualAddress), hex(dd.Size))
