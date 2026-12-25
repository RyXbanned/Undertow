import os
import pefile, struct, re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts', 'OceanGraper.sys')
data = open(p, 'rb').read()
pe = pefile.PE(data=data)
base = pe.OPTIONAL_HEADER.ImageBase

def rva_to_off(rva):
    return pe.get_offset_from_rva(rva)

# section dumps
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode()
    d = s.get_data()
    print(f'{name} va={s.VirtualAddress:#x} vs={s.Misc_VirtualSize:#x} raw={len(d)} ent={len(set(d))}')
    if name in ('.rdata', '.data', 'INIT'):
        print('  hexdump:', d[:256].hex())
        for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}|[\x20-\x7e]{5,}', d):
            print('  str:', repr(m.group()))
# find 0x222000 constants in .text
text = [s for s in pe.sections if s.Name.startswith(b'.text')][0]
td = text.get_data()
for val in (0x222000, 0x222004, 0x222008, 0x22200c, 0x222010, 0x222014, 0x222018, 0x22201c, 0x222020, 0x222024, 0x222040):
    pat = struct.pack('<I', val)
    locs = [m.start() for m in re.finditer(re.escape(pat), td)]
    if locs:
        print(f'{val:#x} occurrences in .text at VA', [hex(text.VirtualAddress + l) for l in locs])

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = False

def dis(rva, count=80):
    off = rva_to_off(rva)
    code = data[off:off + count * 8]
    for insn in md.disasm(code, base + rva):
        print(f'  {insn.address - base:#06x}: {insn.mnemonic} {insn.op_str}')
        count -= 1
        if count <= 0:
            break

# entry point
ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
print('EP', hex(ep))
dis(ep, 60)
print('--- INIT ---')
dis(0x7000, 90)
