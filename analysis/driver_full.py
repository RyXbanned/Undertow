import os
import pefile, struct, sys, io
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts', 'OceanGraper.sys')
data = open(p, 'rb').read()
pe = pefile.PE(data=data)
base = pe.OPTIONAL_HEADER.ImageBase
md = Cs(CS_ARCH_X86, CS_MODE_64)

def rva_off(rva): return pe.get_offset_from_rva(rva)

def decode_str(rva, count):
    raw = data[rva_off(rva):rva_off(rva) + count * 2]
    words = struct.unpack('<%dH' % count, raw)
    return ''.join(chr(w ^ ((i % 104) + 0x62)) for i, w in enumerate(words))

print('STRING1:', repr(decode_str(0x3140, 0x17)))
print('STRING2:', repr(decode_str(0x3170, 0x1b)))

def dis(rva, nbytes, label=''):
    print(f'=== {label} {rva:#x} ===')
    off = rva_off(rva)
    code = data[off:off + nbytes]
    for insn in md.disasm(code, base + rva):
        print(f'  {insn.address - base:#06x}: {insn.mnemonic} {insn.op_str}')

# IOCTL dispatch continuation
dis(0x15c7, 0x220, 'dispatch-2')
# handler targets referenced
for t in (0x161c, 0x164a, 0x1668, 0x167f, 0x16a3, 0x1700, 0x1792):
    dis(t, 0x90, f'target {t:#x}')
