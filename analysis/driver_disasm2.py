import os
import pefile, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts', 'OceanGraper.sys')
data = open(p, 'rb').read()
pe = pefile.PE(data=data)
base = pe.OPTIONAL_HEADER.ImageBase
md = Cs(CS_ARCH_X86, CS_MODE_64)

def dis(rva, nbytes=0x200, base_rva=None):
    off = pe.get_offset_from_rva(rva)
    code = data[off:off + nbytes]
    for insn in md.disasm(code, base + rva):
        print(f'  {insn.address - base:#06x}: {insn.bytes.hex():<24} {insn.mnemonic} {insn.op_str}')

print('=== around 0x25e2 ==='); dis(0x25e2, 0x180)
print('=== around 0x1370 ==='); dis(0x1370, 0x120)
print('=== around 0x1480..0x1740 (ioctl switch?) ==='); dis(0x1480, 0x2c0)
