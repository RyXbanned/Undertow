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
def read(rva, n): return data[rva_off(rva):rva_off(rva)+n]

def dis(rva, nbytes):
    off = rva_off(rva)
    code = data[off:off+nbytes]
    for insn in md.disasm(code, base+rva):
        print(f'  {insn.address-base:#06x}: {insn.bytes.hex():<22} {insn.mnemonic} {insn.op_str}')

print('=== DriverEntry 0x1370 ===')
dis(0x1370, 0x260)
