import os
import pefile, sys, io
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts', 'OceanGraper.sys')
data = open(p, 'rb').read()
pe = pefile.PE(data=data)
base = pe.OPTIONAL_HEADER.ImageBase
md = Cs(CS_ARCH_X86, CS_MODE_64)
iat = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in e.imports:
        if imp.name: iat[imp.address - base] = imp.name.decode()
def dis(rva, nbytes, label=''):
    print(f'=== {label} {rva:#x} ===')
    off = pe.get_offset_from_rva(rva)
    for insn in md.disasm(data[off:off+nbytes], base + rva):
        note = ''
        if 'rip +' in insn.op_str or 'rip -' in insn.op_str:
            try:
                sign = 1 if 'rip +' in insn.op_str else -1
                disp = int(insn.op_str.split('rip')[1].split(']')[0].replace(' ', '').replace('+', '').replace('-', ''), 16) * sign
                trva = insn.address + insn.size + disp - base
                if trva in iat: note = f'   ; {iat[trva]}'
            except Exception: pass
        print(f'  {insn.address - base:#06x}: {insn.mnemonic} {insn.op_str}{note}')
dis(0x1dbe, 0x1a0, 'modenum tail')
dis(0x1f50, 0x70, 'helper 0x1f50')
dis(0x25d0, 0x20, 'lookup+base helpers')
dis(0x25e8, 0x60, '0x25e8')
dis(0x2640, 0x60, '0x2640')
