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
        if imp.name:
            iat[imp.address - base] = imp.name.decode()

def dis(rva, nbytes, label=''):
    print(f'=== {label} {rva:#x} ===')
    off = pe.get_offset_from_rva(rva)
    code = data[off:off + nbytes]
    for insn in md.disasm(code, base + rva):
        note = ''
        if 'rip +' in insn.op_str or 'rip -' in insn.op_str:
            try:
                sign = 1 if 'rip +' in insn.op_str else -1
                disp = int(insn.op_str.split('rip')[1].split(']')[0].replace(' ', '').replace('+', '').replace('-', ''), 16) * sign
                tgt = insn.address + insn.size + disp
                trva = tgt - base
                if trva in iat:
                    note = f'   ; IAT {iat[trva]}'
            except Exception:
                pass
        print(f'  {insn.address - base:#06x}: {insn.mnemonic} {insn.op_str}{note}')

dis(0x21f0, 0x70, 'resolve/attach 0x21f0')
dis(0x2160, 0x90, 'read helper 0x2160')
dis(0x2518, 0x90, 'write helper 0x2518')
dis(0x1c24, 0x1a0, 'ioctl 22200c full')
dis(0x1790, 0x70, 'dispatch tail/complete')
