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

# Build IAT map: rva -> import name
iat = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in e.imports:
        if imp.name:
            iat[imp.address - base] = imp.name.decode()

def dis(rva, nbytes, label=''):
    print(f'=== {label} {rva:#x} ===')
    off = rva_off(rva)
    code = data[off:off + nbytes]
    for insn in md.disasm(code, base + rva):
        note = ''
        if 'rip +' in insn.op_str or 'rip -' in insn.op_str:
            try:
                disp = int(insn.op_str.split('rip')[1].split(']')[0].replace(' ', ''), 16)
                # capstone prints signed disp
                tgt = insn.address + insn.size + disp
                trva = tgt - base
                if insn.mnemonic in ('call', 'jmp') and trva in iat:
                    note = f'   ; {iat[trva]}'
            except Exception:
                pass
        print(f'  {insn.address - base:#06x}: {insn.mnemonic} {insn.op_str}{note}')

dis(0x1bec, 0x40, 'ioctl 222008 size 0x10')
dis(0x1c24, 0x60, 'ioctl 22200c size 0x20')
dis(0x204c, 0x140, 'ioctl 222000 size 0x28')
dis(0x23d0, 0x110, 'ioctl 222004 size 0x28')
dis(0x2480, 0xc0, 'ioctl 22201c size 0x20')
dis(0x17f8, 0x1a0, 'ioctl 222020 size 0x28')
dis(0x234c, 0x84, 'ioctl 222024 size 0x20')
dis(0x1fbc, 0x90, 'ioctl 222040 size 0x14')
dis(0x177c, 0x40, 'ioctl 222018 size 0x20')
dis(0x12f4, 0x60, 'lazy init 0x12f4')
