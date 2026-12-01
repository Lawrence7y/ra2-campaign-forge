#!/usr/bin/env python3
# R285 m0 recon: 0x533d20 body bounds + xref census of 0x87f680 / 0x87f658 constants (byte-level, no detail on whole .text)
import hashlib, struct, re, capstone, pefile
BIN='ra2bench/gamemd.exe'
b=open(BIN,'rb').read()
pe=pefile.PE(BIN); IB=0x400000
assert pe.OPTIONAL_HEADER.ImageBase==IB
print('sha16', hashlib.sha256(b).hexdigest()[:16])
def off(va): return pe.get_offset_from_rva(va-IB)
text=[s for s in pe.sections if s.Name.startswith(b'.text')][0]
tva=IB+text.VirtualAddress; tsz=text.SizeOfRawData
print('text', hex(tva), hex(tsz))
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail=True
data=b[off(0x533d20):off(0x533d20)+0x600]
for i in md.disasm(data,0x533d20):
    print(hex(i.address), i.mnemonic, i.op_str)
    if i.mnemonic.startswith('ret'): break
