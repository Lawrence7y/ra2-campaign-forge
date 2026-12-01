#!/usr/bin/env python3
# R285 m14: 0x55d360 region (slot1 consumer) + who references 0x5fb320 as a function pointer + write sites to 0xa8f5b4.
import capstone,pefile,struct
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
def cstr(va,n=96):
    try:
        r=b[off(va):off(va)+n].split(b'\x00')[0]; return r.decode('latin1')
    except Exception: return None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
S,E=0x55d360,0x55dee0
print('=== 0x55d360..0x55dee0')
for i in md.disasm(b[off(S):off(E)],S):
    ex=''
    if i.mnemonic=='push' and i.op_str.startswith('0x8'):
        s=cstr(i.operands[0].imm)
        if s and all(32<=ord(c)<127 for c in s): ex='   ; "%s"'%s
    print('  ',hex(i.address),i.mnemonic,i.op_str,ex)
print('=== image-wide dword references to 0x5fb320 / 0x48bb60 / 0xa8f5b4')
for tgt in (0x5fb320,0x48bb60,0xa8f5b4):
    pat=struct.pack('<I',tgt)
    hits=[]; st=0
    while True:
        k=b.find(pat,st)
        if k<0: break
        hits.append((hex(tgt),hex(k),hex(pe.get_rva_from_offset(k)+IB)))
        st=k+1
    print(hex(tgt),'raw dword hits:',len(hits),hits[:12])
