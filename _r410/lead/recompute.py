#!/usr/bin/env python3
"""R410 lead independent recomputation of both cards' decisive claims (read-only, OOM-safe)."""
import hashlib, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE="ra2bench/gamemd.exe"
def sha(b): return hashlib.sha256(b).hexdigest()
data=open(EXE,'rb').read()
assert sha(data)=="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
pe=pefile.PE(EXE)
ib=pe.OPTIONAL_HEADER.ImageBase
secs={s.Name.rstrip(b'\0').decode():s for s in pe.sections}
text=secs['.text']
tva=ib+text.VirtualAddress
tstart=text.PointerToRawData; tsize=text.SizeOfRawData
tbytes=data[tstart:tstart+tsize]
assert tva==0x401000 and tstart==0x1000
md=Cs(CS_ARCH_X86,CS_MODE_32)
res={}
res['exe_sha']=sha(data)
res['text_sha']=sha(tbytes)
# byte anchors (Card A)
res['anchor_b9_10_3d_a8_00']=tbytes.count(bytes.fromhex('b9103da800'))
res['negctrl_11_3d_a8_00']=tbytes.count(bytes.fromhex('11 3d a8 00'))
res['anchor_a1_4c_3d_a8_00']=tbytes.count(bytes.fromhex('a14c3da800'))  # mov eax,[0xa83d4c]
res['anchor_8b_0d_4c_3d_a8_00']=tbytes.count(bytes.fromhex('8b0d4c3da800')) # mov ecx,[0xa83d4c]
res['anchor_8b_15_4c_3d_a8_00']=tbytes.count(bytes.fromhex('8b154c3da800')) # mov edx,[0xa83d4c]
res['write_a3_4c_3d_a8_00']=tbytes.count(bytes.fromhex('a34c3da800'))  # mov [0xa83d4c],eax (Card A's 0x68ace9)
res['write_c7_05_4c_3d_a8_00']=tbytes.count(bytes.fromhex('c7054c3da800'))
res['lea_any_10_3d_a8_00']=sum(tbytes.count(bytes([0x8d,0x80+r])) if False else 0 for r in range(8)) # placeholder; explicit below
# lea reg,[0xa83d10]: 8d <modrm=80+reg> 10 3d a8 00
res['lea_reg_a83d10_total']=sum(tbytes.count(bytes([0x8d,0x80+r,0x10,0x3d,0xa8,0x00])) for r in range(8))
# mov reg,imm 0xa83d10: b8+r + 10 3d a8 00
res['mov_reg_imm_a83d10_total']=sum(tbytes.count(bytes([0xb8+r,0x10,0x3d,0xa8,0x00])) for r in range(8))
# absolute disp32 writes to +0x18(0xa83d28)/+0x24(0xa83d34): a3 / c7 05 forms
for off,name in [(0x28,'p18'),(0x34,'p24'),(0x4c,'p3c')]:
    disp=struct.pack('<I',0xa83d10+off)
    a3=b'\xa3'+disp; c7=b'\xc7\x05'+disp
    res[f'write_a3_{name}']=tbytes.count(a3); res[f'write_c7_{name}']=tbytes.count(c7)
# single call site to 0x408560 via E8 rel32
target=0x408560; calls=[]
for i in range(0,len(tbytes)-5):
    if tbytes[i]==0xe8:
        rel=struct.unpack('<i',tbytes[i+1:i+5])[0]
        if tva+i+5+rel==target: calls.append(tva+i)
res['call_408560_sites']=calls
# 0x408560 window disasm
win=tbytes[0x408560-tva:0x408560-tva+0x40]
res['w408560_sha']=sha(win)
ins=[(hex(i.address),i.mnemonic,i.op_str,i.bytes.hex()) for i in md.disasm(win,0x408560)]
res['w408560_ins']=ins
# positive/negative control bytes at 0x408560 and 0x408541
res['b_408560']=tbytes[0x408560-tva:0x408560-tva+6].hex()
res['b_408541']=tbytes[0x408541-tva:0x408541-tva+6].hex()
# 0x7208 window around call
win2=tbytes[0x7208af-tva:0x7208f2-tva]
res['w7208_sha']=sha(win2)
res['w7208_ins']=[(hex(i.address),i.mnemonic,i.op_str,i.bytes.hex()) for i in md.disasm(win2,0x7208af)]
for k,v in res.items():
    if k.endswith('_ins'):
        print(f'--- {k} ({len(v)} ins) ---')
        for r in v: print(' ',r)
    else:
        print(k,'=',v)
