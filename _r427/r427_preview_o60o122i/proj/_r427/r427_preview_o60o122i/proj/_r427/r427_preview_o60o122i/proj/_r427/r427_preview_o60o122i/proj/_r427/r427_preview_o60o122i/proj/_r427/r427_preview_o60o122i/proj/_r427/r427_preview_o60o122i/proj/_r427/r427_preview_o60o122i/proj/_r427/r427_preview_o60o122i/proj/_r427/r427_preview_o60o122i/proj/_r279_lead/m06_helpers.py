import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
for fn in [0x734e60,0x528a10]:
    print(f"\n##### {fn:#x}")
    n=0
    for i in M.disasm(rd(fn,0x100),fn):
        print(f"  {i.address:#x} {i.bytes.hex():14s} {i.mnemonic} {i.op_str}")
        n+=1
        if i.mnemonic.startswith('ret') and n>6: break
        if n>28: break
print("\n=== 0x7c91d0 head (memcpy-like) ===")
for i in M.disasm(rd(0x7c91d0,0x30),0x7c91d0):
    print(f"  {i.address:#x} {i.bytes.hex():14s} {i.mnemonic} {i.op_str}")
    if i.mnemonic.startswith('ret'): break
print("\n=== call sites of 0x734e60 (count) ===")
import re
c=0; ex=[]
for line in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)>=4 and p[2]=='call' and p[3].lower().startswith('0x734e60'):
        c+=1
        if len(ex)<5: ex.append(p[0])
print('count',c,'examples',ex)
