# R279 lead m14: who writes AbstractClass +0x20 (the flag that slot4 reads).
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
# slot4 reads [ecx+0x20] byte. Find all byte-writers of [reg+0x20] in the ATC ctor's neighbourhood?
# Better: the ATC ctor 0x410800 does not write +0x20; check 0x410170 base ctor.
print("=== 0x410170 base ctor (AbstractClass ctor) ===")
for i in M.disasm(rd(0x410170,0x80),0x410170):
    print(f"  {i.address:#x} {i.bytes.hex():16s} {i.mnemonic} {i.op_str}")
print("\n=== byte writers of [reg+0x20] in 0x410xxx range ===")
n=0
for line in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    a=int(p[0],16)
    if not (0x410000<=a<0x411000): continue
    if p[2]=='mov' and p[3].startswith('byte ptr [') and '+ 0x20],' in p[3]:
        print('  ',hex(a),p[3]); n+=1
print(' count',n)
