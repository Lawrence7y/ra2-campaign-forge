import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
import capstone
MD=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); MD.detail=True
ins=[i for i in MD.disasm(rd(0x530460,0x2000),0x530460) if 0x530460<=i.address<0x5312a0]
ctor=[i.address for i in ins if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==0x5b3c20]
print('ctor call sites inside 0x530460:',len(ctor))
print([hex(x) for x in ctor])
# all call 0x5b3c20 in the image
import re
allc=[]
for line in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)>=4 and p[2]=='call' and p[3].strip().lower()=='0x5b3c20':
        allc.append(int(p[0],16))
print('whole-image call 0x5b3c20:',len(allc),[hex(x) for x in allc])
print('outside 0x530460 window:',[hex(x) for x in allc if not (0x530460<=x<0x5312a0)])
