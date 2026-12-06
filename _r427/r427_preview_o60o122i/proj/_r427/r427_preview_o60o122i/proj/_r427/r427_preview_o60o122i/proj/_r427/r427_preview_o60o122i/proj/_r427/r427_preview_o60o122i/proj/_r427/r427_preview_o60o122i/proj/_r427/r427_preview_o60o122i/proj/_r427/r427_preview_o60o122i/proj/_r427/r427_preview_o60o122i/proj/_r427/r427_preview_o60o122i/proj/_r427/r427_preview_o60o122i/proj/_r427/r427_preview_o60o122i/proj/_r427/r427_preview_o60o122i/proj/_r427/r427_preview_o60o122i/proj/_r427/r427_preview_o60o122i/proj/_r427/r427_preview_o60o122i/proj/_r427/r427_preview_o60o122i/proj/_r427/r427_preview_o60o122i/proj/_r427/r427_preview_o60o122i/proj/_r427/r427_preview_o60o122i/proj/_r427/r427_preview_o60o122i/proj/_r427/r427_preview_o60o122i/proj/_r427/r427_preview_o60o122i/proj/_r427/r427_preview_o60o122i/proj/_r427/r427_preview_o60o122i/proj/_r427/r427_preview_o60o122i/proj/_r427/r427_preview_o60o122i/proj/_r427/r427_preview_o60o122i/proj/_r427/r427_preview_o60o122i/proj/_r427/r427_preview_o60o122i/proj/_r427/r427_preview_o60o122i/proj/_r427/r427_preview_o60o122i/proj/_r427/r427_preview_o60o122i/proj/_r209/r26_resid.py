# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
def win(lo,hi,lab):
    print('== %s [0x%x,0x%x) =='%(lab,lo,hi))
    for i in md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+(hi-lo)],lo):
        print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
win(0x475596,0x475610,'0x475540 new-fail path')
win(0x528bc0,0x528bfd,'0x528a10 tail returns')
win(0x6f20c0,0x6f2100,'0x6f2093 tail-call ctx')
# 15 立即数 0x1180 用法
cur=0; imm=[]; mem=[]; nins=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        if '+ 0x1180]' in op: mem.append((a,mn,op))
        elif '0x1180' in op: imm.append((a,mn,op))
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('ins=%d rst=%d mem1180=%d imm1180=%d'%(nins,rst,len(mem),len(imm)))
for a,mn,op in imm: print('   IMM 0x%x %-10s %s'%(a,mn,op))
