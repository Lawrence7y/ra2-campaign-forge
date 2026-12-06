# -*- coding: utf-8 -*-
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
lo,hi=0x511850,0x512165
o=P.r2o(lo); raw=P.RAW[o:o+(hi-lo)]
ins=[]; i=0
while i<len(raw):
    b=list(md.disasm(raw[i:i+16],lo+i,count=1))
    if not b: i+=1; continue
    ins.append(b[0]); i+=b[0].size
d=0; rec=[]
for x in ins:
    mn,op=x.mnemonic,x.op_str
    m=re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]',op)
    if m: rec.append((x.address,d,int(m.group(1),16),mn,op))
    if mn=='push': d-=4
    elif mn=='pop': d+=4
    elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
    elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
print('--- all esp-slot accesses with eff in 0x340..0x368 ---')
for a,dd,off,mn,op in rec:
    eff=off-dd
    if 0x340<=eff<=0x368: print('%08x d=%5d off=0x%02x eff=0x%03x %-6s %s'%(a,dd,off,eff,mn,op))
print('--- code 0x5118f0..0x511930 ---')
for x in ins:
    if 0x5118f0<=x.address<0x511930: print('%08x %-18s %s %s'%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
