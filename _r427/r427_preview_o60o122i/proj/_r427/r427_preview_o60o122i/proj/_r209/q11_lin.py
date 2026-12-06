# -*- coding: utf-8 -*-
"""Linear esp-delta tracker over loader 0x511850 straight-line code; report all stores/loads
whose effective offset hits temp container fields +0x10/+0x14/+0x18 (temp base = [esp+0x10] etc)."""
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
# linear decode 0x511850..0x512165 with byte resync
lo,hi=0x511850,0x512165
o=P.r2o(lo); raw=P.RAW[o:o+(hi-lo)]
ins=[]; i=0
while i<len(raw):
    b=list(md.disasm(raw[i:i+16],lo+i,count=1))
    if not b: i+=1; continue
    ins.append(b[0]); i+=b[0].size
# linear esp delta (naive: follows decode order)
d=0; recs=[]
for x in ins:
    mn,op=x.mnemonic,x.op_str
    m=re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]',op)
    if m:
        off=int(m.group(1),16)
        recs.append((x.address,d,off,mn,op))
    if mn=='push': d-=4
    elif mn=='pop': d+=4
    elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
    elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
    elif mn=='lea' and op.startswith('esp,'):
        pass
TEMP=[0x10,0x14,0x18,0x20,0x24,0x28]
print('total insns',len(ins))
for a,dd,off,mn,op in recs:
    eff=off-dd
    if eff in (0x10,0x14,0x18,0x1c) or (0x10<=eff<0x2c and mn in ('mov','lea')):
        print('%08x d=%4d eff=0x%02x  %-6s %s'%(a,dd,eff,mn,op))

print('--- window 0x511d80..0x511e20 recs ---')
for a,dd,off,mn,op in recs:
    if 0x511d80<=a<0x511e20: print('%08x d=%4d off=0x%02x eff=0x%02x %-6s %s'%(a,dd,off,off-dd,mn,op))
print('--- any eff in 0x24..0x30 ---')
for a,dd,off,mn,op in recs:
    eff=off-dd
    if 0x24<=eff<=0x30: print('%08x d=%4d eff=0x%02x %-6s %s'%(a,dd,eff,mn,op))
