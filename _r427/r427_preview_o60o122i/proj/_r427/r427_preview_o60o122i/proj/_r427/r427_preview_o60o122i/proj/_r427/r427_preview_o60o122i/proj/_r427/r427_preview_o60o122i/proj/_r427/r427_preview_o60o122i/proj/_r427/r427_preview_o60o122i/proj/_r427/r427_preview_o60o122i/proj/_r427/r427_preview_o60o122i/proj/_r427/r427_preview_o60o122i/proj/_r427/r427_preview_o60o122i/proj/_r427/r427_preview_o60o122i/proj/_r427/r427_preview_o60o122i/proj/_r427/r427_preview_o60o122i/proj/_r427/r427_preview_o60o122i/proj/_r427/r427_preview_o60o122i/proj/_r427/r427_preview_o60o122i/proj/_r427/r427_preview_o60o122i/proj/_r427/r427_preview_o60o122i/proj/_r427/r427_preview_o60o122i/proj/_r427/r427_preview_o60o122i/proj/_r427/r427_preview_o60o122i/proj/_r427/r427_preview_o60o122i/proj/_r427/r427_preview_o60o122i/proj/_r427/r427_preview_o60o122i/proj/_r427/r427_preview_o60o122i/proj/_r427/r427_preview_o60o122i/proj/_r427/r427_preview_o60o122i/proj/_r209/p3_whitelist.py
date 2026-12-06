# -*- coding: utf-8 -*-
"""③b 0x117b..0x1182 八值来源：.text 内所有该区间立即数出现点 + 各段内 dword 序列扫描（找 8 连表）。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
LO,HI=0x117b,0x1182
# 1) .text imm scan
TXT=[s for s in P.SECS if s['name']=='.text'][0]
cur=TXT['lo']; end=TXT['lo']+TXT['vsize']; out=[]
while cur<end:
    n=min(0x10000,end-cur)
    buf=P.RAW[P.r2o(cur):P.r2o(cur)+n]
    for a,sz,mn,op in md.disasm_lite(buf,cur):
        for tok in re.findall(r'0x([0-9a-f]{4,8})',op):
            v=int(tok,16)
            if LO<=v<=HI: out.append((a,mn,op))
    cur+=n
print('=== .text imm 0x117b..0x1182 hits=%d'%len(out))
for a,mn,op in out: print('  %04x %-8s %s'%(a,mn,op))
# 2) dword table scan in all sections (contiguous run len>=3 of values in [LO,HI])
print('=== contiguous dword tables')
for s in P.SECS:
    if s['rawsize']==0: continue
    o=s['rawptr']; n=s['rawsize']; data=P.RAW[o:o+n]
    i=0; run=[]
    while i+4<=n:
        v=struct.unpack_from('<I',data,i)[0]
        if LO<=v<=HI: run.append((s['lo']+i,v))
        else:
            if len(run)>=3: print('  %s @0x%x len=%d %s'%(s['name'],run[0][0],len(run),[hex(x[1]) for x in run]))
            run=[]
        i+=4
    if len(run)>=3: print('  %s @0x%x len=%d %s'%(s['name'],run[0][0],len(run),[hex(x[1]) for x in run]))
# 3) refs to those table addresses from .text (call sites in 0x6e1xxx means table driven)
print('=== controls')
print('  [OK1] 0x510f60 in .text imm hits should include 510f60 body ->', any(0x510f60<=a<0x510fa6 for a,_,_ in out))
