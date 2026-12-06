import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl
c=Corpus(); S=Strings()
pairs=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call': pairs.append((a,na,nop)); break
            if nmn.startswith('j') or nmn in ('ret','jmp'): break
callees=sorted({t for _,_,t in pairs})
print("per-callee field0 clean:")
tot=0
for t in callees:
    ti=int(t,16); b=fbody_tbl(c,ti,S); redef=False
    for a,bs,mn,op in b:
        if a!=ti and ((mn=='mov' and op.startswith('ecx,')) or (mn in ('add','sub','lea') and op.startswith('ecx,')) or (mn=='pop' and op=='ecx')):
            redef=True
        if not redef and re.search(r'\[ecx\]',op):
            print("   %s @ %x  %s %s"%(t,a,mn,op)); tot+=1
        # also [ecx+0x130] style field near 0
print("total clean field0 sites:",tot)
