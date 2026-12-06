import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
BASE=0xa8b238
pairs=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call': pairs.append((a,na,nop)); break
            if nmn.startswith('j') or nmn in ('ret','jmp'): break
callees=sorted({t for _,_,t in pairs if re.match(r'^0x[0-9a-f]+$',t)})
print("callees:",[hex(int(t,16)) for t in callees])
res=[]
for t in callees:
    ti=int(t,16); b=fbody_tbl(c,ti,S)
    redef=False
    for a,bs,mn,op in b:
        if a!=ti and ((mn=='mov' and re.match(r'^ecx,',op)) or (mn in ('add','sub','lea') and re.match(r'^ecx,',op)) or (mn=='pop' and op=='ecx')):
            redef=True
        if not redef and re.search(r'\[ecx\]',op):
            res.append((ti,a,mn,op))
print("=== clean [ecx] (field 0) accesses with ecx==0xa8b238 at entry ===")
for ti,a,mn,op in res:
    idx=[i for i,(x,_,_,_) in enumerate(fbody_tbl(c,ti,S)) if x==a][0]
    b=fbody_tbl(c,ti,S)
    print("### method 0x%x  site %x  %s %s"%(ti,a,mn,op))
    for x,bs2,mn2,op2 in b[max(0,idx-3):idx+4]: print("      %x %s %s"%(x,mn2,op2))
chk("field 0 of 0xa8b238 is read at least once inside a this-method", len(res)>0, str(len(res)))
# who calls 0x69b170
print("callers of 0x69b170:",[hex(x) for x in c.callers(0x69b170)])
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
