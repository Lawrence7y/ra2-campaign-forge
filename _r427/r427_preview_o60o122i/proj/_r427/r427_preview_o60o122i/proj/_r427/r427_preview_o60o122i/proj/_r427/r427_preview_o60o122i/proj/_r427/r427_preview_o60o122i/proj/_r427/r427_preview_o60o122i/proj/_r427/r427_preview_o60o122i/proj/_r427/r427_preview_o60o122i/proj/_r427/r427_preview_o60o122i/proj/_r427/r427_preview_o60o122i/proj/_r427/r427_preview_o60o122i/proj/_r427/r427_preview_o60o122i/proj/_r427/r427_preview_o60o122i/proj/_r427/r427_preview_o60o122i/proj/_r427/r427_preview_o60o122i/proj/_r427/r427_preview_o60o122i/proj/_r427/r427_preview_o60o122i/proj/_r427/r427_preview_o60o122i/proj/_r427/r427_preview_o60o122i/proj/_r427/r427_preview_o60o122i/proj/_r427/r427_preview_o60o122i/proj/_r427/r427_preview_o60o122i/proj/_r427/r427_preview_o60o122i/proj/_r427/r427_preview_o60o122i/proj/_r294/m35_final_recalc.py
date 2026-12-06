import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl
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
callees=sorted({t for _,_,t in pairs if re.match(r'^0x[0-9a-f]+$',t)}, key=lambda x:int(x,16))
print("deduped callees =",len(callees))
off=collections.Counter(); sites=collections.Counter()
for t in callees:
    ti=int(t,16); bb=fbody_tbl(c,ti,S); redef=False
    for a,bs,mn,op in bb:
        if not (ti-0x100<=a<=ti+0x2000): continue
        if a!=ti and ((mn=='mov' and op.startswith('ecx,')) or (mn in ('add','sub','lea') and op.startswith('ecx,')) or (mn=='pop' and op=='ecx')):
            redef=True
        if not redef and re.search(r'\[ecx\]',op):
            off[0]+=1; sites[(ti,a)]+=1
        for m in re.finditer(r'\[ecx \+ (0x[0-9a-f]+)\]',op):
            if not redef: off[int(m.group(1),16)]+=1
print("clean field0 sites:",[(hex(t),hex(a)) for t,a in sorted(sites)])
print("offsets:",{hex(k):v for k,v in sorted(off.items())})
chk('A1 deduped this-callees = 27', len(callees)==27, str(len(callees)))
chk('B1 clean offset union = 11 distinct', len(off)==11, str(len(off)))
chk('B2 max clean offset = 0x30d8', max(off)==0x30d8, hex(max(off)))
chk('B3 field0 clean sites = 2 (0x69b173 read, 0x69bae2 cmp)', len(sites)==2, str(len(sites)))
chk('B4 those sites are exactly 0x69b173 and 0x69bae2',
    set(sites)=={(0x69b170,0x69b173),(0x69bab0,0x69bae2)}, str(sorted((hex(x),hex(y)) for x,y in sites)))
chk('B5 offset 0x30d8 is the most-referenced this-field', max(off,key=lambda k:off[k])==0x30d8)
# 0xa8b230 relation
n230=[(a,mn,op) for a,bs,mn,op in c.ins if '0xa8b230' in op]
chk('E1 0xa8b230 refs=1293 all mov', len(n230)==1293 and all(mn=='mov' for _,mn,_ in n230), str(len(n230)))
# does any this-method use 0xa8b230 as a nested object?
nested=collections.Counter()
for t in callees:
    bb=fbody_tbl(c,int(t,16),S)
    for a,bs,mn,op in bb:
        if '0xa8b230' in op: nested[op]+=1
print("nested-object loads inside this-methods:",dict(nested))
chk('E2 this-methods load 0xa8b230 (member pointer to another singleton)', sum(nested.values())>0, str(sum(nested.values())))
print()
print('TOTAL %d PASS / %d FAIL'%(len(P),len(F)))
