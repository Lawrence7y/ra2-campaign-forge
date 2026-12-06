import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
body=fbody_tbl(c,0x407150,S)
chk('a1 0x407150 = 6 insns mov/or/shl/mov/mov/ret', len(body)==6, str(len(body)))
chk('a2 0x407150 has no call-type callers', all(mn!='call' for a,bs,mn,op in body))
print("call/jmp into 0x407150 =",len(c.callers(0x407150)))
b=fbody_tbl(c,0x69bab0,S)
art=[a for a,bs,mn,op in b if a<0x690000]
chk('b1 fbody(0x69bab0) reaches below 0x690000 via tail jmp', len(art)>0, str([hex(x) for x in art]))
chk('b2 the tail jmp site is 0x69bb3a -> 0x407150', any(c.at(0x69bb3a) and c.at(0x69bb3a)[2]=='jmp' and c.at(0x69bb3a)[3]=='0x407150' for _ in [0]))
pairs=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call': pairs.append((a,na,nop)); break
            if nmn.startswith('j') or nmn in ('ret','jmp'): break
clean0=[]; off=collections.Counter()
for _,_,t in pairs:
    if not re.match(r'^0x[0-9a-f]+$',t): continue
    ti=int(t,16); bb=fbody_tbl(c,ti,S); redef=False
    for a,bs,mn,op in bb:
        if not (ti-0x100<=a<=ti+0x2000): continue
        if a!=ti and ((mn=='mov' and op.startswith('ecx,')) or (mn in ('add','sub','lea') and op.startswith('ecx,')) or (mn=='pop' and op=='ecx')):
            redef=True
        if not redef and re.search(r'\[ecx\]',op):
            clean0.append((ti,a,mn,op)); off[0]+=1
        for m in re.finditer(r'\[ecx \+ (0x[0-9a-f]+)\]',op):
            if not redef: off[int(m.group(1),16)]+=1
print("clean field0 sites:",[(hex(t),hex(a),mn) for t,a,mn,_ in clean0])
chk('c1 exactly 3 clean field0 sites', len(clean0)==3, str(len(clean0)))
chk('c2 they are in 0x69b170 and 0x69bab0', set(t for t,_,_,_ in clean0)=={0x69b170,0x69bab0}, str(sorted(hex(t) for t,_,_,_ in clean0)))
print("offsets:",{hex(k):v for k,v in sorted(off.items())})
chk('d1 offset union = 11 distinct', len(off)==11, str(len(off)))
chk('d2 max offset 0x30d8', max(off)==0x30d8, hex(max(off)))
chk('d3 field0 count 3', off[0]==3, str(off[0]))
print()
print('TOTAL %d PASS / %d FAIL'%(len(P),len(F)))
