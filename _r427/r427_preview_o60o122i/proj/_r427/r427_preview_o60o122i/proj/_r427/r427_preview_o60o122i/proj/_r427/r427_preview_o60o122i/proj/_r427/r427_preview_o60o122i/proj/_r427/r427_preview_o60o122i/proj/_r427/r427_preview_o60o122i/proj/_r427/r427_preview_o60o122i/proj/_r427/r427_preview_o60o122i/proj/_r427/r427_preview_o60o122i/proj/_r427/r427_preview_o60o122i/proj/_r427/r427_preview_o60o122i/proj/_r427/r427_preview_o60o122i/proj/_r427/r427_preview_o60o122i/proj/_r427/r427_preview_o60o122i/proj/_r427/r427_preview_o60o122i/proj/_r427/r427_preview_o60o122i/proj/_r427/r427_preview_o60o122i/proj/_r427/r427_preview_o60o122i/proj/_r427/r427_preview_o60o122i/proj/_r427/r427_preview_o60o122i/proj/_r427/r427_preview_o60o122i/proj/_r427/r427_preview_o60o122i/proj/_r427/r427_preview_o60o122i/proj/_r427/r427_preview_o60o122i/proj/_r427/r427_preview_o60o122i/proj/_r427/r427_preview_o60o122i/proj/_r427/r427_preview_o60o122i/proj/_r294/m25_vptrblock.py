import sys,re,collections,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
BASE=0xa8b238
def dw(va):
    o=S.off(va)
    return struct.unpack_from('<I',S.data,o)[0] if o is not None else None
def cls(va):
    col=dw(va-4)
    if not col: return None
    td=dw(col+12)
    return S.cstr(td+8) if td else None
# 1) stores of vtable-looking constants into the block
hits=[]
for a,bs,mn,op in c.ins:
    m=re.match(r'^mov dword ptr \[(0x[0-9a-f]+)\], (0x7[0-9a-f]{5})$',op)
    if not m: continue
    tgt=int(m.group(1),16); val=int(m.group(2),16)
    if BASE<=tgt<BASE+0x8000:
        hits.append((a,tgt,val,cls(val)))
print("vptr-class stores inside block:",len(hits))
for a,t,v,n in hits[:20]: print("   %x store [%x]=%x class=%r off=%#x"%(a,t,v,n,t-BASE))
if not hits:
    chk("no vptr stores in block => not a polymorphic singleton", True)
# 2) also mov ecx,imm ; mov [ecx],7ed... form
h2=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,6):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            m=re.match(r'^dword ptr \[ecx\], (0x7[0-9a-f]{5})$',nop)
            if m: h2.append((na,int(m.group(1),16)))
print("this-relative vptr stores:",[(hex(a),hex(v),cls(v)) for a,v in h2])
# 3) 0x5d3a60 and 0x5d4430 identity
for t in (0x5d3a60,0x5d4430,0x5d6130):
    b=fbody_tbl(c,t,S)
    lits=[]
    for _,_,s2 in S.literals(0,0,[(x,mn2,op2) for x,bs2,mn2,op2 in b]):
        if s2 not in lits: lits.append(s2)
    print("0x%x insns=%d lits=%s callers=%d"%(t,len(b),lits[:4],len(c.callers(t))))
# 4) block field offsets referenced through mov ecx,BASE grouped by callee -> summarize counts
pairs=collections.Counter()
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call': pairs[nop]+=1; break
            if nmn.startswith('j') or nmn in ('ret','jmp'): break
print("total this-calls:",sum(pairs.values()))
chk("block has >= 20 distinct member functions", len(pairs)>=20, str(len(pairs)))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
