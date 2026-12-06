import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
def thispairs(base):
    out=[]
    for i,(a,bs,mn,op) in enumerate(c.ins):
        if mn=='mov' and op=='ecx, 0x%x'%base:
            for k in range(1,8):
                if i+k>=c.N: break
                na,nbs,nmn,nop=c.ins[i+k]
                if nmn=='call': out.append((a,na,nop)); break
                if nmn.startswith('j') or nmn in ('ret','jmp'): break
    return out
def offsets(t):
    if not re.match(r'^0x[0-9a-f]+$',t): return {}
    b=fbody_tbl(c,int(t,16),S); o=collections.Counter()
    for a,bs,mn,op in b:
        for m in re.finditer(r'\[ecx \+ (0x[0-9a-f]+)\]',op): o[int(m.group(1),16)]+=1
        if re.search(r'\[ecx\]',op): o[0]+=1
    return o
for base in (0xa8b230,0xa8b234,0xa8b238,0xa8b23c):
    tp=thispairs(base)
    cl=collections.Counter(t for _,_,t in tp)
    offs=collections.Counter()
    for t in cl: offs.update(offsets(t))
    real={k:v for k,v in offs.items() if k<0x8000}
    print("base 0x%x: this-call sites=%d callees=%d offsets=%s"%(base,len(tp),len(cl),{hex(k):v for k,v in sorted(real.items())}))
# direct-global intersection for candidate bases
for base in (0xa8b230,0xa8b238):
    direct=set()
    for a,bs,mn,op in c.ins:
        for m in re.finditer(r'0x([0-9a-f]{6,8})',op):
            v=int(m.group(1),16)
            if base<=v<base+0x4000: direct.add(v)
    inter=[v for v in direct if (v-base)>0 and (v-base) in (set()|{0x15c,0x160,0x174,0x2840,0x284c,0x3074,0x34bd,0x35a2,0x30d8,0x292c,0x688,0x200,0x53,0x57,0x6f})]
    print("base 0x%x: direct globals=%d matched-to-known-offsets=%s"%(base,len(direct),[(hex(v),hex(v-base)) for v in sorted(inter)]))
# is 0xa8b238 ever treated as a pointer (load then use as this)?
ptr=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op.startswith(('ecx, dword ptr [0xa8b238]','eax, dword ptr [0xa8b238]')): ptr.append((a,op))
print("loads of the dword at 0xa8b238:",len(ptr))
chk("0xa8b238 is used as an address (this) at least 200 times", len(thispairs(0xa8b238))>200, str(len(thispairs(0xa8b238))))
chk("dword at 0xa8b238 is loaded directly (scalar view) too", len(ptr)>50, str(len(ptr)))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
