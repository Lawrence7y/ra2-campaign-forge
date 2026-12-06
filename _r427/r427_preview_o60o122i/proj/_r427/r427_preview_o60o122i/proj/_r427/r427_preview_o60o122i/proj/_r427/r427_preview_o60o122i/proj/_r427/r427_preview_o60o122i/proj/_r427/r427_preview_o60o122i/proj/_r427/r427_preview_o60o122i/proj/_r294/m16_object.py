import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
BASE=0xa8b238
# 1) paired this-pointer calls -> callee set
pairs=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call': pairs.append((a,na,nop)); break
            if nmn.startswith('j') or nmn in ('ret','jmp'): break
callees=collections.Counter(t for _,_,t in pairs)
# 2) union of ecx-relative offsets from all direct callees
offs=collections.Counter(); bodies={}
for t in sorted(callees):
    if not re.match(r'^0x[0-9a-f]+$',t): continue
    b=fbody_tbl(c,int(t,16),S); bodies[t]=b
    for a,bs,mn,op in b:
        for m in re.finditer(r'\[ecx \+ (0x[0-9a-f]+)\]',op): offs[int(m.group(1),16)]+=1
print("callees=%d  distinct ecx-offsets=%d"%(len(callees),len(offs)))
print("offsets:",{hex(k):v for k,v in sorted(offs.items())})
maxoff=max(offs)
print("max ecx offset = %#x -> object >= %#x bytes (%d)"%(maxoff,maxoff+4,maxoff+4))
# 3) direct-address globals inside [BASE, BASE+0x4000)
direct=collections.Counter()
for a,bs,mn,op in c.ins:
    for m in re.finditer(r'0x([0-9a-f]{6,8})',op):
        v=int(m.group(1),16)
        if BASE<v<BASE+0x4000: direct[v]+=1
print("direct-address globals in [BASE, BASE+0x4000):",len(direct))
print({hex(k):v for k,v in sorted(direct.items())})
# 4) intersection: direct global addr - BASE == ecx offset used in a method body
inter=[]
for g in sorted(direct):
    if (g-BASE) in offs: inter.append((g,g-BASE,direct[g],offs[g-BASE]))
print("INTERSECTION (direct global == this+off):")
for g,o,dn,on in inter: print("   0x%x = BASE+%#x  direct_refs=%d  ecx_refs=%d"%(g,o,dn,on))
chk("at least 3 direct globals coincide with this-relative offsets", len(inter)>=3, str(len(inter)))
chk("object size lower bound > 0x1000", maxoff+4>0x1000, hex(maxoff+4))
# 5) GameType field: is offset 0 used in method bodies (i.e. [ecx])?
z=sum(1 for t,b in bodies.items() for a,bs,mn,op in b if re.search(r'\[ecx\]',op))
chk("offset 0 ([ecx]) is touched by method bodies", z>0, "refs=%d"%z)
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
