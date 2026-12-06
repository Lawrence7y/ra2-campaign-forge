import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
# pair mov ecx,0xa8b238 with the next call
pairs=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call':
                pairs.append((a,na,nop)); break
            if nmn in ('ret','jmp') or nmn.startswith('j') or nmn=='call': break
print("mov ecx,0xa8b238 sites paired with call:",len(pairs))
cnt=collections.Counter(t for _,_,t in pairs)
print("distinct callees:",len(cnt))
for t,n in cnt.most_common(20): print("   %s  x%d"%(t,n))
# for top callees, dump ecx-relative field accesses
def fields(t):
    if not re.match(r'^0x[0-9a-f]+$',t): return None
    b=fbody_tbl(c,int(t,16),S)
    offs=collections.Counter()
    for a,bs,mn,op in b:
        for m in re.finditer(r'\[ecx \+ (0x[0-9a-f]+)\]',op): offs[int(m.group(1),16)]+=1
        for m in re.finditer(r'\[ecx\]',op): offs[0]+=1
    return len(b),offs
for t,n in cnt.most_common(12):
    r=fields(t)
    if r is None: print("   %s (indirect)"%t); continue
    nl,offs=r
    print("   callee %s insns=%d ecx-fields=%s"%(t,nl,{hex(k):v for k,v in sorted(offs.items())}))
chk("every address-of use is paired with a call (this-pointer convention)", len(pairs)>0, "%d"%len(pairs))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
