import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
BASE=0xa8b238
# 1) negative offsets from BASE in this-methods
pairs=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call': pairs.append((a,na,nop)); break
            if nmn.startswith('j') or nmn in ('ret','jmp'): break
callees=sorted({t for _,_,t in pairs if re.match(r'^0x[0-9a-f]+$',t)})
neg=[]
for t in callees:
    for a,bs,mn,op in fbody_tbl(c,int(t,16),S):
        m=re.search(r'\[ecx - (0x[0-9a-f]+)\]',op)
        if m: neg.append((t,a,op))
print("negative-offset accesses:",[(hex(int(t,16)),hex(a),op) for t,a,op in neg])
chk("no negative offsets => 0xa8b238 is the object start", len(neg)==0, str(len(neg)))
# 2) 0xa8b230 is a pointer?
sites=[(a,mn,op) for a,bs,mn,op in c.ins if '0xa8b230' in op]
c230=collections.Counter(mn for _,mn,_ in sites)
print("0xa8b230 refs=%d ops=%s"%(len(sites),dict(c230)))
for a,mn,op in sites[:14]: print("    %x %s %s"%(a,mn,op))
loads=[(a,op) for a,mn,op in sites if mn=='mov' and re.match(r'^(eax|ecx|edx|esi|edi|ebx), dword ptr \[0xa8b230\]$',op)]
print("pointer-style loads from 0xa8b230:",len(loads))
chk("0xa8b230 is a pointer slot (>=10 pointer loads)", len(loads)>=10, str(len(loads)))
# 3) 0x684b53 host = caller of the cmp-4 method 0x69b170
s,e=c.host(0x684b53)
print("caller host of 0x69b170: %x..%x ; callers=%s"%(s,e,[hex(x) for x in c.callers(s)]))
b=fbody_tbl(c,s,S)
lits=[]
for _,_,t2 in S.literals(0,0,[(x,mn2,op2) for x,bs2,mn2,op2 in b]):
    if t2 not in lits: lits.append(t2)
print("host literals:",lits[:6])
print("host insns:",len(b))
print("=== context around call 0x684b53 ===")
for x,mn,op in window(c,0x684b20,0x684b80): print("   %x %s %s"%(x,mn,op))
# 4) max direct global inside window
direct=[int(m.group(1),16) for a,bs,mn,op in c.ins for m in re.finditer(r'0x([0-9a-f]{6,8})',op) if BASE<int(m.group(1),16)<BASE+0x8000]
print("max direct global below BASE+0x8000:",hex(max(direct))," count=",len(set(direct)))
chk("object extends at least to BASE+0x30d8", max(direct)-BASE>=0x30d8, hex(max(direct)-BASE))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
