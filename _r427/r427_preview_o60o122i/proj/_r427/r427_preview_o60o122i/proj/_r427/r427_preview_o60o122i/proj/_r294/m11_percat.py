import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl
c=Corpus(); S=Strings()
def imm(t):
    t=t.strip()
    try: return int(t,16) if t.startswith('0x') else int(t,10)
    except: return None
cat1=[];cat2=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn!='cmp': continue
    if op.startswith('dword ptr [0xa8b238],'):
        v=imm(op.split(',',1)[1])
        if v is not None: cat1.append((a,v))
        continue
    m=re.match(r'^(eax|edx|ecx|ebx|esi|edi), (\S+)$',op)
    if not m: continue
    v=imm(m.group(2))
    if v is None: continue
    for k in (1,2,3,4):
        if i-k<0: break
        pa,pbs,pmn,pop=c.ins[i-k]
        if pmn=='mov' and pop=='%s, dword ptr [0xa8b238]'%m.group(1):
            cat2.append((a,v)); break
for name,L in (('cat1 cmp [mem],imm',cat1),('cat2 mov reg,[mem];cmp reg,imm',cat2)):
    d=collections.Counter(v for _,v in L)
    print("%s n=%d dist=%s"%(name,len(L),dict(sorted(d.items()))))
print("--- cat1 per-value all sites (address, host start) ---")
byv=collections.defaultdict(list)
for a,v in cat1: byv[v].append(a)
for v in sorted(byv):
    hs=[]
    for a in sorted(byv[v]):
        s,e=c.host(a); hs.append((a,s))
    print("v=%d n=%d"%(v,len(hs)))
    for a,s in hs: print("    %x host@%x"%(a,s))
