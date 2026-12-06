import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
# find all cmp reg,ebp after loading [0xa8b238] into reg ; determine ebp value in host
sites=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn!='cmp': continue
    m=re.match(r'^(eax|edx|ecx|ebx|esi|edi), (ebp|ebx|esi|edi)$',op)
    if not m: continue
    for k in (1,2,3,4):
        if i-k<0: break
        pa,pbs,pmn,pop=c.ins[i-k]
        if pmn=='mov' and pop=='%s, dword ptr [0xa8b238]'%m.group(1):
            sites.append((a,m.group(1),m.group(2))); break
print("cmp regA,regB after load[0xa8b238]: %d sites; rhs dist=%s"%(len(sites),collections.Counter(r for _,_,r in sites)))
def ebpval(host):
    b=fbody_tbl(c,host,S)
    vals=[]
    for a,bs,mn,op in b:
        if mn=='xor' and op=='ebp, ebp': vals.append((0,'xor'))
        if mn=='mov' and op=='ebp, 0': vals.append((0,'mov0'))
        if mn=='mov' and re.match(r'^ebp, 0x',op): vals.append((int(op.split(',')[1],16),'movimm'))
        if mn=='pop' and op=='ebp': vals.append((None,'pop'))
    return vals
seen={}
for a,ra,rb in sites:
    s,e=c.host(a)
    if s in seen: continue
    seen[s]=ebpval(s)
for s,v in list(seen.items())[:18]:
    print("host %x ebp-defs=%s"%(s,v if v else "NO DEF (inherited)"))
chk("grouped cmp sites exist", len(sites)>0, str(len(sites)))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
