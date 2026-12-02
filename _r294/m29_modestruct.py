import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
BASE=0xa8b238
# writer sites with host + literals: does writer belong to a flow that sets GameType per mode?
w=[(a,op.split(',',1)[1].strip()) for a,bs,mn,op in c.ins if mn=='mov' and op.startswith('dword ptr [0xa8b238]')]
hosts=collections.OrderedDict()
for a,v in w:
    s,e=c.host(a); hosts.setdefault(s,[]).append((a,v))
print("writer hosts=%d sites=%d"%(len(hosts),len(w)))
for s,ss in hosts.items():
    b=fbody_tbl(c,s,S)
    lits=[]
    for _,_,t in S.literals(0,0,[(x,mn2,op2) for x,bs2,mn2,op2 in b]):
        if t not in lits: lits.append(t)
    print("  host %x sites=%s lits=%s"%(s,[(hex(a),v) for a,v in ss],lits[:3]))
# GameType alignment: what writes IMM 3/4/5
imm=[(a,v) for a,v in w if v in ('3','4','5','0')]
print("immediate writers:",[(hex(a),v) for a,v in imm])
for a,v in imm:
    s,e=c.host(a); print("   %x writes %s in %x..%x"%(a,v,s,e))
chk("immediate writers of GameType are all in Init.CPP/phase machine hosts", all(0x52d900<=c.host(a)[0]<=0x52ec00 for a,_ in imm), str([hex(c.host(a)[0]) for a,_ in imm]))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
