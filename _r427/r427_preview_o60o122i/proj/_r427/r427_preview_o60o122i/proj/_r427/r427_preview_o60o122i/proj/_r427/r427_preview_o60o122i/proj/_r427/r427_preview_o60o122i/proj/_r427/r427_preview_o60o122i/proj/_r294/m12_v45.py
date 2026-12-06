import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
def imm(t):
    t=t.strip()
    try: return int(t,16) if t.startswith('0x') else int(t,10)
    except: return None
cat1=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='cmp' and op.startswith('dword ptr [0xa8b238],'):
        v=imm(op.split(',',1)[1])
        if v is not None: cat1.append((a,v))
byv=collections.defaultdict(list)
for a,v in cat1: byv[v].append(a)
for v in (1,2,3,4,5):
    hosts=collections.OrderedDict()
    for a in sorted(byv[v]):
        s,e=c.host(a); hosts.setdefault(s,[]).append(a)
    print("### v=%d  sites=%d hosts=%d"%(v,len(byv[v]),len(hosts)))
    for s,ss in hosts.items():
        b=fbody_tbl(c,s,S)
        lits=[]
        for _,_,t in S.literals(0,0,[(x,mn2,op2) for x,bs2,mn2,op2 in b]):
            if t not in lits: lits.append(t)
        print("   host %x nsites=%d lits=%s"%(s,len(ss),lits[:4]))
