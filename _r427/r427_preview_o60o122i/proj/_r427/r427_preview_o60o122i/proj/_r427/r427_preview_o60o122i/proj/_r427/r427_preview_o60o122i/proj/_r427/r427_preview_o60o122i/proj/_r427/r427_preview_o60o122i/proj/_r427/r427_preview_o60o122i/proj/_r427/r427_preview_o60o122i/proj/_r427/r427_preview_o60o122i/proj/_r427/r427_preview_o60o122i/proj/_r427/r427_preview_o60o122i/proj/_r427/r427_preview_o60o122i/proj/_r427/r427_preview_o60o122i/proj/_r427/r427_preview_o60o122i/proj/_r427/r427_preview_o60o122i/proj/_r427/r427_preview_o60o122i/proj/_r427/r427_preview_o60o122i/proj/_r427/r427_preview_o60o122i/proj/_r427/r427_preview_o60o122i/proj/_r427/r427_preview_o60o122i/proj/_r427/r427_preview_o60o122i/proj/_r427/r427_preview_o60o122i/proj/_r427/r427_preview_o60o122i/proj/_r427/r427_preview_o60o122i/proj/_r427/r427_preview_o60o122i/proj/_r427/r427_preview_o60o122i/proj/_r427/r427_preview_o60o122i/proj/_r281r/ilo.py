import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd,u32,u8,dis,txt,in_text,EXE,_data
INS=[]
for ln in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    INS.append((int(p[0],16),p[2],p[3],p[1]))
BYA={a:(mn,op,b) for a,mn,op,b in INS}
def rng(lo,hi):
    return [(a,mn,op) for a,mn,op,b in INS if lo<=a<hi]
def show(lo,hi):
    for a,mn,op in rng(lo,hi): print('%x %-8s %-24s %s'%(a,mn,op,BYA[a][2]))
def nxt(a):
    # next instruction address
    lo,hi=0,len(INS)-1
    import bisect
    i=bisect.bisect_left([x[0] for x in INS],a) if False else None
    return None
