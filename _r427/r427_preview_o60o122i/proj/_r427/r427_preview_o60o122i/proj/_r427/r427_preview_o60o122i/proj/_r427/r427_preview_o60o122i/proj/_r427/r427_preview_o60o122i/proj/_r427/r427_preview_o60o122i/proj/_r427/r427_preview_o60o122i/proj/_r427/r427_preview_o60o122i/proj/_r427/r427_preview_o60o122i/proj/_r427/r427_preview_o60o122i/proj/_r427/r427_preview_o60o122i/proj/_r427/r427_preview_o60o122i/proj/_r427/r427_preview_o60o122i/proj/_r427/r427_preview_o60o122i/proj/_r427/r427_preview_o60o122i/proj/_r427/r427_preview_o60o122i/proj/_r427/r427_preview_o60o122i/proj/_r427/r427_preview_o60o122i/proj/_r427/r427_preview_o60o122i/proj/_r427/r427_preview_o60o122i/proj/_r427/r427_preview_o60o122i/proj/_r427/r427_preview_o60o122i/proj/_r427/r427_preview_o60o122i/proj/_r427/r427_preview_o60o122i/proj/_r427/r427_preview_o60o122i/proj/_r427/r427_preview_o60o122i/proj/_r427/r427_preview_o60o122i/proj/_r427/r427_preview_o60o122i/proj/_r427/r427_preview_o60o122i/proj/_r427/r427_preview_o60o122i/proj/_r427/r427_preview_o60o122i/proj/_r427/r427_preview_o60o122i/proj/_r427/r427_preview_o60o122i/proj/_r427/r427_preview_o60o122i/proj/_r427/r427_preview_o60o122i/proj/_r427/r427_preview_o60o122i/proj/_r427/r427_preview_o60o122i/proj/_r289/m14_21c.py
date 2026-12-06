import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
rows=[l.rstrip('\n').split('\t') for l in open('_r281_lead/insn.tsv')]
A={int(r[0],16):(r[2],r[3],len(r[1])//2) for r in rows}
print("=== 1 CreateTeam 0x731060 full body ===")
n=0
for a,sz,mn,op in dis(0x731060,0x120):
    print("%08x %-24s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)); n+=1
    if mn=='ret': break
print("=== 2 all refs to +0x21c : two classes ===")
pat=re.compile(r'\[(e[a-d]x|esi|edi|ebx|ebp)\s*\+\s*0x21c\]')
hits=[r for r in rows if pat.search(r[3])]
print("total refs:",len(hits))
# classify: pointer-base if the target register is then used as memory base in next 6 insns
ptrcand=[];valcand=[]
for r in hits:
    a=int(r[0],16); op=r[3]
    m=pat.search(op)
    reg=m.group(1)
    # if the instruction is a load into reg
    isload = r[2]=='mov' and op.startswith(reg+',')
    flag='VAL'
    if isload:
        for k in range(1,7):
            na=a
            # walk next instructions using address index
            nxt=None
            for d in (1,2,3,4,5,6,7):
                if a+d in A: nxt=(a+d,A[a+d]); break
            break
    (ptrcand if flag=='PTR' else valcand).append(r)
def nextk(a,k):
    out=[]; cur=a
    while len(out)<k:
        cur+=1
        while cur not in A and cur<a+0x40: cur+=1
        if cur not in A: break
        out.append((cur,A[cur]))
    return out
PTR=[];VAL=[];OTHER=[]
for r in hits:
    a=int(r[0],16); mn,op,sz=r[2],r[3],len(r[1])//2
    m=pat.search(op); reg=m.group(1)
    rest=op.replace(m.group(0),'').strip()
    if mn=='mov' and rest.startswith(',') and ('[' not in rest):
        # load into reg (unless dest is memory)
        dest=op.split(',')[0].strip()
        if dest==reg:
            nx=nextk(a,5)
            use=None
            for na,(nm,no,_) in nx:
                if nm in ('mov','movzx','movsx','cmp','test','add','sub','or','and','lea','imul','shl','shr','push') and ('['+reg) in no:
                    use=(na,nm,no); break
                if nm in ('mov','movzx','movsx','lea','xor','add','sub','pop') and no.startswith(reg+','):
                    use=('REDEF',na,nm,no); break
                if nm=='call' or nm=='ret': break
            if use and use[0]!='REDEF': PTR.append((a,op,use))
            else: VAL.append((a,op,use))
        else:
            OTHER.append((a,mn,op))
    else:
        OTHER.append((a,mn,op))
print("PTR-cand %d / VAL-cand %d / OTHER %d"%(len(PTR),len(VAL),len(OTHER)))
print("--- PTR candidates (first 40) ---")
for a,op,u in PTR[:40]: print("%08x %-42s -> %s"%(a,op,u))
print("--- OTHER (first 30) ---")
for a,mn,op in OTHER[:30]: print("%08x %-8s %s"%(a,mn,op))
