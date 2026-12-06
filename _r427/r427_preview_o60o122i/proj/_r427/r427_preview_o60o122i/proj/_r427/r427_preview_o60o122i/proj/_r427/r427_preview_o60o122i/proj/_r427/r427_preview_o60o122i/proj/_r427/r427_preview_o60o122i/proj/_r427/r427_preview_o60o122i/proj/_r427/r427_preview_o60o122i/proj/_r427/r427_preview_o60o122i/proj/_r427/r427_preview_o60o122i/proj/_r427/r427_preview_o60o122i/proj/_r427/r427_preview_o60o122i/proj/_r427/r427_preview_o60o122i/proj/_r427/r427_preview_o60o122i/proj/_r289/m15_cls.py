import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
rows=[l.rstrip('\n').split('\t') for l in open('_r281_lead/insn.tsv')]
A={int(r[0],16):(r[2],r[3]) for r in rows}
def nextk(a,k):
    out=[];cur=a
    while len(out)<k:
        cur+=1
        if cur>a+0x40: break
        if cur in A: out.append((cur,A[cur]))
    return out
pat=re.compile(r'\[(e[a-d]x|esi|edi|ebx|ebp)\s*\+\s*0x21c\]')
hits=[r for r in rows if pat.search(r[3])]
PTR=[];INT=[];W=[];
for r in hits:
    a=int(r[0],16); mn,op=r[2],r[3]
    m=pat.search(op); reg=m.group(1)
    if ',' not in op:
        INT.append((a,mn,op,'no-comma')); continue
    dl,dr=op.split(',',1); dl=dl.strip(); dr=dr.strip()
    if dl.startswith(('dword','word','byte','[')):
        W.append((a,mn,op)); continue
    if dl!=reg: INT.append((a,mn,op,'dest-not-reg')); continue
    nxt=nextk(a,4); use=None
    for na,(nm,no) in nxt:
        if nm in ('call',) or nm=='ret': break
        if ('['+reg+']') in no or ('['+reg+'+') in no or ('['+reg+'-') in no or ('['+reg+'*') in no:
            use=(na,nm,no); break
        if no.startswith(reg+',') and nm in ('mov','movzx','movsx','lea','xor','add','sub','pop','and','or','imul','shl','shr','inc','dec'):
            use=('REDEF',na,nm,no); break
    if use and use[0]!='REDEF': PTR.append((a,mn,op,use))
    else: INT.append((a,mn,op,use))
print("total refs %d | deref-as-pointer %d | int/compare %d | writes %d"%(len(hits),len(PTR),len(INT),len(W)))
print("=== deref cluster sample (first 25) ===")
for a,mn,op,u in PTR[:25]: print("%08x %-46s -> %s"%(a,op,u))
print("=== int cluster sample (first 20) ===")
for a,mn,op,u in INT[:20]: print("%08x %-46s -> %s"%(a,op,u))
print("=== writes to +0x21c ===")
for a,mn,op in W: print("%08x %-8s %s"%(a,mn,op))
# group by enclosing function boundary: use 0xCC/0x90 aligned? use call-graph: approximate = last 'ret' before
rets=sorted(a for a,(mn,op) in A.items() if mn=='ret')
import bisect
def fstart(a):
    i=bisect.bisect_left(rets,a); return rets[i-1]+1 if i>0 else 0x401000
from collections import Counter
cp=Counter(fstart(a) for a,_,_,_ in PTR); ci=Counter(fstart(a) for a,_,_,_ in INT)
print("PTR clusters(fn-start approx):",len(cp),"INT clusters:",len(ci))
for f,c in cp.most_common(12): print("  PTR  fn~%08x n=%d"%(f,c))
print("overlap fns both:",sorted(set(cp)&set(ci))[:10])
