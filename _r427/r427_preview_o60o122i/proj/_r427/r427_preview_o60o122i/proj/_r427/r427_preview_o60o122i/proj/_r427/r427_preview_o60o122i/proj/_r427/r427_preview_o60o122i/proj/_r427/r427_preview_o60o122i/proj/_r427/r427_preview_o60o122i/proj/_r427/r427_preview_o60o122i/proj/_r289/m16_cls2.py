import sys,struct,re,bisect
from collections import Counter,defaultdict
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
LOAD_INTO_REG=[];CMP=[];STORE=[];OTHER=[]
for r in hits:
    a=int(r[0],16); mn,op=r[2],r[3]
    m=pat.search(op); reg=m.group(1)
    if mn in ('cmp','test'): CMP.append((a,mn,op,reg)); continue
    if ',' not in op: OTHER.append((a,mn,op,reg)); continue
    dst,src=op.split(',',1); dst=dst.strip(); src=src.strip()
    if dst.startswith(('dword','word','byte','[')): STORE.append((a,mn,op,reg)); continue
    if dst==reg and pat.search(src): LOAD_INTO_REG.append((a,mn,op,reg)); continue
    OTHER.append((a,mn,op,reg))
print("total %d  load-into-reg %d  cmp/test %d  store %d  other %d"%(len(hits),len(LOAD_INTO_REG),len(CMP),len(STORE),len(OTHER)))
def later_use(a,reg,k=6):
    for na,(nm,no) in nextk(a,k):
        if nm in ('call','ret'): return ('END',na,nm,no)
        if ('['+reg+']') in no or re.search(r'\['+reg+r'\+',no) or re.search(r'\['+reg+r'\*',no):
            return ('DEREF',na,nm,no)
        if nm in ('mov','movzx','movsx','lea','xor','add','sub','pop','and','or','imul','shl','shr','inc','dec') and no.startswith(reg+','):
            return ('REDEF',na,nm,no)
    return ('NONE',0,'','')
D=[];N=[]
for a,mn,op,reg in LOAD_INTO_REG:
    u=later_use(a,reg)
    (D if u[0]=='DEREF' else N).append((a,op,reg,u))
print("load-into-reg -> DEREF %d / non-deref %d"%(len(D),len(N)))
print("--- DEREF sample 30 ---")
for a,op,reg,u in D[:30]: print("%08x %-46s %s"%(a,op,u))
print("--- non-deref sample 20 ---")
for a,op,reg,u in N[:20]: print("%08x %-46s %s"%(a,op,u))
print("=== CMP operand shape ===")
c=Counter()
for a,mn,op,reg in CMP:
    rhs=op.split(',',1)[1].strip()
    c[('imm' if rhs.startswith('0x') else 'reg:'+rhs)]+=1
print(c.most_common(20))
print("=== STORE list ===")
for a,mn,op,reg in STORE: print("%08x %-8s %-46s base=%s"%(a,mn,op,reg))
