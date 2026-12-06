import sys,struct,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
TSV='_r281_lead/insn.tsv'
# ---- lean single pass: keep only rows in windows of interest ----
WINS=[(0x50b6f0,0x50b730),(0x7514d0,0x751530),(0x731060,0x7310d0),(0x6699c0,0x669a70),
      (0x6f2cd0,0x6f2d40),(0x6f45f0,0x6f4620),(0x701700,0x701745),(0x7018a0,0x7018d5),
      (0x707a70,0x707aa0),(0x75f1c0,0x75f1e5),(0x697120,0x697140),(0x595a90,0x595ab5),
      (0x665940,0x665965),(0x4e7e20,0x4e7e30)]
def inw(a):
    for lo,hi in WINS:
        if lo<=a<hi: return True
    return False
REF=[];CALL=[];WIN=[]
for line in open(TSV):
    f=line.rstrip('\n').split('\t')
    a=int(f[0],16); mn=f[2]; op=f[3]
    if '+ 0x21c]' in op: REF.append((a,mn,op))
    if mn=='call' and op.strip()=='0x50b6f0': CALL.append((a,mn,op))
    if inw(a): WIN.append((a,mn,op))
print("REF(+0x21c) n=%d  CALL(0x50b6f0) n=%d  WIN n=%d"%(len(REF),len(CALL),len(WIN)))
# ---- classify REF stores ----
ST=[];LD=[];CMP=[]
for a,mn,op in REF:
    if mn in ('cmp','test'): CMP.append((a,mn,op)); continue
    if ',' not in op: continue
    d,s=op.split(',',1); d=d.strip()
    if d.startswith(('dword','word','byte','[')): ST.append((a,mn,op))
    else: LD.append((a,mn,op))
print("REF split: stores=%d loads=%d cmp=%d"%(len(ST),len(LD),len(CMP)))
print("=== A. stores (byte-exact) ===")
for a,mn,op in ST: print("  %08x %-6s %-40s %s"%("0x%x"%a if False else a,mn,op," ".join("%02x"%b for b in rd(a,8))))
print("=== B. 0x50b6f0 call-site ecx provenance (nearest prior ecx write within 8 insns) ===")
waddr=[a for a,_,_ in WIN]
def previns(a,k):
    out=[];cur=a
    while len(out)<k:
        i=bisect.bisect_left(waddr,cur)-1
        if i<0: break
        cur=waddr[i]; out.append((cur,)+WIN[i][1:]); 
    return out
from collections import Counter
prov=Counter(); ptr=0; other=0; detail=[]
for a,mn,op in CALL:
    e=None
    for p,nm,no in previns(a,10):
        if nm in ('mov','lea','pop','and','or','xor') and no.startswith('ecx,') and no!='ecx, ecx':
            e=(p,nm,no); break
        if nm in ('call','ret'): break
    key=e[2] if e else 'NONE'
    prov[key]+=1
    if e and '+ 0x21c]' in e[2]: ptr+=1
    else: other+=1
    detail.append((a,e))
print("sites where ecx<- [+0x21c] : %d ; other : %d"%(ptr,other))
for k,v in prov.most_common(12): print("   %-46s %d"%(k,v))
