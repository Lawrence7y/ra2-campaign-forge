import sys,re,struct,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
def dw(va):
    o=S.off(va)
    return struct.unpack_from('<I',S.data,o)[0] if o is not None else None
def cls(va):
    col=dw(va-4)
    if not col: return None
    td=dw(col+12)
    return S.cstr(td+8) if td else None
# 1) find vtables whose slots mostly point into 0x697000..0x69be00
cands=collections.defaultdict(list)
lo,hi=0x697000,0x69be00
# scan all image dwords in .rdata for candidate vtable starts: preceded by COL
sec=[s for s in S.secs if s['name']=='.rdata'][0]
res=[]
for va in range(sec['va'],sec['va']+sec['vs'],4):
    v=dw(va)
    if v is None or not (lo<=v<hi): continue
    n=cls(va)
    if n and n.startswith('.?A'): res.append((va,n))
print("vtable candidates with slots in the 0x697000..0x69be00 cluster:",len(res))
for va,n in res:
    slots=[dw(va+4*k) for k in range(10)]
    print("  %x %s slots=%s"%(va,n,[hex(x) if x else None for x in slots]))
# 2) ebp at 0x684b45
print("=== host 0x684a9a first 40 insns ===")
b=fbody_tbl(c,0x684a9a,S)
for a,bs,mn,op in b[:40]: print("   %x %s %s"%(a,mn,op))
chk("at least one RTTI vtable points into the 0x69xxxx method cluster", len(res)>0, str(len(res)))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
