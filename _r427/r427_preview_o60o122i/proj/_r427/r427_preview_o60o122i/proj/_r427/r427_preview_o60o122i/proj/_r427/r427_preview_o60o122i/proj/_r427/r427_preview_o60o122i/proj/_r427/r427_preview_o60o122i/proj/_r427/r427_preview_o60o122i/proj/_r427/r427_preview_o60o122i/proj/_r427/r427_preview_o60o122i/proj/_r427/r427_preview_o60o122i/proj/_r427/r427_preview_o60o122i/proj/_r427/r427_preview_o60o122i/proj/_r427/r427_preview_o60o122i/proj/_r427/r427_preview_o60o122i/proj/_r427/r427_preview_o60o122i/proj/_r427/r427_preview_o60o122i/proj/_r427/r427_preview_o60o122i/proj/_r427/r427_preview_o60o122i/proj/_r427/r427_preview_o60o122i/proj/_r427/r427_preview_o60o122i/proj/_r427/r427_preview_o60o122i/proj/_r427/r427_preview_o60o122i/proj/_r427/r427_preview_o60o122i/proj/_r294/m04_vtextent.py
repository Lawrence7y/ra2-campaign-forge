import sys,re,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,window,fbody,fbody_tbl
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
def dw(va):
    if va is None: return None
    o=S.off(va)
    return struct.unpack_from('<I',S.data,o)[0] if o is not None else None
def cls(va):
    col=dw(va-4)
    if not col: return None
    td=dw(col+12)
    return S.cstr(td+8) if td else None
VT=0x7ed2e4
print("VT COL=%x name=%r"%(dw(VT-4),cls(VT)))
print("dwords VT..VT+0x34:",[(hex(VT+4*k),hex(dw(VT+4*k))) for k in range(0,14)])
# candidate vtables in this vicinity: any address X where dw(X-4) resolves to a COL (COL[3]=TD with ASCII .?AV)
print("--- scan 0x7ed280..0x7ed3a0 for COL-preceded vtables ---")
for x in range(0x7ed280,0x7ed3a0,4):
    n=cls(x)
    if n and n.startswith('.?A'): print("  vtable %x -> %s"%(x,n))
body=fbody_tbl(c,0x55a0d0,S)
print("slot0 0x55a0d0 insns=",len(body))
for a,bs,mn,op in body: print("   %x %s %s"%(a,mn,op))
chk("class name at TD+8 (inline chars) == .?AVLoadOptionsClass@@", cls(VT)==".?AVLoadOptionsClass@@", str(cls(VT)))
chk("BCD[0] pTypeDescriptor == TD", dw(dw(dw(dw(VT-4)+16)+12))==dw(dw(VT-4)+12))
chk("numBaseClasses==1", dw(dw(dw(VT-4)+16)+8)==1)
chk("slot1..slot7 match R293 list", [dw(VT+4*k) for k in range(1,8)]==[0x559d60,0x559e40,0x559eb0,0x559ed0,0x55a050,0x55a070,0x55a090])
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
