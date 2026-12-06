import sys,re,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
def dw(va):
    o=S.off(va) if va is not None else None
    return struct.unpack_from('<I',S.data,o)[0] if o is not None else None
# A. purecall stubs in the 9-slot vtable
for name,t in [('slot5',0x55a050),('slot6',0x55a070),('slot7',0x55a090),('slot8',0x55a0b0)]:
    b=fbody_tbl(c,t,S)
    print("%s 0x%x:"%(name,t))
    for a,bs,mn,op in b: print("    %x %s %s"%(a,mn,op))
# B. 0x734e60 identity: window
print("=== 0x734e60 ===")
for a,mn,op in window(c,0x734e60,0x734ea0): print("   %x %s %s"%(a,mn,op))
print("callers of 0x734e60:",len(c.callers(0x734e60)))
# C. ctor sites 0x558770 / 0x558799 hosts
for a in (0x558770,0x558799):
    s,e=c.host(a); print("vptr write %x in host %x..%x callers=%s"%(a,s,e,[hex(x) for x in c.callers(s)]))
print("=== host of 0x558770 ===")
s,e=c.host(0x558770)
for a,mn,op in window(c,s,e): print("   %x %s %s"%(a,mn,op))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
