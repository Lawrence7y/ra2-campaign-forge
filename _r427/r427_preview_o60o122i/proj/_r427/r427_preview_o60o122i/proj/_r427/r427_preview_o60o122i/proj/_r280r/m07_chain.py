from common import *
print("== corrected function starts ==")
for t in (0x52f620,0x52f9f0,0x6bc08c,0x52db33,0x52dd08,0x52f3f0):
    print("   %#x -> %s"%(t, hex(find_start(t)) if find_start(t) else None))
print()
print("== upward chain from call@0x6bc08c ==")
cur=0x52f620
for d in range(10):
    st=find_start(cur)
    cs=sorted(CALL.get(st,[]))
    print("   d%d func %#x (from %#x) directcallers=%d %s"%(d,st,cur,len(cs),[hex(x) for x in cs[:10]]))
    if not cs: break
    cur=cs[0]
    if d>8: break
print()
print("== entry-point reachability: find CRT entry / WinMain candidates ==")
pe_ent=None
import pefile
pe=pefile.PE(PE,fast_load=True)
pe_ent=pe.OPTIONAL_HEADER.ImageBase+pe.OPTIONAL_HEADER.AddressOfEntryPoint
print("   PE entry VA = %#x"%pe_ent)
st=find_start(pe_ent) or pe_ent
print("   entry func %#x, direct callers=%s"%(st,[hex(x) for x in sorted(CALL.get(st,[]))]))
print()
print("== -record / -play / -ATTRACT blocks ==")
for a,b,m,o in rows:
    if 0x52f6d0<=a<=0x52f740: print("   %#x %-12s %-7s %s"%(a,b,m,o))
