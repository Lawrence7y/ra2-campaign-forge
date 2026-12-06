from common import *
import bisect
ct=sorted(CALL)
print("== enclosing directly-called function for 0x6bc08c ==")
i=bisect.bisect_right(ct,0x6bc08c)-1
cand=ct[i]
print("   largest call-target <= 0x6bc08c : %#x (callers=%s)"%(cand,[hex(x) for x in sorted(CALL[cand])][:10]))
# verify no ret+nop boundary between cand and 0x6bc08c that starts a new fn
bs=[r for r in rows if cand<=r[0]<=0x6bc08c and r[2]=='ret']
print("   rets between: %s"%[hex(r[0]) for r in bs][:10])
print()
print("== is 0x6bbf93 a call target? ==",0x6bbf93 in CALL, CALL.get(0x6bbf93,[]))
print("== scan region 0x6bbe00..0x6bc0a0 for prologue/ret pattern ==")
for a,b,m,o in rows:
    if 0x6bbf00<=a<=0x6bc0a0 and (m in ('ret','push') and o in ('ebp','ebx','esi','edi','0x0') or m=='ret'):
        if m=='ret' or (m=='push' and o=='ebp'): print("   %#x %-6s %s"%(a,m,o))
print()
print("== -ATTRACT full chain (0x52f9a0..0x52fa2a) with what each write does ==")
for a,b,m,o in rows:
    if 0x52f980<=a<=0x52fa30: print("   %#x %-12s %-7s %s"%(a,b,m,o))
