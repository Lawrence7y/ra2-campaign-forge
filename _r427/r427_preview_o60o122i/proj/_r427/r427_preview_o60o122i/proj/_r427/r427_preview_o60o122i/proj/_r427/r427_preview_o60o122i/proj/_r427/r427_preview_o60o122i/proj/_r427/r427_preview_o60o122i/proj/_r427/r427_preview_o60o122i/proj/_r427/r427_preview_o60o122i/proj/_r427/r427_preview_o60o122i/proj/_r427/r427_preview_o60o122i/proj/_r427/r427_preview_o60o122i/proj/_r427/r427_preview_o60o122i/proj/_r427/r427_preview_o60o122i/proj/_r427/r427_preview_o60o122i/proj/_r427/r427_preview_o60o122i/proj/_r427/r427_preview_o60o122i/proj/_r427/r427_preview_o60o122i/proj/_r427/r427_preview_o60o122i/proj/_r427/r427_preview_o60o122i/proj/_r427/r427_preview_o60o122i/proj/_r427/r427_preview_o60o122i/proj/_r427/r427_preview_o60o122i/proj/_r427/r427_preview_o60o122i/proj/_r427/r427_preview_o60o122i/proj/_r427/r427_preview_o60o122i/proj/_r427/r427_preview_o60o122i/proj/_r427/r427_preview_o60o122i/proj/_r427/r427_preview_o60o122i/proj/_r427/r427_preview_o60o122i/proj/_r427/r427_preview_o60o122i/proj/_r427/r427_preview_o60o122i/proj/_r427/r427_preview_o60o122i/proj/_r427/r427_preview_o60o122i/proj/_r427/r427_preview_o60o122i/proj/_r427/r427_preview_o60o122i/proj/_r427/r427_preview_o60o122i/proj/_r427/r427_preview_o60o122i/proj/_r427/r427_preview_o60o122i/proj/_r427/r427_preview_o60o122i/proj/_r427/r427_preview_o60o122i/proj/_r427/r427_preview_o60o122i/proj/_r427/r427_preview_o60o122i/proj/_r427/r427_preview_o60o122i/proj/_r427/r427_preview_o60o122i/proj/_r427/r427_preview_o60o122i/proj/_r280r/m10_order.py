from common import *
print("== 0x52f620 prologue + 0xa8ed6b writer at 0x52f63e context ==")
for a,b,m,o in rows:
    if 0x52f620<=a<=0x52f672: print("   %#x %-12s %-7s %s"%(a,b,m,o))
print()
print("== callers of recording dispatcher 0x52d9a0 and loader fm ==")
for f in (0x52d9a0,0x48d080,0x48cd91):
    print("   %#x callers=%s"%(f,[hex(x) for x in sorted(CALL.get(f,[]))][:10]))
print()
print("== all direct callers of 0x527?? / who calls 0x52d9a0 ==")
print("   insn at 0x48d080..0x48d0a0:")
for a,b,m,o in rows:
    if 0x48d080<=a<=0x48d0a0: print("      %#x %-12s %-7s %s"%(a,b,m,o))
print()
print("== xrefs of 0xa8ed6b (all) ==")
for a,b,m,o in rows:
    if '0xa8ed6b' in o: print("   %#x %-12s %-7s %s"%(a,b,m,o))
