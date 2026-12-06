from common import *
print("== PE entry and chain containment ==")
import pefile
pe=pefile.PE(PE,fast_load=True)
ent=pe.OPTIONAL_HEADER.ImageBase+pe.OPTIONAL_HEADER.AddressOfEntryPoint
print("   entry VA=%#x"%ent)
print("   0x7cd8ea inside entry func? entry<=0x7cd8ea :",ent<=0x7cd8ea)
print("   callers of 0x6bb9a0:",[hex(x) for x in sorted(CALL.get(0x6bb9a0,[]))])
print("   0x7cd8ea instruction:",insn(0x7cd8ea))
print()
print("== does 0x52f620's call site 0x6bc08c sit inside 0x6bb9a0 body? ==")
print("   rets between 0x6bb9a0 and 0x6bc08c:",[hex(r[0]) for r in rows if 0x6bb9a0<=r[0]<=0x6bc08c and r[2]=='ret'])
print("   insn at 0x6bb9a0..0x6bb9b0:")
for a,b,m,o in rows:
    if 0x6bb9a0<=a<=0x6bb9b4: print("      %#x %-12s %-7s %s"%(a,b,m,o))
print()
print("== order check: which comes first in 0x6bb9a0 — argv split at 0x6bc075 vs parser call 0x6bc08c ==")
print("   (0x6bc05f..0x6bc08c shown earlier: lea/push/call 0x7c9ff0 then call 0x52f620)")
print()
print("== 0x7ca4b0 vs 0x7c8d20 prototype ==")
for f in (0x7ca4b0,0x7c8d20):
    print("   %#x first 8 insns:"%f)
    for a,b,m,o in rows:
        if f<=a<f+0x2a: print("      %#x %-12s %-7s %s"%(a,b,m,o))
print()
print("== all -ATTRACT-like strings and their near writes (bit2) ==")
print("   writers of 0xa8d5f8 with bit2 set (or al,4 / or ...,4) :")
for a,b,m,o in rows:
    if m=='or' and ('4' == o.split(',')[-1].strip() or '0x4'==o.split(',')[-1].strip()):
        nb=insn(a)
        print("      %#x %-6s %s"%(a,m,o))
