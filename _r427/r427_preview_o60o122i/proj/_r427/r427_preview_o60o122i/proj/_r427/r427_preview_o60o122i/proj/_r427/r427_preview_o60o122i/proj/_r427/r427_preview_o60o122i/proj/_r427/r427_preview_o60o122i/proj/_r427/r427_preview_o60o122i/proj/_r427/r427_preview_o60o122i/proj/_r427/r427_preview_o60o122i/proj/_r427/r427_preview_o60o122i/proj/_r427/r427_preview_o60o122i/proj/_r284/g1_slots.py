import struct,sys
from lib import *
# enumerate command vtables: from R284/R286 known 0x7eb84c .. 0x7ebf7c step 0x28, plus base 0x7ebe3c
def rd32(va): 
    b=rd(va,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
def rtti(vt):
    col=rd32(vt-4); 
    if not col: return None
    td=rd32(col+12)
    if not td: return None
    o=r2o(td+8)
    if o is None: return None
    e=DATA.find(b"\0",o); return DATA[o:e].decode('latin1')
cands=[]
for vt in range(0x7eb84c,0x7ebf80,0x28): cands.append(vt)
cands.append(0x7ebe3c)
rows=[]
for vt in cands:
    if sec_of(vt) is None: print("skip",hex(vt)); continue
    if not rtti(vt) or not rtti(vt).startswith(".?AV"): 
        print("not-class %08x rtti=%r"%(vt,rtti(vt))); continue
    sl=[rd32(vt+4*i) for i in range(9)]
    rows.append((vt,rtti(vt),sl))
print("classes:",len(rows))
for vt,name,sl in rows:
    print("%08x %-38s slot8=%08x  slot1=%08x slot2=%08x"%(vt,name,sl[8],sl[1],sl[2]))
# sanity: all slot8 distinct?
import collections
c=collections.Counter(r[2][8] for r in rows)
print("distinct slot8:",len(c),"dups:",[ (hex(k),v) for k,v in c.items() if v>1])
