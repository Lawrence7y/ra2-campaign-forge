import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def tn(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd(td+8,300); return s.split(b'\x00')[0].decode('latin1') if s else None
print("=== 1 fn 0x688092 : 0x688000..0x688180 ===")
for a,sz,mn,op in dis(0x687f00,0x2c0):
    mark=""
    if a in (0x688109,0x68810f,0x68810f+0): mark=" <<<"
    print("%08x %-24s %s %s%s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op,mark))
