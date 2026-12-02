import sys, struct, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
VT=0x7ea8a0
print("=== HouseClass vtable @0x7ea8a0 first 40 slots ===")
slots=[]
for i in range(0,40):
    v=d32(VT+i*4); slots.append(v)
    print("  slot %2d (+%#04x) = %08x"%(i,i*4,v))
print()
funcs=[0x4f7870,0x4f93e0,0x4f9b70,0x4f9f90,0x4fa350,0x4faf00,0x4fb0e0,0x4fc0b0,0x4fc9e0,0x4fcbd0,0x4fce80,0x4fd9a0,0x4fea60,0x5009b0,0x501640,0x5025f0,0x502d30,0x505180,0x508c30,0x508df0,0x508f60,0x509400,0x509700,0x5098f0,0x50c210,0x50e010,0x50e0e0,0x50e1b0,0x50b6f0,0x50b730]
print("=== are the +0x1ec readers HouseClass vtable entries? ===")
for f in funcs:
    hits=[i for i,v in enumerate(slots) if v==f]
    print("  %08x in vtable slots: %s" % (f, hits if hits else 'NO (not in first 40)'))
