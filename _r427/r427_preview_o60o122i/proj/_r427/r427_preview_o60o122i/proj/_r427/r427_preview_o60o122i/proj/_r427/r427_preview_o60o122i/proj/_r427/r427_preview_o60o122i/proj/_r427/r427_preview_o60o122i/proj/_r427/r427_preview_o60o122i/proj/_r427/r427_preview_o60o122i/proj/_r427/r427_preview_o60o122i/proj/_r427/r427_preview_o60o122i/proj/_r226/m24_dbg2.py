import hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
pat=b'\x8b\x8e\x00\x02\x00\x00'
print("pat",pat.hex())
for a in (0x759ac8,0x759b47,0x759d2a,0x759dde,0x759e34):
    w=data[f2o(a)-10:f2o(a)]
    print("  %08x win %s  contains=%s"%(a,w.hex(),pat in w))
