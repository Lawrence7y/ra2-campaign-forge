import struct,hashlib,subprocess
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
def byte_scan(targets):
    res={t:[] for t in targets}
    lo,hi=0x401000,0x7e1000
    for off in range(f2o(lo),f2o(hi)-5):
        b=data[off]
        if b==0xE8 or b==0xE9:
            rel=struct.unpack('<i',data[off+1:off+5])[0]
            src=lo+(off-f2o(lo))
            dst=src+5+rel
            if dst in res: res[dst].append((src,'e8' if b==0xE8 else 'e9'))
        if b==0x0F and data[off+1] in (0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f):
            rel=struct.unpack('<i',data[off+2:off+6])[0]
            src=lo+(off-f2o(lo)); dst=src+6+rel
            if dst in res: res[dst].append((src,'0f8x'))
    return res
T=[0x7c2d00,0x7c3750,0x7c2cfa,0x7c3746]
r=byte_scan(set(T))
for t in T:
    print("  byte-rel32 arrivals -> %08x : %d"%(t,len(r[t])), [('%08x'%a,k) for a,k in r[t]][:8])
print()
print("=== control: known 2-arrival 0x7be940 and 0x7c3750 ===")
r2=byte_scan({0x7be940,0x7bea80,0x7befe0})
for t,v in r2.items(): print("  %08x -> %d"%(t,len(v)),[('%08x'%a) for a,k in v])
