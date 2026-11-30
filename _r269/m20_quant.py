import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def off(va): return va-DV+DR
T=[struct.unpack_from('<f',d,off(0x85d0a4)+4*k)[0] for k in range(0,1030)]
print("== quantify tan table agreement (ulps) ==")
diffs=[]
for k in range(0,1024):
    exp=math.tan(k*2*math.pi/4096)
    got=T[k]
    diffs.append(abs(got-exp)/max(abs(exp),1e-30))
diffs.sort()
print("  rel-err median=%.3e p90=%.3e p99=%.3e max=%.3e"%(diffs[512],diffs[int(1024*.9)],diffs[int(1024*.99)],diffs[-1]))
print("  entries exact after f32 cast: %d/1024"%sum(1 for k in range(1024) if struct.unpack('<f',struct.pack('<f',math.tan(k*2*math.pi/4096)))[0]==T[k]))
print("  entries within 1e-6 rel: %d/1024"%sum(1 for dd in diffs if dd<1e-6))
print("\n== ACOS table side: walk 0x859094 downward and identify ==")
A=[struct.unpack_from('<f',d,off(0x859094)-4*k)[0] for k in range(0,1030)]
print("  A[0..7] = %s"%["%.9g"%v for v in A[:8]])
# hypothesis A[k] = acos(1 - k/1024)? or -acos?
for k in (0,4,5,6,7,64,256,512,1023,1024):
    print("   k=%-5d A=%-14.9g  acos(1-k/1024)=%.9g  -acos(k/1024)=%.9g"%(
        k,A[k], math.acos(1-k/1024) if 0<=k<=2048 else float('nan'), -math.acos(min(k,1024)/1024)))
