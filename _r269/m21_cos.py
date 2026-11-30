import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def off(va): return va-DV+DR
A=[struct.unpack_from('<f',d,off(0x859094)-4*k)[0] for k in range(0,1030)]
print("== hypothesis A[k] = cos(k*2pi/4096) ==")
ex=sum(1 for k in range(1024) if struct.unpack('<f',struct.pack('<f',math.cos(k*2*math.pi/4096)))[0]==A[k])
errs=sorted(abs(A[k]-math.cos(k*2*math.pi/4096)) for k in range(1024))
print("  exact-after-f32: %d/1024 ; median rel-err %.3e max abs-err %.3e"%(ex,errs[512],errs[-1]))
for k in (0,64,256,512,1023):
    print("   k=%-5d A=%-14.9g cos=%.9g  -pi/2+acos? n/a"%(k,A[k],math.cos(k*2*math.pi/4096)))
print("\n  0x4cade0 index = trunc((x+1)*(-2048)); for x=-1 -> 0 -> A[0]; x=0 -> -2048 -> |2048| -> A[2048]")
print("  A[2048]=%r cos(2048*2pi/4096)=cos(pi)=%r"%(struct.unpack_from('<f',d,off(0x859094)-4*2048)[0],math.cos(math.pi)))
print("  => 0x4cade0(x) = A[trunc((x+1)*-2048)] = cos((x+1)*pi) = -cos(x*pi) ... i.e. acos-like on [-1,1]")
print("\n== wrap-up numbers for the record ==")
for k in (0,1,2):
    print("  T[%d]=%r  tan=%.9g"%(k,struct.unpack_from('<f',d,off(0x85d0a4)+4*k)[0],math.tan(k*2*math.pi/4096)))
