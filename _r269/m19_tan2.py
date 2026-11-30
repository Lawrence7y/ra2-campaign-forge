import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def off(va): return va-DV+DR
T=[struct.unpack_from('<f',d,off(0x85d0a4)+4*k)[0] for k in range(0,1030)]
print("== hypothesis T[k] = tan(k*2*pi/4096) as f32 ==")
mism=[]
for k in range(0,1024):
    exp=struct.unpack('<f',struct.pack('<f',math.tan(k*2*math.pi/4096)))[0]
    if exp!=T[k]: mism.append((k,T[k],exp))
print("  mismatches k=0..1023: %d / 1024"%len(mism))
print("  first mismatches: %s"%mism[:5])
print("  T[256]=%r tan(pi/8)=%r"%(T[256],math.tan(math.pi/8)))
print("  T[512]=%r tan(pi/4)=%r"%(T[512],math.tan(math.pi/4)))
print("  T[768]=%r tan(3pi/8)=%r"%(T[768],math.tan(3*math.pi/8)))
print("  T[1024]=%r  (tan(pi/2) pole)"%T[1024])
print("\n== K = 4096/(2pi) ? ==", 651.8986469044033==4096/(2*math.pi))
print("  so 0x4cad50(x) = T[trunc(x*4096/2pi)] = tan(x) table lookup")
print("\n== 0x4cade0 side: A[k] = 0x859094 - 4k ==")
A=[struct.unpack_from('<f',d,off(0x859094)-4*k)[0] for k in range(0,1030)]
print("  A[0]=%r A[1]=%r A[2]=%r A[3]=%r A[4]=%r A[5]=%r"%(A[0],A[1],A[2],A[3],A[4],A[5]))
print("  1/tan(1*2pi/4096)=%r  cot=%r"%(1/math.tan(2*math.pi/4096),1/math.tan(2*math.pi/4096)))
print("  A[5]=%r vs 1/tan(5*2pi/4096)=%r"%(A[5],1/math.tan(5*2*math.pi/4096)))
print("  => A[k] looks like cot(k*2pi/4096) for small k: A[5]=%.9g cot=%.9g"%(A[5],1/math.tan(5*2*math.pi/4096)))
