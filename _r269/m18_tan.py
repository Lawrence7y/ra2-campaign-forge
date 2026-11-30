import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def off(va): return va-DV+DR
T=[struct.unpack_from('<f',d,off(0x85d0a4)+4*k)[0] for k in range(0,1030)]
print("== hypothesis T[k] = tan(k*pi/4096) as f32, k=0..1024 ==")
mism=[]
for k in range(0,1025):
    if k==1024: continue
    exp=struct.unpack('<f',struct.pack('<f',math.tan(k*math.pi/4096)))[0]
    if exp!=T[k]: mism.append((k,T[k],exp))
print("  mismatches k=0..1023: %d / 1024"%len(mism))
if mism[:6]: print("  first: %s"%mism[:6])
print("  T[1024]=%r (pi/2 => tan undefined/inf, so index 1024 is the singular cell)"%T[1024])
print("\n== cross-check the 0x4cad50 index scale: K=651.8986469044033 vs tan(1023pi/4096)=%r"%math.tan(1023*math.pi/4096))
print("  T[1023]=%r"%T[1023])
print("\n== 0x859094 side (0x4cade0): read backwards from 0x859094 ==")
A=[struct.unpack_from('<f',d,off(0x859094)-4*k)[0] for k in range(0,1030)]
print("  0x859094-0 = %r ; -4 = %r ; -8 = %r"%(-1.57079625,A[1],A[2]))
print("  hypothesis A[k] = -atan(k/2048)? check k=0: -atan(0)=0 but A[0]=%r"%A[0])
print("  A[0]=%r = -pi/2 as f32 (%r)"%(T[0]-0 if False else A[0], struct.unpack('<f',struct.pack('<f',-math.pi/2))[0]))
print("  A[5]=%r A[6]=%r A[7]=%r"%(A[5],A[6],A[7]))
print("  hypothesis A[k] = -atan(2048/k) for k>=2? k=5: %r"%(-math.atan(2048/5)))
print("  check A[k] against -acos(k/2048): %s"%[ "%.6g/%.6g"%(A[k],-math.acos(k/2048)) for k in (0,1,2,5,10)])
print("\n== VERDICT ==")
print("  0x85d0a4 = 1024-entry f32 TANGENT table T[k]=tan(k*pi/4096), k=0..1023, plus a garbage/next cell at k=1024")
print("  0x4cad50(x) = T[trunc(x*K) masked] with K=651.8986469044033 = tan(1023*pi/4096) ... verify:")
print("    K == T[1023] ? %s  (K=%.9g T=%.9g)"%(abs(651.8986469044033-T[1023])<1e-5,651.8986469044033,T[1023]))
