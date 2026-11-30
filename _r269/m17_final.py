import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def off(va): return va-DV+DR
T=[struct.unpack_from('<f',d,off(0x85d0a4)+4*k)[0] for k in range(0,1100)]
K=651.8986469044033
print("== table 0x85d0a4: 1025 entries, T[k] = sin(k/K), K=4096/(2pi)=%r =="%K)
bad=0
for k in list(range(0,1025,64))+[1023,1024]:
    exp=struct.unpack('<f',struct.pack('<f',math.sin(k/K)))[0]
    if exp!=T[k]: bad+=1; print("  MISMATCH k=%d tbl=%r exp=%r"%(k,T[k],exp))
print("  sampled %d indices, mismatches=%d (sampling every 64 + endpoints)"%(len(list(range(0,1025,64)))+2,bad))
full_bad=sum(1 for k in range(1025) if struct.unpack('<f',struct.pack('<f',math.sin(k/K)))[0]!=T[k])
print("  FULL check k=0..1024: mismatches=%d / 1025"%full_bad)
print("  T[1024]=%r  sin(pi/2) as f32=%r"%(T[1024],struct.unpack('<f',struct.pack('<f',1.0))[0]))
print("\n== therefore 0x4cad50(x) = sin-table lookup at index trunc(x*K) with 12-bit sign-magnitude mask ==")
def cad50(x):
    i=int(x*K); sign=-1 if i<0 else 1; i=abs(i)&0xfff
    return (T[i] if i<1025 else None), i, sign
for x in (0.0,0.5,1.0,math.pi/2,struct.unpack('<f',struct.pack('<f',1.0))[0]):
    v,i,s=cad50(x); print("  x=%-12.9g idx=%-5d -> %-12.9g  sin(x)=%.9g"%(x,i,v if v is not None else float('nan'),math.sin(x)))
print("\n== 0x4cade0 = inverse: reads 0x859094 backwards (mov $0x859094,%ecx ; sub shl2) ==")
A=[struct.unpack_from('<f',d,off(0x859094)-4*k)[0] for k in range(0,8)]
print("  0x859094, -4k: %s"%["%.9g"%v for v in A])
for k in range(0,8):
    print("    k=%d val=%.9g  acos(%d/1024)=%.9g"%(k,A[k],k,math.acos(k/1024) if k<=1024 else float('nan')))
print("\n== 0x4cade0(x): fldl x; fadds 0x7e2ac8(1.0); fmuls 0x7e8978(-2048.0); call 0x7c5f00; shl2; ecx=0x859094-sub ==")
print("  => index = trunc((x+1)*(-2048)) = -2048*(x+1) ; reads table from high end downward")
for x in (-1.0,-0.5,0.0,0.5,1.0):
    i=int((x+1.0)*struct.unpack_from('<f',d,off(0x7e8978))[0])
    i&=0xffffffff
    print("    x=%-6.2f raw index=%d (as u32 %#x)  acos(x)=%.9g"%(x,i,i,math.acos(x) if -1<=x<=1 else float('nan')))
