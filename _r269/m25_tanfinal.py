import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def off(va): return va-DV+DR
T=[struct.unpack_from('<f',d,off(0x85d0a4)+4*k)[0] for k in range(0,1030)]
print("== FINAL identification of table 0x85d0a4 ==")
print("  T[0]=%r T[1]=%r T[256]=%r T[512]=%r T[768]=%r T[1023]=%r T[1024]=%r"%(
    T[0],T[1],T[256],T[512],T[768],T[1023],T[1024]))
print("  tan(pi/8)=%r  tan(pi/4)=%r  tan(3pi/8)=%r"%(math.tan(math.pi/8),math.tan(math.pi/4),math.tan(3*math.pi/8)))
print("  NOTE T[1]=0.0015339818 = 2pi/4096 (NOT pi/4096=0.00076699) => step is 2pi/4096")
print("  T[k] ~ tan(k*2pi/4096)? check monotone/divergence near k=1024:")
for k in (1000,1010,1020,1023):
    print("    k=%-5d T=%-14.9g tan(k*2pi/4096)=%.9g"%(k,T[k],math.tan(k*2*math.pi/4096)))
print("\n  BUT T grows like 1/(pi/2 - x): check T[1023]*... ")
print("    tan(1023*2pi/4096)=%r ; T[1023]=%r"%(math.tan(1023*2*math.pi/4096),T[1023]))
print("\n== 0x4cad50 index = trunc(x*651.8986) ; 651.8986 == 4096/(2pi) ? %s"%(651.8986469044033==4096/(2*math.pi)))
print("  => 0x4cad50(x) = T[trunc(x*4096/(2pi))] = T at angular index of x radians")
print("  => 0x4cad50 IS a tan(x) evaluator via quarter-period table with sign via 12-bit mask")
print("\n  verify at a few radian inputs:")
for x in (0.0,math.pi/8,math.pi/4,3*math.pi/8):
    i=int(x*4096/(2*math.pi))
    print("    x=%.9g -> idx=%d T[idx]=%.9g  tan(x)=%.9g"%(x,i,T[i],math.tan(x)))
