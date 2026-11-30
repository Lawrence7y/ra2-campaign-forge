import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def off(va): return va-DV+DR
T=[struct.unpack_from('<f',d,off(0x85d0a4)+4*k)[0] for k in range(0,4200)]
n=1
while n<len(T) and T[n]>T[n-1]: n+=1
print("strictly-increasing run from 0x85d0a4: %d entries (T[%d]=%r, T[%d]=%r)"%(n,n-1,T[n-1],n,T[n]))
print("T[n-1]=%r ; 4096/(2pi)=%r ; 4096/pi=%r"%(T[n-1],4096/(2*math.pi),4096/math.pi))
# if T[k] = k*2pi/4096 then T[n-1] ≈
for denom in (4096/(2*math.pi),4096/math.pi,1024/(2*math.pi),2048/(2*math.pi)):
    print("  k/%s at k=%d -> %r"%(denom,n-1,(n-1)/denom))
print("\n== is T a *radian ramp* i.e. T[k]=k*step with step=2pi/4096? ==")
step=2*math.pi/4096
print("  step=%r ; T[1]=%r ; T[1]/step=%r"%(step,T[1],T[1]/step))
print("\n== check T[k] == asin-free 'arc' scale: T[k]/T[n-1] vs k/(n-1) ==")
print("  k=1   ratio %.9g vs %.9g"%(T[1]/T[n-1],1/(n-1)))
print("  k=100 ratio %.9g vs %.9g"%(T[100]/T[n-1],100/(n-1)))
print("  => linear iff these match; they do not, so T is curved (consistent with asin/acos family)")
