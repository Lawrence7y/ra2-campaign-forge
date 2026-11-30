import re,struct,math
d=open('ra2bench/gamemd.exe','rb').read()
RV,RR=0x7e1000,0x3e1000
def dd(va): return struct.unpack_from('<d',d,va-RV+RR)[0]
def f(va):  return struct.unpack_from('<f',d,va-RV+RR)[0]
deg=dd(0x7e1770)
print("== sanity on the three unit constants ==")
print("  0x7e1770 = %r  (pi/180 bitwise %s)"%(deg, deg==math.pi/180))
for va in (0x7e8970,0x7e8978,0x7e2ac8,0x7e2ac8+4):
    pass
print("\n== 0x4cad50 / 0x4cade0 operand constants (needed to know if they are sin/cos) ==")
DV,DR=0x812000,0x412000
for va,fmt in ((0x7e8970,'d'),(0x7e8978,'f'),(0x7e2ac8,'f'),(0x7e2820,'f')):
    o=va-RV+RR
    print("  %#010x as %s = %r   raw=%s"%(va,fmt,struct.unpack_from('<'+fmt,d,o)[0],d[o:o+8].hex()))
print("\n== the exact cos/sin table hypothesis for 0x4cad50 ==")
# 0x4cad50: fldl arg ; fmull 0x7e8970 ; call 0x7c5f00 (ftol?) ; and $0x80000fff ; jns ; dec/or/inc/jns ; add $0x1000
# then flds 0x85d0a4(,%eax,4)
scale=dd(0x7e8970)
print("  scale 0x7e8970 = %r ; 1/scale = %r"%(scale,1/scale))
print("  if scale == 180/pi (=%r) : %s"%(180/math.pi, scale==180/math.pi))
print("  if 1/scale == pi/180     : %s"%(1/scale==math.pi/180))
tbl_off=0x85d0a4
vals=[struct.unpack_from('<f',d,tbl_off-DV+DR+4*k)[0] for k in range(0,16)]
print("  table 0x85d0a4 first 16 f32: %s"%["%.9g"%v for v in vals])
print("  (index via and $0x80000fff masks to 0..4095 sign-magnitude => 4096-entry quarter table)")
# check table consistency: does entry k ~ sin(2*pi*k/N)?
for N in (4096,8192,16384):
    k=1; print("    N=%d: tbl[1]=%.9g ; 1*2pi/N=%s"%(N,vals[1],("sin=%.9g"%math.sin(2*math.pi/N))))
print("\n== independent check: is the cluster a degrees->radians + calibration module? ==")
print("  0x87f580 = deg*45 = pi/4 = %r"%-(deg*45))
print("  0x87f558 = deg*60 = pi/3 = %r"%(deg*60))
print("  0x87e8b0 = deg*90 = pi/2 = %r"%(deg*90))
print("  -> these three are the ONLY angle constants in the cluster; the rest are pixel/scale arithmetic")
