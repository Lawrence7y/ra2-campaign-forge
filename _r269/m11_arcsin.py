import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
RV,RR=0x7e1000,0x3e1000; DV,DR=0x812000,0x412000
def dd(va): return struct.unpack_from('<d',d,va-RV+RR)[0]
tbl=0x85d0a4
def t(k): return struct.unpack_from('<f',d,tbl-DV+DR+4*(k&0xfff))[0]
s=dd(0x7e8970)
print("scale=%r ; pi/2*4096 = %r ; scale/(pi/2*4096)=%r"%(s,(math.pi/2)*4096,s/((math.pi/2)*4096)))
print("1/scale = %r ; (pi/2)/4096 = %r"%(1/s,(math.pi/2)/4096))
print("=> index = trunc(x/scale) = trunc(x * (pi/2)/4096) when 1/scale == pi/2/4096 :", (1/s)==((math.pi/2)/4096))
print("\n== table[k] vs k*(pi/2)/4096 in float32 ==")
for k in (1,2,100,1024,2047,4095):
    exp=struct.unpack('<f',struct.pack('<f',k*(math.pi/2)/4096))[0]
    print("  k=%-5d tbl=%.12g  expected(f32)=%.12g  match=%s"%(k,t(k),exp,t(k)==exp))
print("\n== so 0x4cad50(x) = asin(x) quantised to 4096 steps over [0,pi/2] ==")
def cad50(x):
    y=x*s
    i=int(y)  # truncation
    if i<0: i=-((-i)&0xfff)  # sign-magnitude after masking
    else: i=i&0xfff
    return t(i)
for x in (0.0,0.5,0.7071067811865476,0.8660254037844386,1.0,-1.0,-0.5):
    print("  x=%-20r -> 0x4cad50=%-12.9g  asin(x)=%.9g  pi/2*round(x*4096)/4096=%0.9g"%(
        x,cad50(x),math.asin(x),(math.pi/2)*round(x*4096)/4096))
print("\n== NEGATIVE CONTROL: same table read at wrong scale must not track asin ==")
def bad(x):
    y=x*1000.0; i=int(y)
    if i<0: i=-((-i)&0xfff)
    else: i=i&0xfff
    return t(i)
print("  bad(0.5)=%r vs asin(0.5)=%r  differ=%s"%(bad(0.5),math.asin(0.5),bad(0.5)!=math.asin(0.5)))
