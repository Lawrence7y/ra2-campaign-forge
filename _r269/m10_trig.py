import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
RV,RR=0x7e1000,0x3e1000
DV,DR=0x812000,0x412000
def dd(va): return struct.unpack_from('<d',d,va-RV+RR)[0]
s=dd(0x7e8970)
print("scale 0x7e8970 = %r"%s)
print("  /2pi  = %r"%-(s/(2*math.pi)))
print("  /pi   = %r"%(s/math.pi))
print("  /(pi/2)= %r"%(s/(math.pi/2)))
print("  2048*2/pi = %r"%(2048*2/math.pi))
print("  == 4096/pi ? %s"%(s==4096/math.pi))
print("  == 2048*2/pi ? %s"%(s==2048*2/math.pi))
tbl=0x85d0a4
vals=[struct.unpack_from('<f',d,tbl-DV+DR+4*k)[0] for k in range(0,8)]
print("\ntable[0..7] = %s"%["%.12g"%v for v in vals])
# hypothesis: table[k] = k * (pi/2) / 2048  for k in 0..2047 (quarter arc, radians)
for k in (1,2,3,4):
    print("  k=%d  tbl=%.12g   k*(pi/2)/2048=%.12g   k*pi/4096=%.12g   k*2pi/4096=%.12g"%(
        k,vals[k],k*(math.pi/2)/2048,k*math.pi/4096,k*2*math.pi/4096))
print("\n== SIMULATE 0x4cad50 exactly as disassembled ==")
def ftol_trunc(x):  # 0x7c5f00 per R264 is ftol with RC=3 (truncate)
    return int(x)
def cad50(x):
    y=x*s
    i=ftol_trunc(y)
    i=i & 0x80000fff
    if i>=0x80000000: pass
    # sign handling: jns skips; else dec/or/inc/jns/add 0x1000
    e=i
    if e & 0x10000000==0:  # as 32-bit signed positive
        idx=e
    # emulate precisely using signed 32-bit
    e32=i if i<2**31 else i-2**32
    if e32<0:
        e32-=1
        e32|= 0xfffff000-2**32
        e32+=1
        if e32<0:
            e32+=0x1000
    idx=e32 & 0xffffffff
    idx=idx & 0xfff
    return struct.unpack_from('<f',d,tbl-DV+DR+4*idx)[0]
print("  x=0    -> %r   sin(0)=%r"%(cad50(0.0),math.sin(0.0)))
print("  x=1    -> %r   sin(1)=%r"%(cad50(1.0),math.sin(1.0)))
print("  x=pi/2 -> %r   sin(pi/2)=%r"%(cad50(math.pi/2),math.sin(math.pi/2)))
print("  x=pi   -> %r   sin(pi)=%r"%(cad50(math.pi),math.sin(math.pi)))
print("  x=2    -> %r   sin(2)=%r"%(cad50(2.0),math.sin(2.0)))
print("  x=-1   -> %r   sin(-1)=%r"%(cad50(-1.0),math.sin(-1.0)))
