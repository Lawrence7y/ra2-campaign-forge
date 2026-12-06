# -*- coding: utf-8 -*-
import pefile,struct,math
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.SizeOfRawData,s.PointerToRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,rs,pr,n in secs:
        if v<=va<v+rs: return pr+(va-v)
def f32(va): return struct.unpack('<f',data[r2o(va):r2o(va)+4])[0]
def f64(va): return struct.unpack('<d',data[r2o(va):r2o(va)+8])[0]
def u32(va): return struct.unpack('<I',data[r2o(va):r2o(va)+4])[0]
print("0x8650b8 f32 =",repr(f32(0x8650b8)), "bytes",data[r2o(0x8650b8):r2o(0x8650b8)+4].hex())
print("0x8650b8 as double =",repr(struct.unpack('<d',data[r2o(0x8650b8):r2o(0x8650b8)+8])[0]))
print("1/(that) =",1.0/f32(0x8650b8))
print("0x7e897c f32 =",repr(f32(0x7e897c)))
print("0x7e1748 f64 =",repr(f64(0x7e1748)), "as f32",repr(f32(0x7e1748)))
v=f32(0x8650b8)
T=[f32(0x8610b4+4*i) for i in range(4097)]
print("T[0..8]",T[:9])
print("T[40..44]",T[40:45])
print("T[4095..4096]",T[4095:4097])
# hypotheses
def test(name, f, n=4097):
    err=[abs(T[i]-f(i)) for i in range(n)]
    bad=[i for i,e in enumerate(err) if e>1e-6]
    print("  %-28s maxerr=%.3e  nbad=%d  %s"%(name,max(err),len(bad),bad[:6]))
print("hypo: atan(i*v):"); test("atan(i*v)", lambda i: math.atan(i*v))
print("hypo: asin(i*v):"); test("asin(i*v)", lambda i: math.asin(min(1.0,i*v)))
print("hypo: atan(i/(1/v)):"); test("atan(i/v)", lambda i: math.atan(i/v))
print("hypo: i*v:"); test("i*v", lambda i: i*v)
print("hypo: atan(i*v)/(pi/2):"); test("atan*2/pi", lambda i: math.atan(i*v)*2/math.pi)
# maybe table is 4097 but starts at different origin / step differs; fit slope on small i
import statistics
for k in (1,2,4,8):
    print("  T[%d]/%d = %r  atan? %r"%(k,k,T[k]/k, math.atan(T[k])/k))
