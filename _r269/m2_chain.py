import struct,math,hashlib
d=open('ra2bench/gamemd.exe','rb').read()
RV,RR=0x7e1000,0x3e1000
def dd(va): return struct.unpack_from('<d',d,va-RV+RR)[0]
deg=dd(0x7e1770)
print("== CORRECTED chain for ctor idx 28..33, with cross-check to R268 recorded values ==")
# idx28 0x40ad90: fldl 0x7e1710(256.0); fldl 0x7e1708(2.0); call 0x7c8fb0 -> 256^2 ; fadd st,st(0) -> 2*65536 ; call 0x4cac40 -> sqrt
two=dd(0x7e1708); c256=dd(0x7e1710)
x=two*(c256**2)
v550=math.sqrt(x)
print("  step1 2*256^2          = %r"%x)
print("  0x87f550 = sqrt(stage) = %r"%v550)
print("  R268 recorded for the same expression (idx1 0x403ce0 / idx14 0x406920 -> 0x87e1a0 / 0x87e448): 362.038671967512")
print("  match R268 362.038671967512 ?", repr(v550).startswith('362.038671967512'))
v5a0=v550/dd(0x7e1768)
print("  0x87f5a0 = 0x87f550/60 = %r   (R268 idx15 0x406950 -> 0x87e698 = 6.033977866125206)"%v5a0)
print("  match ?", repr(v5a0).startswith('6.03397786612520'))
v588=dd(0x7e1718)/v5a0
print("  0x87f588 = 1.0/0x87f5a0= %r   (R268 idx16 0x406970 -> 0x87e680 = 0.165728151840597)"%v588)
print("  match ?", repr(v588).startswith('0.165728151840597'))
print("  0x87f580 = deg*45      = %r  == pi/4 bitwise %s  (R268 idx17 -> 0x87e678)"%(deg*45, deg*45==math.pi/4))
print("  0x87f558 = deg*60      = %r  == pi/3 bitwise %s  (R268 idx18 -> 0x87e4d0)"%(deg*60, deg*60==math.pi/3))
print("  0x87e8b0 = deg*90      = %r  == pi/2 bitwise %s  (R268 idx19 -> 0x87e2b8)"%(deg*90, deg*90==math.pi/2))
print("\n== floating-point non-associativity probe (must be reported, not hidden) ==")
a=deg*90-deg*60; b=deg*30
print("  deg*90-deg*60 = %r ; deg*30 = %r ; math.pi/6 = %r"%(a,b,math.pi/6))
print("  (deg*90-deg*60)==pi/6 ?", a==math.pi/6, "   deg*30==pi/6 ?", b==math.pi/6)
print("\n== NEGATIVE CONTROL N2 (wrong constant must fail) ==")
print("  deg*45 == pi/2 ?", deg*45==math.pi/2, "(must be False)")
print("  90.0*deg == pi/2 ?", dd(0x7e1730)*deg==math.pi/2, "(True -> operator/constant pairing is what matters)")
print("\n== NEGATIVE CONTROL N1: static file bytes of the target slots (all should be 0 = runtime-written BSS) ==")
DV,DR=0x812000,0x412000
for va in (0x87f550,0x87f5a0,0x87f588,0x87f580,0x87f558,0x87e8b0,0x87f5a8,0x87f560,0x87f578,0x87f59c):
    o=va-DV+DR; print("  %#010x %s"%(va,d[o:o+8].hex()))
