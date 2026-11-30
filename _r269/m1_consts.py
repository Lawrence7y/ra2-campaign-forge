import struct,math,hashlib,sys
EXE='ra2bench/gamemd.exe'
d=open(EXE,'rb').read()
print("file %s bytes=%d sha256=%s"%(EXE,len(d),hashlib.sha256(d).hexdigest()))
RDATA_VA,RDATA_RAW=0x7e1000,0x3e1000
DATA_VA,DATA_RAW=0x812000,0x412000
def rd_d(va):
    o=va-RDATA_VA+RDATA_RAW
    assert 0<=o<len(d), hex(va)
    return struct.unpack_from('<d',d,o)[0]
def rd_u32(va):
    o=va-DATA_VA+DATA_RAW
    return struct.unpack_from('<I',d,o)[0]
print("\n== .rdata double block 0x7e1708..0x7e1798 ==")
vals={}
for va in range(0x7e1708,0x7e17a0,8):
    v=rd_d(va); vals[va]=v
    print("  %#010x %s %.17g"%(va,d[va-RDATA_VA+RDATA_RAW:va-RDATA_VA+RDATA_RAW+8].hex(),v))
deg=vals[0x7e1770]
print("\n== assertions on constants ==")
assert vals[0x7e1708]==2.0
assert vals[0x7e1710]==256.0
assert vals[0x7e1718]==1.0
assert vals[0x7e1720]==45.0
assert vals[0x7e1728]==60.0
assert vals[0x7e1730]==90.0
assert vals[0x7e1738]==0.5
assert vals[0x7e1740]==1.0/256.0
assert vals[0x7e1768]==60.0
assert vals[0x7e1798]==60.0
assert deg==math.pi/180, (deg, math.pi/180)
print("  all 10 constants match exact expected values; 0x7e1770 == math.pi/180 bitwise:", deg==math.pi/180)

print("\n== ctor table indices 26..47 (from _r268/m3_ctor_table.txt) ==")
rows={}
for line in open('_r268/m3_ctor_table.txt',encoding='utf-8'):
    if line.startswith('#'): continue
    p=line.split()
    rows[int(p[0])]=(int(p[1],16),int(p[2],16))
for i in range(26,48):
    if i in rows: print("  idx%-4d slot=%#010x target=%#010x"%(i,rows[i][0],rows[i][1]))

print("\n== recompute E3 expressions ==")
C=math.sqrt(2*256**2)          # 0x4cac40(2*256^2)
s550=math.sqrt(C)              # 0x4cac40 applied again
print("  0x4cac40(2*256^2)      = %r"%C)
print("  0x87f550 = sqrt(that)  = %r"%s550)
print("  0x87f5a0 = 0x87f550/60 = %r"%(s550/60.0))
print("  0x87f588 = 1.0/0x87f5a0= %r"%(1.0/(s550/60.0)))
print("  0x87f580 = deg*45      = %r  (pi/4 bitwise %s)"%(deg*45, deg*45==math.pi/4))
print("  0x87f558 = deg*60      = %r  (pi/3 bitwise %s)"%(deg*60, deg*60==math.pi/3))
print("  0x87e8b0 = deg*90      = %r  (pi/2 bitwise %s)"%(deg*90, deg*90==math.pi/2))
print("  0x87e8b0-0x87f558      = %r  (pi/6 bitwise %s)"%(deg*90-deg*60,(deg*90-deg*60)==math.pi/6))

print("\n== NEGATIVE CONTROLS ==")
# N2: wrong constant substitution must break equality
bad=vals[0x7e1720]  # 45 instead of 90
print("  N2 wrong const: deg*45 == pi/2 ?", (deg*bad)==math.pi/2, "(must be False)")
print("  N2 second:  deg*45 == pi/4 ?", (deg*bad)==math.pi/4, "(True means the expression, not value, matters)")
# N1: neighbouring slots static values
for va in (0x87f538,0x87f550,0x87f648,0x87e8a8,0x87e8b0):
    o=va-DATA_VA+DATA_RAW
    print("  static bytes %#010x %s"%(va,d[o:o+8].hex()))
