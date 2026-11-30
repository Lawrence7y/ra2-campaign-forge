import struct
d=open('ra2bench/gamemd.exe','rb').read()
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def r2o(va):
    for n,v0,vs,pr,rs in SEC:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
print("=== CLOSURE of R272 open item (b): what ARE 0x80f0e0 / 0x80f2f0 ? ===")
print(" manifest f4 = RVA 0x40f0e0 -> VA 0x80f0e0, f5 = 0x140 (16 slots x 0x14)")
print(" so 0x80f0e0..0x80f220 is the PRESERVED ORIGINAL IMPORT DESCRIPTOR ARRAY\n")
print(" A. preserved descriptor[0] fields:")
oft,ts,fc,name,ft=struct.unpack_from('<5I',d,r2o(0x80f0e0))
print("    OFT %#010x (VA) Name %#010x FT %#010x"%(oft,name,ft))
print("    -> its OFT target VA is 0x%08x = 0x80f2f0 ? %s"%(oft, oft==0x80f2f0))
print("\n B. R272 said '0x80f2f0 identical to 0x7e10d0 for 0x2e220 bytes'. verify:")
o1=r2o(0x80f2f0); o2=r2o(0x7e10d0)
n=163*4
same=all(d[o1+i]==d[o2+i] for i in range(n))
print("    first %d bytes (KERNEL32 163 slots) identical: %s"%(n,same))
print("    explanation: BOTH are pre-bind hint/name RVA arrays. On disk the IAT still holds the")
print("    OFT values; the loader overwrites 0x7e10d0 at load time, 0x80f2f0 stays as-is.")
print("\n C. is 0x80f2f0 really the preserved OFT (not a copy of the IAT)?")
v1=struct.unpack_from('<I',d,o1)[0]; v2=struct.unpack_from('<I',d,o2)[0]
def nm(rva):
    o=r2o(rva+0x400000)
    if o is None: return 'UNMAPPED'
    e=d.index(b'\0',o)
    return (d[o+2:e].decode('latin1'), hex(struct.unpack_from('<H',d,o)[0]))
print("    [0x80f2f0] = %#010x -> %s   (RVA of IMAGE_IMPORT_BY_NAME)"%(v1,nm(v1)))
print("    [0x7e10d0] = %#010x -> %s"%(v2,nm(v2)))
print("\n D. the .detour (new) table and the preserved table, side by side (last 15):")
newb=r2o(0x7955c0)
print("    %-3s %-32s %-32s"%('i','.detour new (dll, OFT, FT)','preserved (dll, OFT, FT)'))
def row(base,i):
    oft,ts,fc,name,ft=struct.unpack_from('<5I',d,base+20*i)
    o=r2o(name+0x400000); e=d.index(b'\0',o)
    return d[o:e].decode('latin1'),oft,ft
for i in range(16):
    a=row(newb,i); b=row(r2o(0x80f0e0),i)
    print("    %-3d %-32s %-32s  FT_same=%s"%(i,"%s %#x %#x"%a,"%s %#x %#x"%b,a[2]==b[2]))
print("\n E. so the preserved table == old table, and the new table == old table + xyr.dll at index 0")
