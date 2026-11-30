import struct,hashlib
p='ra2bench/gamemd.exe'; d=open(p,'rb').read()
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def r2o(va):
    for n,v0,vs,pr,rs in SEC:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
def secname(va):
    for n,v0,vs,pr,rs in SEC:
        if v0<=va<v0+vs: return n
    return 'NONE'
print("== manifest field semantics (12 dwords at .detour+0) ==")
raw=d[0x497000:0x497000+0x3000]
f=struct.unpack_from('<12I',raw,0)
interp=[
 ('f0=0x40',           'offset of embedded DOS-header copy inside section', f[0]==0x40),
 ('f1=Dtr tag',        'magic "%s"'%raw[4:8], f[1]==0x00727444),
 ('f2=0x25c0',         'offset of new IMPORT DESCRIPTOR array inside section', f[2]==0x25c0),
 ('f3=f2',             'duplicate of f2', f[3]==f[2]),
 ('f4=0x40f0e0',       'RVA of preserved ORIGINAL import table (.rdata)', secname(f[4]+0x400000)+' sec, at VA %#x'%(f[4]+0x400000)),
 ('f5=0x140',          'size of preserved table (16 slots x 0x14)', f[5]==0x140),
 ('f8=0x3e1000',       'DD12 IAT RVA', True),
 ('f9=0x608',          'DD12 IAT size', True),
 ('f10=0x793000',      'RVA of .detour section itself', f[10]==0x793000),
 ('f11=0x108',         'length of embedded DOS-header copy', f[11]==0x108),
]
for a,b,c in interp: print("  %-16s %-58s %s"%(a,b,("OK" if c is True else (c if isinstance(c,str) else "MISMATCH %r"%c))))
print("\n== resolve f4 = RVA %#x = VA %#x = %s =="%(f[4],f[4]+0x400000,secname(f[4]+0x400000)))
o=r2o(f[4]+0x400000)
print("  preserved table first 3 descriptors:")
for i in range(3):
    oft,ts,fc,name,ft=struct.unpack_from('<IIIII',d,o+20*i)
    def cs(va):
        oo=r2o(va)
        if oo is None: return None
        e=d.index(b'\0',oo); return d[oo:e].decode('latin1')
    print("    [%d] oft %#010x (%s) name %#010x %-14s ft %#010x (%s)"%(i,oft,secname(oft+0x400000),name,cs(name+0x400000),ft,secname(ft+0x400000)))
print("\n== is f4 (0x40f0e0) present as a dword anywhere besides the manifest? ==")
pat=struct.pack('<I',f[4]); i=0; hits=[]
while True:
    j=d.find(pat,i)
    if j<0: break
    hits.append(j); i=j+1
print("  occurrences:",len(hits),[hex(h) for h in hits],"  (manifest at %#x)"%0x497010)
print("\n== .detour characteristics ==")
el=struct.unpack_from('<I',d,0x3c)[0]; opt=el+24; ns=struct.unpack_from('<H',d,el+6)[0]
for i in range(ns):
    h=opt+struct.unpack_from('<H',d,el+20)[0]+i*40
    nm=d[h:h+8].rstrip(b'\0').decode()
    ch=struct.unpack_from('<I',d,h+36)[0]
    print("  %-8s chars %#010x  %s"%(nm,ch,("CODE" if ch&0x20 else "")+(" INIT_DATA" if ch&0x40 else "")+" WRITE" if ch&0x80000000 else ""))
print("\n== xyr IAT cells (.detour+0x758, 2 cells) file value ==")
o=r2o(0x793758+0x400000)
print("  cells:",[hex(struct.unpack_from('<I',d,o+4*k)[0]) for k in range(3)])
print("\n== every 'Dtr\\0' in gamemd = ", [hex(i) for i in range(len(d)-4) if d[i:i+4]==b'Dtr\0'])
