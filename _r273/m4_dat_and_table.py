import struct,hashlib
p='ra2bench/gamemd.exe'; d=open(p,'rb').read()
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def r2o(va):
    for n,v0,vs,pr,rs in SEC:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
def cstr(va,lim=64):
    o=r2o(va)
    if o is None: return None
    e=d.index(b'\0',o); e=min(e,o+lim)
    try: return d[o:e].decode('ascii')
    except: return d[o:e].hex()
print("== A. DAT table at .data VA 0x80f0e0 (16 slots x 0x14) ==")
base=r2o(0x80f0e0)
for i in range(16):
    oft,ts,fc,name,ft=struct.unpack_from('<IIIII',d,base+20*i)
    print("  [%2d] oft %#010x ts %#x fwd %#x name %#010x %-14s ft %#010x  dll=%s"%(
        i,oft,ts,fc,name,cstr(name+0x400000) if name else None,ft,cstr(name+0x400000) if name else None))
print("\n== B. .text table at VA 0x406992 (3 hits stride 0x20 for 0x7e1758) ==")
o=r2o(0x406992)
print("  raw 0x406900..0x406a60:")
for off in range(r2o(0x406900),r2o(0x406a60),0x20):
    print("   VA %#08x: %s"%(off-0x1000+0x401000, d[off:off+0x20].hex()))
print("\n== C. .rdata around 0x7e1758 ==")
o=r2o(0x7e1700)
for k in range(4):
    print("   VA %#08x: %s"%(0x7e1700+k*0x20, d[o+k*0x20:o+k*0x20+0x20].hex()))
print("\n== D. header page 0x1f0..0x400: leftovers of a longer original header? ==")
print("  nonzero bytes in 0x1f0..0x1000:",sum(1 for b in d[0x1f0:0x1000] if b))
print("  dump 0x1f0..0x260:",d[0x1f0:0x260].hex())
print("\n== E. Rich header in .detour copy (at +0x40+0x80) ==")
raw=d[0x497000:0x497000+0x3000]
rich=raw[0x40:0x40+0x108]
i=rich.find(b'Rich')
print("  Rich marker at stub+%#x"%i)
if i>0:
    key=struct.unpack_from('<I',rich,i+4)[0]
    print("  key %#010x"%key)
    # walk back to DanS
    j=i-4
    while j>=0 and struct.unpack_from('<I',rich,j)[0]^(key if False else 0)!=0x536e6144:
        j-=4
        if j<0: break
    print("  DanS (raw) found at %#x : %s"%(j,rich[j:j+4].hex() if j>=0 else None))
    k=j
    ents=[]
    for off in range(j+16,i,8):
        a,b=struct.unpack_from('<II',rich,off)
        ents.append((a^key,b^key))
    print("  entries (comp_id,count):",[("%#x"%a,"%#x"%b) for a,b in ents])
    cks=struct.unpack_from('<I',rich,i-4)[0]
    print("  checksum %#010x  computed %#010x"%(cks,(0x536e6144+sum(a+b for a,b in ents)+ (j if True else 0))&0xffffffff))
