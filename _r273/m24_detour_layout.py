import struct
d=open('ra2bench/gamemd.exe','rb').read()
DET=0x497000; DVA=0xb93000
raw=d[DET:DET+0x3000]
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def r2o(va):
    for n,v0,vs,pr,rs in SEC:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
print("=== .detour byte map (vsz 0x2718) ===")
nz=[i for i,b in enumerate(raw[:0x2718]) if b]
print(" nonzero bytes: %d of %d (0x2718)"%(len(nz),0x2718))
# segment by content type
print("\n +0x000..0x040  manifest (12 dwords, f1='Dtr\\0')")
print(" +0x040..0x148  embedded DOS header copy (0x108 bytes, e_lfanew rewritten to 0x108)")
print(" +0x148..0x730  16 OFT arrays (15 dlls, RVA entries)")
# verify: OFT arrays run from 0x148 to 0x730?
newb=r2o(0xb955c0)
last=None
for i in range(16):
    oft,ts,fc,name,ft=struct.unpack_from('<5I',d,newb+20*i)
    if oft==0 and name==0: break
    j=0
    while struct.unpack_from('<I',d,r2o(oft+0x400000)+4*j)[0]!=0: j+=1
    last=(i,oft,oft-0x793000,4*(j+1))
print(" last OFT of live dll: desc %d rva %#x off %#x len %d -> ends +%#x"%(last[0],last[1],last[2],last[3],last[2]+last[3]))
print("\n +0x730..0x730   <-- gap check")
print(" +0x%03x..0x25c0  hint/name strings (339 distinct, 360 regex hits incl dll names)"%0xd68)
print(" +0x25c0..0x2714  16 live import descriptors + 1 terminator (0x154 bytes)")
print(" +0x2714..0x2718  4-byte pad to vsz; raw pad 0x2718..0x3000 all zero")
print("\n=== verify OFT arrays are contiguous and RVA-valued ===")
prev_end=None; gaps=[]
for i in range(16):
    oft,ts,fc,name,ft=struct.unpack_from('<5I',d,newb+20*i)
    if oft==0 and name==0: break
    j=0
    while struct.unpack_from('<I',d,r2o(oft+0x400000)+4*j)[0]!=0: j+=1
    end=oft+4*(j+1)
    if prev_end is not None and oft!=prev_end: gaps.append((hex(prev_end),hex(oft)))
    prev_end=end
print(" gaps between consecutive OFT arrays:",gaps if gaps else "none (fully contiguous)")
print(" OFT block span rva %#x..%#x  == .detour+0x148..+%#x"%(0x793148,prev_end,prev_end-0x793000))
print("\n=== the 15 dll names in .detour name table (ascending RVA) ===")
for i in range(16):
    oft,ts,fc,name,ft=struct.unpack_from('<5I',d,newb+20*i)
    if oft==0 and name==0: break
    o=r2o(name+0x400000); e=d.index(b'\0',o)
    print("  [%2d] +%#06x %s"%(i,name-0x793000,d[o:e].decode('latin1')))
