import struct
d=open('ra2bench/gamemd.exe','rb').read()
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def r2o(va):
    for n,v0,vs,pr,rs in SEC:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
print("=== side-by-side: NEW (.detour, RVA form) vs PRESERVED (.rdata, VA form) ===")
newb=r2o(0xb955c0); oldb=r2o(0x80f0e0)
def row(base,i,add):
    oft,ts,fc,name,ft=struct.unpack_from('<5I',d,base+20*i)
    if oft==0 and name==0: return None
    o=r2o(name+add); e=d.index(b'\0',o)
    return d[o:e].decode('latin1'),oft,ft
print("  %-3s %-42s %-42s %s"%('i','NEW dll / oft / ft','PRESERVED dll / oft / ft','rel-same'))
allsame=True
for i in range(16):
    a=row(newb,i,0x400000); b=row(oldb,i,0x400000)
    if a is None or b is None:
        print("  %-3d %-42s %-42s"%(i,a,b)); continue
    same=(a[0]==b[0]) and (a[2]==b[2])
    allsame=allsame and same
    print("  %-3d %-42s %-42s %s"%(i,"%s %#x %#x"%a,"%s %#x %#x"%b,"SAME" if same else "DIFF"))
print("\n  all structurally identical (RVA vs VA shifted by 0x400000):",allsame)
print("\n=== xyr descriptor[0] internals (all values are RVAs) ===")
oft,ts,fc,name,ft=struct.unpack_from('<5I',d,newb)
print("  OFT rva %#x -> VA %#x (.detour+%#x)"%(oft,oft+0x400000,oft))
o=r2o(oft+0x400000)
print("  OFT cells:",[hex(struct.unpack_from('<I',d,o+4*k)[0]) for k in range(3)])
v=struct.unpack_from('<I',d,o)[0]
oo=r2o(v+0x400000); e=d.index(b'\0',oo)
print("  OFT[0] -> hint %#x name %r"%(struct.unpack_from('<H',d,oo)[0],d[oo+2:e].decode('latin1')))
print("  FT  rva %#x -> VA %#x (.detour+%#x)"%(ft,ft+0x400000,ft-0x793000))
o2=r2o(ft+0x400000)
print("  FT  cells:",[hex(struct.unpack_from('<I',d,o2+4*k)[0]) for k in range(3)])
