import struct
d=open('ra2bench/gamemd.exe','rb').read()
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def r2o(va):
    for n,v0,vs,pr,rs in SEC:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
print("=== .detour NEW table (RVA fields) vs PRESERVED table (VA fields) ===")
print("  NB: the new table's OFT/Name/FT are all RVAs (must add 0x400000),")
print("      the preserved table's are VAs. This asymmetry is why m20's row() mixed them up.\n")
def rd(base,i,isrva):
    oft,ts,fc,name,ft=struct.unpack_from('<5I',d,base+20*i)
    add=0x400000 if isrva else 0
    o=r2o(name+add)
    if o is None: return None
    e=d.index(b'\0',o)
    return d[o:e].decode('latin1'),oft,ft
newb=r2o(0x7955c0); oldb=r2o(0x80f0e0)
print("  %-3s %-40s %-40s"%('i','NEW (.detour, RVA form)','PRESERVED (.rdata, VA form)'))
ok=True
for i in range(16):
    a=rd(newb,i,True); b=rd(oldb,i,False)
    if a is None or b is None:
        print("  %-3d %-40s %-40s"%(i,a,b)); continue
    same = (a[1]-0x400000==b[1]) and (a[2]-0x400000==b[2])
    ok = ok and same
    print("  %-3d %-40s %-40s %s"%(i,"%s oft %#x ft %#x"%a,"%s oft %#x ft %#x"%b,"SAME" if same else "DIFF"))
print("\n  all 15 shared descriptors structurally identical:",ok)
print("\n=== conclusion ===")
print("  The new table is the preserved table RE-ENCODED with RVA fields, plus xyr.dll")
print("  inserted at index 0 with its own OFT (VA 0x40f148? see below) and FT (.detour+0x758).")
oft,ts,fc,name,ft=struct.unpack_from('<5I',d,newb)
print("  xyr OFT %#x -> VA %#x = .detour+%#x ; FT %#x -> .detour+%#x"%(oft,oft+0x400000,oft,ft,(ft+0x400000)-0xb93000))
o=r2o(oft+0x400000)
print("  xyr OFT cells:",[hex(struct.unpack_from('<I',d,o+4*k)[0]) for k in range(3)])
o=r2o(ft+0x400000)
print("  xyr FT  cells:",[hex(struct.unpack_from('<I',d,o+4*k)[0]) for k in range(3)])
