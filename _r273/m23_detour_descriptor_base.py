import struct
d=open('ra2bench/gamemd.exe','rb').read()
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def r2o(va):
    for n,v0,vs,pr,rs in SEC:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
print("=== resolve the OFT/Name/FT value form per descriptor ===")
newb=r2o(0xb955c0)
def cstr(va):
    o=r2o(va)
    if o is None: return ('UNMAPPED %#x'%va)
    e=d.index(b'\0',o)
    return d[o:e].decode('latin1')
print(" %-3s %-12s %-12s %-12s | OFT as VA | OFT as RVA | Name as VA | Name as RVA | FT as VA | FT as RVA"%('i','OFT','Name','FT'))
for i in range(16):
    oft,ts,fc,name,ft=struct.unpack_from('<5I',d,newb+20*i)
    if oft==0 and name==0: print(" [%d] terminator"%i); break
    oftv = cstr(oft) if r2o(oft) else '-'
    oftr = cstr(oft+0x400000) if r2o(oft+0x400000) else '-'
    nv   = cstr(name) if r2o(name) else '-'
    nr   = cstr(name+0x400000) if r2o(name+0x400000) else '-'
    ftv  = 'mapped' if r2o(ft) else '-'
    ftr  = 'mapped' if r2o(ft+0x400000) else '-'
    print(" [%2d] %#010x %#010x %#010x | %-10s | %-10s | %-10s | %-10s | %-8s | %-8s"%(
        i,oft,name,ft,(oftv or '-')[:10],(oftr or '-')[:10],(nv or '-')[:10],(nr or '-')[:10],ftv,ftr))
print("\n=== decisive: which form makes ALL fields resolve, per descriptor ===")
for i in range(16):
    oft,ts,fc,name,ft=struct.unpack_from('<5I',d,newb+20*i)
    if oft==0 and name==0: break
    va_ok = r2o(name) is not None and r2o(oft) is not None and r2o(ft) is not None
    rva_ok= r2o(name+0x400000) is not None and r2o(oft+0x400000) is not None and r2o(ft+0x400000) is not None
    print("  [%2d] VA-form all-mapped=%s   RVA-form all-mapped=%s"%(i,va_ok,rva_ok))
