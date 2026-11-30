import struct,hashlib
p='ra2bench/gamemd.exe'; d=open(p,'rb').read()
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def r2o(va):
    for n,va0,vs,pr,rs in SEC:
        if va0<=va<va0+vs: return pr+(va-va0)
    return None
def dstr(rva):
    if rva==0: return None
    va=rva+0x400000
    if va<0x400000: return None
    o=r2o(va)
    if o is None: return '<UNMAPPED %#x>'%va
    e=d.index(b'\0',o); return d[o:e].decode('latin1')
print("sha256",hashlib.sha256(d).hexdigest())
print("size",len(d))
print("\n== DD1 descriptors (VA 0xb955c0) ==")
OFTs=[];FTs=[];tot=0
for i in range(16):
    oft,ts,fc,name,ft=struct.unpack_from('<IIIII',d,r2o(0xb955c0)+20*i)
    nm=dstr(name)
    n=0; ftva=ft+0x400000
    while True:
        v=struct.unpack_from('<I',d,r2o(ftva+n*4))[0]
        if v==0: n+=1;break
        n+=1
    tot+=n
    OFTs.append(oft); FTs.append((ft,n))
    print(" [%2d] OFT %#010x Name %#010x %-14s FT %#010x  slots %d  span %#x..%#x"%(i,oft,name,nm,ft,n,ft,ft+4*n))
print(" sum slots (incl terminator) =",tot)
print("\n== OFT region coverage: 0x793148.. ? ==")
lo=min(oft for oft in OFTs); hi=max(oft for oft in OFTs)
print(" OFT targets min %#x max %#x"%(lo,hi))
print(" distinct OFT:",len(set(OFTs)))
print("\n== is 0xd68 the first name string? ==")
print(" dstr(0x793148) =",dstr(0x793148),"  file off",hex(r2o(0x793148+0x400000)))
print(" dstr(0x793d68) =",dstr(0x793d68))
print("\n== IAT coverage check (DD12 rva 0x3e1000 size 0x608) ==")
lo2=min(ft for ft,_ in FTs); hi2=max(ft+4*n for ft,n in FTs)
print(" FT span %#x..%#x  vs IAT %#x..%#x  inside=%s"%(lo2,hi2,0x3e1000,0x3e1000+0x608, lo2>=0x3e1000 and hi2<=0x3e1000+0x608))
covered=[nm for (oft,nm,ft,n) in [(o,dstr(struct.unpack_from('<I',d,r2o(0xb955c0)+20*i+12)[0]),f,nn) for i,(o,(f,nn)) in enumerate(zip(OFTs,FTs))]]
# gap analysis
allr=sorted((ft,n) for ft,n in FTs)
print(" contiguity:",all(allr[k][0]+4*allr[k][1]==allr[k+1][0] for k in range(len(allr)-1)))
print("\n== .detour +0x148 array vs OFT ==")
o=r2o(0xb93c48-0xb93000+0xb93000) if False else r2o(0xb93000+0x148)
vals=[struct.unpack_from('<I',d,o+4*i)[0] for i in range(8)]
print(" +0x148 first 8 dwords:",[hex(v) for v in vals])
print(" +0x148[0] as RVA->va %#x ->"%(vals[0]+0x400000), dstr(vals[0]))
