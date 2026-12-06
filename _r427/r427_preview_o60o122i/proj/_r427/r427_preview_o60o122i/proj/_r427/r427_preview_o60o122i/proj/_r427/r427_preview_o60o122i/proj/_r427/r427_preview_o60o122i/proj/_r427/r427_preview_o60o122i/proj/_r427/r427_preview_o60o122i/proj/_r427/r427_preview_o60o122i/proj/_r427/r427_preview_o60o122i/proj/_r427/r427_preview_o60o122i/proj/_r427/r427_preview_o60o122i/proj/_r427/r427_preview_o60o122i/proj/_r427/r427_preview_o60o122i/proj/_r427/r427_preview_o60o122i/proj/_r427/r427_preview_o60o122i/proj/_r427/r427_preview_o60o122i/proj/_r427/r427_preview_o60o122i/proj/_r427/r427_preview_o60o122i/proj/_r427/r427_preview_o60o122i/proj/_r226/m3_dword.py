import struct,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
SECS=[(".text",0x401000,0x1000,0x3e0000),(".rdata",0x7e1000,0x3e1000,0x31000),
      (".data",0x812000,0x412000,0x6c000),(".rsrc",0xb7a000,0x47e000,0x19000),(".detour",0xb93000,0x497000,0x3000)]
def a2o(a):
    for n,va,off,sz in SECS:
        if va<=a<va+sz: return off+(a-va),n
    return None,None
TG=[0x7c2d00,0x7c3750,0x7c3740,0x7c2c60,0x7c30d0]
print("== dword occurrences of candidate entries across all sections ==")
for t in TG:
    pat=struct.pack('<I',t); tot=0; hits=[]
    for n,va,off,sz in SECS:
        seg=data[off:off+sz]; st=0
        while True:
            i=seg.find(pat,st)
            if i<0: break
            tot+=1; hits.append((n,va+i,off+i)); st=i+1
    print("  %08x -> %d hits"%(t,tot), [("%s@%08x"%(n,a) if True else "") for n,a,o in hits][:20])
print()
print("== region around 0x84e7c4 in .data (the value returned by 0x7c3740) ==")
o,n=a2o(0x84e7c4); print("  0x84e7c4 in",n,"off 0x%x"%o)
seg=data[o-0x40:o+0x60]
for k in range(0,len(seg),4):
    v=struct.unpack('<I',seg[k:k+4])[0]
    a=0x84e7c4-0x40+k
    tag=""
    oo,nn=a2o(v)
    if nn and 0x401000<=v<0x7e1000: tag="  -> .text 0x%x"%v
    elif nn: tag="  -> %s"%nn
    print("   %08x  %08x%s%s"%(a,v,"  <<<" if a==0x84e7c4 else "",tag))
