import struct,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
SECS=[(".text",0x401000,0x1000,0x3e0000),(".rdata",0x7e1000,0x3e1000,0x31000),
      (".data",0x812000,0x412000,0x6c000),(".rsrc",0xb7a000,0x47e000,0x19000),(".detour",0xb93000,0x497000,0x3000)]
def find_dword(t):
    pat=struct.pack('<I',t); out=[]
    for n,va,off,sz in SECS:
        seg=data[off:off+sz]; st=0
        while True:
            i=seg.find(pat,st)
            if i<0: break
            out.append((n,va+i)); st=i+1
    return out
TG=[0x7597a0,0x759940,0x759c30,0x759e10,0x7c2590]
for t in TG:
    h=find_dword(t)
    print("  %08x -> %d %s"%(t,len(h),[("%s@%08x"%(n,a)) for n,a in h][:8]))
print()
print("=== dump any vtable run containing these (32 dwords window) ===")
def sec_bytes(va):
    for n,v,off,sz in SECS:
        if v<=va<v+sz: return data[off+(va-v):off+sz],n,v
    return None,None,None
for t in TG[:4]:
    for n,a in find_dword(t):
        base=a-4*4
        seg,_,_=sec_bytes(base)
        if seg is None: continue
        vals=[struct.unpack('<I',seg[4*k:4*k+4])[0] for k in range(0,12) if 4*k+4<=len(seg)]
        print("  target %08x at %08x (in %s): base-16 run = %s"%(t,a,n,['%08x'%v for v in vals]))
