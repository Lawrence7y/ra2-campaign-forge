import struct,hashlib,capstone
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
# the getter cluster + neighbors
TG=[0x7c35c0,0x7c3670,0x7c3690,0x7c36c0,0x7c36d0,0x7c36f0,0x7c3710,0x7c3740,0x7c3750,0x7c37f0,0x7c2d00]
print("=== dword occurrences per getter/method candidate ===")
for t in TG:
    h=find_dword(t)
    print("  %08x -> %d %s"%(t,len(h),[("%s@%08x"%(n,a)) for n,a in h][:6]))
