import capstone,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
# restrict to the object family: [esi/ebx/edi+0x108] byte-width ops in 0x7b0000..0x7d0000
print("=== +0x108 accesses in [0x7b0000,0x7e1000) (the object family region) ===")
addr=0x7b0000; hits=[]
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').replace(' ','')
        if '+0x108]' in ops and any(b in ops for b in ('[esi','[ebx','[edi','[eax','[ecx','[edx')):
            hits.append((a,mn,i[3]))
    addr=end
for a,mn,o in hits: print("  %08x  %-6s %s"%(a,mn,o))
print("  total",len(hits))
print()
print("=== same for +0xea in that region ===")
addr=0x7b0000; h2=[]
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').replace(' ','')
        if '+0xea]' in ops and any(b in ops for b in ('[esi','[ebx','[edi','[eax','[ecx','[edx')):
            h2.append((a,mn,i[3]))
    addr=end
for a,mn,o in h2: print("  %08x  %-6s %s"%(a,mn,o))
print("  total",len(h2))
