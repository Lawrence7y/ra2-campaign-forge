import capstone,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("=== A: 0x7c2ea0..0x7c2ed8 (obj+0x80 read in consumer-A) ===")
for i in md.disasm(data[f2o(0x7c2ea0):f2o(0x7c2ed8)],0x7c2ea0):
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== B: writes to [reg+0x80] in 0x7c2000..0x7c4000 (aligned) ===")
n=0
addr=0x7c2000
while addr<0x7c4000:
    end=min(addr+0x8000,0x7c4000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').replace(' ','')
        if mn=='mov' and ops.startswith('dwordptr[') and '+0x80]' in ops and ',e' in ops:
            print("   %08x %-8s %s"%(a,mn,i[3])); n+=1
        if mn in ('or','and','test') and '+0x80]' in ops:
            print("   %08x %-8s %s"%(a,mn,i[3])); n+=1
    addr=end
print("  total",n)
