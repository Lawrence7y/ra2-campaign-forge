import capstone,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("=== 0x7be5d0 head 40 ===")
for i in list(md.disasm(data[f2o(0x7be5d0):f2o(0x7be5d0)+140],0x7be5d0))[:40]:
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== callers of 0x7c2590 (aligned rel32) ===")
arr=[]
addr=0x401000
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],i[3] or ''
        if mn in ('call','jmp') and ops.strip()=='0x7c2590': arr.append(a)
    addr=end
print("  count",len(arr),['%08x'%x for x in arr])
for a in arr:
    print("--- site %08x context" % a)
    for i in md.disasm(data[f2o(a)-16:f2o(a)+16],a-16):
        print("    %08x %-14s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
