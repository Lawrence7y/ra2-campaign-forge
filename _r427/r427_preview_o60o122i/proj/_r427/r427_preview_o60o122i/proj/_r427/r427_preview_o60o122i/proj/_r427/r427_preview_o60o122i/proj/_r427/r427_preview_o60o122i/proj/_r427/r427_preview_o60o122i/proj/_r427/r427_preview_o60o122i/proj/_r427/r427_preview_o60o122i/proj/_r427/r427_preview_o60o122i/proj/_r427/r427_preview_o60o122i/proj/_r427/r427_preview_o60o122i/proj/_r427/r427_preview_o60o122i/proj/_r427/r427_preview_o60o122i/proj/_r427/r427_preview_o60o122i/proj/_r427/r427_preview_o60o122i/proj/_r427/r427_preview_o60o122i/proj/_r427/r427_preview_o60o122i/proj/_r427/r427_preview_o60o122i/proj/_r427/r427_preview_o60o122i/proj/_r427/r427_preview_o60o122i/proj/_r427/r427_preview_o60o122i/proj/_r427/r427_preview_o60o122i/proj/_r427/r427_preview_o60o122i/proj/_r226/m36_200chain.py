import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
# who writes [esi+0x200] on the outer object (the container object)?
print("=== writes to [reg+0x200] with dword in [0x759000,0x760000) and [0x7c0000,0x7e1000) ===")
for lo,hi in ((0x759000,0x760000),(0x7c0000,0x7e1000)):
    addr=lo
    while addr<hi:
        end=min(addr+0x8000,hi)
        for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
            a,mn,ops=i[0],i[2],(i[3] or '').replace(' ','')
            if mn in ('mov','lea') and ops.startswith('dwordptr[') and '+0x200]' in ops and ',' in ops:
                print("   %08x %-6s %s"%(a,mn,i[3]))
        addr=end
print()
print("=== the container: who writes [esi+0x200] = returned ptr from factory at 0x7597a0 ===")
for i in md.disasm(data[f2o(0x7597a0):f2o(0x759804)],0x7597a0):
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
