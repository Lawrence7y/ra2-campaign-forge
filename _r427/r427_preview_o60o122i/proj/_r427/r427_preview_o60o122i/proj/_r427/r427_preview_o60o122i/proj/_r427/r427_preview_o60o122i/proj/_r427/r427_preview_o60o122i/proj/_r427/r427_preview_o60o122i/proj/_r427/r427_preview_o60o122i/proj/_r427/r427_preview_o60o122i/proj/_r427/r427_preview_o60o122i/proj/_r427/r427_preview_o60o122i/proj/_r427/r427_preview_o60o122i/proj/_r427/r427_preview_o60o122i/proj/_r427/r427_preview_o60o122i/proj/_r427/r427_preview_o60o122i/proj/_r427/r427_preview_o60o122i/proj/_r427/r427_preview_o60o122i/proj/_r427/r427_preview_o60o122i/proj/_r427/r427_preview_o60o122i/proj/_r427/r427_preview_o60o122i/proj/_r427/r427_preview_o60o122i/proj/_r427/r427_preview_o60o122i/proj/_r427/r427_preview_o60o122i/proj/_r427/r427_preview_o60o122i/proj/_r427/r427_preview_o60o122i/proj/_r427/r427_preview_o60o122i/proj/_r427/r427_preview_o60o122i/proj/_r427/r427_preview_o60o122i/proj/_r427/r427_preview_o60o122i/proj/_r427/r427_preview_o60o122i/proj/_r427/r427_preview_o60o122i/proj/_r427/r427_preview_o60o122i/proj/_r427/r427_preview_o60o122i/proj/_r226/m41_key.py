import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("=== writes to +0xf2 / +0xf3 in [0x7b0000,0x7e1000) ===")
addr=0x7b0000
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').replace(' ','')
        if mn=='mov' and ('+0xf2]' in ops or '+0xf3]' in ops) and ops.split(',')[0].endswith(('+0xf2]','+0xf3]')) and not ops.startswith('ptr[esp'):
            print("   %08x %-6s %s"%(a,mn,i[3]))
        if mn in ('or','and','inc','add') and ('+0xf2]' in ops or '+0xf3]' in ops):
            print("   %08x %-6s %s"%(a,mn,i[3]))
    addr=end
print()
print("=== same for +0x108 (writes) in [0x7b0000,0x7e1000) ===")
addr=0x7b0000
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').replace(' ','')
        if mn=='mov' and '+0x108]' in ops and ops.split(',')[0].endswith('+0x108]'):
            print("   %08x %-6s %s"%(a,mn,i[3]))
    addr=end
print()
print("=== 0x7c35c0 caller 0x7c29a4 context (in factory): field reset before registrar ===")
for i in md.disasm(data[f2o(0x7c29a2):f2o(0x7c29b0)],0x7c29a2):
    print("  %08x %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
