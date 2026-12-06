import capstone,hashlib,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def printable(v):
    b=struct.pack('<I',v)
    return all(0x20<=c<0x7f for c in b)
print("=== FourCC-like cmp/mov immediates inside factory 0x7c2590..0x7c2c54 ===")
for i in md.disasm(data[f2o(0x7c2590):f2o(0x7c2c54)],0x7c2590):
    if i.op_str and i.op_str.startswith('eax, 0x'):
        try: v=int(i.op_str.split(', ')[1],16)
        except: continue
        if 0x20202020<=v<=0x7f7f7f7f and printable(v):
            print("   %08x %-14s %-6s %s   = %r"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str,struct.pack('<I',v)))
print()
print("=== same style scan over whole .text for FourCC cmp imm (count + list in 0x7b0000..0x7e1000) ===")
h=[]
addr=0x7b0000
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '')
        if mn in ('cmp','mov') and ', 0x' in ops:
            try: v=int(ops.rsplit(', ',1)[1],16)
            except: continue
            if 0x20202020<=v<=0x7f7f7f7f and printable(v):
                h.append((a,mn,ops,struct.pack('<I',v)))
    addr=end
print("  count",len(h))
for a,mn,ops,b in h[:40]: print("   %08x %-4s %-28s %r"%(a,mn,ops,b))
