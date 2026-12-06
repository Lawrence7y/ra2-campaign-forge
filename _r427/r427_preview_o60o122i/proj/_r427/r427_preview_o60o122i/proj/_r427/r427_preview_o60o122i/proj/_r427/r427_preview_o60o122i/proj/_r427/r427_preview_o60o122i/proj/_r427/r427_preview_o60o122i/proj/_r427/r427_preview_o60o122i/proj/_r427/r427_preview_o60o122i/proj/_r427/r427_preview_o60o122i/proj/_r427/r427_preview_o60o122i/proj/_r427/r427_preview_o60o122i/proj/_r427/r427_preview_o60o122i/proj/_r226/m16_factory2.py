import capstone,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("bytes 0x7c2580..0x7c2590:",data[f2o(0x7c2580):f2o(0x7c2590)].hex())
print("is 0x7c2590 preceded by ret/nop boundary?")
for i in md.disasm(data[f2o(0x7c2570):f2o(0x7c2590)],0x7c2570):
    print("   %08x %-14s %-6s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
# full body up to 0x7c2c60 (next boundary)
body=list(md.disasm(data[f2o(0x7c2590):f2o(0x7c2c60)],0x7c2590))
print("=== 0x7c2590..0x7c2c60: %d insns, last insn %08x %s"%(len(body),body[-1].address,body[-1].mnemonic))
rets=[(i.address,i.mnemonic+' '+i.op_str) for i in body if i.mnemonic.startswith('ret')]
print("  rets:",[('%08x'%a) for a,b in rets])
# stores to out param: after pushes, out param at [esp+0x24]? find any '[' esp + 0x24 ]
print("  stores via [esp+0xNN]:")
for i in body:
    if i.mnemonic=='mov' and i.op_str.startswith('dword ptr [esp') and ', e' in i.op_str:
        print("    %08x %-18s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
# writes to candidate fields of ebx-based object
print("  writes to [ebx+off] / [eax+off] (field init) :")
cnt=0
for i in body:
    if i.mnemonic=='mov' and re.match(r'(byte|dword|word) ptr \[(ebx|eax|ecx)\+0x[0-9a-f]+\]', i.op_str or ''):
        print("    %08x %-18s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); cnt+=1
print("  total",cnt)
