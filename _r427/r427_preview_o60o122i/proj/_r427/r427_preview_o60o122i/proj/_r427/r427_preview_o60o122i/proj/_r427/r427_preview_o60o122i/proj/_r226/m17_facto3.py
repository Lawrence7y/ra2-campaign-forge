import capstone,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
body=list(md.disasm(data[f2o(0x7c2590):f2o(0x7c2c5f)],0x7c2590))
print("insns",len(body))
print("=== stores of ebx to memory (out-param candidate) ===")
for i in body:
    if i.mnemonic=='mov' and ', ebx' in i.op_str and '[' in i.op_str and not i.op_str.startswith('ebx'):
        print("  %08x %-18s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== all [esp+0x14] and [esp+0x1c] and [esp+0x10] accesses ===")
for i in body:
    if re.search(r'\[esp \+ (0x10|0x14|0x1c)\]', i.op_str):
        print("  %08x %-18s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== tail 0x7c2be0..0x7c2c5f ===")
for i in md.disasm(data[f2o(0x7c2be0):f2o(0x7c2c5f)],0x7c2be0):
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
