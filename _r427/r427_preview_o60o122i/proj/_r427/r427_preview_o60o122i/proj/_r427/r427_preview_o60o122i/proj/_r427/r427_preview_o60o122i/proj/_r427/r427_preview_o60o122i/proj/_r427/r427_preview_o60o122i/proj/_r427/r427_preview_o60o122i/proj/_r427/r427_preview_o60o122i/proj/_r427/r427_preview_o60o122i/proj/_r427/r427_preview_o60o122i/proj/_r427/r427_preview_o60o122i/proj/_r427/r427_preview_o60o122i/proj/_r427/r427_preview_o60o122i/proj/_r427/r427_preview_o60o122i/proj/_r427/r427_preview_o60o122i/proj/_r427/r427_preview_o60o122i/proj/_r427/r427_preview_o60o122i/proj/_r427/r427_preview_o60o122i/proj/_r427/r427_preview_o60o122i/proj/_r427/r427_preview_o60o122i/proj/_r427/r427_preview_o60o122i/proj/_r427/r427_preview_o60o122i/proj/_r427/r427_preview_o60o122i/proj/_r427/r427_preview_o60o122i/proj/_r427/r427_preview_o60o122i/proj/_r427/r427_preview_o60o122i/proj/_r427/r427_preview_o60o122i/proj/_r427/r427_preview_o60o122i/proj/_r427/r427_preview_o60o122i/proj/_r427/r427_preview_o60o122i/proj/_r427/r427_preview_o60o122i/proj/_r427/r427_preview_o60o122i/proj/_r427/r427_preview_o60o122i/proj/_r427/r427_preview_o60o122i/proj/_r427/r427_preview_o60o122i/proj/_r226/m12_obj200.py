import capstone,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
LO,HI=0x7c2000,0x7c2d00
ins=list(md.disasm(data[f2o(LO):f2o(HI)],LO))
# find entry of fn containing 0x7c2bff
starts=[]
for k,i in enumerate(ins):
    if i.mnemonic.startswith('ret'):
        j=k+1; n=0
        while j<len(ins) and ins[j].mnemonic=='nop': n+=1; j+=1
        if n>=1 and j<len(ins): starts.append(ins[j].address)
prev=[x for x in starts if x<=0x7c2bff]
ent=prev[-1] if prev else None
print("entry of fn containing 0x7c2bff:", '%08x'%ent if ent else 'NONE')
# all writes to ebx in that fn up to 0x7c2bff
print("=== ebx writes in fn body (entry..0x7c2bff) ===")
for i in md.disasm(data[f2o(ent):f2o(0x7c2bff)+6],ent):
    if re.search(r'\bebx\b', i.op_str) and (i.op_str.startswith('ebx') or ', ebx' in i.op_str):
        print("  %08x %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== first 40 insns of that fn ===")
for i in list(md.disasm(data[f2o(ent):f2o(ent)+160],ent))[:40]:
    print("  %08x %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
