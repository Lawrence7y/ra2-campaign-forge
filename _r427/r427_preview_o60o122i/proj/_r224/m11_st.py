import capstone,struct,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
LO,HI=0x7c7371,0x7c8100
print("=== sites touching [ebx+6] / [ebx] / [ebx+4] / [ebx+0xa] inside family (excluding table bases) ===")
for i in md.disasm(data[f2o(LO):f2o(HI)],LO):
    o=i.op_str
    if '0x87b' in o: continue
    for pat,lbl in ((r'\[ebx \+ 6\]','+6'),(r'\[ebx\]','+0'),(r'\[ebx \+ 4\]','+4'),(r'\[ebx \+ 0xa\]','+0xa')):
        if re.search(pat,o):
            # skip if the instruction also indexes a big table
            print("  %-4s %08x  %-18s %s %s"%(lbl,i.address,i.bytes.hex(),i.mnemonic,o))
            break
print()
print("=== does any code zero the 12-byte state block? scan for 12-byte memset pattern near 0x7c7350 ===")
for i in md.disasm(data[f2o(0x7c7350):f2o(0x7c7371)],0x7c7350):
    print("  %08x  %-18s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== 0x7c7d40..0x7c7d80 (B2c write of ch2 step) ===")
for i in md.disasm(data[f2o(0x7c7d30):f2o(0x7c7d80)],0x7c7d30):
    print("  %08x  %-18s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
