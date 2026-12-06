import capstone,struct,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
LO,HI=0x7c7371,0x7c7f20
print("=== every memory operand '[ebx + N]' with N>=4 in 0x7c7371 family ===")
for i in md.disasm(data[f2o(LO):f2o(HI)],LO):
    o=i.op_str
    for m in re.finditer(r'\[ebx(?: \+ (0x[0-9a-f]+))?\]',o):
        off=int(m.group(1),16) if m.group(1) else 0
        if off>=4:
            print("  %08x  %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,o))
print()
print("=== who reads/writes dword[obj+0x78c] / [0x7a8] / [0x7ac] / [0x7b0] ? (caller-context fields) ===")
print()
print("=== 0x7c75c1 exit path and 0x7c7d59 (table 0x7c7ef0 idx0) ===")
for a,ln,lab in ((0x7c75b2,0x30,'B2a tail'),(0x7c7d40,0x60,'B2c entry 0x7c7d45+')):
    print("--- %s 0x%x ---"%(lab,a))
    for i in md.disasm(data[f2o(a):f2o(a)+ln],a):
        print("  %08x  %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
