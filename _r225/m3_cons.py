import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dis(lo,hi,tag):
    print("=== %s [0x%x,0x%x) ==="%(tag,lo,hi))
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x  %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print()
dis(0x7c2ec0,0x7c2f40,'consumer A 0x7c2f17')
dis(0x7c2fc0,0x7c3040,'consumer B 0x7c301c')
dis(0x7c3760,0x7c37f0,'consumer C 0x7c37c7')
# enclosing funcs: find preceding padding/ret boundary for each consumer
def func_start(a):
    p=a
    for k in range(a-f2o(0),0,-1):
        pass
    return None
# scan backwards for byte boundary: find nearest 0xcc/0x90 run >=2 before a
def back(a,limit=0x800):
    lo=a-limit
    b=data[f2o(lo):f2o(a)]
    # find last occurrence of run of >=3 cc or 90 or aligned 90+8bff
    import re
    best=None
    for m in re.finditer(rb'(\xcc{2,}|\x90{2,}\x8b\xff|\x8b\xff\x90{2,}|(?:\x90\x90)+\x8b\xff)',b):
        best=lo+m.end()
    return best
for c in (0x7c2f17,0x7c301c,0x7c37c7):
    bs=back(c)
    print("consumer %08x func-start candidate %s"%(c,('%08x'%bs) if bs else 'None'))
print()
for t in (0x7bea40,0x7bf140,0x7bf0b0,0x7bf190):
    print("target %08x first 40B %s"%(t,data[f2o(t):f2o(t)+40].hex()))
print()
# byte-diff of the twin bodies: assume lengths L; try L=0x100
for a,b,L in ((0x7bea40,0x7bf140,0x100),(0x7bf0b0,0x7bf190,0x100),(0x7bf0b0,0x7bf190,0x200)):
    A=data[f2o(a):f2o(a)+L]; B=data[f2o(b):f2o(b)+L]
    d=[k for k in range(L) if A[k]!=B[k]]
    print("diff %08x vs %08x L=0x%x -> %d differing bytes, first 16 %s"%(a,b,L,len(d),['%02x'%k for k in d[:16]]))
