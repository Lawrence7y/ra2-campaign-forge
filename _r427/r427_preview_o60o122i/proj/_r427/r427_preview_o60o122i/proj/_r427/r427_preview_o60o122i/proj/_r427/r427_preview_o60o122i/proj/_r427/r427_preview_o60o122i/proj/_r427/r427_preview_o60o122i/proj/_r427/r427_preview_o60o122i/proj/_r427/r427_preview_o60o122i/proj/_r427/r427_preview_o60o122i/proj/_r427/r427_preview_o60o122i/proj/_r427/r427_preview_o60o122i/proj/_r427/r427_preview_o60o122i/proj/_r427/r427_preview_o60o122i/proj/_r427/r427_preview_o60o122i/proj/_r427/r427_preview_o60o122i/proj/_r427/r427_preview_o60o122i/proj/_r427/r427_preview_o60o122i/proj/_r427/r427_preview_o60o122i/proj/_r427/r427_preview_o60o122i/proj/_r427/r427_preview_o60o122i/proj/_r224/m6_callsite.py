import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dump(a,ln,label):
    print("===== %s (0x%x) ====="%(label,a))
    for i in md.disasm(data[f2o(a):f2o(a)+ln],a):
        print("%08x  %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
dump(0x7c253b,0x50,'second call site 0x7c2557')
# backward jumps targeting 0x7c75a1 / 0x7c771c / 0x7c76e0 / 0x7c76ac inside family
def backjumps(lo,hi):
    res={}
    i=f2o(lo)
    for ins in md.disasm(data[f2o(lo):f2o(hi)],lo):
        if ins.mnemonic.startswith('j'):
            try: t=int(ins.op_str,16)
            except: continue
            if t<ins.address: res.setdefault(t,[]).append((ins.address,ins.mnemonic,ins.op_str))
    return res
bj=backjumps(0x7c7371,0x7c7f20)
print("===== backward jumps inside 0x7c7371 family =====")
for t in sorted(bj): print("  ->%08x : %s"%(t,[(hex(a),m,o) for a,m,o in bj[t]]))
