import capstone, struct, hashlib, re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("gamemd sha256", hashlib.sha256(data).hexdigest())
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dis(lo,hi,tag):
    print("=== %s [0x%x,0x%x) ==="%(tag,lo,hi))
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x  %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print()
dis(0x7be6c0,0x7be760,'slot regs 0x77c/0x780')
dis(0x7be9d0,0x7bea60,'consumer branch near 0x7bea07')
for t in (0x7bea40,0x7bf0b0,0x7bf140,0x7bf190):
    b=data[f2o(t):f2o(t)+32]
    ins=list(md.disasm(data[f2o(t):f2o(t)+48],t))[:4]
    print("target %08x bytes %s" % (t, b.hex()))
    print("   ", ' | '.join('%s %s'%(i.mnemonic,i.op_str) for i in ins))
print()
# full .text lite scan for [reg+0x77c] and [reg+0x780] indirect call/jmp
sec=data[f2o(0x401000):f2o(0x401000)+0x6c0000] if False else None
TEXT_LO,TEXT_HI=0x401000,0x7e1000
hits={0x77c:[],0x780:[],0x784:[],0x788:[]}
mdc=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); mdc.detail=False; mdc.skipdata=False
CH=0x10000
addr=TEXT_LO
tot=0
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    chunk=data[f2o(addr):f2o(end)]
    for i in mdc.disasm_lite(chunk,addr):
        tot+=1
        a=i[0]; mn=i[2]; ops=i[3]
        if mn in ('call','jmp') and ('+0x77c]' in ops or '+0x780]' in ops or '+0x784]' in ops or '+0x788]' in ops):
            for k in hits:
                if '+0x%x]'%k in ops: hits[k].append((a,i[1],mn+' '+ops))
    addr=end
print("lite instr count",tot)
for k,v in hits.items():
    print("+0x%x indirect call/jmp sites: %d"%(k,len(v)))
    for a,by,s in v: print("   %08x %-14s %s"%(a,by,s))
