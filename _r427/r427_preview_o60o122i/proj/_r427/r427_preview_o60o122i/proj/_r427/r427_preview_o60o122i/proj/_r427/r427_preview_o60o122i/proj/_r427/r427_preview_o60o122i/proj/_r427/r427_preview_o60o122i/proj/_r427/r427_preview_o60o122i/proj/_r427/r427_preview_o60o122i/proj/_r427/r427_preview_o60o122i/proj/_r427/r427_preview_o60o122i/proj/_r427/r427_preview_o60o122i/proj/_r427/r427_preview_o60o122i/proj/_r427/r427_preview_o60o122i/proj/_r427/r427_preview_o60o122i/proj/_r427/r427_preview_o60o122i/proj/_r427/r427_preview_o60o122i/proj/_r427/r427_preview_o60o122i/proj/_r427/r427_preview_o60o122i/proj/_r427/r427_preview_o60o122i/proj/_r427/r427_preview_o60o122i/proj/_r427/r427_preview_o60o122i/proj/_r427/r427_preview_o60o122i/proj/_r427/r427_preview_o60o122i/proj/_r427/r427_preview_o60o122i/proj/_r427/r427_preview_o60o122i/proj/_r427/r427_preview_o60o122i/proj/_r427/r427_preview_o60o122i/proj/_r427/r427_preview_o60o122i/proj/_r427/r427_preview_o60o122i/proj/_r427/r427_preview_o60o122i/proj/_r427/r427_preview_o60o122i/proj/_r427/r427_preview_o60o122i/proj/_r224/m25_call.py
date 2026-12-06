import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
for lo,hi,lab in ((0x7be980,0x7bea40,'indirect call site 0x7bea07/0x7bea0f'),
                  (0x7be690,0x7be712,'function entry with imm32 stores')):
    print("===== %s ====="%lab)
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x  %-22s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print()
# rel32 callers of the two enclosing functions
rel={}
i=0;n=len(buf)
while i<n-5:
    if buf[i] in (0xE8,0xE9):
        src=TVA+i; rel[src]=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff; i+=5; continue
    i+=1
def fwd(a):
    # walk back to prologue-ish start: last int3/ret boundary before a
    p=a
    while p>TVA:
        if data[f2o(p-1)] in (0xC3,0xCC): return p
        p-=1
    return None
for x in (0x7bea07,0x7be709,0x7be830):
    s=fwd(x)
    print("site 0x%x -> enclosing entry 0x%x ; rel32 callers=%s"%(x,s if s else 0,
        [hex(h) for h,v in rel.items() if s and v==s]))
