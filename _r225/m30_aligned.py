import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
R=[]
def chk(n,c,e=''):
    R.append((n,bool(c))); print(("  PASS " if c else "  FAIL ")+n+(("  | "+str(e)) if e!='' else ''))
print("=== verify 0x7c3e8a is a mid-instruction byte ===")
seen=[]
for i in md.disasm(data[f2o(0x7c3e80):f2o(0x7c3e9c)],0x7c3e80):
    seen.append((i.address,i.address+i.size,i.mnemonic+' '+i.op_str))
    print("   %08x..%08x %s %s"%(i.address,i.address+i.size,i.mnemonic,i.op_str))
cover=any(a<0x7c3e8a<b for a,b,_ in seen)
chk("0x7c3e8a is inside an instruction (not a start)", cover)
print()
print("=== instruction-aligned arrival census for a target set ===")
def arrivals(tg):
    out=[]
    addr=0x401000
    while addr<0x7e1000:
        end=min(addr+0x10000,0x7e1000)
        for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
            a,sz,mn,ops=i[0],i[1],i[2],i[3] or ''
            if mn in ('call','jmp','je','jne','jb','jae','ja','jbe','jl','jge','jle','jg','js','jns','jo','jno','jp','jnp','jcxz','jecxz','loop','loope','loopne','jecxz'):
                t=ops.strip()
                if t.startswith('0x'):
                    try: v=int(t,16)
                    except: continue
                    if v in tg: out.append((a,mn,t))
        addr=end
    return out
TG=[0x7bea40,0x7bf140,0x7bf0b0,0x7bf190,0x7bf230]
a5=arrivals(set(TG))
chk("5 slot targets: 0 instruction-aligned arrivals", len(a5)==0, a5)
CT=[0x7be940,0x7bea80,0x7befe0,0x7c3750,0x7c3eb0]
ac=arrivals(set(CT))
print("   controls:",[('%08x'%x[0],x[1],x[2]) for x in ac])
chk("control 0x7be940 has 2 aligned arrivals", len([x for x in ac if x[2]=='0x7be940'])==2)
chk("control 0x7c3750 has 2 aligned arrivals", len([x for x in ac if x[2]=='0x7c3750'])==2)
chk("control 0x7c3eb0 has 0 aligned arrivals (the raw-byte rel8 hit was mid-instruction)",
    len([x for x in ac if x[2]=='0x7c3eb0'])==0)
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
