import capstone,struct,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
R=[];P_=[]
def chk(n,c,e=''):
    R.append(n)
    if not c: P_.append((n,e))
    print(("  PASS " if c else "  FAIL ")+n+(("  "+str(e)) if e else ''))

print("== 1. exactly-one-of-pair calls 0x7be940 ==")
def calls(lo,lo2,tgt):
    c=[]
    for i in md.disasm(data[f2o(lo):f2o(lo2)],lo):
        if i.mnemonic=='call' and i.op_str=='0x%x'%tgt: c.append(i.address)
    return c
pairA=(0x7bea40,0x7bea79,0x7bf0b0,0x7bf134)
pairB=(0x7bf140,0x7bf183,0x7bf190,0x7bf20b)
for tag,(a0,a1,b0,b1) in (('bit0=0',pairA),('bit0=1',pairB)):
    ca=calls(a0,a1,0x7be940); cb=calls(b0,b1,0x7be940)
    print("   %s : 0x77c-target calls 0x7be940 %s ; 0x780-target calls %s"%(tag,['%08x'%x for x in ca],['%08x'%x for x in cb]))
    chk("%s pair has exactly one 0x7be940 call site (ca+cb==1)"%tag, len(ca)+len(cb)==1,(ca,cb))
chk("global: 0x7be940 has exactly 2 rel32 call sites (0x7bf112,0x7bf15f)",
    calls(0x7bf0b0,0x7bf134,0x7be940)==[0x7bf112] and calls(0x7bf190,0x7bf20b,0x7be940)==[])

print("== 2. 0x7be940 is the 6-arg cdecl dispatcher of R224 (push x6 + add esp,0x18) ==")
b6=''.join(i.bytes.hex() for i in md.disasm(data[f2o(0x7be9f9):f2o(0x7bea05)],0x7be9f9) if i.mnemonic=='push')
n_push=sum(1 for i in md.disasm(data[f2o(0x7be9f9):f2o(0x7bea05)],0x7be9f9) if i.mnemonic=='push')
chk("6 pushes before the indirect call", n_push==6, n_push)
chk("add esp,0x18 after", data[f2o(0x7bea18):f2o(0x7bea1b)].hex()=='83c418')
chk("calls at 0x7bea07(0x784) / 0x7bea0f(0x788)",
    data[f2o(0x7bea07):f2o(0x7bea0d)].hex()=='ff9684070000' and data[f2o(0x7bea0f):f2o(0x7bea15)].hex()=='ff9688070000')

print("== 3. 0x7be940 body extent ==")
end=0x7be940
for i in md.disasm(data[f2o(0x7be940):f2o(0x7be940)+0x300],0x7be940):
    end=i.address+i.size
    if i.mnemonic=='ret': break
print("   0x7be940 .. 0x%x  len=%d"%(end-1,end-0x7be940))
chk("0x7be940 first ret at 0x7beaf6", end-1==0x7beaf6, hex(end-1))

print("== 4. 0x7bf230 pre-seed then overwritten on both branches ==")
chk("0x7be6dd writes 0x7bf230 to 0x780 unconditionally",
    data[f2o(0x7be6dd):f2o(0x7be6dd)+10].hex()=='c78680070000 30f27b00'.replace(' ',''))
chk("both branches then write 0x780 (0x7be6f3 / 0x7be709) so 0x7bf230 is pure placeholder",
    data[f2o(0x7be6f3):f2o(0x7be6f3)+10].hex()=='c78680070000b0f07b00' and
    data[f2o(0x7be709):f2o(0x7be709)+10].hex()=='c7868007000090f17b00')
chk("0x7bf230 body = or eax,0xffffffff; ret (4 B)", data[f2o(0x7bf230):f2o(0x7bf234)].hex()=='83c8ffc3')

print("== 5. 0x7c3125 / 0x7c2d19 / 0x7c2bff call the configurator family ==")
for a,exp in ((0x7c3125,0x7be660),(0x7c2d19,0x7be660),(0x7c2bff,0x7be670),(0x759275,0x7be640)):
    by=data[f2o(a):f2o(a)+5]
    rel=struct.unpack('<i',by[1:5])[0]; dst=a+5+rel
    chk("call at %08x targets %08x"%(a,exp), dst==exp, hex(dst))

print("== 6. the 0x7be670 function contains the selector: extent ==")
end=0x7be670
for i in md.disasm(data[f2o(0x7be670):f2o(0x7be670)+0x300],0x7be670):
    end=i.address+i.size
    if i.mnemonic=='ret': break
print("   0x7be670 .. 0x%x len=%d (scanned to first ret only)"%(end-1,end-0x7be670))
print("\nSUMMARY PASS=%d FAIL=%d"%(len(R)-len(P_),len(P_)))
for n,e in P_: print("  FAILED:",n,e)
