import capstone,re,collections,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
TEXT_LO,TEXT_HI=0x401000,0x7e1000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def ctx(a,before=8,after=4):
    lo=max(TEXT_LO,a-40)
    out=[]
    for i in md.disasm(data[f2o(lo):f2o(a)+64],lo):
        if a-24<=i.address<=a+24: out.append((i.address,i.mnemonic+' '+i.op_str,i.bytes.hex()))
    return out
print("### context of byte[+0x108] readers ###")
for a in (0x7bd6da,0x7be512,0x7c312a):
    print("--- 0x%x ---"%a)
    for ad,s,by in ctx(a): print("   %08x %-14s %s"%(ad,by,s))
print()
print("### rel32 callers of the registrant region (targets in 0x7be600..0x7be6b0) ###")
hits=[]
addr=TEXT_LO; CH=0x10000
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        if i[2] in ('call','jmp'):
            t=i[3]
            if t.startswith('0x'):
                try: v=int(t,16)
                except: continue
                if 0x7be600<=v<0x7be6b0: hits.append((i[0],i[1],i[2]+' '+t))
    addr=end
print(" hits:",len(hits))
for h in hits: print("   %08x %-14s %s"%h)
print()
print("### writes covering byte offset 0xea: [reg+0xe8] dword / [reg+0xe9] word / [reg+0xea] any ###")
pat=re.compile(r'\[([a-z][a-z0-9]*)\+0x(e8|e9|ea)\]')
W=[]
addr=TEXT_LO
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        z=(i[3] or '').replace(' ','')
        if ',' not in z: continue
        dst=z.split(',')[0]
        m=pat.search(z)
        if m and m.group(0) in dst:
            W.append((i[0],m.group(1),m.group(2),i[2]+' '+(i[3] or '')))
    addr=end
for w in W: print("   %08x base=%-4s off=0x%s  %s"%w)
print(" total",len(W))
