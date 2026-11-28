import capstone,re,collections
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
TEXT_LO,TEXT_HI=0x401000,0x7e1000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
F=[0x6dc,0x1a0,0x1a4,0x6e0,0x6e8,0x6f0]
pat={k:re.compile(r'\[([a-z][a-z0-9]*)\+0x%x\]'%k) for k in F}
W=collections.defaultdict(list); R=collections.defaultdict(list)
n=0;addr=TEXT_LO;CH=0x10000
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        n+=1; z=(i[3] or '').replace(' ','')
        if ',' not in z: continue
        dst=z.split(',')[0]
        for k,rx in pat.items():
            m=rx.search(z)
            if not m: continue
            rec=(i[0],i[1],m.group(1),i[2]+' '+(i[3] or ''))
            (W if m.group(0) in dst else R)[k].append(rec)
    addr=end
print("TOTAL",n)
for k in F:
    print("\n=== +0x%x  W=%d  R=%d ==="%(k,len(W[k]),len(R[k])))
    for a,by,reg,s in W[k]:
        print("   [W:%s] %08x %-18s %s"%(reg,a,by,s))
print()
print("=== indirect call/jmp through +0x6dc / +0x1a0 / +0x6e0 / +0x6e8 / +0x6f0 ===")
for k in F:
    for a,by,reg,s in R[k]:
        if s.startswith(('call','jmp')): print("   +0x%-4x %08x %s"%(k,a,s))
print()
print("=== byte[reg+0x80] bit0 tests and imm writes with bit0 set ===")
pat80=re.compile(r'\[([a-z][a-z0-9]*)\+0x80\]')
T=[];Wr=[]
addr=TEXT_LO
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        z=(i[3] or '').replace(' ','')
        if '0x80]' not in z: continue
        m=pat80.search(z)
        if not m: continue
        s=i[2]+' '+(i[3] or '')
        if s.startswith('test byte ptr'):
            if z.endswith(',1') or z.endswith(',0x1'): T.append((i[0],s))
        if s.startswith(('or byte ptr','and byte ptr','mov byte ptr')) and ',' in z:
            dst=z.split(',')[0]
            if m.group(0) in dst:
                Wr.append((i[0],s))
    addr=end
print("  test byte[+0x80],1 :",len(T))
for a,s in T: print("     %08x %s"%(a,s))
print("  byte writes to +0x80:",len(Wr))
for a,s in Wr[:40]: print("     %08x %s"%(a,s))
