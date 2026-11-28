import capstone, json
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
LO,HI=0x7be6a0,0x7be82f
seq=[i for i in md.disasm(data[f2o(LO):f2o(HI)],LO)]
idx={i.address:n for n,i in enumerate(seq)}
def sim(f2,f3,f108,f80,fea):
    S={'0x77c':None,'0x780':None,'0x784':0x7bf220,'0x788':0x7bf220}
    eax=None; ecx=0; ZF=False; pc=LO; steps=0
    while steps<300:
        steps+=1
        if pc not in idx:
            if pc==0x7be82a: 
                pc=0x7be82a
                continue
            return S,('leave',hex(pc))
        i=seq[idx[pc]]; m,o=i.mnemonic,i.op_str; nxt=i.address+i.size
        if m=='ret': return S,('ret',hex(i.address))
        if o=='ch, byte ptr [esi + 0xf2]': ecx=(ecx&~0xff00)|((f2&0xff)<<8)
        elif o=='cl, byte ptr [esi + 0xf3]': ecx=(ecx&~0xff)|(f3&0xff)
        elif o=='cl, byte ptr [esi + 0x108]': ecx=(ecx&~0xff)|f108
        elif o=='cl, byte ptr [esi + 0xea]': ecx=(ecx&~0xff)|fea
        elif o=='ecx, ecx': ecx=0
        elif o=='eax, 0x7bf220': eax=0x7bf220
        elif o=='eax, dword ptr [esi + 0x80]': eax=None
        elif o=='al, 0xffffffff': eax=0xffffffff if eax is None else (eax|0xffffffff)
        elif m=='mov' and o.startswith('dword ptr [esi + 0x7'):
            off='0x'+o[19:o.index(']')]; val=o.split(', ')[1]
            S[off]= int(val,16) if val.startswith('0x') else eax
        elif m=='sub' and o.startswith('ecx, '): ecx-=int(o.split(', ')[1],0); ZF=(ecx==0)
        elif m=='dec' and o=='ecx': ecx-=1; ZF=(ecx==0)
        if m=='test' and o.startswith('al, '): ZF=((f80&int(o.split(', ')[1],0))==0)
        elif m=='test' and o=='cl, cl': ZF=((ecx&0xff)==0)
        elif m=='test' and o.startswith('cl, '): ZF=(((ecx&0xff)&int(o.split(', ')[1],0))==0)
        elif m=='cmp' and o.startswith('cl, '): ZF=((ecx&0xff)==int(o.split(', ')[1],0))
        if m=='je': pc=int(o,16) if ZF else nxt
        elif m=='jne': pc=int(o,16) if not ZF else nxt
        elif m=='jmp': pc=int(o,16)
        else: pc=nxt
    return S,('timeout',)
def f(v): return ('%08x'%v) if isinstance(v,int) else 'PLACEHOLDER-eax-unset'
rows={}
for f2,f3 in ((4,2),(4,4)):
    for f108 in (0,1,4,2,3,0xff):
        for f80 in (0x00,0x40,0x80,0xc0,0x01,0xc1):
            for fea in (0x00,0x04):
                S,end=sim(f2,f3,f108,f80,fea)
                rows[(f2,f3,f108,f80,fea)]=(f(S['0x77c']),f(S['0x780']),f(S['0x784']),f(S['0x788']),end[0]+':'+end[1])
print("key=f2f3  0x108  0x80  0xea | 0x77c     0x780     0x784     0x788     end")
seen=set()
for k in sorted(rows):
    f2,f3,f108,f80,fea=k
    sig=(f108,f80&0xc0,fea&4)+rows[k][2:]
    if sig in seen: continue
    seen.add(sig)
    print("0x%02x%02x    %-5d 0x%02x  0x%02x | %-9s %-9s %-9s %-9s %s"%(f2,f3,f108,f80,fea,*rows[k]))
print("\ndistinct signatures:",len(seen),"of",len(rows),"probes")
# assertions
R=[]
def chk(n,c,e=''):
    R.append((n,c)); print(("  PASS " if c else "  FAIL ")+n+(("  "+str(e)) if e else ''))
def rely(v):
    return {(k[3]&1) : v[k] for k in v if k[2] in (0,1,4) and k[4] in (0,4)}
p0={(rows[k][0],rows[k][1]) for k in rows if (k[3]&1)==0}
p1={(rows[k][0],rows[k][1]) for k in rows if (k[3]&1)==1}
chk("byte[0x80] bit0=0 -> slot pair (0x7bea40,0x7bf0b0)", p0=={('007bea40','007bf0b0')}, p0)
chk("byte[0x80] bit0=1 -> slot pair (0x7bf140,0x7bf190)", p1=={('007bf140','007bf190')}, p1)
key404={(k[2],k[3]&0xc0,k[4]):rows[k][2:] for k in rows if k[0]==4 and k[1]==4}
key402={(k[2],k[3]&0xc0,k[4]):rows[k][2:] for k in rows if k[0]==4 and k[1]==2}
chk("key 0x404 / 0x108=4 -> (0x7c3d60,0x7c3eb0)", key404[(4,0,0)][:2]==('007c3d60','007c3eb0'), key404[(4,0,0)])
chk("key 0x404 / 0x108=1 -> (0x7c6fc8,0x7c39c0)", key404[(1,0,0)][:2]==('007c6fc8','007c39c0'), key404[(1,0,0)])
chk("key 0x404 / 0x108=0 / 0xea.bit2=0 / 0x80.bit6=1 -> (0x7c6e94, placeholder)",
    key404[(0,0x40,0)][:2]==('007c6e94','007bf220'), key404[(0,0x40,0)])
chk("key 0x404 / 0x108=0 / 0xea.bit2=1 / 0x80.bit7=1 -> (0x7c6dd6,0x7c4b80)", key404[(0,0x80,4)][:2]==('007c6dd6','007c4b80'), key404[(0,0x80,4)])
chk("key 0x404 / 0x108=0 / 0xea.bit2=1 / 0x80=0x40 -> (0x7c6dd6,0x7c4f90)", key404[(0,0x40,4)][:2]==('007c6dd6','007c4f90'), key404[(0,0x40,4)])
chk("key 0x404 / 0x108=0 / 0xea.bit2=1 / 0x80=0x00 -> (0x7c6dd6,0x7c4730)", key404[(0,0,4)][:2]==('007c6dd6','007c4730'), key404[(0,0,4)])
chk("key 0x402 / 0x108=4 -> (0x7c4260,0x7c43a0)", key402[(4,0,0)][:2]==('007c4260','007c43a0'), key402[(4,0,0)])
chk("key 0x402 / 0x108=0 / 0xea.bit2=1 / 0x80.bit7=1 -> (0x7c6d40,0x7c57d0)", key402[(0,0x80,4)][:2]==('007c6d40','007c57d0'), key402[(0,0x80,4)])
chk("key 0x402 / 0x108=0 / 0xea.bit2=1 / 0x80=0x40 -> (0x7c6d40,0x7c53a0)", key402[(0,0x40,4)][:2]==('007c6d40','007c53a0'), key402[(0,0x40,4)])
chk("all non-matching 0x108 -> both slots keep placeholder 0x7bf220 and return -1 at 0x7be82e",
    all(rows[k][2]=='007bf220' and rows[k][3]=='007bf220' and rows[k][4]=='ret:0x7be82e'
        for k in rows if k[2] in (2,3,0xff)), [rows[k][2:] for k in rows if k[2]==0xff][:2])
# every registry imm32 site must appear exactly once in the simulated outcome set
imm=set()
for k in rows:
    for x in rows[k][2:4]:
        if x.startswith('00'): imm.add(x)
print("\n registry values reachable by simulation:",sorted(imm))
print(" expected 16 code targets + 1 placeholder:")
EXP={'007c3d60','007c3eb0','007c6fc8','007c39c0','007c6dd6','007c4b80','007c4f90','007c4730',
     '007c6e94','007c4260','007c43a0','007c6d40','007c57d0','007c53a0','007bf220'}
chk("simulation reaches exactly the 14 decoder targets + placeholder", imm==EXP, sorted(imm^EXP))
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
json.dump({'rows':{'|'.join(map(str,k)):v for k,v in rows.items()}},open('_r225/m24_table.json','w'),indent=0)
