import capstone, itertools
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
BLK_LO,BLK_HI=0x7be6a0,0x7be82f
seq=[i for i in md.disasm(data[f2o(BLK_LO):f2o(BLK_HI)],BLK_LO)]
idx={i.address:n for n,i in enumerate(seq)}
R=[]
def chk(n,c,e=''):
    R.append((n,c,e)); print(("  PASS " if c else "  FAIL ")+n+(("  "+str(e)) if e else ''))
def sim(f108,f80,fea,f2,f3):
    S={'0x77c':None,'0x780':None,'0x784':0x7bf220,'0x788':0x7bf220}
    eax=None; ecx=0; ZF=False; pc=BLK_LO; steps=0; out=None
    while steps<300:
        steps+=1
        if pc not in idx: return S,('leave',hex(pc))
        i=seq[idx[pc]]; m,o=i.mnemonic,i.op_str; nxt=i.address+i.size
        if m=='ret': return S,('ret',hex(i.address))
        if m=='mov' and o=='ch, byte ptr [esi + 0xf2]': ecx=(ecx&~0xff00)|((f2&0xff)<<8)
        elif m=='mov' and o=='cl, byte ptr [esi + 0xf3]': ecx=(ecx&~0xff)|(f3&0xff)
        elif m=='xor' and o=='ecx, ecx': ecx=0
        elif m=='mov' and o=='eax, 0x7bf220': eax=0x7bf220; S['0x784']=0x7bf220; S['0x788']=0x7bf220
        elif m=='mov' and o.startswith('dword ptr [esi + 0x7'):
            off='0x'+o[19:o.index(']')]; val=o.split(', ')[1]
            S[off]=int(val,16) if val.startswith('0x') else ('<reg %s>'%val)
        elif m=='mov' and o=='eax, dword ptr [esi + 0x80]': eax=None
        elif m=='sub' and o.startswith('ecx, '): ecx-=int(o.split(', ')[1],0); ZF=(ecx==0)
        elif m=='dec' and o=='ecx': ecx-=1; ZF=(ecx==0)
        elif m=='mov' and o=='cl, byte ptr [esi + 0x108]': ecx=(ecx&~0xff)|f108; 
        elif m=='mov' and o=='cl, byte ptr [esi + 0xea]': ecx=(ecx&~0xff)|fea
        elif m=='mov' and o=='al, byte ptr [esi + 0x108]': pass
        elif m=='test' and o.startswith('al, 0x'):
            pass
        if m=='test' and o.startswith('al, '):
            imm=int(o.split(', ')[1],0)
            ZF=(((f80 if pc<0x7be782 else f80)&imm)==0)
        elif m=='test' and o=='cl, cl': ZF=((ecx&0xff)==0)
        elif m=='cmp' and o.startswith('cl, '): ZF=((ecx&0xff)==int(o.split(', ')[1],0))
        if m=='je': pc=int(o,16) if ZF else nxt
        elif m=='jne': pc=int(o,16) if not ZF else nxt
        elif m=='jmp': pc=int(o,16)
        elif m=='ret': return S,('ret',hex(i.address))
        else: pc=nxt
    return S,('timeout',)
print("=== A. selector key derivation (bytes 0xf2/0xf3 -> ecx) ===")
chk("0x7be6a7 xor ecx,ecx", data[f2o(0x7be6a7):f2o(0x7be6a7)+2].hex()=='33c9')
chk("0x7be6b8 mov ch,byte[esi+0xf2]", data[f2o(0x7be6b8):f2o(0x7be6b8)+6].hex()=='8aaef2000000')
chk("0x7be6c3 mov cl,byte[esi+0xf3]", data[f2o(0x7be6c3):f2o(0x7be6c3)+6].hex()=='8a8ef3000000')
print("   => ecx = (byte[obj+0xf2]<<8) | byte[obj+0xf3]")
print()
rows=[]
for f108 in (0,1,2,4,0xff):
    for f80 in (0x00,0x01,0x40,0x80,0xc0,0xc1):
        for fea in (0x00,0x04):
            for f2,f3 in ((4,2),(4,4),(4,3),(0,2)):
                S,end=sim(f108,f80,fea,f2,f3)
                rows.append((f2,f3,f108,f80,fea,S['0x77c'],S['0x780'],S['0x784'],S['0x788'],end))
def f(v): return v if isinstance(v,str) else ('%08x'%v)
print("%-4s %-4s %-5s %-5s %-5s %-10s %-10s %-10s %-10s %s"%('f2','f3','0x108','0x80','0xea','0x77c','0x780','0x784','0x788','end'))
seen=set()
for r in rows:
    key=r
    if key in seen: continue
    seen.add(key)
    print("%-4d %-4d %-5d 0x%02x  0x%02x  %-10s %-10s %-10s %-10s %s"%(r[0],r[1],r[2],r[3],r[4],f(r[5]),f(r[6]),f(r[7]),f(r[8]),r[9]))
print("\n  distinct rows:",len(seen),"of",len(rows))
print("\n=== B. slot-pair (0x77c,0x780) depends ONLY on byte[0x80] bit0 ===")
p0=[(r[3],f(r[5]),f(r[6])) for r in rows if (r[3]&1)==0]
p1=[(r[3],f(r[5]),f(r[6])) for r in rows if (r[3]&1)==1]
chk("all even 0x80 -> (0x7bea40,0x7bf0b0)", all(x[1]=='007bea40' and x[2]=='007bf0b0' for x in p0), set((x[1],x[2]) for x in p0))
chk("all odd  0x80 -> (0x7bf140,0x7bf190)", all(x[1]=='007bf140' and x[2]=='007bf190' for x in p1), set((x[1],x[2]) for x in p1))
print("\n=== C. 0x784/0x788 depend on (f2,f3,0x108,0x80 bit7/bit6, 0xea bit2) ===")
key=lambda r:(r[0],r[1],r[2],r[3]&0xc0,r[4]&4)
groups={}
for r in rows: groups.setdefault(key(r),set()).add((f(r[7]),f(r[8])))
multi={k:v for k,v in groups.items() if len(v)>1}
chk("no (f2,f3,0x108,0x80[7:6],0xea[2]) group has two different slot outcomes", not multi, multi)
for k in sorted(groups, key=lambda x:(x[0],x[1],x[2],x[3],x[4])):
    print("   f2=%d f3=%d 0x108=%-3d 0x80[7:6]=0x%02x 0xea[2]=%d -> %s"%(k[0],k[1],k[2],k[3],k[4]>>2,sorted(groups[k])))
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
