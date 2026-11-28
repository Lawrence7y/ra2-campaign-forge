import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
# Build the complete (branch, 0x108, 0xea bit2, 0x80 bits 7/6) -> (0x784,0x788) truth table
# by simulating the selector code 0x7be6be..0x7be82f
BLK_LO,BLK_HI=0x7be6be,0x7be82f
ins={}
for i in md.disasm(data[f2o(BLK_LO):f2o(BLK_HI)],BLK_LO):
    ins[i.address+ i.size -1]=i
    ins[('s',i.address)]=i
def addr_of_next(a):
    for k in ins:
        if isinstance(k,int) and k>a: return None
    return None
seq=[i for i in md.disasm(data[f2o(BLK_LO):f2o(BLK_HI)],BLK_LO)]
idx={i.address:n for n,i in enumerate(seq)}
def sim(arg, f108, fea, f80):
    slots={0x784:0x7bf220,0x788:0x7bf220}
    ecx=arg; al=f80&0xff; pc=BLK_LO; steps=0
    while steps<200:
        steps+=1
        if pc not in idx: 
            if pc==0x7be82a or pc>BLK_HI or 0x7be830<=pc<0x7be940: return slots,('ret',hex(pc))
            return slots,('out',hex(pc))
        i=seq[idx[pc]]
        m,o=i.mnemonic,i.op_str
        nxt=i.address+i.size
        if m=='ret': return slots,('ret',hex(i.address))
        if m=='mov' and o.startswith('dword ptr [esi + 0x784], '): slots[0x784]=int(o.split(', ')[1],16)
        elif m=='mov' and o.startswith('dword ptr [esi + 0x788], '): slots[0x788]=int(o.split(', ')[1],16)
        elif m=='mov' and o.startswith('dword ptr [esi + 0x780], '): slots[0x780]=int(o.split(', ')[1],16)
        elif m=='mov' and o.startswith('dword ptr [esi + 0x77c], '): slots[0x77c]=int(o.split(', ')[1],16)
        elif m=='sub' and o.startswith('ecx, 0x'): ecx-=int(o.split(', ')[1],16)
        elif m=='sub' and o=='ecx, 0': ecx-=0
        elif m=='dec' and o=='ecx': ecx-=1
        elif m=='xor' and o=='ecx, ecx': ecx=0
        elif m=='mov' and o=='cl, byte ptr [esi + 0x108]': ecx=(ecx&~0xff)|f108
        elif m=='mov' and o=='cl, byte ptr [esi + 0xea]': ecx=(ecx&~0xff)|fea
        elif m=='or' and o=='eax, 0xffffffff': al=0xff
        if m=='je': pc=int(o,16) if (ecx==0 or (m=='je' and ZF)) else nxt
        elif m=='jne': pc=int(o,16) if ecx!=0 else nxt
        elif m=='jmp': pc=int(o,16)
        else: pc=nxt
        # emulate ZF for test/cmp on al
        if m=='test' and o.startswith('al, '):
            imm=int(o.split(', ')[1],16); ZF=((al&imm)==0)
        elif m=='test' and o=='cl, cl':
            ZF=(ecx&0xff)==0
        elif m=='cmp' and o.startswith('cl, '):
            imm=int(o.split(', ')[1],16); ZF=((ecx&0xff)==imm)
    return slots,('timeout',)
for arg in (0x402,0x404,0x403):
    print("=== ecx = 0x%x ==="%arg)
    for f108 in (0,1,2,4,0xff):
        for fea in (0,4):
            for f80 in (0x00,0x40,0x80,0xc0):
                sl,end=sim(arg,f108,fea,f80)
                print("   0x108=%02x 0xea=%02x 0x80=%02x -> 0x77c=%s 0x780=%s 0x784=%08x 0x788=%08x  (%s %s)"%(
                    f108,fea,f80,('%08x'%sl[0x77c]) if 0x77c in sl else 'unset',('%08x'%sl[0x780]) if 0x780 in sl else 'unset',
                    sl[0x784],sl[0x788],end[0],end[1]))
