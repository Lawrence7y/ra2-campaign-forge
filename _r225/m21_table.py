import capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
BLK_LO,BLK_HI=0x7be6be,0x7be82f
seq=[i for i in md.disasm(data[f2o(BLK_LO):f2o(BLK_HI)],BLK_LO)]
idx={i.address:n for n,i in enumerate(seq)}
def sim(arg,f108,fea,f80):
    S={0x784:0x7bf220,0x788:0x7bf220,0x780:None,0x77c:None}
    ecx=arg; al=f80; ZF=False; pc=BLK_LO; steps=0
    while steps<200:
        steps+=1
        if pc not in idx:
            if 0x7be82a<=pc<0x7be830 or pc>=BLK_HI: return S,('end',hex(pc))
            return S,('out',hex(pc))
        i=seq[idx[pc]]; m,o=i.mnemonic,i.op_str; nxt=i.address+i.size
        if m=='ret': return S,('ret',hex(i.address))
        if m=='mov' and o.startswith('dword ptr [esi + 0x'):
            off=int(o[19:o.index(']')],16); val=o.split(', ')[1]
            S[off]= int(val,16) if val.startswith('0x') else ('<reg:%s>'%val)
        elif m=='sub' and o.startswith('ecx, '):
            ecx-=int(o.split(', ')[1],0); ZF=(ecx==0)
        elif m=='dec' and o=='ecx':
            ecx-=1; ZF=(ecx==0)
        elif m=='xor' and o=='ecx, ecx': ecx=0
        elif m=='mov' and o=='cl, byte ptr [esi + 0x108]': ecx=(ecx&~0xff)|f108
        elif m=='mov' and o=='cl, byte ptr [esi + 0xea]': ecx=(ecx&~0xff)|fea
        elif m=='mov' and o=='al, byte ptr [esi + 0x108]': al=f108
        elif o=='al, 0xffffffff': al=0xff
        if m=='test' and o.startswith('al, '): ZF=((al&int(o.split(', ')[1],0))==0)
        elif m=='test' and o=='cl, cl': ZF=(ecx&0xff)==0
        elif m=='cmp' and o.startswith('cl, '): ZF=((ecx&0xff)==int(o.split(', ')[1],0))
        if m=='je': pc=int(o,16) if ZF else nxt
        elif m=='jne': pc=int(o,16) if not ZF else nxt
        elif m=='jmp': pc=int(o,16)
        else: pc=nxt
    return S,('timeout',)
def fmt(v): return v if isinstance(v,str) else ('%08x'%v)
rows=[]
for arg in (0x402,0x404,0x403,0x400):
    for f108 in (0,1,2,4,0xff):
        for fea in (0,4):
            for f80 in (0x00,0x40,0x80,0xc0):
                S,end=sim(arg,f108,fea,f80)
                rows.append((arg,f108,fea,f80,fmt(S[0x77c]),fmt(S[0x780]),fmt(S[0x784]),fmt(S[0x788]),end[0]+':'+end[1]))
print("%-6s %-5s %-5s %-5s %-10s %-10s %-10s %-10s %s"%('arg','0x108','0xea','0x80','0x77c','0x780','0x784','0x788','end'))
for r in rows: print("%-6s %-5s %-5s %-5s %-10s %-10s %-10s %-10s %s"%(('0x%x'%r[0]),r[1],r[2],'0x%02x'%r[3],r[4],r[5],r[6],r[7],r[8]))
# distinct outcome signatures
sig={}
for r in rows: sig.setdefault((r[0],r[4],r[5],r[6],r[7],r[8]),0); sig[(r[0],r[4],r[5],r[6],r[7],r[8])]+=1
print("\ndistinct outcome signatures: %d"%len(sig))
for k,v in sig.items(): print("   %s  x%d"%(k,v))
