import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
LO,HI=0x7c0000,0x7d0000
ins=list(md.disasm(data[f2o(LO):f2o(HI)],LO))
print("disasm count in [7c0000,7d0000):",len(ins))
# boundary = ret/c2 followed by >=1 nop, then next non-nop byte is candidate entry
cands=[]
for k,i in enumerate(ins):
    if i.mnemonic in ('ret','retf') or (i.mnemonic=='ret' and i.op_str):
        pass
    if i.mnemonic in ('ret','retf') or (i.mnemonic.startswith('ret')):
        nxt=k+1; nopn=0
        while nxt<len(ins) and ins[nxt].mnemonic=='nop':
            nopn+=1; nxt+=1
        if nopn>=1 and nxt<len(ins):
            cands.append((ins[nxt].address,i.address,nopn,ins[nxt].mnemonic+' '+ins[nxt].op_str))
print("boundaries(ret+NOP) in region:",len(cands))
for c in cands:
    if 0x7c2900<=c[0]<=0x7c3100:
        print("  entry-cand %08x  (prev ret %08x, %d nop)  %s"%c)
