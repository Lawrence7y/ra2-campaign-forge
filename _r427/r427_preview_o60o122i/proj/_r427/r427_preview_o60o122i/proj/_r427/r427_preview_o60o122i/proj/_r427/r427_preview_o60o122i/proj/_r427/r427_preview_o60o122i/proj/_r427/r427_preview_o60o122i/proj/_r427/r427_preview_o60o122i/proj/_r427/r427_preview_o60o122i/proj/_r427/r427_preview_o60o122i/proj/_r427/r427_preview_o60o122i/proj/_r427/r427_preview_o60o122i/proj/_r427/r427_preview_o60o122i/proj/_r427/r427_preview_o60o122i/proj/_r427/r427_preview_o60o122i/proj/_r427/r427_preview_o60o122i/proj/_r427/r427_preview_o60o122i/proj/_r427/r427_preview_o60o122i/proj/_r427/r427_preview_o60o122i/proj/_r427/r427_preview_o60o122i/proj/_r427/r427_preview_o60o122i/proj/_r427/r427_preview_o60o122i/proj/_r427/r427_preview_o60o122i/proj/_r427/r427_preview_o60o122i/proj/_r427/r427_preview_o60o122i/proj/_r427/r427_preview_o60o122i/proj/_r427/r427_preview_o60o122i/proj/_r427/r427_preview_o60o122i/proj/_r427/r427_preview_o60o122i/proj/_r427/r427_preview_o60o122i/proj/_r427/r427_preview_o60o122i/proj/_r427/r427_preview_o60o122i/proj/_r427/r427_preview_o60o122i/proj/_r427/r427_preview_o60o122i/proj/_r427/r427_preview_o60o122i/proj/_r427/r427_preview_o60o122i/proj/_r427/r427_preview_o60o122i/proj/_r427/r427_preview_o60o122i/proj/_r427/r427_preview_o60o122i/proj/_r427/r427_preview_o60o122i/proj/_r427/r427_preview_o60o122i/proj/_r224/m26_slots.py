import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
S784=[0x7c3d60,0x7c6fc8,0x7c6dd6,0x7c6e94,0x7c4260,0x7c6d40,0x7c6c79,0x7c6b70]
S788=[0x7c3eb0,0x7c39c0,0x7c4b80,0x7c4f90,0x7c4730,0x7c43a0,0x7c57d0,0x7c53a0]
def prof(lo,lab,n=110):
    print("===== %s 0x%x ====="%(lab,lo))
    out=[i for i in md.disasm(data[f2o(lo):f2o(lo)+n],lo)]
    store={}
    for i in out:
        o=i.op_str
        if i.mnemonic=='mov' and o.startswith(('word ptr [edi','byte ptr [edi','dword ptr [edi')):
            k=o.split(', ')[0]; store[k]=store.get(k,0)+1
        if 'dword ptr [0x87' in o or 'word ptr [0x87' in o:
            pass
    print("   stores to [edi...]: %s"%store)
    print("   head:",' | '.join('%s %s'%(i.mnemonic,i.op_str) for i in out[:9]))
    print()
for a in S784: prof(a,'slot-0x784')
for a in S788: prof(a,'slot-0x788')
