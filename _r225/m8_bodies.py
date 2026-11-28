import capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def body(lo,tag):
    print("=== %s 0x%x ==="%(tag,lo))
    end=lo
    for i in md.disasm(data[f2o(lo):f2o(lo)+0x500],lo):
        print("  %08x  %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
        end=i.address+i.size
        if i.mnemonic in ('ret','retf') and end>lo: break
    print("   [end 0x%x len %d]"%(end,end-lo)); print()
    return end
e1=body(0x7bf0b0,'0x780 default A')
body(0x7bf190,'0x780 alt B')
body(0x7bf230,'0x780 preseed (0x7be6dd)')
print("byte-diff 0x7bf0b0 vs 0x7bf190 within 0x%x"%(e1-0x7bf0b0))
L=e1-0x7bf0b0
A=data[f2o(0x7bf0b0):f2o(0x7bf0b0)+L]; B=data[f2o(0x7bf190):f2o(0x7bf190)+L]
d=[k for k in range(L) if A[k]!=B[k]]
print("  len %d differing %d first %d tail-run %s"%(L,len(d),d[0] if d else -1,
      'from %d to end'%d[0] if d and d==list(range(d[0],L)) else 'not tail-only'))
print("  A tail:",A[d[0]:].hex() if d else '')
print("  B tail:",B[d[0]:].hex() if d else '')
