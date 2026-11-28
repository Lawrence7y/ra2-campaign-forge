import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
def body(lo,lim=0x600):
    end=lo; last=None
    for i in md.disasm(data[f2o(lo):f2o(lo)+lim],lo):
        end=i.address+i.size; last=i
        if i.mnemonic in ('ret','retf'): break
    return end,last
def show(lo,lim=0x50,tag=''):
    print("--- %s 0x%x ---"%(tag,lo))
    for i in md.disasm(data[f2o(lo):f2o(lo)+lim],lo):
        print("   %08x %-14s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
        if i.mnemonic in ('ret','retf'): break
# boundaries around the dispatch function
e,_=body(0x7be830); print("0x7be830 ends at 0x%x (len %d)"%(e-1,e-0x7be830))
print("bytes just before 0x7be940:",data[f2o(0x7be930):f2o(0x7be940)].hex())
e,_=body(0x7be940); print("0x7be940 ends at 0x%x (len %d)"%(e-1,e-0x7be940))
print("bytes just after :",data[f2o(e):f2o(e)+8].hex())
# what is 0x7bea80 / 0x7befe0
e,_=body(0x7bea80); print("0x7bea80 ends at 0x%x (len %d)"%(e-1,e-0x7bea80))
e,_=body(0x7befe0); print("0x7befe0 ends at 0x%x (len %d)"%(e-1,e-0x7befe0))
e,_=body(0x7bf230); print("0x7bf230 ends at 0x%x (len %d)"%(e-1,e-0x7bf230))
print()
show(0x7c3750,0x90,'fallback 0x7c3750')
print()
# who calls 0x7c3750 ?
TEXT_LO,TEXT_HI=0x401000,0x7e1000
txt=data[f2o(TEXT_LO):f2o(TEXT_HI)]
for tgt in (0x7c3750,0x7c3120,0x7be940):
    hits=[]
    for off in range(len(txt)-5):
        if txt[off] in (0xe8,0xe9):
            if TEXT_LO+off+5+struct.unpack('<i',txt[off+1:off+5])[0]==tgt: hits.append(TEXT_LO+off)
    print("rel32 callers/jmps of %08x : %s"%(tgt,['%08x'%h for h in hits]))
