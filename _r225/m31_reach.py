import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
TL,TH=0x401000,0x7e1000
txt=data[f2o(TL):f2o(TH)]
def callers(t):
    return ['%08x'%(TL+o) for o in range(len(txt)-5) if txt[o] in (0xe8,0xe9) and TL+o+5+struct.unpack('<i',txt[o+1:o+5])[0]==t]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
# feature-1: find exact function starts by locating 0xcc/0x90 pad then decoding forward to confirm coverage
def padded_starts(lo,hi):
    out=[]
    i=lo
    while i<hi-3:
        if data[f2o(i):f2o(i)+2]==b'\xcc\xcc' or (data[f2o(i):f2o(i)+1]==b'\x90' and data[f2o(i)+1:f2o(i)+2]==b'\x90'):
            j=i
            while j<hi and (data[f2o(j):f2o(j)+1] in (b'\xcc',b'\x90')): j+=1
            out.append(j); i=j
        else: i+=1
    return out
for t in (0x7c2cfa,0x7c3746,0x7be940,0x7be830,0x7bf0b0,0x7bf190,0x7bea40,0x7bf140):
    cs=callers(t)
    print("0x%08x  rel32 callers(%d): %s"%(t,len(cs),cs[:8]))
print()
# indirect-call arrival: does anything take the address of 0x7c2cfa or 0x7c3746?
for t in (0x7c2cfa,0x7c3746):
    pat=struct.pack('<I',t)
    occ=[m for m in range(len(txt)) if txt.startswith(pat,m)]
    print("dword 0x%08x occurrences in .text: %s"%(t,['%08x'%(TL+k) for k in occ]))
print()
# which vtable-ish tables live near .rdata? quick: is 0x7c2cfa in any dword run? already covered
# check the enclosing function of the two 0x77c consumers: are they in one function starting 0x7c2cfa?
end=0x7c2cfa
for i in md.disasm(data[f2o(0x7c2cfa):f2o(0x7c2cfa)+0x800],0x7c2cfa):
    end=i.address+i.size
    if i.mnemonic in ('ret','retf'): break
print("function @0x7c2cfa first ret at 0x%x, len %d"%(end-1,end-0x7c2cfa))
end=0x7c3746
for i in md.disasm(data[f2o(0x7c3746):f2o(0x7c3746)+0x300],0x7c3746):
    end=i.address+i.size
    if i.mnemonic in ('ret','retf'): break
print("function @0x7c3746 first ret at 0x%x, len %d"%(end-1,end-0x7c3746))
