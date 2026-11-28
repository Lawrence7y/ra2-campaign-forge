import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
def body(lo,lim=0x800):
    end=lo
    for i in md.disasm(data[f2o(lo):f2o(lo)+lim],lo):
        end=i.address+i.size
        if i.mnemonic in ('ret','retf'): break
    return end-1,end-lo
def prev_boundary(a):
    # scan backward for 0xcc/0x90 padding run then first byte after
    k=1
    while k<0x1000:
        if data[f2o(a)-k:f2o(a)-k+3] in (b'\xcc\xcc\xcc',b'\x90\x90\x90'):
            j=k
            while data[f2o(a)-j-1:f2o(a)-j]==b'\xcc' or data[f2o(a)-j-1:f2o(a)-j]==b'\x90': j+=1
            return a-j
        k+=1
    return None
print("=== function extents ===")
for lo in (0x7c2e00,0x7c2f00,0x7c3000,0x7c3750,0x7be940,0x7be830):
    r,L=body(lo); print("   body(0x%08x) -> end 0x%08x len %d"%(lo,r,L))
for t in (0x7c2f17,0x7c301c,0x7c37c7):
    print("   backward-pad boundary before 0x%08x : %s"%(t,('0x%08x'%prev_boundary(t)) if prev_boundary(t) else 'None'))
print()
print("=== return-value tails ===")
for a in (0x7bf12c,0x7bf134,0x7bf203,0x7bf20b,0x7bea74,0x7bea77,0x7bf17d,0x7bf181):
    b=data[f2o(a):f2o(a)+8]
    print("   %08x %-18s %s"%(a,b.hex(),' | '.join('%s %s'%(i.mnemonic,i.op_str) for i in md.disasm(b,a))))
print()
print("=== 0x7be940 argument pushes (the 6) ===")
for i in md.disasm(data[f2o(0x7be9f1):f2o(0x7bea15)],0x7be9f1):
    print("   %08x %-14s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== callers of 0x7c3750 and of the 0x7c2xxx consumers' functions ===")
TL,TH=0x401000,0x7e1000
txt=data[f2o(TL):f2o(TH)]
def callers(t):
    return ['%08x'%(TL+o) for o in range(len(txt)-5) if txt[o] in (0xe8,0xe9) and TL+o+5+struct.unpack('<i',txt[o+1:o+5])[0]==t]
for t in (0x7c3750,0x7c2e00,0x7c2f00,0x7c3000,0x7be830,0x7be940):
    print("   0x%08x <- %s"%(t,callers(t)))
