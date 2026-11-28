import capstone,re,collections
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
TEXT_LO,TEXT_HI=0x401000,0x7e1000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
TARGETS=['byte ptr [esi + 0x108]','byte ptr [esi + 0xea]','byte ptr [esi + 0x80]','dword ptr [esi + 0x80]']
hit=collections.defaultdict(list)
addr=TEXT_LO; n=0; CH=0x10000
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        n+=1
        z=(i[3] or '').replace(' ','')
        for t in TARGETS:
            if t.replace(' ','') in z:
                hit[t].append((i[0],i[1],i[2]+' '+(i[3] or '')))
    addr=end
print("instrs",n)
for t in TARGETS:
    print("\n=== %s : %d ==="%(t,len(hit[t])))
    for a,by,s in hit[t]: print("   %08x %-18s %s"%(a,by,s))
