import capstone, hashlib, json, collections
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
assert hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
TEXT_LO,TEXT_HI=0x401000,0x7e1000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
OFFS=[0x108,0xea,0x77c,0x780,0x784,0x788,0x7d0]
IND=collections.defaultdict(list)     # indirect call/jmp per offset
READ=collections.defaultdict(list)    # any mention
n=0; addr=TEXT_LO; CH=0x10000
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI); chunk=data[f2o(addr):f2o(end)]
    for i in md.disasm_lite(chunk,addr):
        n+=1; a=i[0]; mn=i[2]; ops=i[3]
        z=ops.replace(' ','')
        for k in OFFS:
            pat='+0x%x]'%k
            if pat in z:
                READ[k].append((a,i[1],mn+' '+ops))
                if mn in ('call','jmp') and z.endswith(pat):
                    IND[k].append((a,i[1],mn+' '+ops))
    addr=end
print("TOTAL lite instrs",n)
for k in OFFS:
    print("off +0x%x : mentions=%d  indcall/jmp=%d"%(k,len(READ[k]),len(IND[k])))
print()
for k in (0x77c,0x780,0x784,0x788,0xea,0x108):
    print("=== +0x%x indirect call/jmp (%d) ==="%(k,len(IND[k])))
    for a,by,s in IND[k]: print("   %08x %-16s %s"%(a,by,s))
    print("=== +0x%x all mentions (%d) ==="%(k,len(READ[k])))
    for a,by,s in READ[k]: print("   %08x %-16s %s"%(a,by,s))
    print()
json.dump({('%x'%k):{'ind':IND[k],'read':READ[k]} for k in OFFS},open('_r225/m2_scan.json','w'),indent=1)
print("total instructions sanity", n)
