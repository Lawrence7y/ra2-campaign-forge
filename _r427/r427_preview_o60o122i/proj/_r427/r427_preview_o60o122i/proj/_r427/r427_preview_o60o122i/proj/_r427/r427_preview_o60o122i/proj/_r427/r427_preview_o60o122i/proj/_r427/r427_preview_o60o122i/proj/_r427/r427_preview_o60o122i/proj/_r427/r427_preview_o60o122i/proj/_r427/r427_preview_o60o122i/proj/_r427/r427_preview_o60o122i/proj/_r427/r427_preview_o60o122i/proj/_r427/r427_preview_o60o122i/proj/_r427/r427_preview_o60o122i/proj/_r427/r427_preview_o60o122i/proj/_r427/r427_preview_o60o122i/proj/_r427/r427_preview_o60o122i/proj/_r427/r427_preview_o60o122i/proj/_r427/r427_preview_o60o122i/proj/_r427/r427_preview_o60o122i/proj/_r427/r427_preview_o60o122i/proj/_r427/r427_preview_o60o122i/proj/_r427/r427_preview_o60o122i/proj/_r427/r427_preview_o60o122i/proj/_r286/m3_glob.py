import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for n,vb,vs,pr in secs:
        if vb<=va<vb+vs: return (n,vb,vs,pr)
def va2off(va):
    n,vb,vs,pr=sec_of(va); return pr+(va-vb)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(a0,a1,label=''):
    print('--- %s ---'%label)
    a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            print('  %08x %-20s %-7s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: print('  %08x .byte %02x'%(a,data[o])); a+=1
# classify refs of globals: which instruction writes vs reads
def classify(tgt):
    tb=struct.pack('<I',tgt); res=[]
    n,vb,vs,pr=sec_of(0x401000)
    b=data[pr:pr+vs]
    off=0; occ=[]
    while True:
        i=b.find(tb,off)
        if i<0: break
        occ.append(vb+i); off=i+1
    return occ
mnes={}
for tgt in (0xac4cf4,0xac4b80,0xac4ccc,0xac4c38,0xac4bf0,0x8871e0,0xa83d4c,0xa8b538):
    occ=classify(tgt)
    kinds={}
    for a in occ:
        # the ref site a may be inside an instruction; disasm from a-6..a
        found=None
        for back in range(6,0,-1):
            s=a-back
            for ins in md.disasm(data[va2off(s):va2off(s)+16],s):
                if ins.address<=a<ins.address+ins.size:
                    found=(ins.mnemonic,ins.op_str); break
                break
            if found: break
        k='%s %s'%found if found else '?'
        kinds[k]=kinds.get(k,0)+1
    print('%08x occ=%d'%(tgt,len(occ)))
    for k,v in sorted(kinds.items(),key=lambda x:-x[1]): print('    %3d %s'%(v,k))
dis(0x750920,0x7509a0,'0x750920 head')
dis(0x6521c0,0x652240,'0x6521c0 head')
dis(0x63a120,0x63a1a0,'0x63a120 head')
dis(0x6d0740,0x6d07d0,'0x6d0740 (TabClass-family caller of wrappers)')
dis(0x536740,0x536790,'0x536740 caller of wrappers')
