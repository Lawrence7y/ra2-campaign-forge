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
    print('--- %s ---'%label); a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            print('  %08x %-20s %-7s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: print('  %08x .byte %02x'%(a,data[o])); a+=1
print('=== dword 0x8871e0 raw occurrences (whole image) with classification ===')
tb=struct.pack('<I',0x8871e0); occ=[]; off=0
while True:
    i=data.find(tb,off)
    if i<0: break
    occ.append(i); off=i+1
print(' n=%d'%len(occ))
def ins_at_containing(a):
    for back in range(8,0,-1):
        s=a-back
        try: o=va2off(s)
        except: continue
        for ins in md.disasm(data[o:o+16],s):
            if ins.address<=a<ins.address+ins.size: return ins
            break
    return None
# convert file offsets to VA
def off2va(off):
    for n,vb,vs,pr in secs:
        if pr<=off<pr+vs: return vb+(off-pr)
    return None
for o in occ:
    va=off2va(o); ins=ins_at_containing(va)
    print('  off=%06x va=%08x  ins=%s'%(o,va,('%08x %s %s'%(ins.address,ins.mnemonic,ins.op_str)) if ins else '?'))
print('=== rest of 0x750920 ===')
dis(0x7509a0,0x750a60,'0x7509a0..0x750a60')
print('=== 0x6d1200 head (called by enter func) ===')
dis(0x6d1200,0x6d1260,'0x6d1200 head')
