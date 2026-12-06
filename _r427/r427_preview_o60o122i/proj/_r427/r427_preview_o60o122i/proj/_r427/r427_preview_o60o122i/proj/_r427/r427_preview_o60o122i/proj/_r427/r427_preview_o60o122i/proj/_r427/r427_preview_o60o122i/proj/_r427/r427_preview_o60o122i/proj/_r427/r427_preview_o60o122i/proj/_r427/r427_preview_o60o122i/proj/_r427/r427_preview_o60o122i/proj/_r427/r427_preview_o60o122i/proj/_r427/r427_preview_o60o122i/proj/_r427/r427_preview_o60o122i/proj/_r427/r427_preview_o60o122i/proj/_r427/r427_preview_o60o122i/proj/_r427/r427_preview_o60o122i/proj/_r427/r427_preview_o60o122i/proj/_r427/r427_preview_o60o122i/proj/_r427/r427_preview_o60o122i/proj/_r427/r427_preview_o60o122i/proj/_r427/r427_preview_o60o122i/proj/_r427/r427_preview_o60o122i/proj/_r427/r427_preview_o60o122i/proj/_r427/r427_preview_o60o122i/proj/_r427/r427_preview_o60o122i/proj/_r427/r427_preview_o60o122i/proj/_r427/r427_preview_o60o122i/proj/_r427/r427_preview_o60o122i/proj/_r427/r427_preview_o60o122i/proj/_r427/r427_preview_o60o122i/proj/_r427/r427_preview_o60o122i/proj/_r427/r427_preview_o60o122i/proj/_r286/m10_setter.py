import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(a0,a1,label=''):
    print('--- %s ---'%label); a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            print('  %08x %-20s %-7s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: print('  %08x .byte %02x'%(a,data[o])); a+=1
dis(0x63a120,0x63a1c0,'0x63a120 (setter with dl)')
print('=== callers E8 of 0x536750 / 0x536740 ===')
for tgt in (0x536750,0x536740,0x536730):
    hits=[]
    for n,vb,vs,pr,rs in secs:
        b=data[pr:pr+rs]
        for i in range(len(b)-5):
            if b[i]==0xE8 and vb+i+5+struct.unpack_from('<i',b,i+1)[0]==tgt: hits.append((n,vb+i))
    print('  %08x n=%d %s'%(tgt,len(hits),' '.join('%s:%08x'%h for h in hits[:10])))
print('=== dword occurrences of 0x536750 / 0x536740 (vtable slots) ===')
for t in (0x536750,0x536740):
    tb=struct.pack('<I',t); occ=[]; off=0
    while True:
        i=data.find(tb,off)
        if i<0: break
        occ.append(i); off=i+1
    def off2va(o):
        for n,vb,vs,pr,rs in secs:
            if pr<=o<pr+rs: return vb+(o-pr)
    print('  %08x n=%d %s'%(t,len(occ),' '.join('%08x(%s)'%(off2va(o),(sec_of(off2va(o))[0])) for o in occ[:10])))
print('=== 0x6d0700..0x6d0730 normalizer + branch table (recheck) and 0x6d083d target ===')
dis(0x6d0830,0x6d0860,'0x6d0830..0x6d0860')
