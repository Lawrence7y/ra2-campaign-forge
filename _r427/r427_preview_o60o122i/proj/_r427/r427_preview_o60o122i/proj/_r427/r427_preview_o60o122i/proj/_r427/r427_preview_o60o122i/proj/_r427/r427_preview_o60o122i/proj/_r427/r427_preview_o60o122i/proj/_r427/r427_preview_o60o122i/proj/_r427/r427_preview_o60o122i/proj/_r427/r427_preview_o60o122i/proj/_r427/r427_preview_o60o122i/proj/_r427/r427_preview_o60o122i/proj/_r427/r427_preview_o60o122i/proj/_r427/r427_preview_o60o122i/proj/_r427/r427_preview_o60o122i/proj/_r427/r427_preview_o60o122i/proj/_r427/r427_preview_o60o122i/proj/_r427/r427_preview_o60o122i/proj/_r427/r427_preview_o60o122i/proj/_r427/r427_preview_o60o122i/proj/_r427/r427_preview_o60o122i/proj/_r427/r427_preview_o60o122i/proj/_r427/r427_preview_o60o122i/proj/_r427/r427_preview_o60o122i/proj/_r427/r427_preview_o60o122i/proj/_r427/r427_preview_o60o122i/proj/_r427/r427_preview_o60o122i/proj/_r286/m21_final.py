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
dis(0x6d0960,0x6d09d0,'dispatcher tail 0x6d0960..0x6d09d0')
print('=== callers (E8) of key funcs ===')
def callers(tgt):
    out=[]
    for n,vb,vs,pr,rs in secs:
        b=data[pr:pr+rs]
        for i in range(len(b)-5):
            if b[i]==0xE8 and vb+i+5+struct.unpack_from('<i',b,i+1)[0]==tgt: out.append((n,vb+i))
    return out
for t in (0x6cfd20,0x6cfd30,0x6cfd40,0x6cfcc0,0x6d0680,0x6cfb90,0x6cfba0,0x6cfd60):
    c=callers(t); print('  E8->%08x n=%d %s'%(t,len(c),' '.join('%s:%08x'%x for x in c[:10])))
print('=== vtable slot refs of 0x6d0680 (dword in .rdata) ===')
tb=struct.pack('<I',0x6d0680); occ=[]; off=0
while True:
    i=data.find(tb,off)
    if i<0: break
    occ.append(i); off=i+1
def off2va(o):
    for n,vb,vs,pr,rs in secs:
        if pr<=o<pr+rs: return vb+(o-pr)
print('  n=%d %s'%(len(occ),' '.join('%08x(%s)'%(off2va(o),sec_of(off2va(o))[0]) for o in occ[:10])))
print('=== sizes ===')
print('  slot_array 0xb0c1c0..0xb0cb20 = 0x%x = %d slots x 0x60'%(0xb0cb20-0xb0c1c0,(0xb0cb20-0xb0c1c0)//0x60))
print('  slot_map 0xb0cb78..0xb0cbdc = 0x%x = %d dwords'%(0xb0cbdc-0xb0cb78,(0xb0cbdc-0xb0cb78)//4))
print('  msg range 0x80d6..0x80ef = %d ids'%(0x80ef-0x80d6))
