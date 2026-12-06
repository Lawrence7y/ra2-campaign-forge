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
TEXT=0x401000; TEXTSZ=0x3df38d
def dis(a0,a1,step=lambda a:a+1):
    a=a0
    while a<a1:
        o=va2off(a)
        got=False
        for ins in md.disasm(data[o:o+16],a):
            print('  %08x %-20s %-7s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: print('  %08x .byte %02x'%(a,data[o])); a+=1
print('=== getter 0x637a9b..0x637ab0 ===')
dis(0x637a9b,0x637ab0)
print('=== callers E8 -> 0x637aa0 (flag getter) ===')
for tgt in (0x637aa0,):
    hits=[]
    for n,vb,vs,pr in secs:
        b=data[pr:pr+vs]
        for i in range(len(b)-5):
            if b[i]==0xE8 and vb+i+5+struct.unpack_from('<i',b,i+1)[0]==tgt: hits.append((n,vb+i))
    print('  %08x n=%d'%(tgt,len(hits)),' '.join('%s:%08x'%h for h in hits))
print('=== flag getter alt: FF ? call [0x637aa0] / dword ptr table refs ===')
tb=struct.pack('<I',0x637aa0); hits=[]; off=0
while True:
    i=data.find(tb,off)
    if i<0: break
    hits.append(i); off=i+1
print('  dword 0x637aa0 occurrences in whole image: %d -> %s'%(len(hits),' '.join('%08x'%h for h in hits[:10])))
print('=== caller region 0x731a20..0x731ab0 ===')
dis(0x731a20,0x731ab0)
print('=== caller region 0x4fc1c0..0x4fc230 ===')
dis(0x4fc1c0,0x4fc230)
print('=== readers: 0x6379c0 function start .. 0x637a10 ===')
dis(0x6379c0,0x637a10)
