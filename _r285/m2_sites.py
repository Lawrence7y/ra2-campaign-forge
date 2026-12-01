import pefile, capstone, re, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for n,vb,rv,vs,pr in secs:
        if vb<=va<vb+vs: return n,vb,vs,pr
    return None
def va2off(va):
    s=sec_of(va)
    if not s: return None
    n,vb,vs,pr=s; return pr+(va-vb)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
mdl=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
TEXT=0x401000; TEXTSZ=0x3df38d
# 1) call sites of 0x4a2350
print('=== [1] E8 rel32 -> 0x4a2350 (all sections) ===')
hits=[]
for n,vb,rv,vs,pr in secs:
    blob=data[pr:pr+vs]
    for i in range(len(blob)-5):
        if blob[i]==0xE8:
            tgt=vb+i+5+struct.unpack_from('<i',blob,i+1)[0]
            if tgt==0x4a2350: hits.append((n,vb+i))
for n,a in hits: print('  %s %08x'%(n,a))
print('  count=%d'%len(hits))
# 2) lea reg,[reg+0x551c]  (8d ?? disp32) and other disp32 refs to 0x551c echo
print('=== [2] instructions with disp32 == 0x551c in .text ===')
cnt=0
blob=data[sec_of(TEXT)[3]:sec_of(TEXT)[3]+TEXTSZ]
# linear lite scan
addrs={}
for ins in mdl.disasm_lite(blob,TEXT):
    a,sz,mn,ops=ins
    if '0x551c' in ops or '0x552c' in ops or '0x5538' in ops or '0x5544' in ops:
        print('  %08x %-7s %s'%(a,mn,ops)); cnt+=1
print('  count=%d'%cnt)
# 3) all references to 0xa8ed84
print('=== [3] 0xa8ed84 references ===')
n3=0
for n,vb,rv,vs,pr in secs:
    b=data[pr:pr+vs]
    pat=struct.pack('<I',0xa8ed84)
    i=b.find(pat)
    while i>=0:
        print('  %s off_va=%08x'%(n,vb+i)); n3+=1; i=b.find(pat,i+1)
print('  count=%d'%n3)
# 4) vtable 0x7edfac
print('=== [4] vtable @0x7edfac (24 dwords) ===')
o=va2off(0x7edfac)
print('  '+', '.join('%08x'%struct.unpack_from('<I',data,o+4*i)[0] for i in range(24)))
