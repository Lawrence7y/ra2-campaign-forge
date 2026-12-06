import struct, pefile, re, collections
EXE='../ra2bench/gamemd.exe'
pe=pefile.PE(EXE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def info(va):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs:
            off=va-rva
            fb = off < rs
            return nm, off, fb, (pr+off if fb else None)
    return None,None,False,None
print('== section file-backed map ==')
for nm,rva,vs,pr,rs in secs:
    print('%-8s VA %08x..%08x  file-backed %08x..%08x  (size %08x)  uninit-tail %d B'%(nm,rva,rva+vs,rva,rva+rs,rs,max(0,vs-rs)))
print('== where did R265 m1 read come from? ==')
for t in (0x87e180,0x87e1b8,0x87e250,0x87e28c,0x87e290,0x87e2b4,0x87e190,0xb79120):
    nm,off,fb,fp=info(t)
    print('%08x sec=%s off=%06x filebacked=%s fileptr=%s'%(t,nm,off,fb,('%06x'%fp if fp else '-')))
# true read: zero-fill uninit tail
def rd(va,n):
    nm,off,fb,fp=info(va)
    if nm is None: return None
    if not fb: return b'\0'*n
    return data[fp:fp+n]
print('== true (BSS-aware) bytes ==')
for t in (0x87e180,0x87e190,0x87e1b8,0x87e250,0x87e28c,0x87e260):
    print('%08x %s'%(t, rd(t,16).hex()))
