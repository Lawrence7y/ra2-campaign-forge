import capstone, pefile, collections
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
for t,name in ((0x87f770,"xxx_87f770"),(0x87f7e8,"msgqueue_87f7e8"),(0xb7883c,"staticrec_b7883c"),(0xabce14,"flags_abce14")):
    o=r2o(t)
    print("%08x %-18s bytes=%s"%(t,name," ".join("%02x"%b for b in data[o:o+16])))
# 0xb7883c record: what is inside? dump 24 bytes then follow ptr
o=r2o(0xb7883c)
print("\nrecord 0xb7883c words:",["%08x"%v for v in __import__("struct").unpack("<6I",data[o:o+24])])
