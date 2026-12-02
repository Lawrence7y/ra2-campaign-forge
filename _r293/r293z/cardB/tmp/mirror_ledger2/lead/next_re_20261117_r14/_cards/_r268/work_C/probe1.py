import pefile, struct, random, re, sys
EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b=open(EXE,'rb').read(); print("FILE_SIZE",len(b),hex(len(b)))
pe=pefile.PE(EXE,fast_load=True)
print("ImageBase",hex(pe.OPTIONAL_HEADER.ImageBase),"SizeOfImage",hex(pe.OPTIONAL_HEADER.SizeOfImage))
print("NumSections",pe.FILE_HEADER.NumberOfSections)
for s in pe.sections:
    n=s.Name.rstrip(b'\x00').decode('latin1')
    print("SEC %-8s VA=0x%08x VS=0x%06x RAW=0x%06x RS=0x%06x ch=0x%08x"%(n,s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Characteristics))
dd=pe.OPTIONAL_HEADER.DATA_DIRECTORY
names=['EXPORT','IMPORT','RESOURCE','EXCEPTION','SECURITY','RELOC','DEBUG','ARCH','GLOBALPTR','TLS','LOADCFG','BOUNDIMP','IAT']
for i,nm in enumerate(names):
    print("DIR %-10s RVA=0x%08x SIZE=0x%08x"%(nm,dd[i].VirtualAddress,dd[i].Size))
D=0x400000
def rva2off(va):
    r=va-D
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            o=r-s.VirtualAddress
            return s.PointerToRawData+o
    return None
TEXT_LO,TEXT_HI=0x401000,0x401000+0x3df38d
def intxt(v): return TEXT_LO<=v<TEXT_HI
print("TEXT_RANGE 0x%x..0x%x"%(TEXT_LO,TEXT_HI))
def dwords(va,n):
    o=rva2off(va)
    return o,[struct.unpack_from('<I',b,o+4*i)[0] for i in range(n)],(o+4*n<=len(b))
print("\n== C1 table 0x812000 3945 dwords ==")
off,t,ok=dwords(0x812000,3945); print("read_ok",ok,"fileoff",hex(off))
print("zero_count",sum(1 for x in t if x==0),"txt_count",sum(1 for x in t if intxt(x)),
      "first",hex(t[0]),"last",hex(t[-1]))
body=t[1:]
print("strict_incr_all",all(body[i]<body[i+1] for i in range(len(body)-1)),
      "violations",sum(0 if body[i]<body[i+1] else 1 for i in range(len(body)-1)))
print("idx17..24",[hex(x) for x in t[17:25]])
print("t[0..3]",[hex(x) for x in t[0:4]])
for sh in (+4,-4):
    o2,t2,ok2=dwords(0x812000+sh,3945)
    print("shift %+d ok=%s zero=%d txt=%d first=%s last=%s"%(sh,ok2,sum(1 for x in t2 if x==0),sum(1 for x in t2 if intxt(x)),hex(t2[0]),hex(t2[-1])))
for base in (0x81a000,0x81c000):
    o3,t3,ok3=dwords(base,3945)
    print("pseudo 0x%x ok=%s zero=%d txt=%d"%(base,ok3,sum(1 for x in t3 if x==0),sum(1 for x in t3 if intxt(x))))
random.seed(20261117)
sel=[random.randrange(0,0x6c000//4) for _ in range(500)]
o4=rva2off(0x812000)
vals=[struct.unpack_from('<I',b,o4+4*i)[0] for i in sel]
print("rand500 in_text",sum(1 for v in vals if intxt(v)),"/500 =",round(100*sum(1 for v in vals if intxt(v))/500,1),"%")
print("\n== file dword occurrence counts (unaligned scan) ==")
def occ(v):
    pat=struct.pack('<I',v); out=[]; i=0
    while True:
        j=b.find(pat,i)
        if j<0: break
        out.append(j); i=j+1
    return out
def occ_al(v):
    return [x for x in occ(v) if x%4==0]
for v in (0x4069f0,0x406a30,0x406a60,0x406a90,0x406de0,0x7cbdaf,0x7cbed3):
    a=occ(v); print("VAL 0x%08x any_offset=%d (offsets %s) aligned4=%d"%(v,len(a),[hex(x) for x in a[:6]],len(occ_al(v))))
print("\n-- prior byte before C2 targets --")
for v in (0x4069f0,0x406a30,0x406a60,0x406a90):
    o=rva2off(v); print("0x%08x off=%s prev_bytes=%s"%(v,hex(o) if o else None,b[o-4:o].hex()))
print("\n== C5 0x7edf50 ==")
o5=rva2off(0x7edf50); t5=[struct.unpack_from('<I',b,o5+4*i)[0] for i in range(16)]
print("fileoff",hex(o5),"first16",[hex(x) for x in t5])
print("code_entries_first16",sum(1 for x in t5 if intxt(x)), "slot0_in_text",intxt(t5[0]),"slot1_in_text",intxt(t5[1]))
