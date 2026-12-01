import pefile,struct
from capstone import *
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
S={s.Name.decode().rstrip('\0'):(s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections}
print('RVAs:',{k:hex(v[0]) for k,v in S.items()})
# hit of 0x40b93000 near RVA 0x3e17db  (in .rdata)
va,vsz,raw,rsz=S['.rdata']
off=raw+(0x3e17db-va)
print('context at RVA 0x3e17db:')
c=d[off-0x20:off+0x30]
print(c.hex(' '))
print(''.join(chr(x) if 32<=x<127 else '.' for x in c))
print()
# XYR host-range immediate scan using full sweep
e=open('ra2bench/XYR.dll','rb').read(); pe2=pefile.PE(data=e,fast_load=False); ib2=pe2.OPTIONAL_HEADER.ImageBase
txt=pe2.sections[0]; tva=ib2+txt.VirtualAddress; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32)
import re
cnt=0; tot=0; samples=[]
for a,s,m,o in md.disasm_lite(seg,tva):
    for mm in re.finditer(r'0x([0-9a-f]+)',o):
        v=int(mm.group(1),16); tot+=1
        if 0x400000<=v<0xb95718:
            cnt+=1
            if len(samples)<10: samples.append((hex(a),m,o))
print('XYR .text immediates total',tot,'in host image range [0x400000,0xb95718):',cnt)
for s in samples: print('   ',s)
# negative control: immediates in [0x20000000,0x21000000) (Wolapi base) should be 0
c2=0
for a,s,m,o in md.disasm_lite(seg,tva):
    for mm in re.finditer(r'0x([0-9a-f]+)',o):
        v=int(mm.group(1),16)
        if 0x21000000<=v<0x21100000: c2+=1
print('control [0x21000000,0x21100000):',c2)
c3=0
for a,s,m,o in md.disasm_lite(seg,tva):
    for mm in re.finditer(r'0x([0-9a-f]+)',o):
        v=int(mm.group(1),16)
        if 0x10000000<=v<0x10058000: c3+=1
print('own-image [0x10000000,0x10058000):',c3)
