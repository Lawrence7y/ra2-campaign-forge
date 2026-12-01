import pefile,struct,re
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
# find all imm32 0x678 in .text (as instruction operand) via sweep
from capstone import *
txt=pe.sections[0]; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tva=ib+txt.VirtualAddress
md=Cs(CS_ARCH_X86,CS_MODE_32)
hits=[]
for b in range(0,txt.SizeOfRawData,0x8000):
    for a,s,m,o in md.disasm_lite(seg[b:b+0x8000], tva+b):
        if '0x678' in o: hits.append((hex(a),m,o))
print('insns with 0x678 operand:',len(hits))
for h in hits[:20]: print('  ',h)
print()
# raw 4-byte census of 0x678 in whole image
for s in pe.sections:
    body=e[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    n=0; locs=[]
    for i in range(len(body)-3):
        if struct.unpack_from('<I',body,i)[0]==0x678:
            n+=1
            if len(locs)<6: locs.append(hex(ib+s.VirtualAddress+i))
    if n: print('  %-8s %d %s'%(s.Name.decode().rstrip('\0'),n,locs))
