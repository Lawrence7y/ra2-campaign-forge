import pefile,struct
from capstone import *
for p in ('ra2bench/XYR.dll','ra2bench/xwis.dll'):
    e=open(p,'rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    txt=pe.sections[0]; tva=ib+txt.VirtualAddress; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
    print('===',p,'ImageBase',hex(ib))
    for i in range(len(seg)-6):
        if seg[i]==0x81 and seg[i+1] in (0x79,0x7a,0x7b) :
            v=struct.unpack_from('<I',seg,i+2)[0]
            if v==0x727444:
                print('  cmp site VA %#x bytes %s'%(tva+i, seg[i:i+7].hex(' ')))
    # also immediate form b9/mov reg,0x727444 and push 0x727444
    for i in range(len(seg)-5):
        v=struct.unpack_from('<I',seg,i+1)[0]
        if v==0x727444 and seg[i] in (0x68,0xb8,0xb9,0xba,0xbb,0xbe,0xbf):
            print('  imm site VA %#x opcode %#x bytes %s'%(tva+i,seg[i],seg[i:i+5].hex(' ')))
