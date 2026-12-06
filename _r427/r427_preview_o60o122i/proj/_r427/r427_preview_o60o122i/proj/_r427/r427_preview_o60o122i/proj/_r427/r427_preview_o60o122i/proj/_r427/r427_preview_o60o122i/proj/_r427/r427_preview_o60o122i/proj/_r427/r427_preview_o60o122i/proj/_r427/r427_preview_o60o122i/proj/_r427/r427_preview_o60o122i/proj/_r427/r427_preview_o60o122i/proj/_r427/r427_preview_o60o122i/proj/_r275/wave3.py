import struct,sys
sys.path.insert(0,'_r275')
from common import B,sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
for start,n in ((0x75ea0a,20),(0x75ed20,12)):
    nm,o=sec_of(start)
    print('== window %08x =='%start)
    for (a,sz,mn,op) in md.disasm_lite(B[o:o+180],start):
        mk=' <<<' if a in (0x75ea3f,0x75ea45,0x75ea52,0x75ed37,0x75ed4b) else ''
        print('   %08x %-22s %s %s%s'%(a,B[o+a-start:o+a-start+sz].hex(' '),mn,op,mk))
        n-=1
        if n<=0: break
    print()
