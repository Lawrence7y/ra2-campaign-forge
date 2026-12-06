import struct,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def win(va,n=12,back=60):
    nm,o=sec_of(va)
    st=va-back
    nm,o=sec_of(st)
    print('  window ..%08x'%va)
    for (a,sz,mn,op) in md.disasm_lite(B[o:o+back+80],st):
        mark=' <<<' if a==va else ''
        print('    %08x %-20s %s %s%s'%(a,B[o+a-st:o+a-st+sz].hex(' '),mn,op,mark))
for v in (0x413d8d,0x517ad2,0x43ba00,0x6cfe6e):
    print('== site %08x =='%v); win(v); print()
