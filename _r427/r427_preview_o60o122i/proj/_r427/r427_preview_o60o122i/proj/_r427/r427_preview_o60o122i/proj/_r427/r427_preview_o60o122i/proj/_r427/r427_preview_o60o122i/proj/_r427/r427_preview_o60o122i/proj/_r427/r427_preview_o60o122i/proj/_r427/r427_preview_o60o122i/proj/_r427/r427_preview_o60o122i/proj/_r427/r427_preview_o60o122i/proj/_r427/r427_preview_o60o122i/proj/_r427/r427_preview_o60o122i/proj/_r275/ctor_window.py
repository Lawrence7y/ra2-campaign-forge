# R275: dump the exact ctor window to confirm the secondary-vtable stores use a pre-biased base register
import struct,sys
sys.path.insert(0,'_r275')
from common import B
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def win(start,n=26):
    o=0x1000+(start-0x401000)
    for (a,sz,mn,op) in md.disasm_lite(B[o:o+220],start):
        print('  %08x  %-24s %s %s'%(a,B[o+(a-start):o+(a-start)+sz].hex(' '),mn,op))
        n-=1
        if n<=0: break
print('== AbstractClass ctor window 0x410180 ==')
win(0x410180,22)
print('== InfantryClass ctor window 0x517ab0 ==')
win(0x517ab0,22)
