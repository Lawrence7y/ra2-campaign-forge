# R275 KEY: dump the exact 4-vtable family of AbstractClass: COL offset field vs ctor store disp.
import struct,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def show(vts,start,n=18):
    o=0x1000+(start-0x401000)
    print('  ctor window @%08x'%start)
    for (a,sz,mn,op) in md.disasm_lite(B[o:o+240],start):
        print('    %08x  %-22s %s %s'%(a,B[o+a-start:o+a-start+sz].hex(' '),mn,op))
        n-=1
        if n<=0: break
print('== AbstractClass family ==')
for vt in (0x7e1f24,0x7e1f2c,0x7e1f34,0x7e1f50):
    col=dw(vt-4)
    print('  vt=0x%06x  [vt-4]=COL 0x%06x  COL.offset(+4)=%d  pTDname_off? td=0x%06x'%(vt,col,dw(col+4),dw(col+0xc)))
show(None,0x410180,14)
print('\n== InfantryClass family ==')
for vt in (0x7eb02c,0x7eb034,0x7eb03c,0x7eb058):
    col=dw(vt-4)
    print('  vt=0x%06x  COL=0x%06x  offset=%d'%(vt,col,dw(col+4)))
show(None,0x517acc,8)
print('\n== BuildingClass family ==')
for vt in (0x7e3e90,0x7e3e98,0x7e3ea0,0x7e3ebc):
    col=dw(vt-4)
    print('  vt=0x%06x  COL=0x%06x  offset=%d'%(vt,col,dw(col+4)))
show(None,0x43b71f,8)
print('\n== negative control: shift vt by 4 and read the "offset" there ==')
for vt in (0x7e1f24,0x7e1f34,0x7eb02c,0x7eb03c,0x7e3e90,0x7e3ea0):
    c2=dw(vt-4)
    print('  vt=0x%06x -> fakeCOL 0x%06x offset=%s (expect nonsense)'%(vt,c2,dw(c2+4)))
