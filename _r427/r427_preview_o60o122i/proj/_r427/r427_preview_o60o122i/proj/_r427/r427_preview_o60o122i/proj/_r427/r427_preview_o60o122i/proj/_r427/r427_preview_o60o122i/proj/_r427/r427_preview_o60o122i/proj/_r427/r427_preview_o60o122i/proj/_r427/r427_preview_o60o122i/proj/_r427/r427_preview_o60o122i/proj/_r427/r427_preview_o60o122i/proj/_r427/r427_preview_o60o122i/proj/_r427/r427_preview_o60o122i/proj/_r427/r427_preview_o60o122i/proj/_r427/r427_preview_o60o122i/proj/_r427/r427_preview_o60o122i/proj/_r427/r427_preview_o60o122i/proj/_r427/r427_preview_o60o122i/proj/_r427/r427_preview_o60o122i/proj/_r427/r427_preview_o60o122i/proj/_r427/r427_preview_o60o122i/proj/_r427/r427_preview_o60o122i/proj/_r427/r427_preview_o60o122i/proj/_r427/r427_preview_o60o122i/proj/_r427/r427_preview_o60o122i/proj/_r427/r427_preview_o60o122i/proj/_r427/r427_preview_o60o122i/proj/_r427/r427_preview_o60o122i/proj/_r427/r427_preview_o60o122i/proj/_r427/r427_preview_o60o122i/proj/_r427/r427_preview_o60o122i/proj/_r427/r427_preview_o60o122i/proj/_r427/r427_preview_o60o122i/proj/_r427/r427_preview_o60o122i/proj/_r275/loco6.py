import struct,sys,json
sys.path.insert(0,'_r275')
from common import B,sec_of,dw
import pefile
# the 6 locomotion-class families: dump full COL family + vtables + ctor sites
cl=json.load(open('out/reverse/symbols.json'))['classes']
for nm in ('DriveLocomotionClass','JumpjetLocomotionClass','WalkLocomotionClass','LocomotionClass'):
    c=cl[nm]; vt=int(c['vtable_va'],16)
    print('==',nm,'symbols vt=0x%06x col=0x%06x'%(vt,int(c['col_va'],16)))
    print('   family vtables (scan .rdata for vt whose [vt-4] COL has same TD):')
    td=dw(int(c['col_va'],16)+0xc)
    for va in range(0x7e1000,0x7e1000+0x30074-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p is None or dw(p)!=0: continue
        if dw(p+0xc)==td: print('      vt=0x%06x COL=0x%06x off=%d nf?='%(va,p,dw(p+4)))
