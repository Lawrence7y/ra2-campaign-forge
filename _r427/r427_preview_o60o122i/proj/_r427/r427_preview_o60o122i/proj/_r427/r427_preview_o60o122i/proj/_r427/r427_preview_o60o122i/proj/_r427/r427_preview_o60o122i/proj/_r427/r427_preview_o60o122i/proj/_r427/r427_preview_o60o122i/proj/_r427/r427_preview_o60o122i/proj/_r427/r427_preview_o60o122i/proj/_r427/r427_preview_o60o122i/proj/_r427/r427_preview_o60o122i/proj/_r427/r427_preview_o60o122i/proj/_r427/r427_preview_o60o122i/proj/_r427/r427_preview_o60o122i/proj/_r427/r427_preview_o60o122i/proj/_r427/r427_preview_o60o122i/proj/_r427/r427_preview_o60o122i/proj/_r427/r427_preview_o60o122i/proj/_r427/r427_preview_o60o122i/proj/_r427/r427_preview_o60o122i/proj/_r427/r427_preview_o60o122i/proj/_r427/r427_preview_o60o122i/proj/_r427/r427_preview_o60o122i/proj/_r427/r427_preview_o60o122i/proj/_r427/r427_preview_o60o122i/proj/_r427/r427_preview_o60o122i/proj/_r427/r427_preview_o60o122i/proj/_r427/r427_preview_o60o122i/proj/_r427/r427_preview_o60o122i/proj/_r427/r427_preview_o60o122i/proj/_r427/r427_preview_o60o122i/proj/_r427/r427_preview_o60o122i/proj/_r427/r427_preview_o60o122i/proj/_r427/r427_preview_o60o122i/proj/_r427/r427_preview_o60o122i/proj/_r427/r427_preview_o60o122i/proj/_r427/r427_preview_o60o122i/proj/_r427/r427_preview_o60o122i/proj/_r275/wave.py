import struct,sys,re
sys.path.insert(0,'_r275')
from common import B,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def api(va,n=10):
    o=0x1000+(va-0x401000)
    out=[]
    for (a,sz,mn,op) in md.disasm_lite(B[o:o+160],va):
        out.append((a,B[o+a-va:o+a-va+sz].hex(' '),mn,op)); n-=1
        if n<=0: break
    return out
print('== WaveClass stores window (0x75e000 region) ==')
for a,by,mn,op in api(0x75e5b0,14): print('  %08x %-20s %s %s'%(a,by,mn,op))
print()
for a,by,mn,op in api(0x75e8a0,14): print('  %08x %-20s %s %s'%(a,by,mn,op))
print('\nWaveClass vt/col:')
import json
cl=json.load(open('out/reverse/symbols.json'))['classes']
for k in ('WaveClass','AbstractClass'):
    c=cl[k]; print(' ',k,c['vtable_va'],c['col_va'],len(c['vfuncs']))
