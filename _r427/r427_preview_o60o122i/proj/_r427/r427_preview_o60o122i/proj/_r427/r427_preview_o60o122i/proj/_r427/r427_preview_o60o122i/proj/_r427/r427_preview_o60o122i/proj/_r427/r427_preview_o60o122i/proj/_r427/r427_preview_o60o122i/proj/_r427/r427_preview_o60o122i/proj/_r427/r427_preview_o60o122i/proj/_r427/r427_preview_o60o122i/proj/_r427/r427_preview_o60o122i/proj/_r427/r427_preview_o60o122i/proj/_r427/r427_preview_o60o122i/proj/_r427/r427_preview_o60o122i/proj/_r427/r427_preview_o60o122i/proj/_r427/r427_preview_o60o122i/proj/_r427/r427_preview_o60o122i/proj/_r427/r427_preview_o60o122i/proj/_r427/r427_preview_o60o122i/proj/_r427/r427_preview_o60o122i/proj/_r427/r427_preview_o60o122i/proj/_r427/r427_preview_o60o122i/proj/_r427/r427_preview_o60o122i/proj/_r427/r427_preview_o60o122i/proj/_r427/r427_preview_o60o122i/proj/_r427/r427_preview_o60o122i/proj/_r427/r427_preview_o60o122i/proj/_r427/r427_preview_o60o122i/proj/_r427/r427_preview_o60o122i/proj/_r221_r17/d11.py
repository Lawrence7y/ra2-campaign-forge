import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
base=dword(0x87c590); print('pctype base',hex(base), 'dword 87c594',hex(dword(0x87c594)))
vals=[u16(base+2*k) for k in range(256)]
def chars(bit):
    m=1<<bit
    return [k for k,v in enumerate(vals) if v&m]
for bit in (0,1,2,3,4,5,6,7):
    c=chars(bit); print(bit, hex(1<<bit), len(c), [hex(x) for x in c])
print('max val', hex(max(vals)), 'nonzero', sum(1 for v in vals if v))
print('idx0', hex(vals[0]), 'A',hex(vals[0x41]),'a',hex(vals[0x61]),'0',hex(vals[0x30]),'sp',hex(vals[0x20]),'L',hex(vals[0x4c]))
print('--- 0x7da9cd body ---')
a=0x7da9cd
while a<0x7daa40:
    i=L._insn(a)
    if i is None: print(hex(a),'BAD'); break
    print(f"{i.address:08x} {i.mnemonic:8s} {i.op_str}")
    a=i.address+i.size
print('callers 0x7da9cd',[hex(x) for x in find_e8_calls_all_text(0x7da9cd)])
print('callers 0x7da9a2',[hex(x) for x in find_e8_calls_all_text(0x7da9a2)])
