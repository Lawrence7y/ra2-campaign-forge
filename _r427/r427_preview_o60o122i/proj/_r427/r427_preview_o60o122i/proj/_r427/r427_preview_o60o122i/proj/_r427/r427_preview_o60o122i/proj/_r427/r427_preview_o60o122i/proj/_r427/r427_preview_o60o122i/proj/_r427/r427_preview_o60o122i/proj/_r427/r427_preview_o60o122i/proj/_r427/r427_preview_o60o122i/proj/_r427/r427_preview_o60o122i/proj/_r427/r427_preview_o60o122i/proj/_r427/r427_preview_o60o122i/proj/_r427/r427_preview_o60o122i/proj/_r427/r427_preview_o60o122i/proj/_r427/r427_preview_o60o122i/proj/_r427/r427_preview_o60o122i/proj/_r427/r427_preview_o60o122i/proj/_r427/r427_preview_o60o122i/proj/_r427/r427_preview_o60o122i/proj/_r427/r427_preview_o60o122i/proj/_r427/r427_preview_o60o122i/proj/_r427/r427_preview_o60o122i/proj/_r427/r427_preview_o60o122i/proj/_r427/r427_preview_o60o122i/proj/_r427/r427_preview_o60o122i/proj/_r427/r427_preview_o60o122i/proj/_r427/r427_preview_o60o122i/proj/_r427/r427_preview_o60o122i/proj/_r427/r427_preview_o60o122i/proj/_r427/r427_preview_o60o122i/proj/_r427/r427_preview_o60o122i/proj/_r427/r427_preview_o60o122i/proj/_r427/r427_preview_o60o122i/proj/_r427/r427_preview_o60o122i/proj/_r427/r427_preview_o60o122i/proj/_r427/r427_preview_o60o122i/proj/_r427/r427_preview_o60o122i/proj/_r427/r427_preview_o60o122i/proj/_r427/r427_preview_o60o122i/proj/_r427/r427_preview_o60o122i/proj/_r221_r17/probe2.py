import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
def show(a):
    i=L._insn(a); return f"{i.address:08x} {i.mnemonic} {i.op_str}"
for a in (0x7d4d4a,0x7d4d48,0x7d49d,0x7d4da0,0x7d4d9e,0x7d4d51,0x7d4d24):
    pass
for a in (0x7d4d44,0x7d4d4a,0x7d4d9a,0x7d4da0,0x7d4d24,0x7d4d2a):
    print(show(a))
print('--- 0x7d4fab body')
a=0x7d4fab
while a<0x7d4fcc:
    i=L._insn(a); print(f"{i.address:08x} {i.mnemonic:8s} {i.op_str}"); a=i.address+i.size
print('--- func entry before 0x7dab54')
for a in range(0x7dab20,0x7dab60,1):
    i=L._insn(a)
    if i and i.mnemonic in ('ret','push') and a>=0x7dab40:
        print(hex(a), i.mnemonic, i.op_str)
i=L._insn(0x7dab54); print('7dab54',i.mnemonic,i.op_str)
for a in (0x7dab50,0x7dab51,0x7dab52,0x7dab53):
    print(hex(a), bytes_at(a,4).hex())
print('--- 0xb782f0 write check')
print('bytes 0x7d4d44..0x7d4d50', bytes_at(0x7d4d44,0xc).hex())
print('bytes 0x7d4d9a..0x7d4da8', bytes_at(0x7d4d9a,0xe).hex())
