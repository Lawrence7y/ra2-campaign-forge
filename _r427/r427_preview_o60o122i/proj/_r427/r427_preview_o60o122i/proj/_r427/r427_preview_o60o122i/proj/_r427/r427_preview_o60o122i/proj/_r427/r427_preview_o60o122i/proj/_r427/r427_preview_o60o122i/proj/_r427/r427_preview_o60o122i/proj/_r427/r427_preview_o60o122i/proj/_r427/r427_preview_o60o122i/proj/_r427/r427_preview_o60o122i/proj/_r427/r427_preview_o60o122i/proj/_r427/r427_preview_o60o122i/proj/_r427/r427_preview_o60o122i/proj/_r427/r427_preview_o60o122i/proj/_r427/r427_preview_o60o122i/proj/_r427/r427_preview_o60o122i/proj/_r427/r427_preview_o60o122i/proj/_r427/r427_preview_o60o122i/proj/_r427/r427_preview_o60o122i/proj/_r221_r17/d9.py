import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
import pefile
def dump(lo,hi,name):
    a=lo
    while a<hi:
        i=L._insn(a)
        if i is None: print(hex(a),'BAD'); return
        print(f"{name} {i.address:08x} {i.mnemonic:8s} {i.op_str}")
        a=i.address+i.size
pe=pefile.PE(PATH)
iat={}
for e in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):
    dll=e.dll.decode()
    for imp in e.imports:
        if imp.address: iat[imp.address]=dll+'!'+(imp.name.decode() if imp.name else f'ord{imp.ordinal}')
for va in (0x7e11c4,0x7e1324,0x7e1328,0x7e132c,0x7e1330):
    print('IAT',hex(va), iat.get(va))
print('--- tail 7da725')
dump(0x7da974,0x7da9a2,'CMPX')
print('--- 7da9a2/7da9cd stats')
for e in (0x7da9a2,0x7da9cd,0x7ca650,0x7c9430):
    print(stats(e))
print('--- atoi 7c9b72'); dump(0x7c9b72,0x7c9bfd,'ATOI')
print('--- 7d1311'); dump(0x7d1311,0x7d1386,'X1311')
