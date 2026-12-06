import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
def dump(lo,hi,name):
    a=lo
    while a<hi:
        i=L._insn(a)
        if i is None: print(hex(a),'BAD'); return
        print(f"{name} {i.address:08x} {i.mnemonic:8s} {i.op_str}")
        a=i.address+i.size
dump(0x7d5000,0x7d5068,'PUSHREG')
print('=== IAT map ===')
import pefile
pe=pefile.PE(PATH)
iat={}
for e in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):
    dll=e.dll.decode()
    for imp in e.imports:
        if imp.address: iat[imp.address]=dll+'!'+(imp.name.decode() if imp.name else f'ord{imp.ordinal}')
for va in sorted(iat):
    if 0x7e1200<=va<=0x7e1300: print(hex(va), iat[va])
print('=== 0x7da725 dump ===')
dump(0x7da725,0x7da9a2,'CMPX')
