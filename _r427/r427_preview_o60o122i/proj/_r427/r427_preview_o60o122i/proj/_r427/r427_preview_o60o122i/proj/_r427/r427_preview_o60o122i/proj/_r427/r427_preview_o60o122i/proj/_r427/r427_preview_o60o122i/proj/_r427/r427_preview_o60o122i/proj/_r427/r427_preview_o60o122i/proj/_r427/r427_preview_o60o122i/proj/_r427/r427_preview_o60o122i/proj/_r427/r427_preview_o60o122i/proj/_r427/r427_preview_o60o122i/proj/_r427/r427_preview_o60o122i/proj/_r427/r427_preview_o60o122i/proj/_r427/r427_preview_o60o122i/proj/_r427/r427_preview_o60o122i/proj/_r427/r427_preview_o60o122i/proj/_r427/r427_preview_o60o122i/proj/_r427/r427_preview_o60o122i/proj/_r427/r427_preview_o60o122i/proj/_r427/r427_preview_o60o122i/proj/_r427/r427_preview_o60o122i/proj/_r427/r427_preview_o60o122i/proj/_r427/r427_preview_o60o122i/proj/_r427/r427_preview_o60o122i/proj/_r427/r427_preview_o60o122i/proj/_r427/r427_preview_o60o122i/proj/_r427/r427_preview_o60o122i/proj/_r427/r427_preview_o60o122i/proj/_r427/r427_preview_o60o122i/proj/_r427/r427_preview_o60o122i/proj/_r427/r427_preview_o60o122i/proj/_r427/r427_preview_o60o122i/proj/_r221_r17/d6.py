import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
print("raw dwords 0x87d560..0x87d5e0")
for k in range(0,(0x87d5e0-0x87d560)//4):
    va=0x87d560+4*k
    print(hex(va), dword(va), end=' | ')
print()
print("hex", bytes_at(0x87d560,0x80).hex())
print("callers:")
for t in (0x7d4fcc,0x7d5178,0x7da725,0x7d45df,0x7d461e,0x7dab6c):
    print(hex(t), [hex(x) for x in find_e8_calls_all_text(t)])
