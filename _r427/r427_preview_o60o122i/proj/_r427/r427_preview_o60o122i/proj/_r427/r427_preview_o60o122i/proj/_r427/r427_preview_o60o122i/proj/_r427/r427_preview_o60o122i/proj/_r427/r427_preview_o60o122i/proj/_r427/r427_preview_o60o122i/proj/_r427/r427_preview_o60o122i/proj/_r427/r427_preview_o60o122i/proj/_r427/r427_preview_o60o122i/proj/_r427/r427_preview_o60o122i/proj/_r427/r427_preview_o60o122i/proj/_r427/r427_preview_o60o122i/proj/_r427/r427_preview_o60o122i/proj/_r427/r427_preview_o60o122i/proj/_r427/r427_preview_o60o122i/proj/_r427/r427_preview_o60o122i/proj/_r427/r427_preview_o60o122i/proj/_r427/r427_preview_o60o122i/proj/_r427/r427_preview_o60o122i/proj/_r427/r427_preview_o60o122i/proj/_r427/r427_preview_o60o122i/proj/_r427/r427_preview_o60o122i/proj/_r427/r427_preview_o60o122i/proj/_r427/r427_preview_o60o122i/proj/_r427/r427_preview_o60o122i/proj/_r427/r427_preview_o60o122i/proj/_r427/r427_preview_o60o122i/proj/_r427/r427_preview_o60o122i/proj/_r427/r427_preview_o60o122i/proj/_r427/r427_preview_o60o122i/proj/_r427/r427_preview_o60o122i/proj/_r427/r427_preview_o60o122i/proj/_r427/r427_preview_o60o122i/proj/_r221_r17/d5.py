import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
print("== month tables ==")
for base in (0x87d57c,0x87d5b0):
    print(hex(base), [dword(base+4*k) for k in range(13)])
print("== TZ region 0xb782e0..0xb783b0 words ==")
for va in range(0xb782f0,0xb783b0,2):
    print(hex(va), u16(va), end='  |')
print()
print("== SYSTEMTIME candidates ==")
for base in (0xb7833c,0xb78390):
    print(hex(base), [u16(base+2*k) for k in range(8)], 'sec', sec_of(base))
print("== 0xb78390 area ascii ==")
for va in (0xb782fc,0xb78330,0xb78350,0xb78370,0xb78390):
    print(hex(va), cstr(va,80))
print("== callers of 0x7d4fcc, 0x7d4fcc->? ==")
print('4fcc callers', [hex(x) for x in find_e8_calls_all_text(0x7d4fcc)])
print('5178 callers', [hex(x) for x in find_e8_calls_all_text(0x7d5178)])
print('7da725 callers', [hex(x) for x in find_e8_calls_all_text(0x7da725)])
print('45df callers', [hex(x) for x in find_e8_calls_all_text(0x7d45df)])
print('461e callers', [hex(x) for x in find_e8_calls_all_text(0x7d461e)])
