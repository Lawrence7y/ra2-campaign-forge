import sys, json, pefile
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
from lib_r220 import *

def bh(va, n):
    return bytes_at(va, n).hex()

print("=== SHA", SHA, "TLO/THI", hex(TLO), hex(THI))
print("SECS", [(a, hex(b), hex(c), hex(d), hex(e)) for a,b,c,d,e in SECS])

# IAT
pe = pefile.PE(PATH, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in d.imports:
        IAT[imp.address] = (d.dll.decode(), imp.name.decode() if imp.name else f"ord{imp.ordinal}")
for va in (0x7e11e4,0x7e11f4,0x7e1214,0x7e124c,0x87c2a0,0x7e1218,0x7e11f0):
    print("IAT", hex(va), IAT.get(va), "raw=", bh(va,4))

print("--- C5")
for va,n in ((0x7d0a34,8),(0x7d0a34,2),(0x7d0a36,2),(0x7d0a38,2),(0x7d0a3a,6),(0x7d0a40,2),(0x7d0bb8,2)):
    print(f"  {va:#x} len{n} = {bh(va,n)}")
print("--- C6")
for va,n in ((0x7d0bd0,16),(0x7d0bd3,1),(0x7d0bd4,2),(0x7d0bd6,1),(0x7d0bd8,4)):
    print(f"  {va:#x} len{n} = {bh(va,n)}")
print("--- C7")
for va,n in ((0x7d0a60,24),(0x7d0a74,8),(0x7d0a63,3),(0x7d0a66,2),(0x7d0b68,0x40)):
    print(f"  {va:#x} len{n} = {bh(va,n)}")
print("  table 0x7d0b68 dwords:", [hex(dword(0x7d0b68+i*4)) for i in range(6)])
print("--- C8 (0x7d0b78 8 dwords) as dword:")
for i in range(8):
    va=0x7d0b78+i*4
    d=dword(va)
    print(f"  {va:#x} = {d:#010x} in_table_range={0x7d0a20<=d<0x7d0d60}")
print("--- C9")
for va,n in ((0x7d0bdc,16),(0x7d0be2,8),(0x7d0be0,2)):
    print(f"  {va:#x} len{n} = {bh(va,n)}")
print("  table 0x7d0c94 dwords:", [hex(dword(0x7d0c94+i*4)) for i in range(10)])
print("  table 0x7d0cb0 dwords:", [hex(dword(0x7d0cb0+i*4)) for i in range(4)])
print("--- C10")
for tab,cmptarget in ((0x7d0a80,0x7d0a63),(0x7d0c08,0)):
    print(f"  table {tab:#x} dwords:", [hex(dword(tab+i*4)) for i in range(8)])
print("  jmp-tables sites:")
for va,n in ((0x7d0a50,0x40),(0x7d0bd8,0x30)):
    print(f"  {va:#x} = {bh(va,n)}")
print("--- C16 table 0x87cba8")
base=0x87cba8
for i in range(20):
    a=base+i*8
    print(f"  [{i:2d}] {a:#x} first={dword(a):#010x} second={dword(a+4):#010x} str={cstr(dword(a+4),64)!r}")
print("  end check 0x87cc38 first dword:", hex(dword(0x87cc38)), "0x87cc40:", hex(dword(0x87cc40)))
print("  0x822050:", bytes_at(0x822050,16).hex(), cstr(0x822050,32))
print("  0x7f998c:", bytes_at(0x7f998c,48).hex(), cstr(0x7f998c,48))
