import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *

# 1) static dwords of TZ slots
print("== static slots ==")
for va in (0x87ca60,0x87ca64,0x87ca68,0x87caec,0x87caf0,0x87caf8,0x87cafc,0x87cb00,0x87cb08,0x87cb0c,0x87cb10,0xb782f0,0xb78840,0xb78a64):
    print(hex(va), hex(dword(va)), 'sec', sec_of(va))

# 2) whole-image dword refs mapped to VA
def refs_img(val):
    needle=(val&0xffffffff).to_bytes(4,'little')
    out=[]
    k=L._DATA.find(needle)
    while k>=0:
        # map file offset -> VA
        for nm,v,vs,raw,rsz in SECS:
            if raw<=k<raw+rsz:
                out.append((v+(k-raw),nm)); break
        k=L._DATA.find(needle,k+1)
    return out
print("== img refs ==")
for va in (0x87caf8,0x87cafc,0x87cb00,0x87cb08,0x87cb0c,0x87cb10,0xb782f0,0xb78840,0xb78a64):
    r=refs_img(va)
    print(hex(va), len(r), [(hex(a),n) for a,n in r][:20])

# 3) function stats
print("== stats ==")
for e in (0x7d5178,0x7da725,0x7d461e,0x7c9b72,0x7d1311,0x7dab6c):
    print(stats(e))
