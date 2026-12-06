import sys; sys.path.insert(0,'_r279')
from n_util import *
def dump(label,a0,n):
    print('=== %s @0x%x ==='%(label,a0))
    for a,b,m,o in txt(a0,n): print('  0x%x  %-22s %s %s'%(a,b,m,o))
dump('0x4068f0 vector ctor head',0x4068f0,0x2c)
print()
for va in (0xb07e80,0xb07dc8,0xb0b4f8,0xb0b4fc,0x880d4c,0x880d50,0x886f94,0x886f9c,0x87f7e8):
    nm,va0,vs,raw,rawsz=sec_of(va)
    print('va 0x%-8x sec=%-8s sec_base=0x%-8x delta=0x%x size=0x%x'%(va,nm,va0 or 0,va-(va0 or 0),vs or 0))
print()
print('PE sections:')
for nm,va0,vs,raw,rawsz in SECS: print('  %-8s 0x%x..0x%x'%(nm,va0,va0+vs))
