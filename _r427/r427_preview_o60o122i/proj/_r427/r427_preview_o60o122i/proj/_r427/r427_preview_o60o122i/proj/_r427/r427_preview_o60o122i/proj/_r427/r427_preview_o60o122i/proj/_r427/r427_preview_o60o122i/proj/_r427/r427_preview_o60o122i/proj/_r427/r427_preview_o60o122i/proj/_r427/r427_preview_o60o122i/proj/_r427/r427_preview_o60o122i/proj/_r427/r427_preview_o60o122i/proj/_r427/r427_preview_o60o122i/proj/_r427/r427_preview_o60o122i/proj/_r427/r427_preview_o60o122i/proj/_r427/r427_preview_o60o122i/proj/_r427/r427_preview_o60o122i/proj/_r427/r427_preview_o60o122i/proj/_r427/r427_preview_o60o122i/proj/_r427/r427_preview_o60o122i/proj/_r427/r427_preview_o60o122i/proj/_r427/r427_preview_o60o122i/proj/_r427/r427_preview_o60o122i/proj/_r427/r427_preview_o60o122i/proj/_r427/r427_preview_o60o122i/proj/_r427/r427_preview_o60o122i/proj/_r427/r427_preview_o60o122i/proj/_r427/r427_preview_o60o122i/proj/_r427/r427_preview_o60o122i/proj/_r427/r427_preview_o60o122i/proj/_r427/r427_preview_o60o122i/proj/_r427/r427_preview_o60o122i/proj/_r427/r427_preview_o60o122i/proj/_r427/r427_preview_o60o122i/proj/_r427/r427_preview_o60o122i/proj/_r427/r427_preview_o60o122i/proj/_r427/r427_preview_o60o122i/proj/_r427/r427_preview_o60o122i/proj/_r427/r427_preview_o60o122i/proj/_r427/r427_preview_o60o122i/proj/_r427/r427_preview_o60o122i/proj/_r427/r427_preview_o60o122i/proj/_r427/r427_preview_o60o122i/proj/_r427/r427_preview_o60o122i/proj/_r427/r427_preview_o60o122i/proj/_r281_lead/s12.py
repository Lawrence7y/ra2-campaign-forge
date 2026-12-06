import sys; sys.path.insert(0,'_r279')
from n_util import txt
def dump(label,a0,n):
    print('=== %s @0x%x ==='%(label,a0))
    for a,b,m,o in txt(a0,n): print('  0x%x  %-20s %s %s'%(a,b,m,o))
dump('writer of rec+0x38  0x6a81b0 fn',0x6a81b0,0x120)
