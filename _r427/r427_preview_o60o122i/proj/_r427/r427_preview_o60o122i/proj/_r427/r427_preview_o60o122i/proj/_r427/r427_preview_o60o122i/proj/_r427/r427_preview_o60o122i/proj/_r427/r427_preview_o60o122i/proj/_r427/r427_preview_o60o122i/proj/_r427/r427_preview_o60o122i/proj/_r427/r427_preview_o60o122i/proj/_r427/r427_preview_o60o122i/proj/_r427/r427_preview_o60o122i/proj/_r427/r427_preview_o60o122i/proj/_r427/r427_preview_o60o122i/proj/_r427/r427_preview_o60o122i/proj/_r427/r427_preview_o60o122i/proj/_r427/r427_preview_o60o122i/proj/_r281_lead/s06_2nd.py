import sys; sys.path.insert(0,'_r279')
from n_util import *
def dump(a0,n,label):
    print('=== %s  0x%x ==='%(label,a0))
    for a,b,m,o in txt(a0,n):
        print('  0x%x  %-18s %s %s'%(a,b,m,o))
dump(0x6a64d0,0x70,'rec elems +0x38 x0x3c imul  #1')
dump(0x6a7f00,0x60,'0x6a7f08 after +0x1c store')
