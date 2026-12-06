import sys; sys.path.insert(0,'_r279')
from n_util import txt
def dump(label,a0,n):
    print('=== %s @0x%x ==='%(label,a0))
    for a,b,m,o in txt(a0,n): print('  0x%x  %-20s %s %s'%(a,b,m,o))
dump('four global stores 0xb07dc8..dd4',0x6a49d0,0x60)
dump('secondary table site 0x6a6589',0x6a6560,0x60)
dump('secondary table site 0x6a65ab',0x6a6580,0x50)
