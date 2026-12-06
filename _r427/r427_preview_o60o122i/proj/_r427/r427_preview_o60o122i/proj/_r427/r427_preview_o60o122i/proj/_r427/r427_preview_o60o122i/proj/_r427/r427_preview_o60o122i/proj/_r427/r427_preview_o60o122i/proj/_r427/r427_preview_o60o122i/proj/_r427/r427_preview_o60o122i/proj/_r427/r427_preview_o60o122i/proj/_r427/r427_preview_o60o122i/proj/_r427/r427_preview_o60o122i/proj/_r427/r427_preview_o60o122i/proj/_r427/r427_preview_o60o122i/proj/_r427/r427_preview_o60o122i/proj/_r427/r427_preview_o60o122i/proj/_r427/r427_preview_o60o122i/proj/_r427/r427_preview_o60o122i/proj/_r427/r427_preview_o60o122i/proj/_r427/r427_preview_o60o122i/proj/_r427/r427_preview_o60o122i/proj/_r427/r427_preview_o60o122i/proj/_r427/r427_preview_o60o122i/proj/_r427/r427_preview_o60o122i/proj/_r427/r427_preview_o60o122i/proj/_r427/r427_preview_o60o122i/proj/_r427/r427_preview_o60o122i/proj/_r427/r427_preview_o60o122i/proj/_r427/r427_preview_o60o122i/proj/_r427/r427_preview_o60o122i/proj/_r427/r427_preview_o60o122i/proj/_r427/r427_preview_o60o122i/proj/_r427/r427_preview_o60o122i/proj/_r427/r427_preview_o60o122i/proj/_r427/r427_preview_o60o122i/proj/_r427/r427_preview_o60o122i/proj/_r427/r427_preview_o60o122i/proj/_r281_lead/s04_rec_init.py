import sys; sys.path.insert(0,'_r279')
from n_util import *
print('=== 0x6a80a0 per-record init (first 0x120 bytes) ===')
for a,b,m,o in txt(0x6a80a0,0x140):
    print('  0x%x  %-16s %s %s'%(a,b,m,o))
