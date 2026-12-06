import sys; sys.path.insert(0,'_r279')
from n_util import *
print('=== SidebarClass ctor 0x6a4e60..0x6a4f00 (record array init) ===')
for a,b,m,o in txt(0x6a4e60,0xa0):
    print('  0x%x  %-16s %s %s'%(a,b,m,o))
print()
print('=== 0x6a4ee0..0x6a4fa0 (2nd init path) ===')
for a,b,m,o in txt(0x6a4ee0,0xc0):
    print('  0x%x  %-16s %s %s'%(a,b,m,o))
