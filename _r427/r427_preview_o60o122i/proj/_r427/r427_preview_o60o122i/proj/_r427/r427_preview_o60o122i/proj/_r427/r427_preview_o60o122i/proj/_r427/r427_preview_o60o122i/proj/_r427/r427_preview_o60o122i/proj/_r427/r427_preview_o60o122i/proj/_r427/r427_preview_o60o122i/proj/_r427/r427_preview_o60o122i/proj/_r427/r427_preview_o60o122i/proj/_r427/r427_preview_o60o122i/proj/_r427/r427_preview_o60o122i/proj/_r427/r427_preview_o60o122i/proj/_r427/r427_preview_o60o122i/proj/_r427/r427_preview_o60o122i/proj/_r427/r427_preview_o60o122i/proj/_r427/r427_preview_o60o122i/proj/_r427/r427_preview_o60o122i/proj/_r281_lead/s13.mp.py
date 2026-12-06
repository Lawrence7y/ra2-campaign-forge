import sys; sys.path.insert(0,'_r279')
from n_util import txt
print('=== 0x6a7d70 entry (already known) verify boundary; and 0x6a8220..0x6a8327 tail ===')
for a,b,m,o in txt(0x6a82a7,0x90): print('  0x%x  %-20s %s %s'%(a,b,m,o))
