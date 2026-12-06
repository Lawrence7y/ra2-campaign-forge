import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
from lib_r220 import *
for e in (0x7d4fcc,0x7d45df,0x7d461e):
    s=stats(e); print(s['entry'],s['insns'],s['bytes'],s['ret'],s['rets'],s['first'],s['last'])
