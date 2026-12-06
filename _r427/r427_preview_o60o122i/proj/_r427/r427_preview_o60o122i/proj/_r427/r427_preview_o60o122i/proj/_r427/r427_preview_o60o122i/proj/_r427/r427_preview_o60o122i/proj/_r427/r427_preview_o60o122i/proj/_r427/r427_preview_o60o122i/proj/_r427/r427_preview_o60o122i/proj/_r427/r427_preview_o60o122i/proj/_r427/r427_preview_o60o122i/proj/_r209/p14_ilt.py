# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
import pefile
pe=pefile.PE('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
u=[e for e in pe.DIRECTORY_ENTRY_IMPORT if e.dll.lower()==b'user32.dll'][0]
print('user32 n=%d'%len(u.imports))
for t in u.imports:
    if abs(t.address-0x7e14a4)<=0x10:
        print('  IAT 0x%x name=%s'%(t.address, t.name))
print('--- all user32 names around idx 60..75')
for k,t in enumerate(u.imports):
    if 60<=k<=75: print('  [%d] 0x%x %s'%(k,t.address,t.name))
