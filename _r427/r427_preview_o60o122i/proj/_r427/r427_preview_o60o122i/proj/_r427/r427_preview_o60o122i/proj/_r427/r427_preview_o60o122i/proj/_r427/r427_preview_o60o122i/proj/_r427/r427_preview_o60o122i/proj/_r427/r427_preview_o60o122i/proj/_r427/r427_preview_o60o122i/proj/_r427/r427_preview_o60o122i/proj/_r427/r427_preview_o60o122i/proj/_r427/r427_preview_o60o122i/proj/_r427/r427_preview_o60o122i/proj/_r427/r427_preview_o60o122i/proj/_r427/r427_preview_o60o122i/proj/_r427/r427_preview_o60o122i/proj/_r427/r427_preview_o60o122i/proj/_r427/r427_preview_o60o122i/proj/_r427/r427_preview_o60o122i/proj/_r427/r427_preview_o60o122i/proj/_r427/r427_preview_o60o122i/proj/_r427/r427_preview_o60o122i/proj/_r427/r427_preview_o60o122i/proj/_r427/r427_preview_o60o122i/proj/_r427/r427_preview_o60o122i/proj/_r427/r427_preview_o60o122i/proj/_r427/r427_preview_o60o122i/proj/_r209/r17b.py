# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
b=P.cstr(0x825268,60); print('house td name raw at 0x825268+8:',b, 'r2o',hex(P.r2o(0x825268)))
print('bytes',P.RAW[P.r2o(0x825268):P.r2o(0x825268)+0x20].hex())
# So TD layout: +0 vftable of TypeDescriptor, +4 spare, +8 name char[]
# scan .rdata for '?AV' patterns
RD=[x for x in P.SECS if x['name']=='.rdata'][0]
raw=P.RAW[RD['rawptr']:RD['rawptr']+RD['rawsize']]
idx=0; found=[]
while True:
    j=raw.find(b'.?A',idx)
    if j<0 or j>len(raw)-8: break
    e=raw.find(b'\0',j,j+160)
    if e<0: e=j+160
    s=raw[j:e]
    if s.endswith(b'@@') and len(s)>8:
        found.append((RD['lo']+j-8, s.decode('latin1')))
    idx=j+2
print('found %d'%len(found))
for va,s in found:
    if any(k in s for k in ('Scenario','House','Game','Map','Trigger')): print('  td 0x%x %s'%(va,s))
