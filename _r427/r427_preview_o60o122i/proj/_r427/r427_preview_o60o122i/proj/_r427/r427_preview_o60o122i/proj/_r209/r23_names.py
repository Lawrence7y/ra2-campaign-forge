# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
names=[]
for s in P.SECS:
    if s['name'] not in ('.rdata','.data'): continue
    raw=P.RAW[s['rawptr']:s['rawptr']+s['rawsize']]
    i=0
    while True:
        j=raw.find(b'.?A',i)
        if j<0: break
        e=raw.find(b'\0',j,min(len(raw),j+200))
        if e<0: i=j+2; continue
        t=raw[j:e]
        if t.endswith(b'@@') and len(t)>10:
            names.append((s['lo']+j-8,t.decode('latin1')))
            i=e+1
        else: i=j+2
print('TD names found=%d'%len(names))
kw=('Scenario','Game','Map','House','Techno','Building','Infantry','Unit','Aircraft','Team','Trigger','Waypoint','Campaign','Session','Factory','Cell','Terrain','Overlay','Smudge','Anim','Bullet','Particle','Voxel','Theme','Color','Country','Rules','Tiberium','Crate','Side','Message')
sel=[(a,n) for a,n in names if any(k in n for k in ('Scenario','Game','Map'))]
for a,n in sel: print('  td 0x%x %s'%(a,n))
print('total names=%d'%len(names))
