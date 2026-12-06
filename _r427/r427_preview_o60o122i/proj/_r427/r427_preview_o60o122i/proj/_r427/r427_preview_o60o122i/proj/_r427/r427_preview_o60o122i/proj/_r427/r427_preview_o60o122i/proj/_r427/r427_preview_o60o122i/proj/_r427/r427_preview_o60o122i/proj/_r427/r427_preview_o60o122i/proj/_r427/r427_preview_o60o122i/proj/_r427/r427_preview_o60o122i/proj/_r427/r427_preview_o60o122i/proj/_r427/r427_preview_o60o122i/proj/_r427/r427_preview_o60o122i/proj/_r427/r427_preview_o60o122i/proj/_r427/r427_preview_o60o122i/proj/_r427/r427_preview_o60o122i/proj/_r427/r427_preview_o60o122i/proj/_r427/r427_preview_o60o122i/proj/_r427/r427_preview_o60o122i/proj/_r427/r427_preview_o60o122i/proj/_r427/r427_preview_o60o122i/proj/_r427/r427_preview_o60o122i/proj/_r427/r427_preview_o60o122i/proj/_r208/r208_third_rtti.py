# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
pat=re.compile(rb'\.\?AV[A-Za-z0-9_@?$]*[Ss]tream[A-Za-z0-9_@?$]*@@')
hits=[]
for s in P.SECS:
    if s['name'] in ('.rdata','.data'):
        blob=P.RAW[s['rawptr']:s['rawptr']+s['rawsize']]
        for m in pat.finditer(blob):
            hits.append((s['lo']+m.start(),m.group().decode('latin1')))
seen=set(); out=[]
for a,n in hits:
    if n not in seen: seen.add(n); out.append((a,n))
print('stream 类名去重 %d 条:'%len(out))
for a,n in out: print('  %#x  %s'%(a,n))
# 同时找 .?AV.*Audio.* 与 .?AV.*Mixer.*
for kw in (b'Audio',b'Mixer',b'Theme',b'Sound'):
    p2=re.compile(rb'\.\?AV[A-Za-z0-9_@?$]*'+kw+rb'[A-Za-z0-9_@?$]*@@')
    r=[]
    for s in P.SECS:
        if s['name'] in ('.rdata','.data'):
            blob=P.RAW[s['rawptr']:s['rawptr']+s['rawsize']]
            for m in p2.finditer(blob): r.append((s['lo']+m.start(),m.group().decode('latin1')))
    u=[]; sd=set()
    for a,n in r:
        if n not in sd: sd.add(n); u.append((a,n))
    print('\n%s 类名 %d 条:'%(kw.decode(),len(u)))
    for a,n in u[:20]: print('  %#x  %s'%(a,n))
