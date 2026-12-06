# -*- coding: utf-8 -*-
"""R280 fix: 以当前 check_disc.py 为准重排 C16_FLOORS（升序）并补 348，重算 sha 钉。"""
import re,os,hashlib,time
P='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/check_disc.py'
RC='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md'
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE/'
src=open(P,encoding='utf-8',errors='replace').read()
rc=open(RC,encoding='utf-8',errors='replace').read()
blocks={}; cur=None; buf=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None: blocks[cur]=len('\n'.join(buf).encode('utf-8'))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: blocks[cur]=len('\n'.join(buf).encode('utf-8'))
m=re.search(r'C16_FLOORS = \{\n(.*?)\n\}',src,re.S)
body=m.group(1)
floors={int(k):int(v) for k,v in re.findall(r'(\d+):\s*(\d+)',body)}
print('before: pinned',len(floors),'343?',343 in floors,'344?',344 in floors,'348?',348 in floors)
floors[348]=blocks[348]
newbody='\n'.join('    %d: %d,'%(k,floors[k]) for k in sorted(floors))
new_sha=hashlib.sha256('\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors)).encode()).hexdigest()
old_sha=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",src).group(1)
new_src=src.replace(body,newbody,1).replace(old_sha,new_sha,1)
dst=BASE+'check_disc.py.r280b.'+time.strftime('%Y%m%dT%H%M%S')+'.bak'
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
with os.fdopen(fd,'wb') as f: f.write(src.encode('utf-8'))
print('BACKUP',dst,os.path.getsize(dst))
open(P,'w',encoding='utf-8').write(new_src)
chk=open(P,encoding='utf-8').read()
assert new_sha in chk and ('    348: %d,'%blocks[348]) in chk
print('OK 348:',blocks[348],'floors',len(floors),'sha',new_sha[:16])
