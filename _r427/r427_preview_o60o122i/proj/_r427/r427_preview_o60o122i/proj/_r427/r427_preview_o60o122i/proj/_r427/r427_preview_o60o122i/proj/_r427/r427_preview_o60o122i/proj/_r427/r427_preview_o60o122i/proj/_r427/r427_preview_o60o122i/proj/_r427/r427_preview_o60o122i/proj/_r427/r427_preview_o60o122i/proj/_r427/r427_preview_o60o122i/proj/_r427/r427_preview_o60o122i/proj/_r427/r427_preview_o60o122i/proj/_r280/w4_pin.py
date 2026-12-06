# -*- coding: utf-8 -*-
"""R280: 用 check_disc 同口径实测 R14 新节 2.348 字节数，重钉 C16_FLOORS 与 C16_FLOORS_SHA256。
wx 独占备份 check_disc.py 后一次性写入，回读校验。"""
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
sz348=blocks[348]
print('section 2.348 measured',sz348)
m=re.search(r'C16_FLOORS = \{\n(.*?)\n\}',src,re.S)
body=m.group(1)
floors={int(k):int(v) for k,v in re.findall(r'(\d+):\s*(\d+)',body)}
print('pinned',len(floors),'max',max(floors))
unp=sorted(set(blocks)-set(floors))
print('unpinned before',unp)
old_sha=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",src).group(1)
assert src.count(old_sha)==1
# 重钉：把 unpinned 的全部纳入（R279 时留下 2 个；本轮 348 加入会超 C16_UNPINNED_MAX=2）
add=sorted(set(blocks)-set(floors))
newbody=body
for u in add:
    newbody=newbody.replace('    347: %d,'%floors[347],
        '    347: %d,\n    %d: %d,'%(floors[347],u,blocks[u])) if u!=348 else newbody
for u in add:
    floors[u]=blocks[u]
lines=[]
for ln in newbody.split('\n'):
    pass
# 规范化 sha：按 id 排序逐行 'k:v'
new_sha=hashlib.sha256('\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors)).encode()).hexdigest()
print('new sha',new_sha[:16],'floors',len(floors))
new_src=src.replace(body,newbody,1).replace(old_sha,new_sha,1)
dst=BASE+'check_disc.py.r280.'+time.strftime('%Y%m%dT%H%M%S')+'.bak'
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
with os.fdopen(fd,'wb') as f: f.write(src.encode('utf-8'))
print('BACKUP',dst,os.path.getsize(dst))
open(P,'w',encoding='utf-8').write(new_src)
chk=open(P,encoding='utf-8').read()
assert new_sha in chk and ('    %d: %d,'%(348,sz348)) in chk
print('OK pinned', {u:blocks[u] for u in add})
