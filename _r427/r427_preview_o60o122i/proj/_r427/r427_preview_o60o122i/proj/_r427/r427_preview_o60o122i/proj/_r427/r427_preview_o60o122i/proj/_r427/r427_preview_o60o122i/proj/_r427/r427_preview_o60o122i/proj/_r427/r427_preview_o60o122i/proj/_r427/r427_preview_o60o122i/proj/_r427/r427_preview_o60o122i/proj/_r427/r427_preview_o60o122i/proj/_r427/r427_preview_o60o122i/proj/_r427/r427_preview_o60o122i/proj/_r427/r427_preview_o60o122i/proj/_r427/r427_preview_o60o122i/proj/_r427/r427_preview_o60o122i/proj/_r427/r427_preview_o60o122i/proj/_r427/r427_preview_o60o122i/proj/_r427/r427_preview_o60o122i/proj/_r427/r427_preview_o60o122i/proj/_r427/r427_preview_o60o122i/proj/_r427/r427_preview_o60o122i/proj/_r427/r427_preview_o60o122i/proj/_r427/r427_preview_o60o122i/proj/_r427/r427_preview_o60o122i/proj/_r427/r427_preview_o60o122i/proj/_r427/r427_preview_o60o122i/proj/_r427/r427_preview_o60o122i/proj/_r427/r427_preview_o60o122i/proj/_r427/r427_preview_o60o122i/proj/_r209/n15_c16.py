# -*- coding: utf-8 -*-
"""C16 未钉节实测 + 现有 gate 状态（只读）。"""
import re,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
G=ROOT+'/lead/next_re_20261117_r14/check_disc.py'
RC=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
txt=open(RC,'rb').read().decode('utf-8')
secs=[];cur=None;buf=[]
for l in txt.split('\n'):
    m=re.match(r'^## (2\.(\d+))\b',l)
    if m:
        if cur is not None: secs.append((cur,len('\n'.join(buf).encode('utf-8'))))
        cur=int(m.group(2));buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: secs.append((cur,len('\n'.join(buf).encode('utf-8'))))
d=dict(secs)
s0=open(G,'rb').read().decode()
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',s0,re.S)
tbl={}
for ln in m.group(1).split('\n'):
    ln=ln.strip()
    if not ln: continue
    k,v=ln.split(':'); tbl[int(k)]=int(v.strip().rstrip(','))
pinned=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",s0).group(1)
calc=hashlib.sha256('\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl)).encode()).hexdigest()
unp=sorted(set(d)-set(tbl))
print('R14 2.x 节数=%d 已钉=%d 未钉=%s 条数=%d'%(len(secs),len(tbl),unp,len(unp)))
print('末三节=%s'%(secs[-3:],))
print('SHA 一致=%s (%s vs %s)'%(calc==pinned,calc[:16],pinned[:16]))
print('C16_UNPINNED_MAX=',re.search(r'C16_UNPINNED_MAX\s*=\s*(\d+)',s0).group(1) if re.search(r'C16_UNPINNED_MAX\s*=\s*(\d+)',s0) else 'NA')
# 2.242 是否已存在
print('2.242 存在=%s'%(242 in d))
