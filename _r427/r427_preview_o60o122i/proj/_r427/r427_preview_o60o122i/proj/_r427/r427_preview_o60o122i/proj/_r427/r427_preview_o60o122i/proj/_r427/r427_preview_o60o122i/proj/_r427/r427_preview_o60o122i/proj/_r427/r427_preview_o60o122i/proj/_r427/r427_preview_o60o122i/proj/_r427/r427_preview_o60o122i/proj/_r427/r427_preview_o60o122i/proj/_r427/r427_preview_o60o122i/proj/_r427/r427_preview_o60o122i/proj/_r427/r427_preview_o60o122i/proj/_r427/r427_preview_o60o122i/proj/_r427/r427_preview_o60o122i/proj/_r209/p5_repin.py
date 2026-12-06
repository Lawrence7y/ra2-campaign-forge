# -*- coding: utf-8 -*-
"""R209 C16 重钉：把 {2.240,2.241,2.242} 钉入 C16_FLOORS 并重算 SHA。
正控：用现表（不含新三节）重算 sha 必须等于现钉 C16_FLOORS_SHA256。"""
import os,hashlib,re
ROOT='/home/t628/projects/ra2-campaign-forge'
G=ROOT+'/lead/next_re_20261117_r14/check_disc.py'
RC=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
BASE=ROOT+'/R17_LEAD_BASELINE'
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
print('R14 2.x 节数=%d 末四=%s'%(len(secs),secs[-4:]))
assert 242 in d, '2.242 未写入'
b0=open(G,'rb').read(); s0=b0.decode()
dst='%s/R209_c16_check_disc.py_%s.bak'%(BASE,hashlib.sha256(b0).hexdigest()[:12])
fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
try: os.write(fd,b0)
finally: os.close(fd)
assert open(dst,'rb').read()==b0
print('BAK',os.path.basename(dst),len(b0),'B')
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',s0,re.S)
tbl={}
for ln in m.group(1).split('\n'):
    ln=ln.strip()
    if not ln: continue
    k,v=ln.split(':'); tbl[int(k)]=int(v.strip().rstrip(','))
pinned=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",s0).group(1)
calc=hashlib.sha256('\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl)).encode()).hexdigest()
print('[正控] 旧表重算 sha=%s 现钉=%s 一致=%s 已钉=%d'%(calc[:16],pinned[:16],calc==pinned,len(tbl)))
assert calc==pinned
unp=sorted(set(d)-set(tbl))
print('[前态] 未钉=%s (%d 条, 上限 %s)'%(unp,len(unp),re.search(r'C16_UNPINNED_MAX\s*=\s*(\d+)',s0).group(1)))
new={k:d[k] for k in unp}
print('[新增钉] %s'%{k:v for k,v in new.items()})
anchor='    %d: %d,\n}'%(max(tbl),tbl[max(tbl)])
assert s0.count(anchor)==1,s0.count(anchor)
ins=''.join('\n'.join([]) or '' for _ in [])
add=''.join('    %d: %d,\n'%(k,new[k]) for k in sorted(new))
s1=s0.replace(anchor,'    %d: %d,\n'%(max(tbl),tbl[max(tbl)])+add+'}')
m2=re.search(r'C16_FLOORS = \{(.*?)\n\}',s1,re.S)
t2={}
for ln in m2.group(1).split('\n'):
    ln=ln.strip()
    if not ln: continue
    k,v=ln.split(':'); t2[int(k)]=int(v.strip().rstrip(','))
assert len(t2)==len(tbl)+len(new) and all(t2[k]==new[k] for k in new)
sha=hashlib.sha256('\n'.join('%d:%d'%(k,t2[k]) for k in sorted(t2)).encode()).hexdigest()
assert s1.count(pinned)==1
s2=s1.replace(pinned,sha)
open(G,'wb').write(s2.encode('utf-8'))
r=open(G,'rb').read(); assert sha in r.decode()
print('[写入] C16_FLOORS %d -> %d 节；未钉 0'%(len(tbl),len(t2)))
print('        SHA256 %s -> %s'%(pinned[:16],sha[:16]))
print('        check_disc %d -> %d B'%(len(b0),len(r)))
