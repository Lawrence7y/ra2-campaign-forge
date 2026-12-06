# -*- coding: utf-8 -*-
"""R215 p5：C16_FLOORS 钉入 §2.261（最小改动：只新增 261 一条，未钉数 3 -> 2）
并重钉 C16_FLOORS_SHA256。纪律：wx 备份 -> 断言旧 sha -> 一次性替换 -> 回读校验。"""
import os,re,hashlib,datetime,sys
D='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
P=D+'/check_disc.py'
BK=D+'/R17_LEAD_BASELINE'

# 1) 实测 §2.261 正文字节数
rc=open(D+'/R14_COMMON.md',encoding='utf-8').read()
cur=None; buf=[]; res=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b',l)
    if m:
        if cur is not None: res.append((cur,len('\n'.join(buf).encode('utf-8'))))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: res.append((cur,len('\n'.join(buf).encode('utf-8'))))
sz=dict(res)[261]
floor=sz//2
print('§2.261 body bytes=%d  floor(half)=%d'%(sz,floor))
assert sz>=400

b=open(P,'rb').read()
old_sha=hashlib.sha256(b).hexdigest()
print('check_disc.py sha=%s bytes=%d'%(old_sha[:12],len(b)))
bak=os.path.join(BK,'check_disc.py.before_r215_c16pin_%s.bak'%datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
fd=os.open(bak,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644); os.write(fd,b); os.close(fd)
assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==old_sha
print('backup OK',bak)

s=b.decode('utf-8')
old='    260: 7478,\n}'
assert s.count(old)==1, 'anchor not unique'
new='    260: 7478,\n    261: %d,\n}'%floor
s=s.replace(old,new)

# 2) 重钉 sha：按门禁自身规范化算法重算
m=re.search(r'C16_FLOORS = \{(.*?)\n\}\n',s,re.S)
assert m
tbl={}
for line in m.group(1).split('\n'):
    mm=re.match(r'^\s+(\d+): (\d+),\s*$',line)
    if mm: tbl[int(mm.group(1))]=int(mm.group(2))
print('parsed floors=%d  has261=%s'%(len(tbl),261 in tbl))
assert tbl[261]==floor
norm='\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl))
newsha=hashlib.sha256(norm.encode('utf-8')).hexdigest()
print('new C16_FLOORS_SHA256 =',newsha)
oldsha_const='5ccafcc663aba980c0fa1e7d39cb66c94bb1be39e997de318d4af39fdfb87c82'
assert s.count(oldsha_const)==1
s=s.replace(oldsha_const,newsha)

open(P,'wb').write(s.encode('utf-8'))
rb=open(P,'rb').read()
print('readback sha=%s bytes=%d'%(hashlib.sha256(rb).hexdigest()[:12],len(rb)))
# 3) 回读校验：表能解析、sha 常量自洽
s2=rb.decode('utf-8')
m2=re.search(r'C16_FLOORS = \{(.*?)\n\}\n',s2,re.S)
t2={}
for line in m2.group(1).split('\n'):
    mm=re.match(r'^\s+(\d+): (\d+),\s*$',line)
    if mm: t2[int(mm.group(1))]=int(mm.group(2))
n2='\n'.join('%d:%d'%(k,t2[k]) for k in sorted(t2))
assert hashlib.sha256(n2.encode('utf-8')).hexdigest()==newsha
print('PIN_OK=True floors=%d unpinned_new=[]'%len(t2))
