# -*- coding: utf-8 -*-
"""R278: 把 C16 补钉节 322（2.322 实测 11197 B，下界取半 5598），并重算 C16_FLOORS_SHA256。"""
import os, re, hashlib, time, sys, ast
ROOT='/home/t628/projects/ra2-campaign-forge'
CD=ROOT+'/lead/next_re_20261117_r14/check_disc.py'
BASE=ROOT+'/R17_LEAD_BASELINE'
T=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
# measure section 322 size exactly as check_disc does
b=open(T,'rb').read(); t=b.decode('utf-8')
i=t.index('## 2.322')
sec=t[i:]
size=len(sec.encode('utf-8'))
print('2.322 measured bytes=%d'%size)
ck('C0 size 合理', size>2000, size)
src=open(CD,encoding='utf-8').read()
m=re.search(r'^C16_FLOORS = \{\n(.*?)^\}',src,re.M|re.S)
ck('C1 找到 C16_FLOORS 表', m is not None)
body=m.group(1)
ck('C2 表中无 322', not re.search(r'^\s*322:', body, re.M))
ck('C3 表中有 321', re.search(r'^\s*321:', body, re.M) is not None)
floor=size//2
dst='%s/%s.before_r278_c16pin_%s.bak'%(BASE,os.path.basename(CD),time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(open(CD,'rb').read())
ck('C4 备份独占创建', os.path.exists(dst), dst)
newbody=body.replace('    321: 7780,\n', '    321: 7780,\n    322: %d,\n'%floor)
ck('C5 插入命中 1 次', newbody!=body and newbody.count('322:')==1)
nsrc=src.replace(body,newbody)
# recompute the pinned sha over the new table
G={}
for mm in re.finditer(r'^\s*(\d+): (\d+),', newbody, re.M):
    G[int(mm.group(1))]=int(mm.group(2))
ck('C6 表项数 310', len(G)==310, len(G))
norm='\n'.join('%d:%d'%(k,G[k]) for k in sorted(G))
newsha=hashlib.sha256(norm.encode('utf-8')).hexdigest()
oldsha=re.search(r"^C16_FLOORS_SHA256 = '([0-9a-f]{64})'",src,re.M).group(1)
ck('C7 旧 sha 复算一致（正控）',
   hashlib.sha256('\n'.join('%d:%d'%(k,int(v)) for k,v in
     sorted(((int(a),b) for a,b in re.findall(r'^\s*(\d+): (\d+),', body, re.M)))).encode()).hexdigest()==oldsha,
   oldsha[:16])
ck('C8 新 sha != 旧 sha', newsha!=oldsha, (oldsha[:16],newsha[:16]))
nsrc=nsrc.replace("C16_FLOORS_SHA256 = '%s'"%oldsha, "C16_FLOORS_SHA256 = '%s'"%newsha)
ck('C9 新 sha 已写入', "C16_FLOORS_SHA256 = '%s'"%newsha in nsrc)
open(CD,'wb').write(nsrc.encode('utf-8'))
chk=open(CD,encoding='utf-8').read()
ck('C10 回读含 322 与新 sha', '    322: %d,'%floor in chk and newsha in chk)
print('floor=%d newsha=%s'%(floor,newsha))
print('FAILS',fails)
sys.exit(1 if fails else 0)
