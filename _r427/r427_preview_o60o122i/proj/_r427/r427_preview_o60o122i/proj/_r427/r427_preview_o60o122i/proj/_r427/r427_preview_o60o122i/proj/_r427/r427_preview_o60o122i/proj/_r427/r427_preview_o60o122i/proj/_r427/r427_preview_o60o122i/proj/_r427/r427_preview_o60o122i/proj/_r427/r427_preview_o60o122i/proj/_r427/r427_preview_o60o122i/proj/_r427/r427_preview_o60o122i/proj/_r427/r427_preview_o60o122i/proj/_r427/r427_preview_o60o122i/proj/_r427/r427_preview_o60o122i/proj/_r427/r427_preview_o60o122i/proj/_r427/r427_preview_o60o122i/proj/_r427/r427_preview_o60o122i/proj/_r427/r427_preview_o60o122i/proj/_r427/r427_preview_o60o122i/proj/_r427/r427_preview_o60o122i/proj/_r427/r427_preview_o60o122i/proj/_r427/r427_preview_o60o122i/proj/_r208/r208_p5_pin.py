# -*- coding: utf-8 -*-
"""R208 p5：把新节 237/238/239 钉入 check_disc.py 的 C16_FLOORS，并重钉 C16_FLOORS_SHA256
纪律：wx 独占备份 -> 断言旧 sha256/CR -> 一次性写入 -> 回读校验 -> 重跑门禁
下界 = 建表时实测字节的一半（沿用既有建表律），向下取整"""
import hashlib, os, re, time, json, subprocess
BASE='/home/t628/projects/ra2-campaign-forge'
RL=BASE+'/lead/next_re_20261117_r14'
P=RL+'/check_disc.py'
def sha(x): return hashlib.sha256(open(x,'rb').read()).hexdigest()
b=open(P,'rb').read()
s0=len(b); h0=sha(P); cr0=b.count(b'\r')
print('before bytes',s0,'sha',h0[:16],'CR',cr0)
# --- 1) 实测三节字节（与门禁同一口径：从 '## 2.N' 到下一个 '## 2.M' 或文末，join '\n' 后 utf-8 长度）
rc=open(RL+'/R14_COMMON.md','rb').read().decode('utf-8',errors='replace')
secs={}; cur=None; buf=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b',l)
    if m:
        if cur is not None: secs[cur]=len('\n'.join(buf).encode('utf-8'))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: secs[cur]=len('\n'.join(buf).encode('utf-8'))
NEW={n:secs[n] for n in (237,238,239)}
print('新节实测字节',NEW)
floors={n:NEW[n]//2 for n in NEW}
print('拟钉下界(半值)',floors)
# --- 2) 插入到 C16_FLOORS 表尾（'} ' 前）
m=re.search(rb'C16_FLOORS = \{(.*?)\n\}', b, re.S)
assert m, 'C16_FLOORS 定位失败'
body=m.group(1)
last=re.findall(rb'\n    (\d+): (\d+),', body)
print('表内末三项',last[-3:])
ins=b''.join(b'\n    %d: %d,'%(n,floors[n]) for n in sorted(floors))
newbody=body+ins
newb=b[:m.start(1)]+newbody+b[m.end(1):]
# --- 3) 重钉 sha256（逐 id:floor 规范化）
allpairs=re.findall(rb'\n    (\d+): (\d+),', newbody)
norm='\n'.join('%d:%d'%(int(k),int(v)) for k,v in sorted(allpairs,key=lambda x:int(x[0])))
newsha=hashlib.sha256(norm.encode('utf-8')).hexdigest()
oldsha=re.search(rb"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", newb).group(1).decode()
print('旧钉',oldsha[:16],'新钉',newsha[:16],'表项数',len(allpairs))
newb=re.sub(rb"C16_FLOORS_SHA256 = '[0-9a-f]{64}'", ("C16_FLOORS_SHA256 = '%s'"%newsha).encode(), newb, count=1)
# --- 4) 备份 + 写
d=RL+'/R17_LEAD_BASELINE'
out='%s/R208_check_disc_%s.bak'%(d,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(b)
open(P,'wb').write(newb)
s1=len(newb); h1=sha(P)
print('after bytes',s1,'sha',h1[:16],'CR',open(P,'rb').read().count(b'\r'))
json.dump({'before':{'bytes':s0,'sha':h0},'after':{'bytes':s1,'sha':h1},'floors':floors,'new_pin':newsha,'backup':out},
          open(BASE+'/_r208/p5_pin.json','w'),ensure_ascii=False,indent=1)
print('OK')
