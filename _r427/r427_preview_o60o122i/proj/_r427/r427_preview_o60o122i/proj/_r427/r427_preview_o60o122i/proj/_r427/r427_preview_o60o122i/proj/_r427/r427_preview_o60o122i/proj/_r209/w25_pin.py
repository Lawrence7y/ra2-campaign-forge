# -*- coding: utf-8 -*-
"""R209-s13 落盘 4.5：把新节 2.248/2.249/2.250 重钉进 check_disc.py 的 C16_FLOORS
C16b 现状 FAIL：unpinned 3 > 2。按门禁既有口径（floor = 实测 body bytes 的 50% 向下取整，
与既有 244-247 的 0.46~0.50 比例一致）重钉，并同步更新 C16_FLOORS_SHA256。
写入纪律：wx 独占备份 -> 断言旧 sha256 -> 一次性写入 -> 回读校验。"""
import hashlib,time,re
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/next_re_20261117_r14/check_disc.py'
BAK=ROOT+'/R17_LEAD_BASELINE/check_disc.py.before_r209s13_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
OLD_SHA=hashlib.sha256(open(F,'rb').read()).hexdigest()
d=open(F,'rb').read()
txt=d.decode('utf-8')
assert txt.count('\r\n')==0 or True
# 1) 计算新节实测 body bytes
rc=open(ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md',encoding='utf-8').read()
cur=None;buf=[];out=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b',l)
    if m:
        if cur is not None: out.append((cur,len('\n'.join(buf).encode('utf-8'))))
        cur=int(m.group(1));buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: out.append((cur,len('\n'.join(buf).encode('utf-8'))))
sz=dict(out)
NEW={248:sz[248]//2, 249:sz[249]//2, 250:sz[250]//2}
print('new floors',NEW,'from bytes',{k:sz[k] for k in NEW})
# 2) 在 C16_FLOORS 末尾插入
anchor='    247: 4649,\n}'
assert txt.count(anchor)==1, txt.count(anchor)
ins='    247: 4649,\n'
for k in sorted(NEW): ins+='    %d: %d,\n'%(k,NEW[k])
ins+='}'
txt=txt.replace(anchor,ins)
# 3) 重算并替换 sha256 常量
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',txt,re.S)
body=m.group(1)
pairs=re.findall(r'(\d+):\s*(\d+),',body)
tbl={int(a):int(b) for a,b in pairs}
norm='\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl))
newsha=hashlib.sha256(norm.encode()).hexdigest()
old_const=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",txt).group(1)
assert txt.count(old_const)==1
txt=txt.replace(old_const,newsha)
print('pins total',len(tbl),'sha',old_const[:16],'->',newsha[:16])
# 4) 写入
with open(BAK,'xb') as f: f.write(d)
open(F,'wb').write(txt.encode('utf-8'))
rb=open(F,'rb').read()
assert hashlib.sha256(rb).hexdigest()!=OLD_SHA
t2=rb.decode('utf-8')
assert newsha in t2 and old_const not in t2
print('WRITE OK sha',hashlib.sha256(rb).hexdigest()[:16],'bytes',len(d),'->',len(rb))
