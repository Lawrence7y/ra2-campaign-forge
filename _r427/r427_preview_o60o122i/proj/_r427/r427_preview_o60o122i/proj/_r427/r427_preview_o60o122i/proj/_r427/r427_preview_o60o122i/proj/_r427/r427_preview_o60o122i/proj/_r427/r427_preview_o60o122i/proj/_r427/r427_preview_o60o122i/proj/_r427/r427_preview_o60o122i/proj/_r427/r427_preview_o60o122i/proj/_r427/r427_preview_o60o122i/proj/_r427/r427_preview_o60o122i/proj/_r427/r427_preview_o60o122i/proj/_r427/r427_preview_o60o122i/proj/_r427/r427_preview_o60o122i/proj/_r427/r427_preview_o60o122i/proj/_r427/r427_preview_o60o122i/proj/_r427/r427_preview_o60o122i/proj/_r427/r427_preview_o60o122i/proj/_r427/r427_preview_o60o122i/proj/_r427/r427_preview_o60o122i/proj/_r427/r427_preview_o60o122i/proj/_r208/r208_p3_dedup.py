# -*- coding: utf-8 -*-
"""R208 p3：GOAL 重复 §1289 去重（保留第一份，截断第二份起始处），断言 CR 与 LF 与唯一性"""
import hashlib, os, time
BASE='/home/t628/projects/ra2-campaign-forge'
p=BASE+'/lead/GOAL_THREE_TARGETS_20261018.md'
def stats(x):
    b=open(x,'rb').read(); return len(b), b.count(b'\r'), b.count(b'\n'), hashlib.sha256(b).hexdigest()
s0,cr0,lf0,h0=stats(p)
b=open(p,'rb').read()
tag='## §1289'.encode()
i1=b.find(tag); i2=b.find(tag,i1+1)
assert i1>0 and i2>i1
d=BASE+'/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
out='%s/R208_GOAL_dedup_%s.bak'%(d,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(b)
new=b[:i2]
# 去掉尾部多余空行，保持单一行界
while new.endswith(b'\n\n'): new=new[:-1]
open(p,'wb').write(new)
s1,cr1,lf1,h1=stats(p)
assert cr1==337, 'CR %d'%cr1
assert open(p,'rb').read().count(tag)==1, '仍有重复'
assert s1==i2 or s1==i2+0
print('before',s0,cr0,lf0,h0[:16])
print('after ',s1,cr1,lf1,h1[:16])
print('§1289 出现次数', open(p,'rb').read().count(tag))
print('backup',out)
