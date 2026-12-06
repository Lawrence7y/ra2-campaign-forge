# -*- coding: utf-8 -*-
"""R214 p2b：V623 目录被重建（F61 追加位置从第 5 列改到第 2 列）⇒ 指针 sha 必须重钉。
实测暴露：先改指针再改目录会让指针短暂指向不存在的 sha（D10 会红），本脚本只做 sha 对齐并断言实物一致。"""
import os,hashlib
TIER='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
C=TIER+'/FACT_INDEX_CURRENT.md'
DIR='R17_R131_FACTINDEX_V623'
p=TIER+'/'+DIR+'/FACT_INDEX.tsv'
b=open(p,'rb').read(); nsha=hashlib.sha256(b).hexdigest(); nb=len(b)
raw=open(C,'rb').read(); t=raw.decode('utf-8')
print('实物 V623 sha=%s bytes=%d ; 指针文件 sha=%s'%(nsha[:12],nb,hashlib.sha256(raw).hexdigest()[:12]))
assert t.count(DIR)==2
import re
m=re.search(r'\| sha256 \| ([0-9a-f]{64}) \|',t); assert m
old=m.group(1)
if old!=nsha:
    assert t.count(old)==1
    t=t.replace(old,nsha)
    open(C,'wb').write(t.encode('utf-8'))
r=open(C,'rb').read()
print('after pointer sha=%s bytes=%d CR=%d 一致=%s'%(hashlib.sha256(r).hexdigest()[:12],len(r),r.count(b'\r'),nsha.encode() in r))
assert nsha.encode() in r and r.count(b'\r')==0
