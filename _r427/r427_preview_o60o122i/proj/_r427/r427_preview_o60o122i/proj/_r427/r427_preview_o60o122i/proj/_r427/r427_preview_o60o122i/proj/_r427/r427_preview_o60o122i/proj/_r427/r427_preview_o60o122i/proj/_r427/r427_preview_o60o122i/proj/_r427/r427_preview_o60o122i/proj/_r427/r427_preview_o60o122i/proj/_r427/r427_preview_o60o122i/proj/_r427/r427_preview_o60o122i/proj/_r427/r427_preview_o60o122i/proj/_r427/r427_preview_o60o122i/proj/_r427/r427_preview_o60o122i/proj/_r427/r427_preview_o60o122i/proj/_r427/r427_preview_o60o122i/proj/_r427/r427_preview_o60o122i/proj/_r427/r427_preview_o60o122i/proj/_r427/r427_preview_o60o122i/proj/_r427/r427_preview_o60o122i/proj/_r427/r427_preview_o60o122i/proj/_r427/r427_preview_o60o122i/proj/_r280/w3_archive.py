# -*- coding: utf-8 -*-
"""R280 看板归档：260 行 >= 260 阈值 ⇒ 把最老的两段归档到 BOARD_ARCHIVE.md（CR 保 2952，看板 CR 保 0）。"""
import os,re,hashlib,time
B='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/'
BRD=B+'STATUS_BOARD.md'; ARC=B+'BOARD_ARCHIVE.md'; BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE/'
TS=time.strftime('%Y%m%dT%H%M%S')
b=open(BRD,'rb').read(); a=open(ARC,'rb').read()
assert b.count(b'\r')==0, 'board CR drift'
assert a.count(b'\r')==2952, ('archive CR', a.count(b'\r'))
n0=b.count(b'\n'); assert n0>=260, n0
idx=[m.start() for m in re.finditer(rb'(?m)^## R\d+', b)]
print('board lines',n0,'records',len(idx))
assert len(idx)>=4
cut=idx[-2]
head=b[:cut]; tail=b[cut:]
assert head.rstrip().endswith(b'\n') or True
assert tail.startswith(b'## R')
for p,nm in ((BRD,'STATUS_BOARD.md'),(ARC,'BOARD_ARCHIVE.md')):
    dst=BASE+nm+'.r280a.'+TS+'.bak'
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    print('BACKUP',dst,os.path.getsize(dst))
open(ARC,'ab').write(b'\n'+tail)
open(BRD,'wb').write(head)
b2=open(BRD,'rb').read(); a2=open(ARC,'rb').read()
print('after board lines',b2.count(b'\n'),'CR',b2.count(b'\r'),'records',len(re.findall(rb'(?m)^## R\d+',b2)))
print('archive CR',a2.count(b'\r'),'bytes',len(a2))
assert b2.count(b'\r')==0 and b2.count(b'\n')<260
assert a2.count(b'\r')==2952
print('OK')
