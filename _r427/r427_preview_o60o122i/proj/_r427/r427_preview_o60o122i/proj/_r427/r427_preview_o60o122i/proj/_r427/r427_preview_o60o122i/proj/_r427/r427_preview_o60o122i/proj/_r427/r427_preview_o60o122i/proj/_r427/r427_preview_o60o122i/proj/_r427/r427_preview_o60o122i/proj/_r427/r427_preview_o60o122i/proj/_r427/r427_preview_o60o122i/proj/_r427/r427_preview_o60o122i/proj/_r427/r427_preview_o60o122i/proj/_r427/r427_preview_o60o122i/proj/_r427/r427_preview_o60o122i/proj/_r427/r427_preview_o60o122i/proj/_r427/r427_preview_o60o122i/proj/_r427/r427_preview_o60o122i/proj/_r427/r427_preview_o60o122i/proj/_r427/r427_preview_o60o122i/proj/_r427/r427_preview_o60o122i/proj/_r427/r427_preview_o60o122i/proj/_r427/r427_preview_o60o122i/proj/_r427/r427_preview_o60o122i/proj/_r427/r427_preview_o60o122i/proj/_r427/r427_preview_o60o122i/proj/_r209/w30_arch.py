# -*- coding: utf-8 -*-
"""R209-s17 落盘 1/5：STATUS_BOARD 271 行 >= 260 ⇒ 先归档最早 2 段到 BOARD_ARCHIVE。
   BOARD_ARCHIVE CR 保持 2952；STATUS_BOARD CR 保持 0；归档后行数 <= 300。"""
import hashlib,time,os
ROOT='/home/t628/projects/ra2-campaign-forge'
B=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
A=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BAK=ROOT+'/R17_LEAD_BASELINE'
ts=time.strftime('%Y%m%d_%H%M%S')
db=open(B,'rb').read(); da=open(A,'rb').read()
print('BEFORE BOARD bytes=%d CR=%d lines=%d sha=%s'%(len(db),db.count(b'\r'),db.count(b'\n'),hashlib.sha256(db).hexdigest()[:16]))
print('BEFORE ARCH  bytes=%d CR=%d lines=%d sha=%s'%(len(da),da.count(b'\r'),da.count(b'\n'),hashlib.sha256(da).hexdigest()[:16]))
assert db.count(b'\r')==0, 'BOARD CR must be 0'
assert da.count(b'\r')==2952, 'ARCH CR must be 2952 (got %d)'%da.count(b'\r')
lines=db.split(b'\n')
idx=[i for i,l in enumerate(lines) if l.startswith(b'## ')]
assert len(idx)>=3, idx
cut=idx[2]
moved=b'\n'.join(lines[:cut])
kept=b'\n'.join(lines[cut:])
assert b'\r' not in moved and b'\r' not in kept
bb=BAK+'/STATUS_BOARD.md.before_r209s17_arch_%s.bak'%ts
ba=BAK+'/BOARD_ARCHIVE.md.before_r209s17_arch_%s.bak'%ts
with open(bb,'xb') as f: f.write(db)
with open(ba,'xb') as f: f.write(da)
assert hashlib.sha256(open(bb,'rb').read()).hexdigest()==hashlib.sha256(db).hexdigest()
assert hashlib.sha256(open(ba,'rb').read()).hexdigest()==hashlib.sha256(da).hexdigest()
newA=da+b'\n'+moved
open(A,'wb').write(newA)
open(B,'wb').write(kept)
rb=open(A,'rb').read(); rk=open(B,'rb').read()
print('AFTER  ARCH  bytes=%d CR=%d lines=%d'%(len(rb),rb.count(b'\r'),rb.count(b'\n')))
print('AFTER  BOARD bytes=%d CR=%d lines=%d'%(len(rk),rk.count(b'\r'),rk.count(b'\n')))
assert rb.count(b'\r')==2952, rb.count(b'\r')
assert rk.count(b'\r')==0
assert rk.lstrip().startswith(b'## ')
assert rk.count(b'\n')<=300
assert rb.startswith(da) and rb.endswith(moved)
print('READBACK OK  BOARD sha=%s'%hashlib.sha256(rk).hexdigest()[:16])
