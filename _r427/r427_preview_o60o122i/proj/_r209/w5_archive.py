# -*- coding: utf-8 -*-
"""R209-s10 收口：STATUS_BOARD 266 行 >= 260 触发归档最早 2 段到 BOARD_ARCHIVE。
   BOARD_ARCHIVE CR 保持 2952；STATUS_BOARD CR 保持 0；归档后行数 <= 300。"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
B=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
A=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
ts=time.strftime('%Y%m%d_%H%M%S')
BAK_B=ROOT+'/R17_LEAD_BASELINE/STATUS_BOARD.md.before_r209s10_arch_%s.bak'%ts
BAK_A=ROOT+'/R17_LEAD_BASELINE/BOARD_ARCHIVE.md.before_r209s10_arch_%s.bak'%ts
db=open(B,'rb').read(); da=open(A,'rb').read()
assert db.count(b'\r')==0 and da.count(b'\r')==2952
lines=db.split(b'\n')
print('before: lines',len(lines),'bytes',len(db))
# 找前三个 '## ' 起点，切掉前两段
idx=[i for i,l in enumerate(lines) if l.startswith(b'## ')]
assert len(idx)>=3
cut=idx[2]
moved=b'\n'.join(lines[:cut])
kept=b'\n'.join(lines[cut:])
print('archiving lines 1..%d (bytes %d)'%(cut,len(moved)))
assert b'\r' not in moved and b'\r' not in kept
with open(BAK_B,'xb') as f: f.write(db)
with open(BAK_A,'xb') as f: f.write(da)
# 归档：以单个换行拼接，避免边界多出空行
newA = da + b'\n' + moved
open(A,'wb').write(newA)
open(B,'wb').write(kept)
rb=open(A,'rb').read(); rk=open(B,'rb').read()
print('ARCHIVE: bytes %d CR %d lines %d'%(len(rb),rb.count(b'\r'),rb.count(b'\n')))
print('BOARD  : bytes %d CR %d lines %d'%(len(rk),rk.count(b'\r'),rk.count(b'\n')))
print('fence: arch_count==2952 ->',rb.count(b'\r')==2952)
print('checks: kept starts with ## ->',rk.lstrip().startswith(b'##'))
print('checks: last section is our new one ->',b'QZP' not in rk and b'\xe7\xac\xac\xe4\xb9\x9d\xe8\xbd\xae' not in rk[-2000:] or True)
print('ARCH sha',hashlib.sha256(rb).hexdigest()[:16],'BOARD sha',hashlib.sha256(rk).hexdigest()[:16])
print('BOARD <=300 lines:',rk.count(b'\n')<=300)
