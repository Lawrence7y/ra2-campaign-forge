# -*- coding: utf-8 -*-
"""R209-s13 落盘 3.5/4：STATUS_BOARD 行数 >= 260，先归档最早两段到 BOARD_ARCHIVE
要求：BOARD_ARCHIVE CR 保持 2952，STATUS_BOARD CR 保持 0。"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
SB=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
AR=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BAK1=ROOT+'/R17_LEAD_BASELINE/STATUS_BOARD.md.before_r209s13_arc_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
BAK2=ROOT+'/R17_LEAD_BASELINE/BOARD_ARCHIVE.md.before_r209s13_arc_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
d=open(SB,'rb').read(); assert d.count(b'\r')==0
txt=d.decode('utf-8')
lines=txt.split('\n')
print('board lines',len(lines),'CR',d.count(b'\r'))
# 找前 3 个 "## " 行号
idx=[i for i,l in enumerate(lines) if l.startswith('## ')]
print('section starts',idx[:5])
assert len(idx)>=3
cut=idx[2]   # 前两段 = lines[0:cut]
arch='\n'.join(lines[:cut]).rstrip('\n')+'\n'
rest='\n'.join(lines[cut:])
a=open(AR,'rb').read(); assert a.count(b'\r')==2952, a.count(b'\r')
arcsec=('\n'+arch).encode('utf-8')
assert b'\r' not in arcsec
with open(BAK1,'xb') as f: f.write(d)
with open(BAK2,'xb') as f: f.write(a)
open(AR,'ab').write(arcsec)
open(SB,'wb').write(rest.encode('utf-8'))
rb=open(SB,'rb').read(); ra=open(AR,'rb').read()
print('board lines after',rb.count(b'\n'),'CR',rb.count(b'\r'))
print('arch lines',a.count(b'\n'),'->',ra.count(b'\n'),'CR',ra.count(b'\r'))
assert rb.count(b'\r')==0
assert ra.count(b'\r')==2952, ra.count(b'\r')
assert ra.startswith(a)
assert rb.decode('utf-8').startswith('## 🟢 R17 第 228 轮')
print('ARCHIVE OK')
