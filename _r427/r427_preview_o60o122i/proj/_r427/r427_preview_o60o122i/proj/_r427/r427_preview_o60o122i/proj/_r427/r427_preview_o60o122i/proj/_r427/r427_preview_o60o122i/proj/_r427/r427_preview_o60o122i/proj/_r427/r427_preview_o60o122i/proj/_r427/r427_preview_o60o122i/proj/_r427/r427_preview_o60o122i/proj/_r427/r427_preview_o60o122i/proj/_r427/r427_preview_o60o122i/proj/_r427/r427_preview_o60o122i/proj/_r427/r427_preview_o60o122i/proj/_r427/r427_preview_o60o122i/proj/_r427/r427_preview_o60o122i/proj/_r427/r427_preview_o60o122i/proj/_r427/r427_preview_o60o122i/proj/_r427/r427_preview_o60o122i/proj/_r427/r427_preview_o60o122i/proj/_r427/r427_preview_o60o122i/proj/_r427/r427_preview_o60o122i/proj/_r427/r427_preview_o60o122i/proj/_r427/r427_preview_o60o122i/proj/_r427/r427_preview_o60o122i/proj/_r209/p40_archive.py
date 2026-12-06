# -*- coding: utf-8 -*-
"""R209 看板归档：开局 265 行 >= 260 ⇒ 把最早 2 段搬入 BOARD_ARCHIVE 尾部（CR: 0 / 2952 不变）。"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'
BRD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'; ARC=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
b=open(BRD,'rb').read(); a=open(ARC,'rb').read()
assert b.count(b'\r')==0 and a.count(b'\r')==2952, (b.count(b'\r'),a.count(b'\r'))
n0=b.count(b'\n')
print('[前态] BOARD %d B / %d 行 ; ARCH %d B / CR=%d'%(len(b),n0,len(a),a.count(b'\r')))
for p,tag,blob in ((BRD,'brd',b),(ARC,'arc',a)):
    dst='%s/R209_%s_%s_%s.bak'%(BASE,tag,os.path.basename(p),hashlib.sha256(blob).hexdigest()[:12])
    fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    try: os.write(fd,blob)
    finally: os.close(fd)
    assert open(dst,'rb').read()==blob
    print('BAK',os.path.basename(dst))
s=b.decode('utf-8'); lines=s.split('\n')
idx=[i for i,l in enumerate(lines) if l.startswith('## ')]
assert len(idx)>=3, idx
cut=idx[2]
moved='\n'.join(lines[idx[0]:cut]).rstrip('\n'); rest='\n'.join(lines[cut:])
print('[搬移] 2 段 / %d 行 / 首段=%r'%(moved.count('\n')+1,moved.split('\n')[0][:44]))
at=a.decode('utf-8')
if not at.endswith('\n'): at+='\n'
at=at+'\n'+moved+'\n'
open(ARC,'wb').write(at.encode('utf-8')); open(BRD,'wb').write(rest.encode('utf-8'))
nb=open(BRD,'rb').read(); na=open(ARC,'rb').read()
assert nb.count(b'\r')==0 and na.count(b'\r')==2952
assert na.decode('utf-8')==at and nb.decode('utf-8')==rest
print('[后态] BOARD %d B / %d 行 ; ARCH %d B (%+d) / CR=%d'%(len(nb),nb.count(b'\n'),len(na),len(na)-len(a),na.count(b'\r')))
print('[校验] 搬移文本在 ARCH 出现 %d 次 ; BOARD 残留段数 %d'%(na.decode('utf-8').count(moved), nb.decode('utf-8').count('## ')))
