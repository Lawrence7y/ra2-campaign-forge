# -*- coding: utf-8 -*-
"""R209 看板归档：STATUS_BOARD 前两段（218/219 轮）搬入 BOARD_ARCHIVE 尾部。
CR 约束：STATUS_BOARD 保持 0，BOARD_ARCHIVE 保持 2952（两文件均全 LF，搬移不改 CR 总数）。"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
BRD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
ARC=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
b=open(BRD,'rb').read(); a=open(ARC,'rb').read()
assert b.count(b'\r')==0 and a.count(b'\r')==2952
print('[前态] BOARD %d B / %d 行(CRLF split) ; ARCH %d B CR=%d'%(len(b),b.count(b'\n'),len(a),a.count(b'\r')))
for p,tag,blob in ((BRD,'brd_a',b),(ARC,'arc_a',a)):
    dst='%s/R209_%s_%s_%s.bak'%(BASE,tag,os.path.basename(p),hashlib.sha256(blob).hexdigest()[:12])
    fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    try: os.write(fd,blob)
    finally: os.close(fd)
    assert open(dst,'rb').read()==blob
    print('BAK',os.path.basename(dst))
s=b.decode('utf-8'); lines=s.split('\n')
idx=[i for i,l in enumerate(lines) if l.startswith('## ')]
assert len(idx)>=3
cut=idx[2]
moved='\n'.join(lines[idx[0]:cut]).rstrip('\n')
rest='\n'.join(lines[cut:])
assert moved.startswith('## 第 218 轮') and moved.count('\n## ')==1, moved[:40]
print('[搬移] 段数=2 行数=%d 段头=%r'%(moved.count('\n')+1, moved.split('\n')[0][:40]))
# 追加到归档尾部
at=a.decode('utf-8')
if not at.endswith('\n'): at+='\n'
at=at+'\n'+moved+'\n'
open(ARC,'wb').write(at.encode('utf-8'))
open(BRD,'wb').write(rest.encode('utf-8'))
nb=open(BRD,'rb').read(); na=open(ARC,'rb').read()
assert nb.count(b'\r')==0 and na.count(b'\r')==2952, (nb.count(b'\r'),na.count(b'\r'))
assert na.decode('utf-8')==at and nb.decode('utf-8')==rest
print('[后态] BOARD %d B / %d 行 ; ARCH %d B (%+d) CR=%d'%(len(nb),nb.count(b'\n'),len(na),len(na)-len(a),na.count(b'\r')))
print('[校验] 搬移文本在 ARCH 尾部出现 1 次:', na.decode('utf-8').count(moved)==1)
print('[校验] 搬移文本在 BOARD 残留:', nb.decode('utf-8').count('## 第 218 轮'), nb.decode('utf-8').count('## 第 219 轮'))
print('[校验] 看板首段 =', nb.decode('utf-8').split('\n')[0][:50])
