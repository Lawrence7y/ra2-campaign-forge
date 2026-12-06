# -*- coding: utf-8 -*-
"""R208 第三段：看板归档最早 2 段至 BOARD_ARCHIVE（开局 266 行 >= 260）。"""
import io,os,hashlib,sys
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'
BRD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
b_brd=open(BRD,'rb').read(); b_arc=open(ARCH,'rb').read()
assert b_brd.count(b'\r')==0 and b_arc.count(b'\r')==2952
lines=b_brd.decode('utf-8').split('\n')
print('开局行数(LF)=',b_brd.count(b'\n'),' 段数=',sum(1 for l in lines if l.startswith('## ')))
# 找前 3 个 section 头行号(0-based)
heads=[i for i,l in enumerate(lines) if l.startswith('## ')]
assert len(heads)>=3
cut=heads[2]            # 第 3 段起点 => 归档 [0,cut)
moved='\n'.join(lines[:cut])
rest='\n'.join(lines[cut:])
assert moved.strip() and rest.strip()
# 备份（wx 独占）
for p,tag in ((BRD,'brd'),(ARCH,'arc')):
    b=open(p,'rb').read(); dst='%s/R208q_%s_%s_%s.bak'%(BASE,tag,os.path.basename(p),hashlib.sha256(b).hexdigest()[:12])
    fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    try: os.write(fd,b)
    finally: os.close(fd)
    print('BAK',os.path.basename(dst))
# 归档：ARCH + 搬入段 + 原内容；BRD = rest
new_arc=b_arc.decode('utf-8')
if not new_arc.endswith('\n'): new_arc+='\n'
new_arc=new_arc+moved.rstrip('\n')+'\n'
open(ARCH,'wb').write(new_arc.encode('utf-8'))
new_brd=rest if rest.startswith('') else rest
open(BRD,'wb').write(new_brd.encode('utf-8'))
# 回读校验
a=open(ARCH,'rb').read(); bb=open(BRD,'rb').read()
print('ARCH CR=%d（应 2952）bytes=%d'%(a.count(b'\r'),len(a)))
print('BRD  CR=%d（应 0）lines=%d'%(bb.count(b'\r'),bb.count(b'\n')))
assert a.count(b'\r')==2952 and bb.count(b'\r')==0
assert bb.count(b'\n')<260, bb.count(b'\n')
print('归档段数 =',moved.count('\n## ')+ (1 if moved.startswith('## ') else 0))
print('OK 归档后看板 %d 行'%bb.count(b'\n'))
