# -*- coding: utf-8 -*-
"""R228 p1：STATUS_BOARD 266 行 >= 260 ⇒ 归档最早 2 段到 BOARD_ARCHIVE（CR 保持 2952 / 0）。"""
import os, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'; TIER=ROOT+'/lead/next_re_20261117_r14'
BASE=ROOT+'/R17_LEAD_BASELINE'
B=TIER+'/STATUS_BOARD.md'; A=TIER+'/BOARD_ARCHIVE.md'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r228_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
b,dstb=bak(B,'arch'); a,dsta=bak(A,'arch')
ck('P1 BOARD 备份独占',os.path.exists(dstb))
ck('P2 ARCH 备份独占',os.path.exists(dsta))
ck('P3 BOARD 开局 266 行 >= 260（触发归档）',b.count(b'\n')==266,b.count(b'\n'))
ck('P4 BOARD CR=0',b.count(b'\r')==0)
ck('P5 ARCH CR=2952',a.count(b'\r')==2952,a.count(b'\r'))
ck('P6 ARCH sha 未变',hashlib.sha256(a).hexdigest().startswith('f07af62de88b6398'),hashlib.sha256(a).hexdigest()[:16])
lines=b.split(b'\n')
idx=[i for i,l in enumerate(lines) if l.startswith(b'## ')]
ck('P7 段数 18',len(idx)==18,len(idx))
cut=idx[2]
moved=b'\n'.join(lines[:cut]); rest=b'\n'.join(lines[cut:])
print('  归档行=%d 余行=%d'%(cut,len(lines)-cut))
# 归档：去尾部空行后追加
add=moved.rstrip(b'\n')
newa=a.rstrip(b'\n')+b'\n\n'+add+b'\n'
ck('P8 归档段以 ## 开头',add.startswith(b'## '))
ck('P9 归档后 ARCH CR 仍 2952',newa.count(b'\r')==2952,newa.count(b'\r'))
ck('P10 BOARD CR 仍 0',rest.count(b'\r')==0)
if fails: print('[ABORT]',fails); raise SystemExit(1)
open(A,'wb').write(newa)
open(B,'wb').write(rest)
a2=open(A,'rb').read(); b2=open(B,'rb').read()
ck('P11 回读 ARCH CR=2952 且含第 210/211 轮',
   a2.count(b'\r')==2952 and '第 210 轮'.encode() in a2 and '第 211 轮'.encode() in a2,(a2.count(b'\r'),len(a2)))
ck('P12 回读 BOARD CR=0 行 243',b2.count(b'\r')==0 and b2.count(b'\n')==243,(b2.count(b'\r'),b2.count(b'\n')))
ck('P13 BOARD 首段已变第 212 轮',b2.startswith(b'## ') and '第 212 轮'.encode() in b2.split(b'\n')[0],b2.split(b'\n')[0][:60].decode('utf-8','replace'))
print('[OK] BOARD %d -> %d 行；ARCH %d -> %d B'%(len(b),len(b2),len(a),len(a2)))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
