# -*- coding: utf-8 -*-
"""R229 p1：STATUS_BOARD 260 行 >= 260 ⇒ 归档最早 2 段到 BOARD_ARCHIVE（ARCH CR 保持 2952 / BOARD CR 保持 0）"""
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
    base='%s/%s.before_r229_%s'%(BASE,os.path.basename(path),tag)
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
ck('P1 BOARD 备份独占创建',os.path.exists(dstb),dstb)
ck('P2 ARCH 备份独占创建',os.path.exists(dsta),dsta)
ck('P3 BOARD 开局 260 行 >= 260（触发归档）',b.count(b'\n')==260,b.count(b'\n'))
ck('P4 BOARD CR=0（全 LF）',b.count(b'\r')==0,b.count(b'\r'))
ck('P5 BOARD sha 前缀 3fc03440',hashlib.sha256(b).hexdigest().startswith('3fc03440'),hashlib.sha256(b).hexdigest()[:16])
ck('P6 ARCH CR=2952',a.count(b'\r')==2952,a.count(b'\r'))
ck('P7 ARCH sha 前缀 6afa9da6（母本未动）',hashlib.sha256(a).hexdigest().startswith('6afa9da6'),hashlib.sha256(a).hexdigest()[:16])
lines=b.split(b'\n')
idx=[i for i,l in enumerate(lines) if l.startswith(b'## ')]
ck('P8 段数 17',len(idx)==17,len(idx))
cut=idx[2]
moved=b'\n'.join(lines[:cut]); rest=b'\n'.join(lines[cut:])
print('  归档行数=%d 余下(+末空行)行数=%d'%(cut,rest.count(b'\n')))
ck('P9 归档段数恰 2（前两段均为 ## 开头，切点即第 3 段）',moved.startswith(b'## ') and lines[cut].startswith(b'## ') and moved.count(b'## ')==2,moved.count(b'## '))
ck('P10 归档段含第 212/213 轮', '第 212 轮'.encode() in moved and '第 213 轮'.encode() in moved)
add=moved.rstrip(b'\n')
newa=a.rstrip(b'\n')+b'\n\n'+add+b'\n'
ck('P11 归档后 ARCH CR 仍 2952（新内容全 LF）',newa.count(b'\r')==2952,newa.count(b'\r'))
ck('P12 BOARD 余下 CR 仍 0',rest.count(b'\r')==0)
if fails: print('[ABORT]',fails); raise SystemExit(1)
open(A,'wb').write(newa); open(B,'wb').write(rest)
a2=open(A,'rb').read(); b2=open(B,'rb').read()
ck('P13 回读 ARCH CR=2952 且含第 212/213 轮',a2.count(b'\r')==2952 and '第 212 轮'.encode() in a2 and '第 213 轮'.encode() in a2,(a2.count(b'\r'),len(a2)))
ck('P14 回读 BOARD CR=0、行数 232（260-28）',b2.count(b'\r')==0 and b2.count(b'\n')==232,(b2.count(b'\r'),b2.count(b'\n')))
ck('P15 回读 BOARD 首段 = 第 214 轮',b2.split(b'\n')[0].startswith(b'## ') and '第 214 轮'.encode() in b2.split(b'\n')[0],b2.split(b'\n')[0][:40].decode('utf-8','replace'))
print('[OK] BOARD %d -> %d B；ARCH %d -> %d B'%(len(b),len(b2),len(a),len(a2)))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
