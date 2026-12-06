# -*- coding: utf-8 -*-
"""R209-s15 落盘：先归档看板最早两段 → 四件套追加（独占备份 + sha256/CR 断言 + 回读校验）"""
import os,sys,hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
R14=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT+'/lead/LEAD_LOCK'
BOARD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(p,b,expect_cr,tag):
    ck('BK %s CR==%d'%(os.path.basename(p),expect_cr), b.count(b'\r')==expect_cr,'cr=%d'%b.count(b'\r'))
    dst=BASE+'/SUPERSEDED.before_r209s15_%s_%s_%s.bak'%(tag,os.path.basename(p),time.strftime('%Y%m%d_%H%M%S'))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    ck('BK %s 独占备份'%os.path.basename(p),os.path.exists(dst),dst)
    return dst
def app(p,text,expect_cr,tag):
    b=open(p,'rb').read()
    ck('PRE %s CR==%d'%(os.path.basename(p),expect_cr),b.count(b'\r')==expect_cr,'cr=%d'%b.count(b'\r'))
    ck('PRE %s 以换行结尾'%os.path.basename(p),b.endswith(b'\n'))
    backup(p,b,expect_cr,tag)
    s0=sha(b)
    with open(p,'ab') as f: f.write(text.encode('utf-8'))
    nb=open(p,'rb').read()
    ck('POST %s CR 保持 %d'%(os.path.basename(p),expect_cr),nb.count(b'\r')==expect_cr,'cr=%d'%nb.count(b'\r'))
    ck('POST %s 前缀未变（旧 sha 仍为前 len 字节）'%os.path.basename(p),sha(nb[:len(b)])==s0)
    ck('POST %s 尾部为新内容'%os.path.basename(p),nb.endswith(text.encode('utf-8')[-80:]))
    return nb

# ---------- 0. 先归档看板最早两段（267 >= 260）----------
bb=open(BOARD,'rb').read()
ck('A0 看板开局行数 >= 260 触发归档',bb.count(b'\n')>=260,'lines=%d'%bb.count(b'\n'))
lines=bb.split(b'\n')
ck('A1 第 1 行为段落头 ## ' ,lines[0].startswith(b'## '),lines[0][:40])
idx=[i for i,l in enumerate(lines) if l.startswith(b'## ')]
ck('A2 至少 3 个段落头',len(idx)>=3,'n=%d'%len(idx))
cut=idx[2]                      # 前两段 = lines[0:cut]
move=lines[:cut]
rest=lines[cut:]
ck('A3 被搬段数 == 2',len(idx[:2])==2,'first=%s second=%s'%(lines[0][:20],lines[idx[1]][:20]))
arch_b=open(ARCH,'rb').read()
ck('A4 ARCH CR==2952',arch_b.count(b'\r')==2952,'cr=%d'%arch_b.count(b'\r'))
backup(ARCH,arch_b,2952,'arch')
nb=arch_b+('\n'.join(x.decode('utf-8') for x in move)+'\n').encode('utf-8')
ck('A5 ARCH CR 保持 2952',nb.count(b'\r')==2952,'cr=%d'%nb.count(b'\r'))
open(ARCH,'wb').write(nb)
ck('A6 ARCH 行数增加 == 被搬行数',nb.count(b'\n')-arch_b.count(b'\n')==len(move),'delta=%d move=%d'%(nb.count(b'\n')-arch_b.count(b'\n'),len(move)))
backup(BOARD,bb,0,'pre')
newboard=('\n'.join(x.decode('utf-8') for x in rest)).encode('utf-8')
ck('A7 看板归档后 CR==0',newboard.count(b'\r')==0,'cr=%d'%newboard.count(b'\r'))
ck('A8 看板归档后可追回：rest+move 行数 == 原行数',len(rest)+len(move)==len(lines),'%d+%d vs %d'%(len(rest),len(move),len(lines)))
open(BOARD,'wb').write(newboard)
ck('A9 归档后看板行数 < 260',newboard.count(b'\n')<260,'lines=%d'%newboard.count(b'\n'))

# ---------- 1..4 四件套 ----------
exec(open(ROOT+'/_r209/s15_text.py',encoding='utf-8').read())
S=globals()
app(R14,S['T_R14'],1081,'r14')
app(GOAL,S['T_GOAL'],337,'goal')
app(LOCK,S['T_LOCK'],137,'lock')
nb=app(BOARD,S['T_BOARD'],0,'board')
ck('L1 STATUS_BOARD 总行数 <= 300',nb.count(b'\n')<=300,'lines=%d'%nb.count(b'\n'))
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('sizes:',{os.path.basename(p):os.path.getsize(p) for p in (R14,GOAL,LOCK,BOARD,ARCH)})
