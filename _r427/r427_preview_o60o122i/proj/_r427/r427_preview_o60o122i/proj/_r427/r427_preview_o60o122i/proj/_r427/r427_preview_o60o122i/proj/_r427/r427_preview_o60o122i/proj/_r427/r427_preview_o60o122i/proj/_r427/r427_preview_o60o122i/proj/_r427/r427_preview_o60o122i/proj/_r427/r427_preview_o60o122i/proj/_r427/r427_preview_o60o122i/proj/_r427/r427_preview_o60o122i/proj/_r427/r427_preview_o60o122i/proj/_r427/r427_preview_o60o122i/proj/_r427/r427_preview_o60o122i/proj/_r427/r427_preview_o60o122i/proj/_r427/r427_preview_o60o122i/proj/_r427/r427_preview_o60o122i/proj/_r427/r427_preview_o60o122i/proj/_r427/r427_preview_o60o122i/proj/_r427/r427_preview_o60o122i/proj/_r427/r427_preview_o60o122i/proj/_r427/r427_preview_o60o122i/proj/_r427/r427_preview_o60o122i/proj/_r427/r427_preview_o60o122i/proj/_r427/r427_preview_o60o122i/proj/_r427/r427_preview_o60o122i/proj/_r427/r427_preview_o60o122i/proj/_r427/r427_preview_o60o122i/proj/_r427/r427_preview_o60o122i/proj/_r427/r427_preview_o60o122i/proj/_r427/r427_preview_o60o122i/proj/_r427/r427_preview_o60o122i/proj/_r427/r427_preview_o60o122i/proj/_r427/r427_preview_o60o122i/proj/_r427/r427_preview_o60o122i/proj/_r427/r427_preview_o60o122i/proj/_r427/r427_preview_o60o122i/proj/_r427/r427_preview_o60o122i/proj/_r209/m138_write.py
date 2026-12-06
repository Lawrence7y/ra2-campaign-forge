# -*- coding: utf-8 -*-
"""R209-s14 落盘：四件套追加 + 写入纪律（R17_LEAD_BASELINE 独占备份 + sha256/CR 断言 + 回读校验）
写入项：
  A R14_COMMON.md         新增 ## 2.251   （全 LF，CR 保持 1081）
  B GOAL_THREE_TARGETS    新增 ## §1301  （CR 保持 337）
  C LEAD_LOCK             新增 **QZT1..QZT10**（CR 保持 137）
  D STATUS_BOARD.md       追加 R209 第十四段（全 LF，CR 保持 0）
"""
import os,sys,hashlib,json,shutil,time
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
R14=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT+'/lead/LEAD_LOCK'
BOARD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def backup(p,expect_sha,expect_cr):
    b=open(p,'rb').read()
    ck('BK %s sha256 前缀匹配'%os.path.basename(p), hashlib.sha256(b).hexdigest()==expect_sha,
       'cur=%s exp=%s'%(hashlib.sha256(b).hexdigest()[:16],expect_sha[:16]))
    ck('BK %s CR == %d'%(os.path.basename(p),expect_cr), b.count(b'\r')==expect_cr,
       'cr=%d'%b.count(b'\r'))
    dst=BASE+'/SUPERSEDED.before_r209s14_%s_%s'%(os.path.basename(p),time.strftime('%Y%m%d_%H%M%S'))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    ck('BK %s 独占备份已建'%os.path.basename(p), os.path.exists(dst), dst)
    return dst
def append(p,text,expect_cr):
    b=open(p,'rb').read()
    assert b.count(b'\r')==expect_cr, 'CR drift before append'
    assert b.endswith(b'\n')
    with open(p,'ab') as f: f.write(text.encode('utf-8'))
    nb=open(p,'rb').read()
    ck('AP %s CR 保持 %d'%(os.path.basename(p),expect_cr), nb.count(b'\r')==expect_cr,
       'cr=%d'%nb.count(b'\r'))
    ck('AP %s 尾部为新内容'%os.path.basename(p), nb.endswith(text.encode('utf-8')[-60:]),
       'tail=%r'%nb[-40:])
    return nb
exec(open(ROOT+'/_r209/s14_text.py',encoding='utf-8').read())
S=globals()
# 逐文件
b=open(R14,'rb').read(); s0=hashlib.sha256(b).hexdigest()
backup(R14,s0,1081); append(R14,S['T_R14'],1081)
b=open(GOAL,'rb').read(); s1=hashlib.sha256(b).hexdigest()
backup(GOAL,s1,337); append(GOAL,S['T_GOAL'],337)
b=open(LOCK,'rb').read(); s2=hashlib.sha256(b).hexdigest()
backup(LOCK,s2,137); append(LOCK,S['T_LOCK'],137)
b=open(BOARD,'rb').read(); s3=hashlib.sha256(b).hexdigest()
lines0=b.count(b'\n')
backup(BOARD,s3,0); nb=append(BOARD,S['T_BOARD'],0)
lines1=nb.count(b'\n')
ck('L1 STATUS_BOARD 行数 <= 300', lines1<=300, '%d -> %d'%(lines0,lines1))
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('sizes:',{os.path.basename(p):os.path.getsize(p) for p in (R14,GOAL,LOCK,BOARD)})
