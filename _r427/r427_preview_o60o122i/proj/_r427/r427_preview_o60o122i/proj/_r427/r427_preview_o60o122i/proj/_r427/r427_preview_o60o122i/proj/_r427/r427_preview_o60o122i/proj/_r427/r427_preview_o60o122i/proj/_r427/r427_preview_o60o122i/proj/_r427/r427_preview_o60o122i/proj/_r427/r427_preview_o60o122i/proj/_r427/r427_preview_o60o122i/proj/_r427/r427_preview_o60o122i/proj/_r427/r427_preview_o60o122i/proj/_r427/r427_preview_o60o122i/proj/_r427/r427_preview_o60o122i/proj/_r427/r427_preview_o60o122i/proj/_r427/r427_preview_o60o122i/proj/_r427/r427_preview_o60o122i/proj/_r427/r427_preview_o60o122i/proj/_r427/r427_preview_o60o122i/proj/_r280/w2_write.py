# -*- coding: utf-8 -*-
"""R280 四件套写入：wx 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验。"""
import os,sys,re,hashlib,time
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r280')
import w1_texts as T
B='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/'
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE/'
TS=time.strftime('%Y%m%dT%H%M%S')
R14=B+'R14_COMMON.md'; LED='/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK='/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK'; BRD=B+'STATUS_BOARD.md'
EXP={'R14_COMMON.md':(1081,3097123),'GOAL_THREE_TARGETS_20261018.md':(337,None),'LEAD_LOCK':(137,None),'STATUS_BOARD.md':(0,None)}
def bk(path):
    b=open(path,'rb').read()
    nm=os.path.basename(path)
    dst=BASE+nm+'.r280.'+TS+'.bak'
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(b)
    return b,dst
def wr(path,old,new):
    assert old is not None
    open(path,'wb').write(new)
for path,section,pos in ((R14,T.R14,'append'),(LED,T.LEDGER,'append'),(LOCK,T.LOCK,'append')):
    old,dst=bk(path)
    nm=os.path.basename(path)
    cr_exp,sz_exp=EXP[nm]
    cr=old.count(b'\r')
    print(f'BACKUP {dst} {len(old)} B sha={hashlib.sha256(old).hexdigest()[:16]} CR={cr}')
    assert cr==cr_exp,(nm,cr,cr_exp)
    if sz_exp: assert len(old)==sz_exp,(nm,len(old),sz_exp)
    # R14/LED/LOCK 的 CR 是 CRLF 计数（历史口径），新增文本必须全 LF
    add=section.encode('utf-8')
    assert b'\r' not in add
    if not old.endswith(b'\n'): add=b'\n'+add
    old=open(path,'rb').read()
    new=old+add
    if not old.endswith(b'\n'): pass
    wr(path,old,new)
    b=open(path,'rb').read()
    print(f'  WROTE {nm} {len(old)} -> {len(b)} (+{len(add)}) CR={b.count(chr(13).encode())} tail_ok={b.endswith(add)}')
    assert b.endswith(add)
# 看板：新记录插在最前
old,dst=bk(BRD)
print(f'BACKUP {dst} {len(old)} B sha={hashlib.sha256(old).hexdigest()[:16]} CR={old.count(b"\r")} lines={old.count(b"\n")}')
assert old.count(b'\r')==0
add=T.BOARD.encode('utf-8'); assert b'\r' not in add
new=add+b'\n'+old if not add.endswith(b'\n') else add+old
wr(BRD,old,new)
b=open(BRD,'rb').read()
print(f'  WROTE STATUS_BOARD.md {len(old)} -> {len(b)} lines={b.count(b"\n")} CR={b.count(b"\r")}')
assert b.startswith(add) and b.count(b'\r')==0
print('OK')
