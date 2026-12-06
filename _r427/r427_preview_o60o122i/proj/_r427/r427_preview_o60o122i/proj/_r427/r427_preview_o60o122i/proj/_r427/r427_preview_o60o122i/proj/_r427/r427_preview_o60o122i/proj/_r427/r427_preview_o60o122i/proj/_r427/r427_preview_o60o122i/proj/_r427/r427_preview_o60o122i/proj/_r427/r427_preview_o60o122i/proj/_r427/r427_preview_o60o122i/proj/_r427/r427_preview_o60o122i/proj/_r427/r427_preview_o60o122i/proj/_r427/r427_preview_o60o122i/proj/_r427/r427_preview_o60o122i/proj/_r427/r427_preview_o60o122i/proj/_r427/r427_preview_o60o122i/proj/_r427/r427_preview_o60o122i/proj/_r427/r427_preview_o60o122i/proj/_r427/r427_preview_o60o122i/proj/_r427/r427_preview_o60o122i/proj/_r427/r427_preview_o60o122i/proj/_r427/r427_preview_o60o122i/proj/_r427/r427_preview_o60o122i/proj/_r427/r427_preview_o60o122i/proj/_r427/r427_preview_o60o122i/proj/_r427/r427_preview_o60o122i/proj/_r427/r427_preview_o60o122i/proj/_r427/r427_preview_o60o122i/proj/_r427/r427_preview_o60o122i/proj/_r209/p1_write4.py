# -*- coding: utf-8 -*-
"""R209 四件套写入：备份(wx 独占) -> 断言旧 sha/CR -> 一次性写入 -> 回读校验。
节 2.242 为阶段 A 占位（正文在此脚本内以实测数字直接写入，不预估）。"""
import os,hashlib,re,sys
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
R14=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT+'/lead/LEAD_LOCK'
BRD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
EXP={R14:(1081,2080254),GOAL:(337,5558960),LOCK:(137,1617407),BRD:(0,78990)}
def guard(p):
    b=open(p,'rb').read()
    cr,sz=EXP[p]
    assert b.count(b'\r')==cr,(p,b.count(b'\r'),cr)
    assert len(b)==sz,(p,len(b),sz)
    return b
def backup(p,tag,b):
    dst='%s/R209_%s_%s_%s.bak'%(BASE,tag,os.path.basename(p),hashlib.sha256(b).hexdigest()[:12])
    fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    try: os.write(fd,b)
    finally: os.close(fd)
    assert open(dst,'rb').read()==b
    return dst
def write(p,s,cr):
    open(p,'wb').write(s.encode('utf-8'))
    a=open(p,'rb').read(); assert a.count(b'\r')==cr,(p,a.count(b'\r'),cr)
    assert a.decode('utf-8')==s
    return a
print('C16 现状：见 _r209/n15_c16.py 实测 未钉={2.240,2.241} = 上限 2 ⇒ 本轮新增 2.242 必须重钉')
