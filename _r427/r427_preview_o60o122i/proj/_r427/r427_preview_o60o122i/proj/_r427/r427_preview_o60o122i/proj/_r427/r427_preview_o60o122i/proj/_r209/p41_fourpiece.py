# -*- coding: utf-8 -*-
"""R209 四件套（第九段）：R14 §2.246 / GOAL §1296 / LEAD_LOCK QZO / STATUS_BOARD 第 209 轮。
写入纪律：R17_LEAD_BASELINE 下 wx 独占创建备份 -> 断言旧 sha256 与 CR -> 一次性写入 -> 回读校验。"""
import os,hashlib,re
R='/home/t628/projects/ra2-campaign-forge'; T=R+'/lead/next_re_20261117_r14'; BASE=R+'/R17_LEAD_BASELINE'
FILES={'R14':(T+'/R14_COMMON.md',1081,'R14_COMMON.md'),
       'GOAL':(R+'/lead/GOAL_THREE_TARGETS_20261018.md',337,'GOAL_THREE_TARGETS_20261018.md'),
       'LOCK':(R+'/lead/LEAD_LOCK',137,'LEAD_LOCK'),
       'BOARD':(T+'/STATUS_BOARD.md',0,'STATUS_BOARD.md')}
EXPECT_SHA={'R14':'ddac57bf6e34a49297a02c0c22b5817ff665f505a70e6e314c217c58a79fd323',
            'GOAL':'62d586b62ecb90809b8c26e38b948bbbb55bd58ae9493745d672037988879cb3',
            'LOCK':'220b9aa0cdbaa74ecd6f4ad805ce104eac2ef18ed309cb0c265721fd84dfb243',
            'BOARD':'a99ea51da9712e0cc071b2de198d6f0dcc1791fd92bbbfa74200776b60405c7c'}
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,name):
    b=open(path,'rb').read()
    base='%s/%s.before_r209s9_%s_20261129'%(BASE,name,name)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
