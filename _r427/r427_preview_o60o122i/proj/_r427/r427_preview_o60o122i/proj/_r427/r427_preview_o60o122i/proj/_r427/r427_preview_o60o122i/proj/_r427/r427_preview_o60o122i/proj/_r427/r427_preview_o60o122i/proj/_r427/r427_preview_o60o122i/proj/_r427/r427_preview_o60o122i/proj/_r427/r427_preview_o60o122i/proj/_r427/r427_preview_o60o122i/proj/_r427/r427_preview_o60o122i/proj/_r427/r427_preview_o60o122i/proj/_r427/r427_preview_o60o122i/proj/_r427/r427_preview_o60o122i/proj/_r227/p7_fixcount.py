# -*- coding: utf-8 -*-
"""R227 p7：把四件套里的「36 个取证脚本」订正为实测 37（m*.py 实测 37 个）。"""
import os, hashlib, re
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'; TIER=ROOT+'/lead/next_re_20261117_r14'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r227b_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
import glob
n_m=len(glob.glob(ROOT+'/_r227/m*.py'))
ck('X0 实测 m*.py = 37',n_m==37,n_m)
REPS=[('`_r227/` 36 个取证脚本','`_r227/` 37 个取证脚本'),
      ('`_r227/` 36 取证脚本','`_r227/` 37 取证脚本'),
      ('36 个取证脚本','37 个取证脚本')]
TGT=[(TIER+'/R14_COMMON.md',1081),(ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337),
     (ROOT+'/lead/LEAD_LOCK',137),(TIER+'/STATUS_BOARD.md',0)]
for path,cr in TGT:
    b,dst=bak(path,'TXT'); s=b.decode()
    ck('%s 备份'%os.path.basename(path),os.path.exists(dst))
    ck('%s 旧 CR==%d'%(os.path.basename(path),cr),b.count(b'\r')==cr,b.count(b'\r'))
    before=s.count('36 个取证脚本')+s.count('36 取证脚本')
    ck('%s 命中旧串 >=1'%os.path.basename(path),before>=1,before)
    for o,n in REPS: s=s.replace(o,n)
    ck('%s 替换后无 36 个取证脚本'%os.path.basename(path),'36 个取证脚本' not in s)
    ck('%s CR 保持'%os.path.basename(path),'\r' not in s or s.count('\r')==cr)
    open(path,'wb').write(s.encode())
    back=open(path,'rb').read()
    ck('%s 回读 CR==%d'%(os.path.basename(path),cr),back.count(b'\r')==cr,back.count(b'\r'))
    print('   [WROTE] %s %d -> %d B'%(os.path.basename(path),len(b),len(back)))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
