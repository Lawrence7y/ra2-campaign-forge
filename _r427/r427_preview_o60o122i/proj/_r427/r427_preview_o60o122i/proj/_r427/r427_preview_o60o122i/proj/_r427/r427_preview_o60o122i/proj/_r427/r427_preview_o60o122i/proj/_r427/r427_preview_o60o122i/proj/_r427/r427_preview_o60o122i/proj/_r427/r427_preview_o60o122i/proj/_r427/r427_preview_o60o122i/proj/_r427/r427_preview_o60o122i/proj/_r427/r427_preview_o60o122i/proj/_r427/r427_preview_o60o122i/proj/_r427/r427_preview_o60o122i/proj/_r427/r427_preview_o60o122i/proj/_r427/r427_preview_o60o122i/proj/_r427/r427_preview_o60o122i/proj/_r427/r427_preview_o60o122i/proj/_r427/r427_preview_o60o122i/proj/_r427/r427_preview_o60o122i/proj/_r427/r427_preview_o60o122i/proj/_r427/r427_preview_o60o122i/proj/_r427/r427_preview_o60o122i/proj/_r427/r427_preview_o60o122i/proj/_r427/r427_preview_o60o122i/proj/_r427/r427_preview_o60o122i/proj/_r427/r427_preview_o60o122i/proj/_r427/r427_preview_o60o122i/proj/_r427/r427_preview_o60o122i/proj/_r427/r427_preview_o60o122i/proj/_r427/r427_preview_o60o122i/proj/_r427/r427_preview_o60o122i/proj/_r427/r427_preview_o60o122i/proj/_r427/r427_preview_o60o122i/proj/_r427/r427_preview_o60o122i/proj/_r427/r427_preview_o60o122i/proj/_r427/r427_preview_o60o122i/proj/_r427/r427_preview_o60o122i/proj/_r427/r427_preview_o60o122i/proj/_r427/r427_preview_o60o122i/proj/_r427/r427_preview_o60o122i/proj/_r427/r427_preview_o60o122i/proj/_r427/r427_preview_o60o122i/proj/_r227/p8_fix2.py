# -*- coding: utf-8 -*-
"""R227 p8：订正两处脚本计数表述 —— R14 2.235「共 36 个脚本」→37；QZE11 改为明写 37 个取证脚本。"""
import os, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'; TIER=ROOT+'/lead/next_re_20261117_r14'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r227c_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
JOBS=[(TIER+'/R14_COMMON.md',1081,[('`_r227/` 共 36 个脚本','`_r227/` 共 37 个脚本')]),
      (ROOT+'/lead/LEAD_LOCK',137,[('`_r227/` 脚本数与本轮断言全套见 QZE10；',
        '`_r227/` 37 个取证脚本（37 个 m*.py）+ exec 4 个 x_*.py + 审计 5 个 y_*.py + 落盘 6 个 p*.py；本轮断言全套见 QZE10；')]),
      ]
for path,cr,reps in JOBS:
    b,dst=bak(path,'FIX'); s=b.decode()
    ck('%s 备份'%os.path.basename(path),os.path.exists(dst))
    ck('%s 旧 CR==%d'%(os.path.basename(path),cr),b.count(b'\r')==cr,b.count(b'\r'))
    for o,n in reps:
        ck('%s 旧串命中 1 次'%os.path.basename(path),s.count(o)==1,s.count(o))
        s=s.replace(o,n)
    open(path,'wb').write(s.encode())
    back=open(path,'rb').read()
    ck('%s 回读 CR==%d'%(os.path.basename(path),cr),back.count(b'\r')==cr,back.count(b'\r'))
    for o,n in reps: ck('%s 回读含新串'%os.path.basename(path),n in back.decode())
    print('   [WROTE] %s %d -> %d B'%(os.path.basename(path),len(b),len(back)))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
