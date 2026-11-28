# -*- coding: utf-8 -*-
"""R225 p4：把 QZC8/BOARD 里的 LOCK 终值改成定稿实测值（等长替换，长度不变）。"""
import os
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'
LOCK=ROOT+'/lead/LEAD_LOCK'; BOARD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r225c_%s_20261129'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
for f,tag in ((LOCK,'LOCK'),(BOARD,'BOARD')):
    b,dst=bak(f,tag); print('PASS bak',tag,dst)
    s=b.decode()
    old='1548599→1554269'; new='1548599→1554294'
    n=s.count(old); print('PASS 命中',tag,n)
    assert n==1
    s2=s.replace(old,new); nb=s2.encode()
    assert len(nb)==len(b), (len(b),len(nb))
    open(f,'wb').write(nb); assert open(f,'rb').read()==nb
    print('[%s] %d B (等长) CR=%d'%(tag,len(nb),nb.count(b'\r')))
