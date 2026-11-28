# -*- coding: utf-8 -*-
"""R225 p3：修正 QZC8 / BOARD 收口里的预估字节数（改前实测：GOAL 5503920->5509611、LOCK 1548599->1554269）。"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'
LOCK=ROOT+'/lead/LEAD_LOCK'; BOARD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r225%s_%s'%(BASE,os.path.basename(path),'b',tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
REP_COMMON=[('GOAL **§1283** CR 保持 **337**（5503920→5512448 B）','GOAL **§1283** CR 保持 **337**（5503920→5509611 B）')]
REP=[(LOCK,REP_COMMON,[('本段 **QZC** CR 保持 **137**；','本段 **QZC** CR 保持 **137**（1548599→1554269 B）；')]),
     (BOARD,REP_COMMON,[('（1548599→1558160 B）','（1548599→1554269 B）')])]
for f,_c,_e in REP:
    tag='LOCK' if 'LEAD_LOCK' in f else 'BOARD'
    b,dst=bak(f,tag); ck('%s 备份已独占创建'%tag,os.path.exists(dst),dst)
    s=b.decode()
    for old,new in _c+_e:
        if old==new: continue
        n0=s.count(old)
        ck('%s 替换命中 %r : %d 次'%(tag,old[:34],n0), n0>=1, n0)
        s=s.replace(old,new)
    nb=s.encode()
    ck('%s 写入后无 5512448 / 1558160 残留'%tag, b'5512448' not in nb and b'1558160' not in nb)
    if fails: print('[ABORT]',fails); raise SystemExit(1)
    open(f,'wb').write(nb)
    ck('%s 回读一致'%tag, open(f,'rb').read()==nb)
    print('[%s] %d -> %d B'%(tag,len(b),len(nb)))
# final byte/CR verification
for f,expcr in ((ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md',1081),
                (ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337),
                (ROOT+'/lead/LEAD_LOCK',137),
                (ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md',0)):
    b=open(f,'rb').read()
    print('%-22s %8d B CR=%-5d %s'%(os.path.basename(f),len(b),b.count(b'\r'),'OK' if b.count(b'\r')==expcr else 'CR-MISMATCH'))
