# -*- coding: utf-8 -*-
"""R208 第三段四件套写入 + 回读校验（wx 独占备份 + 旧 sha/CR 断言）。"""
import io,os,hashlib,sys
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'
R14=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT+'/lead/LEAD_LOCK'
BRD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
def rb(p): return open(p,'rb').read()
def sha(p): return hashlib.sha256(rb(p)).hexdigest()
def bak(p,tag):
    b=rb(p); dst='%s/R208q_%s_%s_%s.bak'%(BASE,tag,os.path.basename(p),hashlib.sha256(b).hexdigest()[:12])
    fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    try: os.write(fd,b)
    finally: os.close(fd)
    assert open(dst,'rb').read()==b
    return dst

body=open(ROOT+'/_r208/r14_241.txt',encoding='utf-8').read()
goal=open(ROOT+'/_r208/goal_1291.txt',encoding='utf-8').read()
lock=open(ROOT+'/_r208/lock_qzj.txt',encoding='utf-8').read()
brd =open(ROOT+'/_r208/brd_208c.txt',encoding='utf-8').read()

for p,cr,tag in ((R14,1081,'r14'),(GOAL,337,'goal'),(LOCK,137,'lock'),(BRD,0,'brd2')):
    b=rb(p)
    assert b.count(b'\r')==cr, (p,'CR',b.count(b'\r'))
    print('BAK %-40s %s'%(os.path.basename(bak(p,tag)),sha(p)[:16]))

def append(path,text,cr):
    old=rb(path)
    s=io.open(path,encoding='utf-8',newline='').read()
    if not s.endswith('\n'): s+='\n'
    s+='\n'+text.rstrip('\n')+'\n'
    data=s.encode('utf-8')
    open(path,'wb').write(data)
    back=rb(path)
    assert back==data and back.count(b'\r')==cr, (path,'CR',back.count(b'\r'))
    assert back.startswith(old), 'prefix drifted'
    print('WROTE %-40s +%d B -> %d B CR=%d'%(os.path.basename(path),len(back)-len(old),len(back),back.count(b'\r')))
    return len(old),len(back)

a=append(R14,body,1081)
b=append(GOAL,goal,337)
c=append(LOCK,lock,137)
d=append(BRD,brd,0)
print('\nR14  %d -> %d B'%a); print('GOAL %d -> %d B'%b); print('LOCK %d -> %d B'%c); print('BRD  %d -> %d B (lines %d)'%(d[0],d[1],rb(BRD).count(b'\n')))
