# -*- coding: utf-8 -*-
"""R209-s15 订正落盘：修正四件套中把「24 条上溯」直接等于 4.94% 的表述
真值：执行员 #660 找到 18 个函数承载 24 条边；加 33 条直接槽边 = 57 / 1155 = 4.94%。
"""
import os,hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
F=[(ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md',1081),
   (ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337),
   (ROOT+'/lead/LEAD_LOCK',137),
   (ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md',0)]
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
OLD=['BFS 上溯只覆盖 24 条 = 4.94%','BFS 只覆盖 24 条 / 4.94%','BFS 仅覆盖 24 条 = 4.94%']
NEW=['BFS 上溯 18 函数/24 边，加 33 条直接槽边共 57/1155 = 4.94%',
     'BFS 上溯 18 函数/24 边，加 33 条直接槽边共 57/1155 = 4.94%',
     'BFS 上溯 18 函数/24 边，加 33 条直接槽边共 57/1155 = 4.94%']
for p,cr in F:
    b=open(p,'rb').read()
    ck('PRE %s CR==%d'%(os.path.basename(p),cr),b.count(b'\r')==cr,'cr=%d'%b.count(b'\r'))
    s=b.decode('utf-8')
    hit=[o for o in OLD if o in s]
    ck('FIND %s 命中待改表述'%os.path.basename(p),len(hit)==1,'hit=%s'%hit)
    if len(hit)!=1: continue
    dst=BASE+'/SUPERSEDED.fix24_%s_%s.bak'%(os.path.basename(p),time.strftime('%Y%m%d_%H%M%S'))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    ck('BK %s 独占备份'%os.path.basename(p),os.path.exists(dst))
    s2=s.replace(hit[0],NEW[0])
    nb=s2.encode('utf-8')
    ck('POST %s CR 保持 %d'%(os.path.basename(p),cr),nb.count(b'\r')==cr,'cr=%d'%nb.count(b'\r'))
    open(p,'wb').write(nb)
    rb=open(p,'rb').read()
    ck('READ %s 内容已更新'%os.path.basename(p),NEW[0].encode('utf-8') in rb and hit[0].encode('utf-8') not in rb)
    ck('READ %s CR 回读==%d'%(os.path.basename(p),cr),rb.count(b'\r')==cr,'cr=%d'%rb.count(b'\r'))
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('sizes:',{os.path.basename(p):os.path.getsize(p) for p,_ in F})
