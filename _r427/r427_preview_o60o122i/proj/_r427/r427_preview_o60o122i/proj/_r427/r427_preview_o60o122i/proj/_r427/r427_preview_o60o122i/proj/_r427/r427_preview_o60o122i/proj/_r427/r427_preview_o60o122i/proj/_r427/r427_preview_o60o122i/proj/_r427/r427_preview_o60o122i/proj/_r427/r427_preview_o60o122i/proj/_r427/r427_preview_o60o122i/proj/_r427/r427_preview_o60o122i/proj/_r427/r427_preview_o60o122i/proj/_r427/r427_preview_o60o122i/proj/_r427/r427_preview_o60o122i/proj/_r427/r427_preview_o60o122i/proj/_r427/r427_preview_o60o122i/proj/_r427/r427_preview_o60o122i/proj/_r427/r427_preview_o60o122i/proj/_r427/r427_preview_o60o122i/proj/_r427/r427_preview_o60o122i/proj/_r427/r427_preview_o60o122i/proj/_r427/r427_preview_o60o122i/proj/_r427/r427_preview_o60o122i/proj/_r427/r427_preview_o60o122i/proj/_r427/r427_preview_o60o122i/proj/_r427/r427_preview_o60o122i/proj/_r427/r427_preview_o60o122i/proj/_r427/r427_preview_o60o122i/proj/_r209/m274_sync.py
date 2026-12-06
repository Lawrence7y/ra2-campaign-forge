# -*- coding: utf-8 -*-
"""R209S18 m274：四件套同步 V619->V620 数字 + 审计 #672 回收记录"""
import os,re
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BAS=os.path.join(ROOT,'lead','R17_LEAD_BASELINE')
SHA='e241f0a8d3996679e756913af2e1df9f4c26d6a3bc34ec4cb20c7abbe87b54c1'
OLD='cc0d40f952bd264e52d1d72e9224d46ad77f64703f93d449d8c0e32c82c5efa6'
def w(p,s,tag):
    b=os.path.join(BAS,'%s.before_r209_s18_%s_20261129.bak'%(os.path.basename(p).split('.')[0],tag))
    with open(b,'xb') as f: f.write(open(p,'rb').read())
    with open(p,'w',encoding='utf-8',newline='') as f: f.write(s)
    assert open(p,encoding='utf-8',newline='').read()==s
CR={'R14_COMMON.md':1081,'GOAL_THREE_TARGETS_20261018.md':337,'LEAD_LOCK':137,'STATUS_BOARD.md':0}
for p,cr in CR.items():
    path = os.path.join(TIER,p) if p in ('R14_COMMON.md','STATUS_BOARD.md') else os.path.join(ROOT,'lead',p)
    s=open(path,encoding='utf-8',newline='').read()
    n=s.count('V619')+s.count('383135')+s.count(OLD)+s.count('(4231, 1318)')
    s=s.replace('R17_R131_FACTINDEX_V619','R17_R131_FACTINDEX_V620')
    s=s.replace(OLD,SHA)
    s=s.replace('383135','384239')
    s=s.replace('(4231, 1318)','(5081, 1572)')
    s=s.replace('FLOORS[F59]=(4231,1318)','FLOORS[F59]=(5081,1572)')
    s=s.replace('statement 4231 B','statement 5081 B').replace('limitations 1318 B','limitations 1572 B')
    s=s.replace('statement **4231 B**','statement **5081 B**').replace('limitations **1318 B**','limitations **1572 B**')
    s=s.replace('F59 [已证]，statement 4231 B / limitations 1318 B','F59 [已证]，statement 5081 B / limitations 1572 B')
    s=s.replace('`ba656aa2…`','`7d9d9bde…`')
    assert s.count('\r')==cr,(p,s.count('\r'))
    w(path,s,'v620_'+p.split('.')[0])
    print('%-32s 同步 %d 处，CR=%d OK'%(p,n,s.count('\r')))
