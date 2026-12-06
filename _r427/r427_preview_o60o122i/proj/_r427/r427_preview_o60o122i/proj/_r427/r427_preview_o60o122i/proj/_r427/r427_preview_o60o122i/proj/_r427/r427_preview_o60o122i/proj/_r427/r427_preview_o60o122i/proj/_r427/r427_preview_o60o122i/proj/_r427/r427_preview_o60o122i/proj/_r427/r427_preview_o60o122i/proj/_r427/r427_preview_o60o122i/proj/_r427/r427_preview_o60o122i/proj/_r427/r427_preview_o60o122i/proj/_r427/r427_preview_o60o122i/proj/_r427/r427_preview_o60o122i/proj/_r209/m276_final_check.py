# -*- coding: utf-8 -*-
"""R209S18 m276：收口前总校验（CR / 行数 / 版本一致性 / 备份数 / 数字一致性）"""
import os,hashlib,re,glob
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
EXP={'lead/next_re_20261117_r14/R14_COMMON.md':1081,'lead/GOAL_THREE_TARGETS_20261018.md':337,
     'lead/LEAD_LOCK':137,'lead/next_re_20261117_r14/STATUS_BOARD.md':0,
     'lead/next_re_20261117_r14/BOARD_ARCHIVE.md':2952}
ok=True
for p,cr in EXP.items():
    b=open(os.path.join(ROOT,p),'rb').read()
    got=b.count(b'\r')
    flag='OK' if got==cr else 'BROKEN'
    if got!=cr: ok=False
    print('%-46s CR=%4d (exp %4d) %-6s bytes=%d LF=%d'%(p,got,cr,flag,len(b),b.count(b'\n')))
board=open(os.path.join(TIER,'STATUS_BOARD.md'),'rb').read().count(b'\n')
print('STATUS_BOARD 行数 %d <=300 : %s'%(board,'OK' if board<=300 else 'BROKEN'))
if board>300: ok=False
# 版本一致性
tsv=os.path.join(TIER,'R17_R131_FACTINDEX_V620','FACT_INDEX.tsv')
raw=open(tsv,'rb').read(); sha=hashlib.sha256(raw).hexdigest()
print('V620 sha=%s bytes=%d rows=%d'%(sha[:16],len(raw),raw.decode().rstrip('\n').count('\n')))
for f in ('_r160/facts_floors.py','_r161/gate_runner.py','lead/next_re_20261117_r14/check_disc.py',
          'lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md'):
    s=open(os.path.join(ROOT,f),encoding='utf-8').read()
    print('  %-42s 引 V620: %d 次, 引 V619: %d 次, 引 sha: %d 次'%(os.path.basename(f),s.count('V620'),s.count('V619'),s.count(sha)))
    if s.count('V619'): ok=False
# 备份数
baks=sorted(glob.glob(os.path.join(ROOT,'lead','R17_LEAD_BASELINE','*.before_r209_s18_*.bak')))
print('本轮 wx 备份 %d 个'%len(baks))
# 文档里 V619/383135/旧 sha 残留
for f in ('lead/next_re_20261117_r14/R14_COMMON.md','lead/GOAL_THREE_TARGETS_20261018.md','lead/LEAD_LOCK','lead/next_re_20261117_r14/STATUS_BOARD.md'):
    s=open(os.path.join(ROOT,f),encoding='utf-8').read()
    tail=s[-14000:]
    bad=[(t,tail.count(t)) for t in ('V619','383135','cc0d40f9','(4231, 1318)','ba656aa2') if t in tail]
    print('  %-42s 尾部残留 %s'%(os.path.basename(f),bad if bad else 'none'))
    if bad: ok=False
print('\n总判定：%s'%('ALL OK' if ok else 'HAS PROBLEM'))
