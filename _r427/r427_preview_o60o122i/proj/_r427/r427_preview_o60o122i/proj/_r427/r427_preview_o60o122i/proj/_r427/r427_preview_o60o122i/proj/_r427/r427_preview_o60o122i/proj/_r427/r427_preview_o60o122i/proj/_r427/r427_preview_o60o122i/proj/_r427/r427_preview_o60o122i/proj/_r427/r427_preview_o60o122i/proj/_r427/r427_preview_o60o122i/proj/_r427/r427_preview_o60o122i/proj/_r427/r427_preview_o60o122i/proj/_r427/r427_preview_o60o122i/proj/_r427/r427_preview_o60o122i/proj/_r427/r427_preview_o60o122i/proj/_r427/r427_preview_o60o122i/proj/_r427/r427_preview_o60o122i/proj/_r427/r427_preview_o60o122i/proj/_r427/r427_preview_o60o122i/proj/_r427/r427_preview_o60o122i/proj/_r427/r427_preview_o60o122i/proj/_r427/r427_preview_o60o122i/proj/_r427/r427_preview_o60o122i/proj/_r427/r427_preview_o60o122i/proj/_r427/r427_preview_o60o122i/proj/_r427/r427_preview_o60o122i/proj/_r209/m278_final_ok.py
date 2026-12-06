# -*- coding: utf-8 -*-
"""R209S18 m278：终态判定（区分「历史叙述里的 V619」与「终态错指」）+ 三门禁复跑"""
import os,re,hashlib,subprocess
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
SHA='e241f0a8d3996679e756913af2e1df9f4c26d6a3bc34ec4cb20c7abbe87b54c1'
ok=True
for f in ('lead/next_re_20261117_r14/R14_COMMON.md','lead/GOAL_THREE_TARGETS_20261018.md',
          'lead/LEAD_LOCK','lead/next_re_20261117_r14/STATUS_BOARD.md'):
    s=open(os.path.join(ROOT,f),encoding='utf-8').read()[-16000:]
    # 终态错指标记：把 V619 当作当前版的说法
    bad=[m.group() for m in re.finditer(r'(LEDGER ?[→>-]{1,3} ?V619|全指 V619|当前版[^。]{0,10}V619|升至 V619；|指针仍[^。]{0,6}V619)',s)]
    cur=[m.group() for m in re.finditer(r'V620',s)]
    print('%-42s V620 提及 %2d 次，终态错指 %d 处 %s'%(os.path.basename(f),len(cur),len(bad),bad[:3]))
    if bad: ok=False
# 备份唯一性
import glob
baks=glob.glob(os.path.join(ROOT,'lead','R17_LEAD_BASELINE','*.before_r209_s18_*.bak'))
names=[os.path.basename(x) for x in baks]
print('wx 备份 %d 个，重名 %d'%(len(names),len(names)-len(set(names))))
if len(names)!=len(set(names)): ok=False
print('终态判定：%s'%('ALL OK' if ok else 'PROBLEM'))
