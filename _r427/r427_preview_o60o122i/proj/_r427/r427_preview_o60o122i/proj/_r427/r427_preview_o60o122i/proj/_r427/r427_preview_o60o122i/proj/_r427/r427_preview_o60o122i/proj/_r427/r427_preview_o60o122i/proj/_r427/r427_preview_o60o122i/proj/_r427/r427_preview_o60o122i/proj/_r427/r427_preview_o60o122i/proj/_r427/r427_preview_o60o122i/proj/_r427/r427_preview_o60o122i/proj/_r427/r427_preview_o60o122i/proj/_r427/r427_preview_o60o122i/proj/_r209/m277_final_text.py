# -*- coding: utf-8 -*-
"""R209S18 m277：四件套落盘段改为两步升版（V619→V620）的准确叙述 + 终态门禁数字订正"""
import os
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BAS=os.path.join(ROOT,'lead','R17_LEAD_BASELINE')
SHA='e241f0a8d3996679e756913af2e1df9f4c26d6a3bc34ec4cb20c7abbe87b54c1'
OLDSHA='cc0d40f952bd264e52d1d72e9224d46ad77f64703f93d449d8c0e32c82c5efa6'
MASTER='7d9d9bde19affad4'
OLDMASTER='ba656aa2e1969127'
def w(p,s,tag):
    b=os.path.join(BAS,'%s.before_r209_s18_%s_20261129.bak'%(os.path.basename(p).split('.')[0],tag))
    with open(b,'xb') as f: f.write(open(p,'rb').read())
    with open(p,'w',encoding='utf-8',newline='') as f: f.write(s)
    assert open(p,encoding='utf-8',newline='').read()==s

# ---- 通用：把「升 V619」叙述改成两步，并把终态门禁数字改成 V620 的
COMMON=[
 # 落盘标题句
 ("FACT_INDEX 升 **V619**：新增 **F59**", "FACT_INDEX **两步升版**：先升 **V619**（新增 F59），审计 #672 回收后**当轮再升 V620**（F59 按复算订正）。F59"),
 ("FACT_INDEX **V619**（新增 F59 [已证]", "FACT_INDEX **两步升版**（V619 → 审计回收后当轮 V620）；F59（新增 [已证]"),
 ("FACT_INDEX **V619**（F59 [已证]", "FACT_INDEX **两步升版**（V619 → 审计回收后当轮 V620）；F59（[已证]"),
 # 指针
 ("指针 `FACT_INDEX_CURRENT.md` V618 → **V619**。", "指针 `FACT_INDEX_CURRENT.md` V618 → V619 → **V620**（终态 V620）。"),
 ("指针 V618→V619（声明轮次 R209S18）。", "指针 V618 → V619 → **V620**（终态 V620，声明轮次 R209S18 订正版）。"),
 ("指针 V618→V619。", "指针 V618 → V619 → **V620**。"),
 ("指针 V618→V619；", "指针 V618 → V619 → **V620**；"),
 # gate_runner 终态
 ("`gate_runner.py`（LEDGER→V619）", "`gate_runner.py`（LEDGER→V620）"),
 ("`gate_runner.py`（LEDGER → V619）", "`gate_runner.py`（LEDGER → V620）"),
 ("gate_runner（V619）", "gate_runner（V620）"),
 # C19/C20 终态
 ("C19 `cc0d40f9/384239/V619`", "C19 `e241f0a8/384239/V620`"),
 ("C19 `cc0d40f9/384239/V619` + C20 三路一致 + C16", "C19 `e241f0a8/384239/V620` + C20 三路一致 + C16"),
 ("C20 三路一致（runner/facts/pointer 全指 V619）", "C20 三路一致（runner/facts/pointer 全指 **V620**）"),
 ("C20 三路一致（runner/facts/pointer 全指 V619）", "C20 三路一致（runner/facts/pointer 全指 **V620**）"),
 ("C20 三路一致、C16 247 节", "C20 三路一致、C16 247 节"),
 # D0 / G3c / G3f 终态
 ("D0 `cc0d40f9` 命中", "D0 `e241f0a8` 命中"),
 ("G3c `cc0d40f9`", "G3c `e241f0a8`"),
 ("G3f `ba656aa2`", "G3f `7d9d9bde`"),
 ("D9 MASTER `ba656aa2…` 命中", "D9 MASTER `7d9d9bde…` 命中"),
 # MASTER 两步
 ("MASTER `7fdaeb26…`→`7d9d9bde…`", "MASTER `7fdaeb26…` → `ba656aa2…`（V619）→ **`7d9d9bde…`**（V620，终态）"),
 ("MASTER 重算）", "MASTER `7fdaeb26…`→**`7d9d9bde…`**（两次重钉，终态））"),
]
TARGETS=[(os.path.join(TIER,'R14_COMMON.md'),1081,'ft_r14'),
         (os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),337,'ft_goal'),
         (os.path.join(ROOT,'lead','LEAD_LOCK'),137,'ft_lock'),
         (os.path.join(TIER,'STATUS_BOARD.md'),0,'ft_board')]
for p,cr,tag in TARGETS:
    s=open(p,encoding='utf-8',newline='').read()
    tail_start=max(0,len(s)-16000)
    head,tail=s[:tail_start],s[tail_start:]
    n=0
    for a,b in COMMON:
        if a in tail: tail=tail.replace(a,b); n+=1
    s2=head+tail
    assert s2.count('\r')==cr,(p,s2.count('\r'))
    w(p,s2,tag)
    print('%-30s 终态订正 %d 处，CR=%d'%(os.path.basename(p),n,s2.count('\r')))
