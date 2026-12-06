#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：T1 占位判据 v2 —— 只在「整格语义」上判，不做长文本包含。
归一化：去括号及内容、去所有标点/空白、小写。然后：
  空 -> 占位；等于占位词 -> 占位；以占位词开头且剩余长度 <= 6 -> 占位。
自错记录：v1 用「包含」扫长正文，误伤 5 行（判据列正文里正常出现「无」「—」）。"""
import io, re, unicodedata

SRC='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
body=[l.split('\t') for l in io.open(SRC+'/DISC_RECHECK.tsv',encoding='utf-8').read().split('\n')[1:] if l.strip()]

TOK=('garbage','tbd','xxx','na','待定','待补','略','同上','无','空','none','null','todo','fixme','占位')
BRACES=re.compile(r'[（(][^）)]*[）)]')
def norm(s):
    v=BRACES.sub('',s)
    v=''.join(ch for ch in v if not unicodedata.category(ch).startswith('P')
              and not ch.isspace())
    return v.lower()

def is_placeholder(s):
    v=norm(s)
    if v=='': return True,'空'
    for t in TOK:
        if v==t: return True,'等于 %s'%t
        if v.startswith(t) and len(v)-len(t)<=6: return True,'前缀 %s +%d'%(t,len(v)-len(t))
    return False,''

print('=== 对现有 30 行逐条试（判据列 + 锚列）===')
bad=[]
for r in body:
    for col,nm in ((2,'判据'),(3,'锚')):
        p,why=is_placeholder(r[col])
        if p: bad.append((r[0],nm,why,r[col][:40]))
print('误伤 %d 条：'%len(bad))
for b in bad: print('   id %-3s %s 列 %s  %r'%(b[0],b[1],b[2],b[3]))
print()
print('=== 反控：构造样本必须被抓 ===')
ctl=['GARBAGE-CRITERION-OTHER','TBD-','无（占位）','xxx-yet','—','N/A','待定','...','  ',
     'GARBAGE','（无）','none','TODO','占位符','略','同上','n/a']
for c in ctl:
    p,why=is_placeholder(c)
    print('   %-26r -> %-6s %s'%(c,'抓' if p else '**放行**',why))
print()
print('=== 反控：正常值必须不被抓 ===')
neg=['v5.8 基线：人工核验类 0','节号体例锚逐条列名','C3 双相反向注入','三方混用量 339/339',
     '「无产物」时间顺序核查','2×2 溯源表逐格复算','零信息格（与 R72 的 W_only 同族',
     'C′ 内备份副本 1,468 件 / 149,493,508 B','FAIL 也留盘']
for n in neg:
    p,why=is_placeholder(n)
    print('   %-46r -> %-6s %s'%(n,'**误抓**' if p else '放行',why))
