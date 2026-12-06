#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：三处收紧的设计 + 在副本上验证「收紧后现有 30 行仍全过」。
收紧点（全部是「加严」，不放宽任何东西）：
  T1  C9 占位判定由「精确匹配」改为「前缀/包含 + 归一化」
  T2  C11 冻结档：冻结类若补出了合规自述行，必须 FAIL（语义是「不可能自产」，一旦自产即违规）
  T3  C11 新增 at-vs-mtime 断言：mtime < at ⇒ FAIL（文件不可能在最后一次写入之前就含有该行）
先在副本上验证 T1/T3 不误伤现有行。"""
import os, io, re, sys, shutil, subprocess, datetime

ROOT='/home/t628/projects/ra2-campaign-forge'
HERE=os.path.dirname(os.path.abspath(__file__)); WORK=os.path.join(HERE,'_work')
SRC=os.path.join(ROOT,'lead','next_re_20261117_r14')
sys.path.insert(0,SRC)

body=[l.split('\t') for l in io.open(os.path.join(SRC,'DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]

print('=== T1 收紧后的 C9 判定，对现有 30 行第3/4列逐条试 ===')
PLACE_EXACT=('', '无', 'GARBAGE', 'TBD', 'xxx', 'XXX', '?', '-')
BAD_TOKENS=('GARBAGE','TBD','XXX','xxx','N/A','NA','待定','待补','略','同上','...','…','—','——','无')
def strict_placeholder(s):
    v=s.strip()
    if v=='' : return True
    if v in PLACE_EXACT: return True
    up=v.upper()
    for t in BAD_TOKENS:
        if up.startswith(t.upper()): return True     # 前缀
        if t in v: return True                        # 包含
    return False

hit3=[r[0] for r in body if strict_placeholder(r[2])]
hit4=[r[0] for r in body if strict_placeholder(r[3])]
print('  收紧后判为占位的第3列行号: %s'%(hit3 or 'none'))
print('  收紧后判为占位的第4列行号: %s'%(hit4 or 'none'))
print('  ⇒ 对现有 30 行误伤 = %d （必须为 0 才能上 live）'%(len(hit3)+len(hit4)))
print()
print('  反控（新判据必须抓到的构造样本）:')
for probe in ['GARBAGE-CRITERION-OTHER','TBD-','无（占位）','xxx-yet','—','N/A','待定','...','  ','GARBAGE']:
    print('     %-26r -> %s'%(probe,'抓(占位)' if strict_placeholder(probe) else '**放行**'))
print()
print('  对照：老判据对这些样本的判定（证明收紧确有增益）')
for probe in ['GARBAGE-CRITERION-OTHER','TBD-','无（占位）','xxx-yet','—','N/A','待定','...']:
    old = probe.strip() in PLACE_EXACT
    new = strict_placeholder(probe)
    print('     %-26r 老=%-5s 新=%-5s %s'%(probe,old,new,'<== 增益' if (new and not old) else ''))

print('\n=== T3 收紧后的 at-vs-mtime，对现有 5 条自述行逐条试 ===')
TZ=datetime.timezone(datetime.timedelta(hours=8))
LN=re.compile(r'^DISC_RECHECK discipline=(\d+) round=(R\d{2,3}) at=(\S+) anchors=(sha256:[0-9a-f]{64}) conclusion=(\S+)$')
bad=0
for r in body:
    prod=os.path.join(ROOT,r[4].strip().replace('\\',os.sep).replace('/',os.sep))
    if not os.path.isfile(prod): continue
    txt=io.open(prod,encoding='utf-8',errors='replace').read()
    for m in (LN.match(l) for l in txt.splitlines() if l.startswith('DISC_RECHECK ')):
        if not m or int(m.group(1))!=int(r[0]): continue
        at=datetime.datetime.strptime(m.group(3),'%Y-%m-%dT%H:%M:%S%z')
        mt=datetime.datetime.fromtimestamp(os.path.getmtime(prod),TZ)
        v = mt>=at
        if not v: bad+=1
        print('   id %-3s at=%s mtime=%s -> %s'%(r[0],at.strftime('%H:%M:%S'),
              mt.strftime('%H:%M:%S.%f')[:12],'过' if v else '**FAIL(误伤)**'))
print('   ⇒ 误伤 %d （必须为 0）'%bad)

print('\n=== T2 冻结档收紧：语义 vs 现状 ===')
FRZ=os.path.join(SRC,'DISC_UNVERIFIABLE.tsv')
fz=[l.split('\t') for l in io.open(FRZ,encoding='utf-8').read().split('\n')[1:] if l.strip()]
print('  登记冻结 %d 条：%s'%(len(fz),sorted(int(x[0]) for x in fz if x[0].strip().isdigit())))
print('  现行语义：「结构上不可能自产出凭证」⇒ 不 FAIL、计 frozen')
print('  实测漏洞：补一条合规行即 frozen--、ok++（_r87/decap2_r87.py 实验1 实测 frozen 12->11, ok 0->1）')
print('  收紧后语义：本类**本不该**有自述行 ⇒ 一旦 verify 通过就必须 FAIL（自产即违规）')
print('  含义变化：ok 计数从「好事」变成「违规证据」；frozen 是应然状态')
print('  ⚠ 边界：这条改变会使 12 条从「静默通过」变成「必须没有自述行」，'
      '若历史上已有人补过行则立刻 FAIL —— 这是有意的，但必须登记为行为变更。')
