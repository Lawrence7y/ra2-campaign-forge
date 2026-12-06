#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：T1 占位判据 v3（最终候选）。
v1 用「包含」扫长正文 -> 误伤 5 行。
v2 用「整格归一化 + 短前缀」-> 误伤 0，但漏抓 GARBAGE-CRITERION-OTHER。
v3 分开处理：ASCII 占位词允许无界前缀匹配（它们不会作为正常中文值的开头），
             中文占位词只允许整格或 <=6 字余量前缀。"""
import io, re, unicodedata
SRC='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
body=[l.split('\t') for l in io.open(SRC+'/DISC_RECHECK.tsv',encoding='utf-8').read().split('\n')[1:] if l.strip()]

TOK_ASCII=('garbage','tbd','xxx','na','none','null','todo','fixme','placeholder','dummy','foo')
TOK_CJK=('待定','待补','略','同上','无','空','占位')
BRACES=re.compile(r'[（(][^）)]*[）)]')
def norm(s):
    v=BRACES.sub('',s)
    return ''.join(ch for ch in v if not unicodedata.category(ch).startswith('P')
                   and not ch.isspace()).lower()

def is_placeholder(s):
    v=norm(s)
    if v=='': return True,'空'
    for t in TOK_ASCII:
        if v.startswith(t): return True,'ascii前缀 %s'%t
    for t in TOK_CJK:
        if v==t: return True,'cjk等于 %s'%t
        if v.startswith(t) and len(v)-len(t)<=6: return True,'cjk前缀 %s'%t
    return False,''

fails=0
def ck(name,cond,detail=''):
    global fails
    print(('  PASS ' if cond else '  FAIL ')+name+(('  | '+detail) if detail else ''))
    if not cond: fails+=1

print('=== 自测 1：现有 30 行的判据列/锚列零误伤 ===')
bad=[(r[0],n,r[col][:36]) for r in body for col,n in ((2,'判据'),(3,'锚')) if is_placeholder(r[col])[0]]
ck('零误伤', len(bad)==0, str(bad))

print('\n=== 自测 2：构造占位样本必须全抓 ===')
ctl=['GARBAGE-CRITERION-OTHER','TBD-','无（占位）','xxx-yet','—','N/A','待定','...','  ','GARBAGE',
     '（无）','none','TODO','占位符','略','同上','n/a','placeholder','FIXME-later','dummy']
miss=[c for c in ctl if not is_placeholder(c)[0]]
for c in ctl: print('     %-26r -> %s'%(c,'抓' if is_placeholder(c)[0] else '**放行**'))
ck('全抓', len(miss)==0, str(miss))

print('\n=== 自测 3：正常值必须全放行（含以「无」开头的真实锚）===')
neg=['v5.8 基线：人工核验类 0','节号体例锚逐条列名','C3 双相反向注入','三方混用量 339/339',
     '「无产物」时间顺序核查','2×2 溯源表逐格复算','零信息格（与 R72 的 W_only 同族',
     'C′ 内备份副本 1,468 件 / 149,493,508 B','FAIL 也留盘','13 条 PARTIAL 全量复算（驳回 9）',
     '无产物时间顺序核查']
fp=[n for n in neg if is_placeholder(n)[0]]
for n in neg: print('     %-46r -> %s'%(n,'**误抓**' if is_placeholder(n)[0] else '放行'))
ck('零误抓', len(fp)==0, str(fp))

print('\n=== 自测 4：与老判据的增益差（必须为正）===')
OLD=('', '无', 'GARBAGE', 'TBD', 'xxx', 'XXX', '?', '-')
gain=[c for c in ctl if (c.strip() in OLD) != is_placeholder(c)[0]]
lost=[c for c in ctl if (c.strip() in OLD) and not is_placeholder(c)[0]]
print('     老抓新也抓 %d ；老漏新抓 %d ；老抓新漏 %d'%(
    sum(1 for c in ctl if c.strip() in OLD and is_placeholder(c)[0]),
    sum(1 for c in ctl if c.strip() not in OLD and is_placeholder(c)[0]),
    len(lost)))
ck('无回归（老抓的新也抓）', len(lost)==0, str(lost))
print('\nFAIL=%d'%fails)
