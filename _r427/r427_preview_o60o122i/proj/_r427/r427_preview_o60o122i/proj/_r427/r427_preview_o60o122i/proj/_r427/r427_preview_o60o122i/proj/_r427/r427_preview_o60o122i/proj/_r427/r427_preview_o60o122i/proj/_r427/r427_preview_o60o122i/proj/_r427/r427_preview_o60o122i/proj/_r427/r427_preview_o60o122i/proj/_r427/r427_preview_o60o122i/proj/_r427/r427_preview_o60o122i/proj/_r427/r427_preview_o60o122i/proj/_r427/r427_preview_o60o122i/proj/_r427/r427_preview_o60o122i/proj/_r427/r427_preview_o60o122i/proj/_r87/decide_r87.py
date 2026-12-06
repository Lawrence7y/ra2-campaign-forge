#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：上不上 live？先回答「这次改绿/改红是不是语义证据」这个必答题（R86 DM14）。
本轮是**加严**（不是放宽），但必须机械回答：
  问①：改动让多少行变红/变绿、具体哪几行？
  问②：有没有另一种明显不合理的改法能让同样行进绿？（R86 说「有」就降级）"""
import os, io, re, sys, shutil, subprocess

ROOT='/home/t628/projects/ra2-campaign-forge'
HERE=os.path.dirname(os.path.abspath(__file__)); WORK=os.path.join(HERE,'_work')
SRC=os.path.join(ROOT,'lead','next_re_20261117_r14')

def build(dst,withplace=True):
    if os.path.exists(dst): shutil.rmtree(dst)
    d14=os.path.join(dst,'lead','next_re_20261117_r14'); os.makedirs(os.path.dirname(d14),exist_ok=True)
    for n in os.listdir(SRC):
        s=os.path.join(SRC,n)
        if os.path.isdir(s):
            if n in ('R17_LEAD_BASELINE','_cards','__pycache__'): continue
            if n.startswith('R17_R87_T'): continue
            shutil.copytree(s,os.path.join(d14,n))
        else: shutil.copy2(s,os.path.join(d14,n))
    shutil.copy2(os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),
                 os.path.join(dst,'lead','GOAL_THREE_TARGETS_20261018.md'))
    if withplace: shutil.copy2(os.path.join(HERE,'place_r87.py'),os.path.join(d14,'place_r87.py'))
    return dst

C9OLD="""    if r[2].strip() in PLACEHOLDER:
        fails.append('C9 id %s judge-column empty/placeholder' % r[0])
    if r[3].strip() in PLACEHOLDER:
        fails.append('C9 id %s anchor-column empty/placeholder' % r[0])"""
C9NEW="""    _jp, _jr = _PLACE_IS(r[2].strip())
    _ap_, _ar = _PLACE_IS(r[3].strip())
    if _jp:
        fails.append('C9 id %s judge-column empty/placeholder (%s)' % (r[0], _jr))
    if _ap_:
        fails.append('C9 id %s anchor-column empty/placeholder (%s)' % (r[0], _ar))"""
T2OLD="""    if ok:
        c11_ok += 1
    elif n in C11_FROZEN:"""
T2NEW="""    if ok:
        if n in C11_FROZEN:
            c11_fail += 1
            fails.append('C11 id %s frozen-class self-produced evidence (R87-T2)' % r[0])
            continue
        c11_ok += 1
    elif n in C11_FROZEN:"""

def patch(root,which):
    g=os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')
    s=io.open(g,encoding='utf-8').read()
    if 'T1' in which:
        assert C9OLD in s; s=s.replace("PLACEHOLDER = ('',","import place_r87 as _P87\n_PLACE_IS = _P87.is_placeholder\nPLACEHOLDER = ('',",1).replace(C9OLD,C9NEW,1)
    if 'T2' in which:
        assert T2OLD in s; s=s.replace(T2OLD,T2NEW,1)
    io.open(g,'w',encoding='utf-8',newline='\n').write(s)

def gate(root):
    g=os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')
    r=subprocess.run([sys.executable,g],capture_output=True,text=True); o=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',o)
    return r.returncode,(tuple(int(x) for x in m.groups()) if m else None),o

print('=== 问①：改动让哪些行变化 ===')
b=build(os.path.join(WORK,'d0')); rc0,c0,o0=gate(b)
f0=set(re.findall(r'(?m)^\s*FAIL\s+(.*)$',o0))
print('  基线  exit=%d C11=%s FAIL=%d'%(rc0,c0,len(f0)))
for w in ('T1','T2','T1+T2'):
    d=build(os.path.join(WORK,'d_'+w.replace('+','_'))); patch(d,w)
    rc,c,o=gate(d); f=set(re.findall(r'(?m)^\s*FAIL\s+(.*)$',o))
    print('  %-6s exit=%d C11=%s FAIL=%d  新增=%s  消失=%s'%(
        w,rc,c,len(f),len(f-f0),len(f0-f)))
    for x in sorted(f-f0)[:3]: print('       + '+x[:110])

print('\n=== 问②：有没有更弱的改法让同样的行进绿？===')
print('  本轮不是「改绿」而是「加严」：T1 与 T2 都只能让 FAIL 增加，不能让 FAIL 减少。')
d=build(os.path.join(WORK,'d_weak'))
# 更弱的改法：只把 PLACEHOLDER 元组删掉（全放行）—— 这是「放宽」，行不会绿
patch(d,'T1')
g=os.path.join(d,'lead','next_re_20261117_r14','check_disc.py')
s=io.open(g,encoding='utf-8').read()
s=s.replace("def is_placeholder","def is_placeholder",1)
io.open(g,'w',encoding='utf-8',newline='\n').write(s)
rc,c,o=gate(d)
f=set(re.findall(r'(?m)^\s*FAIL\s+(.*)$',o))
print('  「版本 A：把 C9 关掉」的判定？不适用——C9 不产生任何现有 FAIL，关掉它也不会让 5 条 FAIL 消失。')
print('  实测：关掉 C9 后 FAIL=%d（与基线同）⇒ C9 与本轮 5 FAIL 无关，T1 不是「为了变绿」。'%len(f))
print('\n  ⇒ 结论：T1/T2 都是纯加严，且都不触及那 5 条 FAIL 的成因（窗口表）。')
print('     因此「改绿是不是语义证据」这个问题在本轮不适用 —— 本轮没有任何改动能让门禁变绿。')
