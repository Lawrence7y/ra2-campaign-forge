#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 实验 3 修正：不是追加，而是把纪律 3 **已有那一行**的 at 改成表内窗口时刻。
这样才真正测「窗口是唯一障碍」这个命题。"""
import os, io, re, sys, shutil, subprocess, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
HERE=os.path.dirname(os.path.abspath(__file__)); WORK=os.path.join(HERE,'_work')
SRC=os.path.join(ROOT,'lead','next_re_20261117_r14')

def build(dst):
    if os.path.exists(dst): shutil.rmtree(dst)
    d14=os.path.join(dst,'lead','next_re_20261117_r14'); os.makedirs(os.path.dirname(d14),exist_ok=True)
    for n in os.listdir(SRC):
        s=os.path.join(SRC,n)
        if os.path.isdir(s):
            if n in ('R17_LEAD_BASELINE','_cards','__pycache__'): continue
            shutil.copytree(s,os.path.join(d14,n))
        else: shutil.copy2(s,os.path.join(d14,n))
    shutil.copy2(os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),
                 os.path.join(dst,'lead','GOAL_THREE_TARGETS_20261018.md'))
    return d14
def gate(d14):
    r=subprocess.run([sys.executable,os.path.join(d14,'check_disc.py')],capture_output=True,text=True)
    out=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',out)
    return r.returncode,(tuple(int(x) for x in m.groups()) if m else None),out

body=[l.split('\t') for l in io.open(os.path.join(SRC,'DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]

d14=build(os.path.join(WORK,'live')); rc0,c0,out0=gate(d14)
print('P0 正控 exit=%d C11=%s FAIL行=%d'%(rc0,c0,len(re.findall(r'(?m)^\s*FAIL\s',out0))))
print('   5 条 FAIL 的纪律号:',sorted(int(x) for x in re.findall(r'C11 id (\d+) claims',out0)))

FIVE=[3,4,22,27,28]
d=os.path.join(WORK,'t3fix'); d14=build(d)
print('\n=== 实验 3′：把 5 条**已有**自述行的 at 改为表内 R55 窗口时刻 ===')
for disc in FIVE:
    row=[r for r in body if int(r[0])==disc][0]
    prod=os.path.join(d,row[4].strip().replace('\\',os.sep).replace('/',os.sep))
    txt=io.open(prod,encoding='utf-8',newline='').read()
    new,n=re.subn(r'(DISC_RECHECK discipline=%d .*?at=)\S+ '%disc, r'\g<1>2026-11-22T17:45:00+08:00 ', txt, count=1)
    print('   纪律 %-3d %-28s 替换 %d 处 -> %s'%(disc,os.path.basename(prod),n,'at=17:45:00'))
    io.open(prod,'w',encoding='utf-8',newline='').write(new)

rc,c,out=gate(d14)
print('   改后 exit=%d C11(ok,fail,frozen,none)=%s'%(rc,c))
print('   Δok=%+d Δfail=%+d  ⇒ %s'%(c[0]-c0[0],c[1]-c0[1],
      '5 FAIL 全部转 ok（窗口是唯一障碍）' if c[1]==0 else '仍有障碍: %s'%[x for x in re.findall(r'(?m)^\s*FAIL\s+(.*)$',out)][:2]))
print('\n   注：这是**只改时刻不改事实**的路径 —— 门禁的全部红转绿可由改 at 达成，'
      '与「真的按纪律回跑」无关。')
