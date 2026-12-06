#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：三处收紧的**副本级合并回归**。在副本里改 check_disc.py，跑门禁，看：
  1) 现有 30 行在收紧后是否仍全过（除已知 5 条 FAIL 外不得新增 FAIL）
  2) 三处收紧各自的反控是否被抓住
live 一字不动。"""
import os, io, re, sys, shutil, subprocess, datetime, hashlib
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
            if n.startswith('R17_R87_T'): continue
            shutil.copytree(s,os.path.join(d14,n))
        else: shutil.copy2(s,os.path.join(d14,n))
    shutil.copy2(os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),
                 os.path.join(dst,'lead','GOAL_THREE_TARGETS_20261018.md'))
    return d14

def gate(d14):
    r=subprocess.run([sys.executable,os.path.join(d14,'check_disc.py')],capture_output=True,text=True)
    return r.returncode, r.stdout+r.stderr

def c11(out):
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',out)
    return tuple(int(x) for x in m.groups()) if m else None

def fails(out): return re.findall(r'(?m)^\s*FAIL\s+(.*)$',out)

print('=== 基线 ===')
d=build(os.path.join(WORK,'base')); rc0,o0=gate(d); c0=c11(o0); f0=fails(o0)
print('  exit=%d C11=%s FAIL=%d'%(rc0,c0,len(f0)))

# ---------- T1 上副本 ----------
print('\n=== T1：C9 占位判据 v4 ===')
shutil.copy2(os.path.join(HERE,'place_r87.py'), os.path.join(d,'place_r87.py'))
g=os.path.join(d,'check_disc.py'); src=io.open(g,encoding='utf-8').read()
old="""    if r[2].strip() in PLACEHOLDER:
        fails.append('C9 id %s judge-column empty/placeholder' % r[0])
    if r[3].strip() in PLACEHOLDER:
        fails.append('C9 id %s anchor-column empty/placeholder' % r[0])"""
new="""    _ph = _PLACE_IS(r[2].strip())[0]
    _pa = _PLACE_IS(r[3].strip())[0]
    if _ph:
        fails.append('C9 id %s judge-column empty/placeholder (%s)' % (r[0], _PLACE_IS(r[2].strip())[1]))
    if _pa:
        fails.append('C9 id %s anchor-column empty/placeholder (%s)' % (r[0], _PLACE_IS(r[3].strip())[1]))"""
assert old in src,'T1 patch anchor not found'
src=src.replace(old,new)
src=src.replace("PLACEHOLDER = ('',",
  "import place_r87 as _P87\n_PLACE_IS = _P87.is_placeholder\nPLACEHOLDER = ('',",1)
io.open(g,'w',encoding='utf-8',newline='\n').write(src)
rc1,o1=gate(d); c1=c11(o1); f1=fails(o1)
print('  exit=%d C11=%s FAIL=%d'%(rc1,c1,len(f1)))
print('  新增 FAIL = %s'%([x for x in f1 if x not in f0] or 'none'))
print('  T1 无误伤:', [x for x in f1 if x not in f0]==[])

print('\n  T1 反控：把某行第3列改成 GARBAGE-CRITERION-OTHER')
d2=build(os.path.join(WORK,'t1c')); shutil.copy2(os.path.join(HERE,'place_r87.py'),os.path.join(d2,'place_r87.py'))
g2=os.path.join(d2,'check_disc.py'); s2=io.open(g2,encoding='utf-8').read()
s2=s2.replace(old,new).replace("PLACEHOLDER = ('',",
  "import place_r87 as _P87\n_PLACE_IS = _P87.is_placeholder\nPLACEHOLDER = ('',",1)
io.open(g2,'w',encoding='utf-8',newline='\n').write(s2)
t2=os.path.join(d2,'DISC_RECHECK.tsv'); txt=io.open(t2,encoding='utf-8',newline='').read()
lines=txt.split('\n'); c=lines[3].split('\t'); c[2]='GARBAGE-CRITERION-OTHER'; lines[3]='\t'.join(c)
io.open(t2,'w',encoding='utf-8',newline='').write('\n'.join(lines))
rc,o=gate(d2)
hit=[x for x in fails(o) if x.startswith('C9')]
print('  C9 FAIL 条数=%d  %s'%(len(hit),hit[:1]))
print('  反控被抓住:', len(hit)>=1)
