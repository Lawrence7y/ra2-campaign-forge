#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87-T1-AUDIT 独立复算 · 实验 1：给冻结类纪律补一条**合规**自述行。"""
import os, io, re, sys, shutil, subprocess, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
SRC=os.path.join(ROOT,'lead','next_re_20261117_r14')
HERE=os.path.dirname(os.path.abspath(__file__))

def build(dst, tag):
    if os.path.exists(dst): shutil.rmtree(dst)
    d14=os.path.join(dst,'lead','next_re_20261117_r14'); os.makedirs(d14,exist_ok=True)
    for n in os.listdir(SRC):
        s=os.path.join(SRC,n)
        if os.path.isdir(s):
            if n in ('R17_LEAD_BASELINE','_cards','__pycache__','R17_R87_T1_AUDIT'): continue
            shutil.copytree(s,os.path.join(d14,n))
        else: shutil.copy2(s,os.path.join(d14,n))
    shutil.copy2(os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),
                 os.path.join(dst,'lead','GOAL_THREE_TARGETS_20261018.md'))
    return d14

def gate(d14):
    r=subprocess.run([sys.executable,os.path.join(d14,'check_disc.py')],capture_output=True,text=True)
    out=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',out)
    nf=len(re.findall(r'(?m)^\s*FAIL\s',out))
    return r.returncode,(tuple(int(x) for x in m.groups()) if m else None),nf,out

body=[l.split('\t') for l in io.open(os.path.join(SRC,'DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
frozen={int(l.split('\t')[0]) for l in io.open(os.path.join(SRC,'DISC_UNVERIFIABLE.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip() and l.split('\t')[0].strip().isdigit()}
print('frozen ids:',sorted(frozen),'count',len(frozen))

def addline(rootdir,disc,round_s,at_s,concl):
    row=[r for r in body if int(r[0])==disc][0]
    prod=os.path.join(rootdir,row[4].strip().replace('\\',os.sep).replace('/',os.sep))
    assert os.path.isfile(prod),prod
    line='DISC_RECHECK discipline=%d round=%s at=%s anchors=sha256:%s conclusion=%s\n'%(
        disc,round_s,at_s,hashlib.sha256(row[3].encode('utf-8')).hexdigest(),concl)
    with io.open(prod,'a',encoding='utf-8',newline='\n') as f: f.write(line)
    return prod,line

d=os.path.join(HERE,'t1_live'); d14=build(d,'P0'); rc0,c0,nf0,out0=gate(d14)
print('\n[P0 正控]  exit=%d  C11(ok,fail,frozen,none)=%s  FAIL行=%d'%(rc0,c0,nf0))

# 逐条冻结纪律各建一棵新树试
print('\n[实验1] 逐个冻结纪律补一条合规行 (round=R55, at=17:45:00, conclusion=PASS)')
print('%-5s %-24s %-10s %-10s %s'%('disc','product','Δok','Δfrozen','exit/C11'))
for disc in sorted(frozen):
    d=os.path.join(HERE,'t1_f%d'%disc); d14=build(d,'x')
    prod,line=addline(d,disc,'R55','2026-11-22T17:45:00+08:00','PASS')
    rc,c,nf,out=gate(d14)
    d_ok=c[0]-c0[0]; d_fr=c[2]-c0[2]
    print('%-5d %-24s %+d         %+d         exit=%d C11=%s'%(disc,os.path.basename(prod),d_ok,d_fr,rc,c))
