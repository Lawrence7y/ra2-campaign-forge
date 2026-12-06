#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：修正 v2 的期望错误 —— 用**真正落在窗口表内**的轮次与时刻重做。
并顺带机械量出：门禁唯一能变绿的路径是什么。"""
import os, io, re, sys, shutil, subprocess, hashlib, datetime

ROOT='/home/t628/projects/ra2-campaign-forge'
HERE=os.path.dirname(os.path.abspath(__file__))
WORK=os.path.join(HERE,'_work'); SRC=os.path.join(ROOT,'lead','next_re_20261117_r14')
sys.path.insert(0,SRC); import recheck_verify as rv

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
frozen={int(l.split('\t')[0]) for l in io.open(os.path.join(SRC,'DISC_UNVERIFIABLE.tsv'),encoding='utf-8').read().split('\n')[1:]
        if l.strip() and l.split('\t')[0].strip().isdigit()}

print('=== 窗口表覆盖范围（实测自 live 模块） ===')
print('  ROUND_WINDOWS 轮号数 = %d，范围 r%d..r%d'%(len(rv.ROUND_WINDOWS),
      min(rv.ROUND_WINDOWS),max(rv.ROUND_WINDOWS)))
print('  当前轮 = R86；表内最大 = r%d'%max(rv.ROUND_WINDOWS))
print('  ⇒ 用 round=R86 写的任何自述行，R4 都会 "no round window" ⇒ False（fail-closed）')
for lab,(a,b,_,_) in sorted(rv.ROUND_WINDOWS.items()):
    if lab>=54: print('     r%-3d [%s, %s)'%(lab,a.strftime('%H:%M:%S'),b.strftime('%H:%M:%S')))

R14C=build(os.path.join(WORK,'live'))
rc0,c0,out0=gate(R14C)
print('\n=== P0 正控 ===\n  副本 exit=%d C11=%s FAIL行=%d'%(rc0,c0,len(re.findall(r'(?m)^\s*FAIL\s',out0))))

def add(rootdir,disc,round_s,at_s,concl):
    row=[r for r in body if int(r[0])==disc][0]
    prod=os.path.join(rootdir,row[4].strip().replace('\\',os.sep).replace('/',os.sep))
    assert os.path.isfile(prod),prod
    line='DISC_RECHECK discipline=%d round=%s at=%s anchors=sha256:%s conclusion=%s\n'%(
        disc,round_s,at_s,hashlib.sha256(row[3].encode()).hexdigest(),concl)
    with io.open(prod,'a',encoding='utf-8',newline='\n') as f: f.write(line)
    return prod

def trial(name,disc,round_s,at_s,concl):
    d=os.path.join(WORK,name); d14=build(d)
    pr=add(d,disc,round_s,at_s,concl)
    rc,c,out=gate(d14)
    det=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',out) if ('id %d '%disc) in l]
    print('\n--- %s: 纪律 %d %s round=%s at=%s concl=%s'%(name,disc,'[冻结]' if disc in frozen else '[非冻结]',round_s,at_s,concl))
    print('    exit=%d C11(ok,fail,frozen,none)=%s  Δok=%+d Δfail=%+d Δfrozen=%+d'%(
        rc,c,c[0]-c0[0],c[1]-c0[1],c[2]-c0[2]))
    if det: print('    该纪律 FAIL 明细: '+det[0][:110])
    return c

print('\n'+'='*70)
print('【实验 1】冻结类（纪律 1）补合规行，用**表内**窗口 R55 @17:45:00')
c1=trial('t1',1,'R55','2026-11-22T17:45:00+08:00','UNKNOWN')
print('  ⇒ frozen %d -> %d ; ok %d -> %d  ⇒ %s'%(c0[2],c1[2],c0[0],c1[0],
      '摘帽成功（「结构性不可能」不成立）' if c1[2]==c0[2]-1 else '未摘帽'))

print('\n【实验 2】同一纪律，用**当前轮** R86 @今天时刻')
c2=trial('t2',1,'R86','2026-11-23T09:30:00+08:00','PASS')
print('  ⇒ frozen 未变 = %s ; 该纪律仍 FAIL ⇒ 诚实写法无条件失败'%('是' if c2[2]==c0[2] else '否'))
print('  该行在 R4 的具体报错:', [l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',gate(os.path.join(WORK,'t2','lead','next_re_20261117_r14'))[2]) if 'id 1 ' in l][:1])

print('\n【实验 3】非冻结类（纪律 3，本来 FAIL）补合规行，用表内窗口')
c3=trial('t3',3,'R55','2026-11-22T17:45:00+08:00','PASS')
print('  ⇒ fail %d -> %d ; ok %d -> %d  ⇒ %s'%(c0[1],c3[1],c0[0],c3[0],
      '补行机制有效（可把 FAIL 转 ok）' if c3[0]==c0[0]+1 else '机制未生效'))

print('\n【实验 4】反控：纪律 3 用表内窗口但 conclusion 越界')
c4=trial('t4',3,'R55','2026-11-22T17:45:00+08:00','MAYBE')
print('  ⇒ ok 未增 = %s（R6 闭集合生效）'%('是' if c4[0]==c0[0] else '否'))

print('\n【实验 5】反控：纪律 3 用表内窗口但时刻落在窗口外')
c5=trial('t5',3,'R55','2026-11-22T18:45:00+08:00','PASS')
print('  ⇒ ok 未增 = %s（R4 窗口生效）'%('是' if c5[0]==c0[0] else '否'))
