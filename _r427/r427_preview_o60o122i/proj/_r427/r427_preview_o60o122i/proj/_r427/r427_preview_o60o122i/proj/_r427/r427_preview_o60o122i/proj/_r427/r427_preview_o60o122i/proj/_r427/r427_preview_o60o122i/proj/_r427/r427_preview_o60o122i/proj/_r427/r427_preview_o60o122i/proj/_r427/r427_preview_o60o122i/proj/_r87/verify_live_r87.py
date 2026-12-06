#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：验证 T1/T2 在**已落地的 live 门禁**上确实生效（不是只写在脚本里）。
方法：复制现已落地的 live 树到副本，做攻击，跑**副本的**门禁。
这同时是「上 live 之后仍能抓到攻击」的回归。"""
import os, io, re, shutil, subprocess, sys, hashlib

ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
HERE=os.path.dirname(os.path.abspath(__file__)); WORK=os.path.join(HERE,'_work')
SRC=R14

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
    return dst
def gate(root):
    g=os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')
    r=subprocess.run([sys.executable,g],capture_output=True,text=True); o=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',o)
    return r.returncode,(tuple(int(x) for x in m.groups()) if m else None),o
def setcell(root,rowidx,col,val):
    t=os.path.join(root,'lead','next_re_20261117_r14','DISC_RECHECK.tsv')
    lines=io.open(t,encoding='utf-8',newline='').read().split('\n')
    c=lines[rowidx].split('\t'); c[col]=val; lines[rowidx]='\t'.join(c)
    io.open(t,'w',encoding='utf-8',newline='').write('\n'.join(lines))

f=0
def ck(n,c,d=''):
    global f
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: f+=1

print('=== L0 live 门禁现状 ===')
rc0,c0,o0=gate(build(os.path.join(WORK,'L0')))
print('  exit=%d C11=%s'%(rc0,c0))
ck('live 门禁 FAIL=5、C11=(0,5,12,13)（T1/T2 零误伤）', c0==(0,5,12,13), c0)

print('\n=== L1 T1 生效：判据列 = GARBAGE-CRITERION-OTHER（老判据放行）===')
d=build(os.path.join(WORK,'L1')); setcell(d,3,2,'GARBAGE-CRITERION-OTHER')
rc,c,o=gate(d); h=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o) if l.startswith('C9')]
print('  C9 FAIL=%d %s'%(len(h),h[:1]))
ck('T1 在 live 上抓到 ASCII 垃圾', len(h)==1)

print('\n=== L2 T2 生效：给冻结纪律 1 补合规行 ===')
d=build(os.path.join(WORK,'L2'))
body=[l.split('\t') for l in io.open(os.path.join(d,'lead','next_re_20261117_r14','DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
r1=[x for x in body if int(x[0])==1][0]
p=os.path.join(d,r1[4].strip().replace('\\',os.sep).replace('/',os.sep))
io.open(p,'a',encoding='utf-8',newline='\n').write(
 'DISC_RECHECK discipline=1 round=R55 at=2026-11-22T17:45:00+08:00 anchors=sha256:%s conclusion=UNKNOWN\n'%hashlib.sha256(r1[3].encode()).hexdigest())
rc,c,o=gate(d)
t2=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o) if 'R87-T2' in l]
print('  exit=%d C11=%s  T2类FAIL=%d'%(rc,c,len(t2)))
print('  '+ (t2[0][:130] if t2 else 'none'))
ck('T2 在 live 上抓住摘帽（old 行为是 ok+1）', len(t2)==1)
ck('ok 未增', c[0]==c0[0], c)
# 正确语义：该行由 frozen 分支改走 T2 的 FAIL 分支 ⇒ frozen 计 -1、fail 计 +1。
# 关键不是 frozen 不变，而是**ok 不增**（旧实现 ok 0->1 就是「摘帽成功」）。
ck('frozen 12->11 且 fail 5->6（改走 FAIL 分支，非 ok 分支）', c[2]==c0[2]-1 and c[1]==c0[1]+1, c)

print('\n=== L3 反控：非冻结纪律 3 补合规行，T2 不该抓 ===')
d=build(os.path.join(WORK,'L3'))
body=[l.split('\t') for l in io.open(os.path.join(d,'lead','next_re_20261117_r14','DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
r3=[x for x in body if int(x[0])==3][0]
p=os.path.join(d,r3[4].strip().replace('\\',os.sep).replace('/',os.sep))
txt=io.open(p,encoding='utf-8',newline='').read().splitlines()
txt=[l for l in txt if not l.startswith('DISC_RECHECK discipline=3 ')]
io.open(p,'w',encoding='utf-8',newline='\n').write('\n'.join(txt)+'\n')
io.open(p,'a',encoding='utf-8',newline='\n').write(
 'DISC_RECHECK discipline=3 round=R55 at=2026-11-22T17:45:00+08:00 anchors=sha256:%s conclusion=PASS\n'%hashlib.sha256(r3[3].encode()).hexdigest())
rc,c,o=gate(d)
t2=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o) if 'R87-T2' in l]
print('  C11=%s T2类FAIL=%d'%(str(c),len(t2)))
ck('非冻结类不触发 T2，且正常转 ok', len(t2)==0 and c[0]==c0[0]+1, c)

print('\nFAIL=%d'%f)
