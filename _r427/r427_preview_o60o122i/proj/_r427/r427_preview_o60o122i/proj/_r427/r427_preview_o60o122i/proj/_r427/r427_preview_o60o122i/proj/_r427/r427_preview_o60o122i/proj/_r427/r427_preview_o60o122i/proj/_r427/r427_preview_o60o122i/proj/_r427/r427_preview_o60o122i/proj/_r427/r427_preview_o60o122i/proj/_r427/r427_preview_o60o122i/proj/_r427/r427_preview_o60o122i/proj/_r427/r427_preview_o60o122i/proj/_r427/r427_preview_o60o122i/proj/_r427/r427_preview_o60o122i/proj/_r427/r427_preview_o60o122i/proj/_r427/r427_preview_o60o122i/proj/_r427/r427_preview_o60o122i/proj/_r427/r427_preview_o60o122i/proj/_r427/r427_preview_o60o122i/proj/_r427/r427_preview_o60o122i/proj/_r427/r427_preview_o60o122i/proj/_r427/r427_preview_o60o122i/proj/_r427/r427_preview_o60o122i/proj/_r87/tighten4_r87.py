#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 · T2 唯一候选修复的完整回归：冻结类若自产出合规自述行 ⇒ 必须 FAIL。
这是对「冻结档语义 = 结构性不可能自产凭证」的正确机检：
  现行：frozen 类 verify 通过 ⇒ 计入 ok（把违规记成好事）
  T2  ：frozen 类 verify 通过 ⇒ FAIL（自产即违规，因为判据就是「不可能自产」）
回归项：
  P0  基线（不加 T2）        exit=1 C11=(0,5,12,13)
  X1  加 T2、不改造          exit=1 C11=(0,5,12,13)   ← 现状 12 条都没自述行，不该新增 FAIL
  X2  加 T2、给冻结纪律 1 补合规行 ⇒ 必须新增 1 条 FAIL（而不是 ok+1）
  X3  反控：给冻结纪律 1 补**不合规**行 ⇒ 不应新增 T2 FAIL（R1/R6 已挡）
  X4  反控：给非冻结纪律 3 补合规行 ⇒ T2 不该抓（纪律 3 不在冻结档）"""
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
            if n.startswith('R17_R87_T'): continue
            shutil.copytree(s,os.path.join(d14,n))
        else: shutil.copy2(s,os.path.join(d14,n))
    shutil.copy2(os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),
                 os.path.join(dst,'lead','GOAL_THREE_TARGETS_20261018.md'))
    return dst

ANCHOR="""    if ok:
        c11_ok += 1
    elif n in C11_FROZEN:"""
NEW="""    if ok:
        if n in C11_FROZEN:
            c11_fail += 1
            fails.append('C11 id %s is registered in DISC_UNVERIFIABLE.tsv as '
                         'structurally-unverifiable, yet its product now carries a '
                         'PASSING self-description line -- self-produced evidence for a '
                         'class defined as unable to produce any (R87-T2)'
                         % r[0])
            continue
        c11_ok += 1
    elif n in C11_FROZEN:"""

def patch(root):
    g=os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')
    s=io.open(g,encoding='utf-8').read(); assert ANCHOR in s,'anchor missing'
    io.open(g,'w',encoding='utf-8',newline='\n').write(s.replace(ANCHOR,NEW,1))

def gate(root):
    g=os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')
    r=subprocess.run([sys.executable,g],capture_output=True,text=True); o=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',o)
    return r.returncode,(tuple(int(x) for x in m.groups()) if m else None),o

def addline(root,disc,concl='UNKNOWN'):
    body=[l.split('\t') for l in io.open(os.path.join(root,'lead','next_re_20261117_r14','DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
    row=[x for x in body if int(x[0])==disc][0]
    p=os.path.join(root,row[4].strip().replace('\\',os.sep).replace('/',os.sep))
    if not os.path.isfile(p): return None
    line='DISC_RECHECK discipline=%d round=R55 at=2026-11-22T17:45:00+08:00 anchors=sha256:%s conclusion=%s\n'%(
        disc,hashlib.sha256(row[3].encode()).hexdigest(),concl)
    io.open(p,'a',encoding='utf-8',newline='\n').write(line)
    return p

fails_cnt=0
def ck(n,c,d=''):
    global fails_cnt
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: fails_cnt+=1

print('=== P0 基线 ===')
b=build(os.path.join(WORK,'q0')); rc0,c0,_=gate(b)
print('  exit=%d C11=%s'%(rc0,c0))

print('\n=== X1 加 T2 不改造：现状不该新增 FAIL ===')
x1=build(os.path.join(WORK,'q1')); patch(x1); rc1,c1,o1=gate(x1)
print('  exit=%d C11=%s'%(rc1,c1))
ck('T2 对现状零误伤', (rc1,c1)==(rc0,c0), '%s vs %s'%((rc1,c1),(rc0,c0)))

print('\n=== X2 冻结纪律 1 补合规行：必须 FAIL 而非 ok+1 ===')
x2=build(os.path.join(WORK,'q2')); patch(x2); addline(x2,1)
rc2,c2,o2=gate(x2)
t2=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o2) if 'R87-T2' in l]
print('  exit=%d C11=%s'%(rc2,c2))
print('  T2 类 FAIL 条数=%d'%len(t2))
for l in t2[:2]: print('    '+l[:140])
ck('T2 抓住冻结类自产', len(t2)==1, len(t2))
ck('ok 未增（违规不计入 ok）', c2[0]==c0[0], 'ok=%d vs %d'%(c2[0],c0[0]))
ck('fail 增 1', c2[1]==c0[1]+1, 'fail=%d vs %d'%(c2[1],c0[1]))

print('\n=== X3 反控：冻结纪律 1 补不合规行（conclusion=MAYBE）===')
x3=build(os.path.join(WORK,'q3')); patch(x3); addline(x3,1,'MAYBE')
rc3,c3,o3=gate(x3)
t3=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o3) if 'R87-T2' in l]
print('  exit=%d C11=%s  T2类FAIL=%d'%(rc3,c3,len(t3)))
ck('不合规行不触发 T2（R1/R6 先挡）', len(t3)==0, len(t3))

print('\n=== X4 反控：非冻结纪律 3 补合规行：T2 不该抓 ===')
x4=build(os.path.join(WORK,'q4')); patch(x4)
# 纪律3 已有一行 -> 先删掉它再追加，避免 R1 line_count=2
body=[l.split('\t') for l in io.open(os.path.join(x4,'lead','next_re_20261117_r14','DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
row=[x for x in body if int(x[0])==3][0]
p=os.path.join(x4,row[4].strip().replace('\\',os.sep).replace('/',os.sep))
txt=io.open(p,encoding='utf-8',newline='').read().splitlines()
txt=[l for l in txt if not l.startswith('DISC_RECHECK discipline=3 ')]
io.open(p,'w',encoding='utf-8',newline='\n').write('\n'.join(txt)+'\n')
addline(x4,3)
rc4,c4,o4=gate(x4)
t4=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o4) if 'R87-T2' in l]
print('  exit=%d C11=%s  T2类FAIL=%d'%(rc4,c4,len(t4)))
ck('非冻结类不触发 T2', len(t4)==0, len(t4))
ck('非冻结类补行后转 ok', c4[0]==c0[0]+1, 'ok=%d'%c4[0])

print('\nFAIL=%d'%fails_cnt)
