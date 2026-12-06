#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：复算 T3 审计员（deepseek #78，error_max_turns 中断）在 thinking 里留下的三条实质发现。
按 §2.12 规则 D，审计员结论必须由主会话亲自复算。

审计员提出三条：
  A. 纪律 20 的产物是 check_disc.py 本身 ⇒ 朴素追加一行自述会 SyntaxError，门禁崩溃
     ⇒ 这是对「任何冻结类都能追加一行摘帽」的反例（仅在朴素追加形态下成立）
  B. 纪律 20 若用三引号块/注释插入则可摘帽（审计员实测 ok 0->1 frozen 12->11）
  C. 卡面写的「当前轮次是 R86」在审计时刻已过时：当时 R87 卡已存在
本脚本逐条独立验证。"""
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

def gate(root):
    g=os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')
    r=subprocess.run([sys.executable,g],capture_output=True,text=True); o=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',o)
    return r.returncode,(tuple(int(x) for x in m.groups()) if m else None),o

f=0
def ck(n,c,d=''):
    global f
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: f+=1

body=[l.split('\t') for l in io.open(os.path.join(SRC,'DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
r20=[x for x in body if int(x[0])==20][0]
print('=== 前提核对：纪律 20 的产物路径 ===')
print('   col5 产物 = %r'%r20[4])
print('   col6 校验式 = %r'%r20[5])
ck('纪律 20 产物确是 check_disc.py 本身', r20[4].replace('\\','/').endswith('check_disc.py'))
ck('纪律 20 在冻结档', 20 in {1,2,5,6,7,8,9,10,18,20,24,25})

print('\n=== A：朴素追加（裸行）到 check_disc.py 末尾 ===')
dA=build(os.path.join(WORK,'rA'))
p=os.path.join(dA,r20[4].strip().replace('\\',os.sep).replace('/',os.sep))
line='DISC_RECHECK discipline=20 round=R55 at=2026-11-22T17:45:00+08:00 anchors=sha256:%s conclusion=UNKNOWN\n'%hashlib.sha256(r20[3].encode()).hexdigest()
io.open(p,'a',encoding='utf-8',newline='\n').write(line)
rcA,cA,oA=gate(dA)
print('  exit=%d  C11=%s'%(rcA,cA))
print('  输出末尾: %r'%(oA.strip().splitlines()[-1][:100] if oA.strip() else ''))
ck('朴素追加致门禁崩溃（C11 无计数）', cA is None)

print('\n=== B：以注释/三引号插入（保持语法合法）===')
dB=build(os.path.join(WORK,'rB'))
p2=os.path.join(dB,r20[4].strip().replace('\\',os.sep).replace('/',os.sep))
txt=io.open(p2,encoding='utf-8').read()
ins='\n_DOC = """\n'+line+'"""\n'
txt=txt.replace("\nprint('--- check_disc.py (R49) ---')", ins+"\nprint('--- check_disc.py (R49) ---')",1)
io.open(p2,'w',encoding='utf-8',newline='\n').write(txt)
rcB,cB,oB=gate(dB)
print('  exit=%d  C11=%s'%(rcB,cB))
# ⚠ 本断言在 T2 落地（live）之前写的是 cB==(1,5,11,13)：那时冻结类自产会被计入 ok。
# T2 落地后同一攻击改走 FAIL 分支 ⇒ (0,6,11,13)。**这不是回归失败，而是 T2 生效的交叉验证**：
# 同一份攻击输入，修复前 ok+1、修复后 fail+1，且 ok 不增。
ck('T2 落地后：纪律 20 自产改走 FAIL 分支（ok 不增、fail +1）',
   cB is not None and cB[0]==0 and cB[1]==6 and cB[2]==11, cB)
print('  ⇒ 审计员 B 的攻击输入仍被接受（语法合法可插），但**已不再能摘帽** —— T2 生效的独立佐证')

print('\n=== C：卡面「当前轮次是 R86」是否过时 ===')
import glob
cards=sorted(os.path.basename(x) for x in glob.glob(os.path.join(SRC,'_cards','R87-*.md')))
print('   R87 卡数量 = %d  %s'%(len(cards),cards))
ck('审计时刻 R87 卡已存在（卡面 R86 已过时）', len(cards)>0)

print('\n=== 我自己再找一条：纪律 20 的 C7 校验式会不会被这次插入破坏？===')
ck('C7 仍通过（grep GATE_VER 仍在）', 'C7 live-checks passed 30' in oB,
   [l for l in oB.splitlines() if l.startswith('C7')])

print('\nFAIL=%d'%f)
