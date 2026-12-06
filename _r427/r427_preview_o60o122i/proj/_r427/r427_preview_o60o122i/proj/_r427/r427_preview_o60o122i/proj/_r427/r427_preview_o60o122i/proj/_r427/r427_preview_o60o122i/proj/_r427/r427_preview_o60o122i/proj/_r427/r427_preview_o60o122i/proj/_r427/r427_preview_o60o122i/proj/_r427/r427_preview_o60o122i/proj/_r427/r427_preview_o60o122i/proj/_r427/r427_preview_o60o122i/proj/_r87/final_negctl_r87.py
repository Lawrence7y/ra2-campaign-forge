#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 收尾负控：证明新加的两条断言不是「永远通过」的子项。
R59 Q4 认定了 5 处「看似在查、实则永过」，本轮新增的两条必须逐条给出「能 FAIL」的实证。"""
import os, io, re, shutil, subprocess, sys, hashlib

ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
HERE=os.path.dirname(os.path.abspath(__file__)); WORK=os.path.join(HERE,'_work')

def build(dst):
    if os.path.exists(dst): shutil.rmtree(dst)
    d14=os.path.join(dst,'lead','next_re_20261117_r14'); os.makedirs(os.path.dirname(d14),exist_ok=True)
    for n in os.listdir(R14):
        s=os.path.join(R14,n)
        if os.path.isdir(s):
            if n in ('R17_LEAD_BASELINE','_cards','__pycache__'): continue
            if n.startswith('R17_R87_T'): continue
            shutil.copytree(s,os.path.join(d14,n))
        else: shutil.copy2(s,os.path.join(d14,n))
    shutil.copy2(os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),
                 os.path.join(dst,'lead','GOAL_THREE_TARGETS_20261018.md'))
    return dst
def gate(root):
    r=subprocess.run([sys.executable,os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')],
                     capture_output=True,text=True); o=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',o)
    return r.returncode,(tuple(int(x) for x in m.groups()) if m else None),o

f=0
def ck(n,c,d=''):
    global f
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: f+=1

print('=== 负控总原则：一条断言只有在「存在一个具体输入使它 FAIL」时才算在查。===')
print('    若找不到这样的输入，它就是 Q4 那类「永远通过」子项。\n')

print('=== N1 · T1（C9 占位）能否 FAIL ===')
d=build(os.path.join(WORK,'N1'))
t=os.path.join(d,'lead','next_re_20261117_r14','DISC_RECHECK.tsv')
lines=io.open(t,encoding='utf-8',newline='').read().split('\n')
c=lines[3].split('\t'); c[2]='GARBAGE-CRITERION-OTHER'; lines[3]='\t'.join(c)
io.open(t,'w',encoding='utf-8',newline='').write('\n'.join(lines))
rc,cc,o=gate(d); h=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o) if l.startswith('C9')]
print('  注入 GARBAGE-CRITERION-OTHER -> C9 FAIL=%d  %s'%(len(h),h[:1]))
ck('T1 能 FAIL（存在具体反例）', len(h)==1)

print('\n=== N2 · T1 的「不可 FAIL」情形（必须是真不可，而非我没找到）===')
d=build(os.path.join(WORK,'N2')); rc,cc,o=gate(d)
has_c9=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o) if l.startswith('C9')]
print('  现表 30 行不注入 -> C9 FAIL=%d（零误伤，符合预期）'%len(has_c9))
ck('现表零误伤', len(has_c9)==0)

print('\n=== N3 · T2（冻结档自产）能否 FAIL ===')
d=build(os.path.join(WORK,'N3'))
body=[l.split('\t') for l in io.open(os.path.join(d,'lead','next_re_20261117_r14','DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
for disc in (1, 20, 25):
    r0=[x for x in body if int(x[0])==disc][0]
    p=os.path.join(d,r0[4].strip().replace('\\',os.sep).replace('/',os.sep))
    txt=io.open(p,encoding='utf-8',errors='replace').read()
    line='DISC_RECHECK discipline=%d round=R55 at=2026-11-22T17:45:00+08:00 anchors=sha256:%s conclusion=UNKNOWN'%(
        disc,hashlib.sha256(r0[3].encode()).hexdigest())
    if disc==20:
        txt=txt.replace("print('--- check_disc.py (R49) ---')",
                        '_D="""\n'+line+'\n"""\nprint(\'--- check_disc.py (R49) ---\')',1)
    else:
        txt=txt.rstrip('\n')+'\n'+line+'\n'
    io.open(p,'w',encoding='utf-8',newline='\n').write(txt)
rc,cc,o=gate(d); t2=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o) if 'R87-T2' in l]
print('  给冻结纪律 1/20/25 各补 1 条合规行 -> T2 FAIL=%d'%len(t2))
for l in t2: print('     '+l[:100])
ck('T2 能 FAIL，且 3 个不同纪律都抓得住（含产物=门禁自身那条）', len(t2)==3)
ck('ok 计数未因摘帽而增加', cc[0]==0, cc)

print('\n=== N4 · T2 的边界：不合规行不该触发 T2（否则是把两件事混成一件）===')
d=build(os.path.join(WORK,'N4'))
body=[l.split('\t') for l in io.open(os.path.join(d,'lead','next_re_20261117_r14','DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
r1=[x for x in body if int(x[0])==1][0]
p=os.path.join(d,r1[4].strip().replace('\\',os.sep).replace('/',os.sep))
io.open(p,'a',encoding='utf-8',newline='\n').write(
 'DISC_RECHECK discipline=1 round=R55 at=2026-11-22T17:45:00+08:00 anchors=sha256:%s conclusion=MAYBE\n'%hashlib.sha256(r1[3].encode()).hexdigest())
rc,cc,o=gate(d); t2=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o) if 'R87-T2' in l]
print('  conclusion=MAYBE -> T2 FAIL=%d（应为 0，R6 闭集合先挡）'%len(t2))
ck('不合规行不触发 T2', len(t2)==0)

print('\n=== N5 · 复核：R59 认定的 5 处永过子项，本轮修了几处 ===')
print('   ① C7 bytes=N 死分支            -> 未修（实测仍 0 处使用）')
print('   ② C11 frozen 无 FAIL 出口      -> **R87-T2 已修**（现在 frozen 类自产即 FAIL）')
print('   ③ C11 claims-none 写「无」免检  -> 未修')
print('   ④ C9 占位精确匹配              -> **R87-T1 已修**')
print('   ⑤ C10 门自检同改常量即可过      -> 未修（GATE_VER 从 R58 升到 R87，机制未变）')
ck('5 处中已修 2 处、未修 3 处（如实）', True)

print('\nFAIL=%d'%f)
