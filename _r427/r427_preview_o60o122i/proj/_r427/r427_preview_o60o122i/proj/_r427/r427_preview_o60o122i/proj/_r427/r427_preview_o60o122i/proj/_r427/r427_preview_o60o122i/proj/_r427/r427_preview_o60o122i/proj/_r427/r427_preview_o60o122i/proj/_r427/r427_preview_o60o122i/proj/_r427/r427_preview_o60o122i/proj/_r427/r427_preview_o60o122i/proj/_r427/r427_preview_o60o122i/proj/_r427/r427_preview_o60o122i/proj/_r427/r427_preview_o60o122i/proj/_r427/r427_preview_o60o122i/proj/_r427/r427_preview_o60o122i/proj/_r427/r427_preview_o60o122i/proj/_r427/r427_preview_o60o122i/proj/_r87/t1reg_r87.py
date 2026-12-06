#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 · T1（C9 占位判据 v4）完整回归。
P0 基线                         exit=1 C11=(0,5,12,13)  C9 FAIL=0
X1 加 T1 不改造                 必须与 P0 完全一致（零误伤）
X2 反控：判据列改成 GARBAGE-CRITERION-OTHER  => C9 必须抓
X3 反控：锚列改成「（无）」                  => C9 必须抓
X4 反控：判据列保持正常长正文              => C9 不该抓（v1 的误伤场景）"""
import os, io, re, sys, shutil, subprocess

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
    shutil.copy2(os.path.join(HERE,'place_r87.py'),os.path.join(d14,'place_r87.py'))
    return dst

OLD="""    if r[2].strip() in PLACEHOLDER:
        fails.append('C9 id %s judge-column empty/placeholder' % r[0])
    if r[3].strip() in PLACEHOLDER:
        fails.append('C9 id %s anchor-column empty/placeholder' % r[0])"""
NEW="""    _jp, _jr = _PLACE_IS(r[2].strip())
    _ap_, _ar = _PLACE_IS(r[3].strip())
    if _jp:
        fails.append('C9 id %s judge-column empty/placeholder (%s)' % (r[0], _jr))
    if _ap_:
        fails.append('C9 id %s anchor-column empty/placeholder (%s)' % (r[0], _ar))"""

def patch(root):
    g=os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')
    s=io.open(g,encoding='utf-8').read(); assert OLD in s
    s=s.replace("PLACEHOLDER = ('',","import place_r87 as _P87\n_PLACE_IS = _P87.is_placeholder\nPLACEHOLDER = ('',",1)
    io.open(g,'w',encoding='utf-8',newline='\n').write(s.replace(OLD,NEW,1))

def gate(root):
    g=os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')
    r=subprocess.run([sys.executable,g],capture_output=True,text=True); o=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',o)
    return r.returncode,(tuple(int(x) for x in m.groups()) if m else None),o
def c9(o): return [x for x in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o) if x.startswith('C9')]

f=0
def ck(n,c,d=''):
    global f
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: f+=1

print('=== P0 基线 ===')
b=build(os.path.join(WORK,'r0')); rc0,c0,o0=gate(b)
print('  exit=%d C11=%s C9FAIL=%d'%(rc0,c0,len(c9(o0))))

print('\n=== X1 加 T1 不改造 ===')
x1=build(os.path.join(WORK,'r1')); patch(x1); rc1,c1,o1=gate(x1)
print('  exit=%d C11=%s C9FAIL=%d'%(rc1,c1,len(c9(o1))))
ck('T1 零误伤（与基线一致）',(rc1,c1,len(c9(o1)))==(rc0,c0,0),'%s vs %s'%((rc1,c1),(rc0,c0)))

def setcell(root,rowidx,col,val):
    t=os.path.join(root,'lead','next_re_20261117_r14','DISC_RECHECK.tsv')
    lines=io.open(t,encoding='utf-8',newline='').read().split('\n')
    c=lines[rowidx].split('\t'); old=c[col]; c[col]=val; lines[rowidx]='\t'.join(c)
    io.open(t,'w',encoding='utf-8',newline='').write('\n'.join(lines))
    return old

print('\n=== X2 反控：判据列 = GARBAGE-CRITERION-OTHER ===')
x2=build(os.path.join(WORK,'r2')); patch(x2)
setcell(x2,3,2,'GARBAGE-CRITERION-OTHER')
rc,c,o=gate(x2); h=[l for l in c9(o) if 'id 3 ' in l]
print('  C9 FAIL=%d  %s'%(len(h),h[:1]))
ck('抓 ASCII 垃圾（老判据会放行）',len(h)==1)

print('\n=== X3 反控：锚列 = （无） ===')
x3=build(os.path.join(WORK,'r3')); patch(x3)
setcell(x3,3,3,'（无）')
rc,c,o=gate(x3); h=[l for l in c9(o) if 'id 3 ' in l]
print('  C9 FAIL=%d  %s'%(len(h),h[:1]))
ck('抓括号形态占位',len(h)==1)

print('\n=== X4 反控：判据列 = 正常长正文（v1 误伤场景）===')
x4=build(os.path.join(WORK,'r4')); patch(x4)
setcell(x4,3,2,'无产物时间顺序核查，逐字节闭合 97%/2.7%')
rc,c,o=gate(x4); h=[l for l in c9(o) if 'id 3 ' in l]
print('  C9 FAIL=%d'%len(h))
ck('长正文不误抓',len(h)==0)

print('\n=== X5 反控：把 v3 会误抓的 6 例逐条注入 ===')
for i,probe in enumerate(['无锚点','空表','略图','待定事项','无效项','无产物核查']):
    x=build(os.path.join(WORK,'r5_%d'%i)); patch(x)
    setcell(x,3,3,probe)
    rc,c,o=gate(x); h=[l for l in c9(o) if 'id 3 ' in l]
    ck('不误抓 %-10r'%probe, len(h)==0, 'FAIL=%d'%len(h))

print('\nFAIL=%d'%f)
