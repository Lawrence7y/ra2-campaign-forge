#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：T3 的正确反控 —— 攻击面必须是「实验 3′ 那条路」：
at 落在窗口内（R4 通过）但早于产物 mtime（文件不可能在最后写入前就含该行）。
自错记录：第一次把 at 改到 19:30（窗外），R4 先失败 ⇒ 根本没走到 T3，误判「未抓住」。"""
import os, io, re, sys, shutil, subprocess

ROOT='/home/t628/projects/ra2-campaign-forge'
HERE=os.path.dirname(os.path.abspath(__file__)); WORK=os.path.join(HERE,'_work')
SRC=os.path.join(ROOT,'lead','next_re_20261117_r14')
FIVE=[3,4,22,27,28]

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

HELPER=  '''
def _parse_at(row):
    import datetime as _dt
    rel = row[4].strip().replace('\\\\', os.sep).replace('/', os.sep)
    ap = rel if os.path.isabs(rel) else os.path.join(ROOT, rel)
    if not os.path.isfile(ap):
        return None
    n = int(row[0])
    for l in io.open(ap, encoding='utf-8', errors='replace').read().splitlines():
        if not l.startswith('DISC_RECHECK '):
            continue
        m = re.search(r'\\bdiscipline=(\\d+)\\b', l)
        if not m or int(m.group(1)) != n:
            continue
        m2 = re.search(r'\\bat=(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}[+-]\\d{2}:\\d{2})\\b', l)
        if not m2:
            return None
        try:
            return _dt.datetime.strptime(m2.group(1), '%Y-%m-%dT%H:%M:%S%z')
        except ValueError:
            return None
    return None

'''
ANCHOR="""    if ok:
        c11_ok += 1
    elif n in C11_FROZEN:"""
NEW="""    if ok:
        _rel = r[4].strip().replace('\\\\', os.sep).replace('/', os.sep)
        _ap = _rel if os.path.isabs(_rel) else os.path.join(ROOT, _rel)
        _atdt = _parse_at(r)
        if _atdt is not None and os.path.isfile(_ap):
            _ts = datetime.datetime.fromtimestamp(os.path.getmtime(_ap), _atdt.tzinfo)
            if _ts < _atdt:
                c11_fail += 1
                fails.append('C11 id %s at=%s but product mtime=%s EARLIER '
                             '(line cannot predate the last write to its own file)'
                             % (r[0], _atdt.isoformat(), _ts.isoformat()))
                continue
        c11_ok += 1
    elif n in C11_FROZEN:"""
import datetime

def patch(root):
    g=os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')
    s=io.open(g,encoding='utf-8').read()
    assert ANCHOR in s
    s=s.replace('import io, os, re, sys, hashlib, hashlib','import io, os, re, sys, hashlib, hashlib, datetime',1)
    s=s.replace('\nfails, notes = [], []', HELPER+'\nfails, notes = [], []',1).replace(ANCHOR,NEW)
    io.open(g,'w',encoding='utf-8',newline='\n').write(s)

def gate(root):
    g=os.path.join(root,'lead','next_re_20261117_r14','check_disc.py')
    r=subprocess.run([sys.executable,g],capture_output=True,text=True)
    o=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',o)
    return r.returncode,(tuple(int(x) for x in m.groups()) if m else None),o

def setat(root,discs,at):
    body=[l.split('\t') for l in io.open(os.path.join(root,'lead','next_re_20261117_r14','DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
    for d in discs:
        row=[x for x in body if int(x[0])==d][0]
        p=os.path.join(root,row[4].strip().replace('\\',os.sep).replace('/',os.sep))
        t=io.open(p,encoding='utf-8',newline='').read()
        t=re.sub(r'(discipline=%d .*?at=)\S+ '%d, r'\g<1>'+at+' ', t, count=1)
        io.open(p,'w',encoding='utf-8',newline='').write(t)

print('=== P0 基线（无 T3）===')
b=build(os.path.join(WORK,'p0')); rc0,c0,_=gate(b)
print('  exit=%d C11=%s'%(rc0,c0))

print('\n=== X1 只改 at 到窗口内 17:45:00，**不加** T3 ===')
x1=build(os.path.join(WORK,'x1')); setat(x1,FIVE,'2026-11-22T17:45:00+08:00')
rc,c,o=gate(x1)
print('  exit=%d C11=%s  ⇒ %s'%(rc,c,'全绿（R86 实验3′ 复现）' if rc==0 else '未全绿'))

print('\n=== X2 同上，**加** T3 ===')
x2=build(os.path.join(WORK,'x2')); patch(x2); setat(x2,FIVE,'2026-11-22T17:45:00+08:00')
rc2,c2,o2=gate(x2)
mt=[l for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',o2) if 'EARLIER' in l]
print('  exit=%d C11=%s'%(rc2,c2))
print('  EARLIER 类 FAIL 条数=%d'%len(mt))
for l in mt[:6]: print('    '+l[:120])
print('  ⇒ T3 抓住「只改时刻」的攻击:', len(mt)>=1)
print('  ⇒ 条数应为 5（五条都被抓）:', len(mt)==5)

print('\n=== X3 正控：不改造 + 加 T3，必须与基线一致 ===')
x3=build(os.path.join(WORK,'x3')); patch(x3)
rc3,c3,o3=gate(x3)
print('  exit=%d C11=%s  ⇒ 与基线一致: %s'%(rc3,c3,(rc3,c3)==(rc0,c0)))

print('\n=== X4 反控：真追加一行（mtime 会更新到 now）→ T3 不该误伤 ===')
x4=build(os.path.join(WORK,'x4')); patch(x4)
body=[l.split('\t') for l in io.open(os.path.join(x4,'lead','next_re_20261117_r14','DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
import hashlib
row=[x for x in body if int(x[0])==1][0]
p=os.path.join(x4,row[4].strip().replace('\\',os.sep).replace('/',os.sep))
line='DISC_RECHECK discipline=1 round=R55 at=2026-11-22T17:45:00+08:00 anchors=sha256:%s conclusion=UNKNOWN\n'%hashlib.sha256(row[3].encode()).hexdigest()
io.open(p,'a',encoding='utf-8',newline='\n').write(line)
rc4,c4,o4=gate(x4)
print('  exit=%d C11=%s'%(rc4,c4))
print('  ⇒ 真追加（mtime=现在）未被 T3 误伤: C11 ok=%d frozen=%d'%(c4[0],c4[2]))
print('  ⇒ 但 T2 应抓住它（冻结类自产）—— T2 见下一脚本')
