#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：T2（冻结档收紧）+ T3（at-vs-mtime）在副本上的回归与反控。"""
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
    return d14

def gate(d14):
    r=subprocess.run([sys.executable,os.path.join(d14,'check_disc.py')],capture_output=True,text=True)
    o=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',o)
    return r.returncode,(tuple(int(x) for x in m.groups()) if m else None),o
def fl(o): return re.findall(r'(?m)^\s*FAIL\s+(.*)$',o)

print('=== 基线 ===')
d=build(os.path.join(WORK,'b2')); rc0,c0,o0=gate(d); f0=fl(o0)
print('  exit=%d C11=%s FAIL=%d'%(rc0,c0,len(f0)))

# ---------- T3: at vs mtime ----------
print('\n=== T3：C11 新增「产物 mtime 必须 >= at」断言 ===')
PATCH_ANCHOR = """    if ok:
        c11_ok += 1
    elif n in C11_FROZEN:"""
assert PATCH_ANCHOR in io.open(os.path.join(d,'check_disc.py'),encoding='utf-8').read()

NEW = """    if ok:
        # R87-T3：产物最后一次写入不可能早于该行声称的写入时刻
        _prod = r[4].strip().replace('\\\\', os.sep).replace('/', os.sep)
        _ap = _prod if os.path.isabs(_prod) else os.path.join(ROOT, _prod)
        _mt = None
        try:
            _mt = os.path.getmtime(_ap)
            _atdt = _parse_at(r)
        except Exception:
            _mt = None
        if _mt is not None and _atdt is not None:
            _ts = datetime.datetime.fromtimestamp(_mt, _atdt.tzinfo)
            if _ts < _atdt:
                c11_fail += 1
                fails.append('C11 id %s at=%s but product mtime=%s is EARLIER '
                             '(line cannot exist before the file was last written)'
                             % (r[0], _atdt.isoformat(), _ts.isoformat()))
                continue
        c11_ok += 1
    elif n in C11_FROZEN:"""

def add_helpers(src):
    helper = '''
def _parse_at(row):
    """从产物里取本纪律自述行的 at，解析为 aware datetime；失败返回 None。"""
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
    return src.replace('\nfails, notes = [], []', helper + '\nfails, notes = [], []',1)

g=os.path.join(d,'check_disc.py'); s=io.open(g,encoding='utf-8').read()
s=add_helpers(s).replace(PATCH_ANCHOR,NEW)
io.open(g,'w',encoding='utf-8',newline='\n').write(s)
rc,c,o=gate(d); f=fl(o)
print('  exit=%d C11=%s FAIL=%d'%(rc,c,len(f)))
new_f=[x for x in f if x not in f0]
print('  新增 FAIL = %s'%(new_f or 'none'))
print('  ⇒ T3 对现有 5 条自述行零误伤:', not new_f)

print('\n  T3 反控：把纪律 22 的 at 改成 19:30（晚于其 mtime 17:39:19）')
dd=build(os.path.join(WORK,'t3c'))
g2=os.path.join(dd,'check_disc.py'); s2=io.open(g2,encoding='utf-8').read()
io.open(g2,'w',encoding='utf-8',newline='\n').write(add_helpers(s2).replace(PATCH_ANCHOR,NEW))
row=[l.split('\t') for l in io.open(os.path.join(dd,'DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')[1:] if l.strip()]
r22=[x for x in row if int(x[0])==22][0]
p=os.path.join(os.path.join(WORK,'t3c'),r22[4].strip().replace('\\',os.sep).replace('/',os.sep))
t=io.open(p,encoding='utf-8',newline='').read()
t=re.sub(r'(discipline=22 .*?at=)\S+ ',r'\g<1>2026-11-22T19:30:00+08:00 ',t,count=1)
io.open(p,'w',encoding='utf-8',newline='').write(t)
rc2,c2,o2=gate(dd); f2=fl(o2)
hit=[x for x in f2 if 'mtime' in x]
print('  C11=%s'%(c2,))
print('  mtime 类 FAIL 条数=%d'%len(hit))
for h in hit[:2]: print('    '+h[:130])
print('  反控被抓住:', len(hit)>=1)
