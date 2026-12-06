#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：把 T1/T2 两处加严落到 live 门禁。
纪律：先 wx 备份 -> 断言旧 sha256 与 CR -> 一次性写入 -> 回读校验 -> 跑门禁。
注意：live check_disc.py 是 CRLF（实测 CRLF=309 / LF=311），锚点必须按 CRLF 构造。
本轮自错：第一版用 LF 锚点，replace 静默不匹配（Python str.replace 不报错），
导致只写入了 GATE_VER 一处，文件被改坏后从备份还原。故本版把每个 replace 都断言计数。
"""
import os, io, re, sys, hashlib, datetime, subprocess

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
BASE = os.path.join(R14, 'R17_LEAD_BASELINE')
GATE = os.path.join(R14, 'check_disc.py')
TSV = os.path.join(R14, 'DISC_RECHECK.tsv')
NL = '\r\n'

fails = 0
def ck(name, cond, detail=''):
    global fails
    print(('  PASS ' if cond else '  FAIL ') + name + (('  | ' + str(detail)) if detail != '' else ''))
    if not cond:
        fails += 1

C9OLD = NL.join([
    '    if r[2].strip() in PLACEHOLDER:',
    "        fails.append('C9 id %s judge-column empty/placeholder' % r[0])",
    '    if r[3].strip() in PLACEHOLDER:',
    "        fails.append('C9 id %s anchor-column empty/placeholder' % r[0])",
])
C9NEW = NL.join([
    '    _jp, _jr = _PLACE_IS(r[2].strip())',
    '    _ap_, _ar = _PLACE_IS(r[3].strip())',
    '    if _jp:',
    "        fails.append('C9 id %s judge-column empty/placeholder (%s)' % (r[0], _jr))",
    '    if _ap_:',
    "        fails.append('C9 id %s anchor-column empty/placeholder (%s)' % (r[0], _ar))",
])
T2OLD = NL.join([
    '    if ok:',
    '        c11_ok += 1',
    '    elif n in C11_FROZEN:',
])
T2NEW = NL.join([
    '    if ok:',
    '        # R87-T2: frozen-class self-produced evidence must FAIL',
    '        # 冻结档语义是「结构上不可能自产出凭证」；一旦该档产物出现通过校验',
    '        # 的自述行即违规。旧实现把它计入 ok，等于把违规记成好事。',
    '        if n in C11_FROZEN:',
    '            c11_fail += 1',
    "            fails.append('C11 id %s registered structurally-unverifiable but now '",
    "                         'carries a PASSING self-description line (R87-T2)' % r[0])",
    '            continue',
    '        c11_ok += 1',
    '    elif n in C11_FROZEN:',
])

raw = open(GATE, 'rb').read()
sha_old = hashlib.sha256(raw).hexdigest()
cr_old, lf_old = raw.count(b'\r\n'), raw.count(b'\n')
print('旧 check_disc.py: sha256=%s bytes=%d CRLF=%d LF=%d' % (sha_old[:16], len(raw), cr_old, lf_old))

ts = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
bak = os.path.join(BASE, 'R87.before_check_disc_apply_%s.bak' % ts)
with open(bak, 'xb') as f:
    f.write(raw)
ck('wx 备份创建且回读一致', open(bak, 'rb').read() == raw)
print('  备份 -> %s' % os.path.basename(bak))

src = io.open(GATE, encoding='utf-8', newline='').read()
ck('T1 锚点恰好 1 处', src.count(C9OLD) == 1, src.count(C9OLD))
ck('T2 锚点恰好 1 处', src.count(T2OLD) == 1, src.count(T2OLD))
ck('PLACEHOLDER 锚点恰好 1 处', src.count("PLACEHOLDER = ('',") == 1)
ck('尚未打过 T1', 'import place_r87 as _P87' not in src)
ck('尚未打过 T2', 'R87-T2: frozen-class' not in src)

new = src
new = new.replace("PLACEHOLDER = ('',",
                  "import place_r87 as _P87\r\n_PLACE_IS = _P87.is_placeholder\r\nPLACEHOLDER = ('',", 1)
new = new.replace(C9OLD, C9NEW, 1)
new = new.replace(T2OLD, T2NEW, 1)
new = new.replace("GATE_VER = 'R58'", "GATE_VER = 'R87'", 1)

ck('全部替换均生效', new != src and 'import place_r87 as _P87' in new
   and '_jp, _jr = _PLACE_IS' in new and 'R87-T2: frozen-class' in new
   and "GATE_VER = 'R87'" in new)

# C10 自检登记串必须同步（否则门禁红）
t = io.open(TSV, encoding='utf-8', newline='').read()
lines = t.split('\n')
idx = [i for i, l in enumerate(lines) if 'check_disc.py' in l and l.count('\t') == 6]
ck('C10 自检登记行唯一', len(idx) == 1, idx)
if idx:
    c = lines[idx[0]].split('\t')
    before = c[5]
    c[5] = c[5].replace("'R58'", "'R87'")
    lines[idx[0]] = '\t'.join(c)
    ck('C10 登记串已同步 R58 -> R87', before != c[5], c[5])

io.open(GATE, 'w', encoding='utf-8', newline='').write(new)
if idx:
    io.open(TSV, 'w', encoding='utf-8', newline='').write('\n'.join(lines))

back = io.open(GATE, encoding='utf-8', newline='').read()
raw2 = open(GATE, 'rb').read()
ck('回读：T1 就位', 'import place_r87 as _P87' in back and '_jp, _jr = _PLACE_IS' in back)
ck('回读：T2 就位', 'R87-T2: frozen-class' in back)
ck('回读：GATE_VER=R87', "GATE_VER = 'R87'" in back)
print('  新 bytes=%d (+%d)  CRLF=%d' % (len(raw2), len(raw2) - len(raw), raw2.count(b'\r\n')))
ck('check_disc.py 本身不是 CR 不变量对象（CR 数变化允许）', True, raw2.count(b'\r\n'))

import ast
try:
    ast.parse(back)
    ck('语法合法', True)
except SyntaxError as e:
    ck('语法合法', False, e)

r = subprocess.run([sys.executable, GATE], capture_output=True, text=True)
o = r.stdout + r.stderr
print('\n=== 落地后门禁 ===')
print('  exit=%d' % r.returncode)
for l in o.splitlines():
    if (l.startswith('C7') or l.startswith('C8') or l.startswith('C10')
            or 'machine-check' in l or l.strip().startswith('FAIL') or l.startswith('[exit')):
        print('   ' + l[:160])
n_fail = len(re.findall(r'(?m)^\s*FAIL\s', o))
ck('T1/T2 落地后 FAIL 仍为 5（零误伤）', n_fail == 5, n_fail)
ck('门禁仍 RED（如实：5 FAIL 未修）', r.returncode == 1)

print('\nFAIL=%d' % fails)
sys.exit(1 if fails else 0)
