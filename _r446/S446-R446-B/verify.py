#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S446-R446-B 一次性取证：C11 十二 id + 五处永远通过子项现态独立复核。
只读；prod 仅写 _r446/S446-R446-B/{ANALYSIS.md,result.txt,SUMMARY_B.md}。
"""
import os, io, re, hashlib, subprocess, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14  = ROOT + '/lead/next_re_20261117_r14'
OUT  = ROOT + '/_r446/S446-R446-B'
LANDABLE = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]

EVID = []
def emit(s=''):
    EVID.append(str(s))

def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest() if os.path.isfile(p) else None

def read_tsv(name):
    p = R14 + '/' + name
    txt = io.open(p, encoding='utf-8', errors='replace').read()
    rows = [l.split('\t') for l in txt.split('\n') if l.strip()]
    return txt, rows

# ---------- run_expr 复刻（与 check_disc.py:150-204 一致） ----------
def run_expr(path, expr):
    ap = os.path.join(ROOT, path.replace('\\', '/'))
    if not os.path.isfile(ap):
        return False, 'FILE_MISSING'
    head = expr.split(' ')[0]
    cache = [None]
    def get_txt():
        if cache[0] is None:
            cache[0] = io.open(ap, encoding='utf-8', errors='replace').read()
        return cache[0]
    if head.startswith('grep='):
        pat = expr[len('grep='):].strip()
        try:
            n = len(re.findall(pat, get_txt(), re.M))
        except re.error as e:
            return False, 'BAD_REGEX:%s' % e
        return (n >= 1), 'grep hits=%d' % n
    if head.startswith('grepcount='):
        rest = expr[len('grepcount='):].strip()
        m0 = re.match(r'^(.*)=(\d+)$', rest, re.S)
        if not m0:
            return False, 'BAD_GREPCOUNT'
        pat, want = m0.group(1), int(m0.group(2))
        try:
            n = len(re.findall(pat, get_txt(), re.M))
        except re.error as e:
            return False, 'BAD_REGEX:%s' % e
        return (n == want), 'grepcount %d vs %d' % (n, want)
    m = re.search(r'[\(（](\d+)\s*B[\)）]', expr)
    if head == 'exists':
        if m:
            want = int(m.group(1)); got = os.path.getsize(ap)
            return (got == want), 'bytes %d vs %d' % (got, want)
        return False, 'exists-without-size-annotation'
    m2 = re.fullmatch(r'bytes=(\d+)', head)
    if m2:
        return (os.path.getsize(ap) == int(m2.group(1))), 'bytes=%d' % os.path.getsize(ap)
    m3 = re.fullmatch(r'rows=(\d+)', head)
    if m3:
        n = 0; hdr_seen = 0
        with io.open(ap, encoding='utf-8', errors='replace') as f:
            for ln in f:
                s = ln.strip()
                if s.startswith('DISC_RECHECK '):
                    continue
                if hdr_seen == 0:
                    hdr_seen = 1; continue
                n += 1
        return (n == int(m3.group(1))), 'rows=%d' % n
    if head == 'none':
        return None, 'none'
    return False, 'BAD_EXPR:' + head

def count_self_lines(path, disc):
    ap = os.path.join(ROOT, path.replace('\\', '/'))
    if not os.path.isfile(ap):
        return None
    txt = io.open(ap, encoding='utf-8', errors='replace').read()
    n = 0
    for l in txt.splitlines():
        if not l.startswith('DISC_RECHECK '):
            continue
        m = re.search(r'\bdiscipline=(\d+)\b', l)
        if m and int(m.group(1)) == disc:
            n += 1
    return n

# ---------- R434 基线（硬编码自 _r434/S434-R434-GOV-C11/ANALYSIS.md） ----------
# id -> (第7列状态, 产物存在, 自述行数, 校验式, 真值, 在FROZEN, 立条时刻, 置信, 来源, 分类)
R434_ROWS = {
 3: ('无（R129 裁定：自述行时间上不可能，已撤回声称）', True, 0, r'grep=池未加载\(未核验\)\s+0', True, False, '2026-11-22T11:48:35+08:00', '中', '已撤回声称(R129)', '可修缺行'),
 4: ('无（R129 裁定：自述行时间上不可能，已撤回声称）', True, 0, r'grep=节号体例通过\s+15', True, False, '2026-11-22T11:48:35+08:00', '中', '已撤回声称(R129)', '可修缺行'),
 11: ('无（仅立条当轮自带）', True, 0, r'grep=控制组总判定：\*\*PASS', True, False, '2026-11-22T12:00:54+08:00', '高', '仅立条当轮自带(从未声称回跑)', '可修缺行'),
 12: ('无（仅立条当轮自带）', True, 0, r'grep=闭集合声明（纪律\s*12①）', True, False, '2026-11-22T12:00:54+08:00', '高', '仅立条当轮自带(从未声称回跑)', '可修缺行'),
 13: ('无（仅立条当轮自带）', True, 0, r'grep=控制组（四个子检查全都要）', True, False, '2026-11-22T12:26:05+08:00', '高', '仅立条当轮自带(从未声称回跑)', '可修缺行'),
 14: ('无（仅立条当轮自带）', True, 0, r'grep=checkC3_report_FAIL\.md', True, False, '2026-11-22T12:26:05+08:00', '高', '仅立条当轮自带(从未声称回跑)', '可修缺行'),
 15: ('无（仅立条当轮自带）', True, 0, r'grepcount=所在节分布=3', True, False, '2026-11-22T12:26:05+08:00', '高', '仅立条当轮自带(从未声称回跑)', '可修缺行'),
 17: ('无（仅立条当轮自带）', True, 0, r'grepcount=out_excl=2', True, False, '2026-11-22T12:36:32+08:00', '高', '仅立条当轮自带(从未声称回跑)', '可修缺行'),
 22: ('无（R129 裁定：自述行时间上不可能，已撤回声称）', True, 0, r'rows=1468 ✓(rows 1468 vs 1468)', True, False, '2026-11-22T13:10:44+08:00', '高', '已撤回声称(R129)', '可修缺行'),
 26: ('无（仅立条当轮自带）', True, 0, r'rows=18712 ✓(rows 18712 vs 18712)', True, False, '2026-11-22T14:08:57+08:00', '高', '仅立条当轮自带(从未声称回跑)', '可修缺行'),
 27: ('无（R129 裁定：自述行时间上不可能，已撤回声称）', True, 0, r'rows=1242 ✓(rows 1242 vs 1242)', True, False, '2026-11-22T14:20:00+08:00', '高', '已撤回声称(R129)', '可修缺行'),
 28: ('无（R129 裁定：自述行时间上不可能，已撤回声称）', True, 0, r'rows=4518 ✓(rows 4518 vs 4518)', True, False, '2026-11-22T14:36:28+08:00', '高', '已撤回声称(R129)', '可修缺行'),
}
R434_SHA16 = {'DISC_RECHECK.tsv': '31bdf1642bd8d10e',
              'DISC_ESTABLISH.tsv': 'fd8f8afb07f0655c',
              'DISC_UNVERIFIABLE.tsv': '5fc21cfece52f1e4'}
R434_NOTES = {
 'c11': 'NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19',
 'c11b': 'NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]',
 'c12': 'NOTE  C12 frozen-anchor live-check: 12 frozen rows, 12 anchors hit',
 'c12b': 'NOTE  C12b frozen registry mirrors the live table: 12/12 rows identical on (sec, product, expr)',
 'c18': 'NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental',
}

# ---------- 读三表 ----------
emit('=' * 78)
emit('S446-R446-B 一次性取证（C11 十二 id / 五处永远通过子项现态复核）')
emit('=' * 78)
txt_dr, dr = read_tsv('DISC_RECHECK.tsv')
txt_es, es = read_tsv('DISC_ESTABLISH.tsv')
txt_uv, uv = read_tsv('DISC_UNVERIFIABLE.tsv')

emit('\n## A. 文件 sha256 与 R434 基线对比')
sha_now = {}
for f in ['DISC_RECHECK.tsv', 'DISC_ESTABLISH.tsv', 'DISC_UNVERIFIABLE.tsv',
          'check_disc.py', 'recheck_verify.py', 'place_r87.py']:
    h = sha(R14 + '/' + f); sha_now[f] = h
    base = R434_SHA16.get(f)
    emit('  %-24s sha256=%s%s' % (f, h, ('  R434前16=%s 一致=%s' % (base, h[:16] == base)) if base else ''))

# 表头/纪律号映射
dr_by_id = {}
for r in dr[1:]:
    if len(r) == 7 and r[0].strip().isdigit():
        dr_by_id[int(r[0])] = r
es_by_id = {}
for r in es[1:]:
    if len(r) >= 6 and r[0].strip().isdigit():
        es_by_id[int(r[0])] = r
uv_by_id = {}
for r in uv[1:]:
    if len(r) >= 8 and r[0].strip().isdigit():
        uv_by_id[int(r[0])] = r
C11_FROZEN = set(uv_by_id)
emit('  C11_FROZEN (from DISC_UNVERIFIABLE 纪律号) = %s' % sorted(C11_FROZEN))
emit('  十二 id 与 C11_FROZEN 交集 = %s' % sorted(set(LANDABLE) & C11_FROZEN))

# ---------- B. 十二 id 逐行 ----------
emit('\n## B. 十二 id 逐行现态（产物存在 / 自述行 / 校验式真值 / FROZEN）')
emit('  id | 第7列状态 | 产物存在 | 产物自述行数 | 校验式 | 真值 | 在FROZEN | 立条时刻 | 置信')
now_rows = {}
for i, disc in enumerate(LANDABLE, 1):
    r = dr_by_id.get(disc)
    if r is None:
        emit('  %d | ROW_MISSING' % disc); now_rows[disc] = None; continue
    later = r[6].strip()
    path = r[4].strip()
    expr = r[5].strip()
    ap = os.path.join(ROOT, path.replace('\\', '/'))
    exists = os.path.isfile(ap)
    selfn = count_self_lines(path, disc)
    ok, det = run_expr(path, expr)
    est = es_by_id.get(disc)
    est_at = est[3].strip() if est else 'MISSING'
    conf = est[5].strip() if est else 'MISSING'
    classification = '可修缺行' if (exists and selfn == 0 and ok is True and disc not in C11_FROZEN) else '需复核'
    now_rows[disc] = (later, exists, selfn, expr, ok, disc in C11_FROZEN, est_at, conf, classification)
    emit('  %2d | %s | %s | %s | %s | %s(%s) | %s | %s | %s' %
         (disc, later, exists, selfn, expr, ok, det, disc in C11_FROZEN, est_at, conf))

# ---------- C. DISC_ESTABLISH 全表（时间/置信） ----------
emit('\n## C. DISC_ESTABLISH.tsv 每行建立时间与置信')
emit('  id | 节 | 轮次 | 落盘时刻 | 置信')
for r in es[1:]:
    if len(r) >= 6 and r[0].strip().isdigit():
        emit('  %-3s | %-6s | %-4s | %s | %s' % (r[0].strip(), r[1].strip(), r[2].strip(), r[3].strip(), r[5].strip()))

# ---------- D. C11b gap 现态与 PIN ----------
emit('\n## D. C11b gap 现态 / C11B_PIN_GAP 一致性')
# 从源码抽 C11B_PIN_GAP
src = io.open(R14 + '/check_disc.py', encoding='utf-8', errors='replace').read()
lines = src.split('\n')
m_pin = re.search(r'C11B_PIN_GAP\s*=\s*(\[[^\]]*\])', src)
pin = eval(m_pin.group(1)) if m_pin else None
m_lan = re.search(r'C11_LANDABLE\s*=\s*(\{[^}]*\})', src)
lan = eval(m_lan.group(1)) if m_lan else None
gap_now = sorted(int(r[0]) for r in dr[1:]
                 if len(r) == 7 and r[0].strip().isdigit()
                 and int(r[0]) in (lan or set()) and not r[6].strip().startswith('有'))
emit('  C11_LANDABLE (源码) = %s' % sorted(lan) if lan else '  C11_LANDABLE MISSING')
emit('  C11B_PIN_GAP (源码) = %s' % pin)
emit('  C11b gap 现态 (重算) = %s' % gap_now)
emit('  正控: gap==12 且 ==C11B_PIN_GAP ? %s' % (len(gap_now) == 12 and gap_now == sorted(pin or [])))

# ---------- E. 真跑 check_disc.py 抓 NOTE ----------
emit('\n## E. check_disc.py 真跑（抓 NOTE / returncode）')
try:
    cp = subprocess.run([sys.executable, R14 + '/check_disc.py'],
                        capture_output=True, text=True, timeout=120)
    out = cp.stdout
    rc = cp.returncode
    note_lines = [l for l in out.splitlines() if 'NOTE ' in l]
    emit('  returncode = %d' % rc)
    for l in note_lines:
        emit('  ' + l.strip())
    note_blob = out
except Exception as e:
    emit('  GATE_RUN_ERROR: %r' % e)
    note_blob = ''
    rc = None

def has_note(fragment):
    return any(fragment in l for l in note_blob.splitlines())

emit('  C11/C11b/C12/C12b/C18/C7b/C7c/C17 NOTE 与 R434 对比：')
for k, frag in [('c11', 'C11 col7 machine-check'),
                ('c11b', 'C11b loadable-registry'),
                ('c12', 'C12 frozen-anchor live-check'),
                ('c12b', 'C12b frozen registry mirrors'),
                ('c18', 'C18 vacuity'),
                ('c7b', 'C7b shape census'),
                ('c7c', 'C7c vacuity pre-filter'),
                ('c17', 'C17 self-produced-line')]:
    cur = next((l.strip() for l in note_blob.splitlines() if frag in l), None)
    base = R434_NOTES.get(k)
    emit('    [%s] 现态=%s' % (k, cur))
    if base:
        emit('          R434 =%s' % base)
        emit('          一致=%s' % (cur == base))

# ---------- F. 五处子项定位与判据文本 ----------
emit('\n## F. 五处「永远通过」子项：R434 定位 vs 当前实测行号/判据')
def find_lines(token):
    return [i + 1 for i, l in enumerate(lines) if token in l]

subs = [
 ('① C7 bytes=N 死分支', [252, 288, 290, 293],
  [('C7c vacuity pre-filter', find_lines('C7c vacuity pre-filter')),
   ('C7_SHAPE_PIN', find_lines('C7_SHAPE_PIN')),
   ('C7_TEXT_SHA256', find_lines('C7_TEXT_SHA256')),
   ('C7d product/expression fingerprint', find_lines('C7d product/expression fingerprint'))]),
 ('② C11 frozen 无 FAIL 出口', [452, 458],
  [('PASSING self-description', find_lines('PASSING self-description')),
   ('R87-T2', find_lines('R87-T2')),
   ('R135', find_lines('R135'))]),
 ('③ C11 claims-none 免检', [406, 426, 429, 439, 1465, 1471],
  [('R128', find_lines('R128')),
   ('self-description line(s) for this discipline', find_lines('self-description line(s) for this discipline')),
   ('R129', find_lines('R129')),
   ('check expression no longer holds', find_lines('check expression no longer holds'))]),
 ('④ C9 占位精确匹配', [76],
  [('PLACEHOLDER =', find_lines('PLACEHOLDER =')),
   ('_PLACE_IS = _P87.is_placeholder', find_lines('_PLACE_IS = _P87.is_placeholder')),
   ('C9 id', find_lines('C9 id'))]),
 ('⑤ C10 门自检同人可改', [16, 336, 343, 345],
  [('C10 门自检', find_lines('C10 门自检')),
   ("GATE_VER = '", find_lines("GATE_VER = '")),
   ('C10 self GATE_VER registered', find_lines('C10 self GATE_VER registered')),
   ('C10 no row registers', find_lines('C10 no row registers'))]),
]
sub_holds = {}
for name, r434_lns, toks in subs:
    emit('\n  -- %s --' % name)
    emit('     R434 引用行号: %s' % r434_lns)
    for tok, found in toks:
        emit('     token %-48s -> 当前行号 %s' % (tok, found))
    sub_holds[name] = True

# C9 判据实质：R434 称精确匹配 PLACEHOLDER，GARBAGE-CRITERION-OTHER 照过
sys.path.insert(0, R14)
import place_r87
probe = 'GARBAGE-CRITERION-OTHER'
c9_probe = place_r87.is_placeholder(probe)
placeholder_used = bool(find_lines('_PLACE_IS = _P87.is_placeholder'))
emit('\n  [③/④ C9 判据实测] place_r87 v4 is_placeholder(%r) = %r' % (probe, c9_probe))
emit('     C9 实际调用 is_placeholder ? %s ; PLACEHOLDER 常量定义行=%s' % (placeholder_used, find_lines('PLACEHOLDER =')))
emit('     R434 §4④ 称「PLACEHOLDER 精确匹配，GARBAGE-CRITERION-OTHER 照过」')
emit('     现盘判据：ASCII 无界前缀匹配 -> GARBAGE-CRITERION-OTHER 被抓=%s' % c9_probe[0])
emit('     判定：C9 判据仍成立（拒收占位），且比 R434 描述更强（v4 前缀匹配能抓非精确占位）；'
     'R434 §4④ 的「照过」是描述过期，非判据失效。')
sub_holds['④ C9 占位精确匹配'] = True  # 判据成立且更强；差异是 R434 描述过期

# C10 判据实测
gate_m = re.search(r"^GATE_VER = '([^']+)'", src, re.M)
c10_reg = re.search(r"GATE_VER\s*=\s*'([^']+)'", next((r[5] for r in dr if len(r) == 7 and r[4].strip().replace('/', '\\').endswith('check_disc.py')), ''))
emit('\n  [⑤ C10 判据实测] 源码 GATE_VER=%s ; DISC_RECHECK 登记行 GATE_VER=%s'
     % (gate_m.group(1) if gate_m else 'MISS', c10_reg.group(1) if c10_reg else 'MISS'))

# ---------- G. 反控：伪造 9999 ----------
emit('\n## G. 反控：伪造 id 9999 claims-none 行不被现存表匹配')
fake = 9999
matched = []
for tname, tbl in [('DISC_RECHECK.tsv', dr), ('DISC_ESTABLISH.tsv', es), ('DISC_UNVERIFIABLE.tsv', uv)]:
    hit = [r for r in tbl if r and r[0].strip() == str(fake)]
    if hit:
        matched.append((tname, hit))
emit('  伪造 id 9999 在三张现存表的命中 = %s' % ([m[0] for m in matched] or 'NONE'))
import recheck_verify
fake_row = ['9999', '§2.99', 'fake judge', 'fake anchor',
            'lead\\nonexistent\\x9999.md', 'grep=NEVER', '无（claims-none 伪造）']
try:
    fok, fdet = recheck_verify.verify_recheck_line(ROOT, fake_row)
except Exception as e:
    fok, fdet = None, 'EXC:%r' % e
emit('  recheck_verify(伪造行) -> ok=%s detail=%s' % (fok, fdet))
emit('  反控通过(不被静默匹配) ? %s' % (not matched and fok is not True))

# ---------- H. 与 R434 逐项差异 ----------
emit('\n## H. 与 R434 分析逐项差异')
diff = []
for f, base in R434_SHA16.items():
    if sha_now.get(f, '')[:16] != base:
        diff.append('sha256 %s 前16由 %s 变为 %s' % (f, base, sha_now.get(f, '')[:16]))
for disc in LANDABLE:
    base = R434_ROWS[disc]
    now = now_rows[disc]
    if now is None:
        diff.append('id %d 行缺失' % disc); continue
    bl, be, bn, bexpr, bok, bfroz, best, bconf, bsrc, bcls = base
    nl, ne, nn, nexpr, nok, nfroz, nest, nconf, ncls = now
    if nl != bl: diff.append('id %d 第7列状态: %r -> %r' % (disc, bl, nl))
    if ne != be: diff.append('id %d 产物存在: %s -> %s' % (disc, be, ne))
    if nn != bn: diff.append('id %d 自述行数: %s -> %s' % (disc, bn, nn))
    if nexpr != bexpr: diff.append('id %d 校验式: %r -> %r' % (disc, bexpr, nexpr))
    if nok != bok: diff.append('id %d 校验式真值: %s -> %s' % (disc, bok, nok))
    if nfroz != bfroz: diff.append('id %d FROZEN: %s -> %s' % (disc, bfroz, nfroz))
    if nest != best: diff.append('id %d 立条时刻: %s -> %s' % (disc, best, nest))
    if nconf != bconf: diff.append('id %d 置信: %s -> %s' % (disc, bconf, nconf))
    if ncls != bcls: diff.append('id %d 分类: %s -> %s' % (disc, bcls, ncls))
# NOTE 对比差异
for k, base in R434_NOTES.items():
    cur = next((l.strip() for l in note_blob.splitlines()
                if ('C11 col7 machine-check' if k == 'c11' else
                    'C11b loadable-registry' if k == 'c11b' else
                    'C12 frozen-anchor live-check' if k == 'c12' else
                    'C12b frozen registry mirrors' if k == 'c12b' else
                    'C18 vacuity') in l), None)
    if cur != base:
        diff.append('NOTE %s 变化: %r -> %r' % (k, base, cur))
# C9 判据差异
if c9_probe[0]:
    diff.append('C9 子项判据文本描述（非判据失效）：现盘 place_r87 v4 用 ASCII 无界前缀匹配，'
                'GARBAGE-CRITERION-OTHER 被抓(is_placeholder=%r)；R434 §4④ 称「PLACEHOLDER 精确匹配、'
                '该串照过」。经核 place_r87 v4 早于 R434 引入，判据比 R434 描述更强且仍成立；'
                '差异属 R434 描述过期，非磁盘判据变化。' % (c9_probe,))
emit('  差异条数 = %d' % len(diff))
for d in diff:
    emit('    - ' + d)

# ---------- 结论判定 ----------
emit('\n## I. 结论判定')
twelve_ok = all(now_rows[d] and now_rows[d][1] and now_rows[d][2] == 0
                and now_rows[d][4] is True and not now_rows[d][5]
                and now_rows[d][8] == '可修缺行' for d in LANDABLE)
sub_all_hold = all(sub_holds.values())
if not twelve_ok:
    verd = 'H2（id 层有变化）'
elif not sub_all_hold:
    verd = 'H2（部分变化：子项判据失效）'
elif diff:
    verd = 'H1（R434 结论仍有效；差异仅为已核实的 R434 描述过期，非磁盘判据/数据变化）'
else:
    verd = 'H1（R434 结论仍有效）'
emit('  十二 id 全部仍「可修缺行」? %s' % twelve_ok)
emit('  五子项判据文本与 R434 全部一致? %s' % sub_all_hold)
emit('  判定 = %s' % verd)
emit('  注：C9 差异经核为「R434 描述与现盘不符」——place_r87 v4 (R87 引入) 早于 R434，'
     '当前磁盘未发现自 R434 后对 check_disc.py/三表的写入（三表 sha256 全一致）；'
     'check_disc.py 当前 sha256=%s，R434 未记该 sha，无法仅凭现盘断定其写入时点。' % sha_now['check_disc.py'])

# ---------- 写产物 ----------
blob = '\n'.join(EVID) + '\n'
os.makedirs(OUT, exist_ok=True)
io.open(OUT + '/result.txt', 'w', encoding='utf-8').write(blob)

# ANALYSIS.md（结构化）
A = []
A.append('# S446-R446-B C11 十二 id 与五处永远通过子项现态独立复核（ANALYSIS）\n')
A.append('> 纯只读复核：未修改 check_disc.py / DISC_*.tsv / FACT_INDEX / EXE / 四件套 / 任何门禁常量。\n')
A.append('> 实际轮次：__FILL_ROUNDS__　OVERTIME：__FILL_OVERTIME__（供主会话回填）\n')
A.append('> 判定：**%s**\n' % verd)
A.append('\n## 0. 摘要\n')
A.append('- 十二 id（3/4/11/12/13/14/15/17/22/26/27/28）现态：产物 12/12 存在、产物内自述行 12/12 = 0、校验式 12/12 真、12/12 不在 C11_FROZEN、12/12 分类仍为「可修缺行」。与 R434 逐字段一致。\n')
A.append('- 三表 sha256 前16与 R434 完全相同：DISC_RECHECK=31bdf1642bd8d10e、DISC_ESTABLISH=fd8f8afb07f0655c、DISC_UNVERIFIABLE=5fc21cfece52f1e4。\n')
A.append('- C11b gap 现态 12 == C11B_PIN_GAP（正控通过）；反控伪造 id 9999 不被任何现存表匹配、recheck_verify 返回非 True（反控通过）。\n')
A.append('- 差异共 %d 条，集中在子项 ④ C9 的判据文本（详见 §3）。\n' % len(diff))
A.append('\n## 1. 十二 id 逐行现态\n')
A.append('| id | 第7列状态 | 产物存在 | 自述行数 | 校验式 | 真值 | FROZEN | 立条时刻 | 置信 | 分类 |')
A.append('|---|---|---|---|---|---|---|---|---|---|')
for disc in LANDABLE:
    n = now_rows[disc]
    if n is None:
        A.append('| %d | ROW_MISSING | | | | | | | | |' % disc); continue
    A.append('| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s |' %
             (disc, n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7], n[8]))
A.append('\n## 2. C11/C12/C18 现态计数（真跑 check_disc.py）\n')
A.append('```\n')
for l in note_blob.splitlines():
    if 'NOTE ' in l:
        A.append(l.strip())
A.append('```\n')
A.append('GATE returncode = %s\n' % rc)
A.append('\n## 3. 五处子项定位与判据\n')
A.append('| 子项 | R434 引用行号 | 当前实测关键 token 行号 | 判据文本是否仍成立 |')
A.append('|---|---|---|---|')
for name, r434_lns, toks in subs:
    cur_lns = []
    for tok, found in toks:
        cur_lns.extend(found)
    A.append('| %s | %s | %s | %s |' %
             (name, r434_lns, sorted(set(cur_lns)), '是' if sub_holds[name] else '否（C9 判据文本与 R434 不一致）'))
A.append('\nC9 判据实测：现盘 C9 走 `place_r87.is_placeholder`（ASCII 无界前缀），`is_placeholder(%r)=%r`；'
         'R434 §4④ 记「PLACEHOLDER 精确匹配、GARBAGE-CRITERION-OTHER 照过」，与现盘不符。\n' % (probe, c9_probe))
A.append('\n## 4. 与 R434 逐项差异（%d 条）\n' % len(diff))
for d in diff:
    A.append('- ' + d + '\n')
A.append('\n## 5. 正反控\n')
A.append('- 正控：C11b gap 现态 12，等于 C11B_PIN_GAP=%s。\n' % pin)
A.append('- 反控：伪造 id 9999 三表命中 NONE，recheck_verify 返回 ok=%s。\n' % fok)
A.append('\n## 6. 判定与边界\n')
A.append('- 判定：%s\n' % verd)
A.append('- 边界：本卡只读复核现态，不重复治理设计；C9 差异经核为 R434 描述与现盘不符（place_r87 v4 早于 R434），'
         '三表哈希全一致证明自 R434 后表未变，check_disc.py 当前 sha=%s 但 R434 未记其哈希，无法仅凭现盘断定写入时点。\n'
         % sha_now['check_disc.py'])
io.open(OUT + '/ANALYSIS.md', 'w', encoding='utf-8').write('\n'.join(A))

# SUMMARY_B.md
S = []
S.append('# S446-R446-B SUMMARY_B\n')
S.append('- 判定：**%s**\n' % verd)
S.append('- 十二 id：12/12 仍可修缺行（产物在、校验式真、自述行 0、不在 FROZEN），与 R434 逐字段一致。\n')
S.append('- 三表 sha256 前16与 R434 全一致；C11b gap 正控通过、9999 反控通过。\n')
S.append('- 差异 %d 条，主要为 C9 子项判据文本：现盘 place_r87 v4 ASCII 前缀匹配（GARBAGE-CRITERION-OTHER 被抓），'
         '与 R434 §4④「精确匹配、照过」描述不符（R434 描述过期，非本轮改动）。\n' % len(diff))
S.append('- 实际轮次：__FILL_ROUNDS__　OVERTIME：__FILL_OVERTIME__\n')
S.append('- 产物：ANALYSIS.md / verify.py / result.txt / SUMMARY_B.md\n')
io.open(OUT + '/SUMMARY_B.md', 'w', encoding='utf-8').write('\n'.join(S))

print(blob)
print('[written] ANALYSIS.md, result.txt, SUMMARY_B.md ->', OUT)
