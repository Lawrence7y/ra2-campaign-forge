# -*- coding: utf-8 -*-
"""S448-R448-B 独立治理复核：C11 十二 id 与门禁现态（只读取证，一次跑完）"""
import os, re, sys, ast, hashlib, subprocess

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14  = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
OUT  = os.path.join(ROOT, '_r448', 'S448-R448-B')
RESULT = os.path.join(OUT, 'result.txt')
_lines = []
def w(s=''):
    _lines.append(s if isinstance(s, str) else repr(s))

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(65536), b''):
            h.update(b)
    return h.hexdigest()

# ================= 1. 找 check_disc.py =================
w('=== 1. check_disc.py 路径 / sha256 ===')
cands = [os.path.join(ROOT,'check_disc.py'),
         os.path.join(ROOT,'tools','check_disc.py'),
         os.path.join(R14,'check_disc.py'),
         os.path.join(ROOT,'lead','next_re_20261117_r14_real','check_disc.py')]
for c in cands:
    w('candidate %s exists=%s' % (c, os.path.isfile(c)))
CD = os.path.join(R14, 'check_disc.py')   # 当前盘面生效门禁
_raw = open(CD,'rb').read()
_src = _raw.decode('utf-8','replace')
w('ACTIVE absolute=%s' % os.path.abspath(CD))
w('ACTIVE bytes=%d sha256=%s' % (len(_raw), sha256_file(CD)))
# place_r87 / recheck_verify 依赖位置（决定运行时 PYTHONPATH）
for dep in ('place_r87.py','recheck_verify.py'):
    here = os.path.join(R14, dep)
    w('dep %s in R14=%s' % (dep, os.path.isfile(here)))

# ================= 2. AST 只读解析 C11/C11b =================
tree = ast.parse(_src)
C = {}
for node in tree.body:
    if isinstance(node, ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0], ast.Name):
        nm = node.targets[0].id
        try:
            C[nm] = ast.literal_eval(node.value)
        except Exception:
            pass
LAND = set(C.get('C11_LANDABLE', []))
GAP_PIN = set(C.get('C11B_PIN_GAP', []))
src_lines = _src.split('\n')
def line_matching(pat):
    for i,l in enumerate(src_lines,1):
        if re.search(pat, l): return i
    return -1
w('')
w('=== 2. C11/C11b 十二 id 与判断逻辑（只读 AST 解析） ===')
w('GATE_VER = %r' % C.get('GATE_VER'))
w('C11_LANDABLE = %s  count=%d  line=%d' % (sorted(LAND), len(LAND), line_matching(r'^C11_LANDABLE\s*=')))
w('C11B_PIN_GAP = %s  count=%d  line=%d' % (sorted(GAP_PIN), len(GAP_PIN), line_matching(r'^C11B_PIN_GAP\s*=')))
w('LANDABLE == GAP_PIN ? %s' % (LAND == GAP_PIN))
w('C11b gap loop line=%d ; pin-compare line=%d' % (line_matching(r'c11b_gap\s*=\s*\[\]'),
                                                    line_matching(r'c11b_gap\s*!=\s*sorted\(C11B_PIN_GAP\)')))
# C11_LANDABLE 定义行片段（限 200 字）
_land_line = line_matching(r'^C11_LANDABLE\s*=')
_land_snip = src_lines[_land_line-1][:200] if _land_line>0 else ''
w('C11_LANDABLE def snippet(<=200): %r' % _land_snip)
# C17_PIN / C18 过期判据（set() 非字面量，用正则）
_c17_empty = bool(re.search(r'^C17_PIN\s*=\s*set\(\)', _src, re.M))
_c17_line  = line_matching(r'^C17_PIN\s*=')
w('C17_PIN line=%d empty(set())? %s ; source=%r' % (
    _c17_line, _c17_empty,
    src_lines[_c17_line-1][:160] if _c17_line>0 else ''))
w('C17_PIN_SHA256 = %r' % C.get('C17_PIN_SHA256'))
w('C18_VACUOUS = %r' % C.get('C18_VACUOUS'))
w('FREEZE_SHA256 = %r' % C.get('FREEZE_SHA256'))
# 每个 id 的行号与片段
w('--- 十二 id 逐个：行号 / 出现位置 / 片段 ---')
for n in sorted(LAND):
    occ = [i for i,l in enumerate(src_lines,1) if re.search(r'(?<!\d)%d(?!\d)' % n, l)]
    w('id %2d : LANDABLE_line=%d C11B_line=%d occurrences=%s' % (
        n, line_matching(r'^C11_LANDABLE\s*='), line_matching(r'^C11B_PIN_GAP\s*='), occ[:8]))
    w('        snippet(<=200): %r' % _land_snip)

# ================= 3. 运行 check_disc.py =================
w('')
w('=== 3. 运行 check_disc.py（cwd=仓库根目录） ===')
env = dict(os.environ)
env['PYTHONPATH'] = ROOT + os.pathsep + R14 + os.pathsep + env.get('PYTHONPATH','')
try:
    cp = subprocess.run([sys.executable, CD], cwd=ROOT, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
    out = cp.stdout.decode('utf-8','replace'); err = cp.stderr.decode('utf-8','replace'); rc = cp.returncode
except Exception as e:
    out, err, rc = '', 'RUN-EXCEPTION: %r' % (e,), -999
w('returncode=%d' % rc)
w('--- stdout ---')
for l in out.split('\n'):
    if l.strip(): w('  '+l)
w('--- stderr ---')
for l in err.split('\n'):
    if l.strip(): w('  '+l)
real_fails = [l for l in out.split('\n') if l.startswith('  FAIL  ')]
warns      = [l for l in (out.split('\n')+err.split('\n')) if 'WARN' in l]
w('FAIL count (lines starting with "  FAIL  ") = %d' % len(real_fails))
w('WARN line count = %d' % len(warns))
for l in real_fails: w('  FAIL> '+l.strip()[:200])
for l in warns:      w('  WARN> '+l.strip()[:200])
# 抽取 C11b / C11 / C18 关键 notes 行
for l in out.split('\n'):
    if any(k in l for k in ('C11b loadable-registry','C11 col7 machine-check','C18 vacuity:','C11 frozen-class registry')):
        w('  KEY> '+l.strip()[:250])

# ================= 4. 保护分支分析 =================
w('')
w('=== 4. 每个 id 的 protected / 未保护 判定（id 数字 + 附近 300 字上下文） ===')
FREEZE = os.path.join(R14, 'DISC_UNVERIFIABLE.tsv')
frozen = set()
if os.path.isfile(FREEZE):
    for l in open(FREEZE, encoding='utf-8', errors='replace').read().split('\n')[1:]:
        c = l.split('\t')
        if c and c[0].strip().isdigit(): frozen.add(int(c[0]))
    w('DISC_UNVERIFIABLE.tsv sha256=%s frozen_ids=%s' % (sha256_file(FREEZE), sorted(frozen)))
else:
    w('DISC_UNVERIFIABLE.tsv MISSING')

PROT = ('C11_LANDABLE','C11B_PIN_GAP','C17_PIN','C7_ROW_SHA','C14_ROW_SHA','C18_VACUOUS')
def verdict(n):
    hits = []
    for nm in PROT:
        v = C.get(nm)
        if v is None: continue
        if isinstance(v,(set,list,tuple)) and n in v: hits.append(nm)
        elif isinstance(v,dict) and (str(n) in v or n in v): hits.append(nm)
    if n in frozen: hits.append('C11_FROZEN(DISC_UNVERIFIABLE)')
    return hits
def ctx300():
    if _land_line < 1: return ''
    return ' '.join(src_lines[max(0,_land_line-3):_land_line+3])[:300]
_ctx = ctx300()
w('语义说明: C11b gap 的 12 个 id 均为 claims-none(第7列写"无") => C11 第7列自述行检查对它们名义上不触发(never-FAIL 通道);')
w('           但 R128(产物不得残留自述行)+R129(校验式必须真跑)+指纹钉(C7_ROW_SHA/C14_ROW_SHA) 已补口子, 非无条件免检。')
w('           "钉住保护"=被常量/指纹钉住(改动必被看见); "永不FAIL语义"=claims-none 通道。')
for n in sorted(LAND):
    hits = verdict(n)
    is_gap = (n in GAP_PIN)
    nf = 'claims-none(名义never-FAIL,R128/R129已兜底)' if is_gap else 'claims-有(须自述行)'
    w('id %2d : verdict=%s protected_by=%s ; never_fail_semantic=%s ; ctx300=%r' % (
        n, 'protected' if hits else '未保护', hits, nf, _ctx))

# ================= 5. 正反控 9999 =================
w('')
w('=== 5. 正反控（9999 未命中 / 十二 id 命中） ===')
h9999 = verdict(9999)
w('control 9999 : hits=%s verdict=%s' % (h9999, 'protected' if h9999 else '未保护/未命中'))
hit12 = sum(1 for n in LAND if verdict(n))
w('twelve ids hit = %d/12 ; all_hit=%s' % (hit12, hit12==12))
control_pass = (not h9999) and hit12==12
w('CONTROL PASS ? %s' % control_pass)

# ================= 6. C16_FLOORS 与 sha =================
w('')
w('=== 6. C16_FLOORS 常量 / sha256 / R14_COMMON 实测 floor（只读） ===')
FLOORS = C.get('C16_FLOORS', {})
PIN16 = C.get('C16_FLOORS_SHA256', '')
norm16 = '\n'.join('%d:%d' % (k, FLOORS[k]) for k in sorted(FLOORS))
calc16 = hashlib.sha256(norm16.encode('utf-8')).hexdigest()
w('C16_FLOORS entries=%d min_key=%d max_key=%d' % (len(FLOORS), min(FLOORS), max(FLOORS)))
w('C16_FLOORS_SHA256 registered = %s (first16=%s)' % (PIN16, PIN16[:16]))
w('C16_FLOORS normalized sha256(calc) = %s (first16=%s)' % (calc16, calc16[:16]))
w('C16_FLOOR_SHA MATCH ? %s' % (calc16 == PIN16))
RC = os.path.join(R14,'R14_COMMON.md')
if os.path.isfile(RC):
    rctxt = open(RC, encoding='utf-8', errors='replace').read()
    w('R14_COMMON.md bytes=%d sha256=%s' % (len(rctxt.encode('utf-8')), sha256_file(RC)))
    secs={}; cur=None; buf=[]
    for l in rctxt.split('\n'):
        m = re.match(r'^##\s+2\.(\d+)\b', l)
        if m:
            if cur is not None: secs[cur] = len('\n'.join(buf).encode('utf-8'))
            cur = int(m.group(1)); buf=[l]
        elif cur is not None:
            buf.append(l)
    if cur is not None: secs[cur] = len('\n'.join(buf).encode('utf-8'))
    below = [(k, secs[k], FLOORS[k]) for k in FLOORS if k in secs and secs[k] < FLOORS[k]]
    missing = [k for k in FLOORS if k not in secs]
    unpinned = [k for k in secs if k not in FLOORS]
    w('measured 2.x sections=%d ; pinned=%d' % (len(secs), len(FLOORS)))
    w('below-floor sections=%d %s' % (len(below), below[:8]))
    w('pinned-but-missing sections=%d %s' % (len(missing), missing[:8]))
    w('unpinned sections=%d %s (C16_UNPINNED_MAX=%r)' % (len(unpinned), unpinned[:8], C.get('C16_UNPINNED_MAX')))

# ================= 独立测 c11b_gap（复刻源码 363-367 行逻辑） =================
DR = os.path.join(R14,'DISC_RECHECK.tsv')
rows=[]
if os.path.isfile(DR):
    dtxt = open(DR, encoding='utf-8', newline='').read()
    rows = [l.split('\t') for l in dtxt.split('\n') if l][1:]
gap_measured = sorted(int(r[0]) for r in rows
                      if len(r)==7 and r[0].strip().isdigit()
                      and int(r[0]) in LAND and not r[6].strip().startswith('有'))
w('')
w('DISC_RECHECK.tsv rows=%d ; C11b gap measured independently = %d ids=%s' % (len(rows), len(gap_measured), gap_measured))
w('gap == sorted(C11B_PIN_GAP) ? %s' % (gap_measured == sorted(GAP_PIN)))

# ================= 7. 判定 =================
w('')
w('=== 7. 判定 H1/H2/H3 ===')
w('判据定义: H1=十二id仍12/12可修缺行(LAND==GAP_PIN,各12) 且 C11b gap实测=12==PIN 且 9999反控未命中 且 R137"5 FAIL"已过期(C17_PIN=set()) 且 C16 floor sha一致')
w('         H2=部分成立(LAND仍12但gap数量/集合漂移,或C16 sha不一致)')
w('         H3=不成立(LAND集合变化或缺口非12)')
c_land  = (len(LAND)==12 and LAND==GAP_PIN)
c_gap   = (gap_measured == sorted(GAP_PIN) and len(gap_measured)==12)
c_ctrl  = control_pass
c_exp   = _c17_empty
c_sha   = (calc16 == PIN16)
w('cond_land(12/12)=%s cond_gap(12==PIN)=%s cond_control(9999)=%s cond_R137_expired=%s cond_C16_sha=%s'
  % (c_land, c_gap, c_ctrl, c_exp, c_sha))
if c_land and c_gap and c_ctrl and c_exp and c_sha:
    verdict_h = 'H1'
elif len(LAND)==12 and (c_exp and c_ctrl):
    verdict_h = 'H2'
else:
    verdict_h = 'H3'
w('VERDICT = %s' % verdict_h)
w('结论: C11十二id=%s ; C11b gap实测=%d(钉住12) ; 9999反控=%s ; R137"5 FAIL"(C17_PIN)已过期=%s ; check_disc实跑FAIL=%d(returncode=%d) ; C16 floor sha一致=%s'
  % (sorted(LAND), len(gap_measured), control_pass, c_exp, len(real_fails), rc, c_sha))

with open(RESULT,'w',encoding='utf-8') as f:
    f.write('\n'.join(_lines)+'\n')
print('WROTE %s  lines=%d  verdict=%s' % (RESULT, len(_lines), verdict_h))
