# -*- coding: utf-8 -*-
"""S450-R450-C 一次取证：C11 补写后门禁预演 + C16 现态只读核验。
严格只读：本脚本不写 check_disc.py / C16_FLOORS / DISC_RECHECK.tsv /
R14_COMMON.md / FACT_INDEX / EXE；仅在自身目录下写 scan.py 与 result.txt。
所有预演在内存中做，不修改任何盘面文件。
"""
import ast
import hashlib
import io
import os
import re
import subprocess
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
GATE = os.path.join(R14, 'check_disc.py')
DR = os.path.join(R14, 'DISC_RECHECK.tsv')
RC = os.path.join(R14, 'R14_COMMON.md')
FREEZE = os.path.join(R14, 'DISC_UNVERIFIABLE.tsv')

out = []
def P(s=''):
    out.append(s)

def sha_file(p):
    h = hashlib.sha256()
    with io.open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

# ---------- [1] 门禁脚本元信息 ----------
P('=' * 78)
P('S450-R450-C / C11 补写后门禁预演 + C16 现态预演 (只读)')
P('=' * 78)
P('[1] 生效门禁脚本')
P('  路径   : ' + GATE)
P('  存在   : ' + str(os.path.isfile(GATE)))
P('  sha256 : ' + sha_file(GATE))
P('  字节数 : ' + str(os.path.getsize(GATE)))
src = io.open(GATE, encoding='utf-8', newline='').read()
tree = ast.parse(src)

# ---------- AST 只读提取常量 ----------
consts = {}
for node in ast.walk(tree):
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        name = node.targets[0].id
        if name in ('C11_LANDABLE', 'C11B_PIN_GAP', 'C16_FLOORS', 'C16_FLOORS_SHA256',
                    'C16_NEW_MIN', 'C16_UNPINNED_MAX', 'C18_VACUOUS', 'C17_PIN',
                    'C17_PIN_SHA256', 'C17_REUSED_ATS', 'GATE_VER'):
            try:
                consts[name] = ast.literal_eval(node.value)
            except Exception:
                pass

C11_LANDABLE = set(consts.get('C11_LANDABLE', []))
C11B_PIN_GAP = sorted(consts.get('C11B_PIN_GAP', []))
C16_FLOORS = dict(consts.get('C16_FLOORS', {}))
C16_SHA_CONST = consts.get('C16_FLOORS_SHA256', '')
C16_NEW_MIN = consts.get('C16_NEW_MIN', None)
C16_UNPINNED_MAX = consts.get('C16_UNPINNED_MAX', None)
C18 = dict(consts.get('C18_VACUOUS', {}))
C17_PIN = set(consts.get('C17_PIN', set()))
C17_PIN_SHA = consts.get('C17_PIN_SHA256', '')
C17_REUSED = dict(consts.get('C17_REUSED_ATS', {}))
GATE_VER = consts.get('GATE_VER', None)

# ---------- [2] C11 / C16 实测值与 R449 盘面比对 ----------
P('')
P('[2] C11 十二 id / C16 floor / SHA 实测 vs R449 盘面')
P('  GATE_VER                    : %r' % GATE_VER)
P('  C11_LANDABLE (AST)          : %s (%d 项)' % (sorted(C11_LANDABLE), len(C11_LANDABLE)))
P('  C11B_PIN_GAP (AST)          : %s (%d 项)' % (C11B_PIN_GAP, len(C11B_PIN_GAP)))
P('  C11_LANDABLE == C11B_PIN_GAP: %s' % (sorted(C11_LANDABLE) == C11B_PIN_GAP))
P('  R449 十二 id 基准           : [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28] (12 项)')
P('  与 R449 一致                : %s' % (C11B_PIN_GAP == [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]))
for k in (734, 735, 736, 737):
    P('  C16_FLOORS[%d]              : %s' % (k, C16_FLOORS.get(k, 'MISSING')))
P('  R449 盘面期望 736/07be379e/49a5f991')
P('  C16_FLOORS[736] vs 1426     : %s' % (C16_FLOORS.get(736) == 1426))
P('  C16_FLOORS 表项数           : %d' % len(C16_FLOORS))
c16_norm = '\n'.join('%d:%d' % (k, C16_FLOORS[k]) for k in sorted(C16_FLOORS))
c16_sha = hashlib.sha256(c16_norm.encode('utf-8')).hexdigest()
P('  C16_FLOORS_SHA256 常量      : %s' % C16_SHA_CONST)
P('  整表现算 sha256             : %s' % c16_sha)
P('  常量 == 现算                : %s' % (C16_SHA_CONST == c16_sha))
P('  常量前缀 == 07be379e        : %s' % (C16_SHA_CONST.startswith('07be379e') if isinstance(C16_SHA_CONST, str) else False))
P('  常量前缀 == 775fc4c6(R449)  : %s' % (C16_SHA_CONST.startswith('775fc4c6') if isinstance(C16_SHA_CONST, str) else False))
P('  C16_NEW_MIN / UNPINNED_MAX  : %s / %s' % (C16_NEW_MIN, C16_UNPINNED_MAX))
P('  C18_VACUOUS (AST)           : %s' % C18)
P('  C17_PIN (AST)               : %s ; sha=%s' % (sorted(C17_PIN), C17_PIN_SHA))
P('  C17_REUSED_ATS (AST)        : %s' % C17_REUSED)

# ---------- 只读装载 DISC_RECHECK.tsv ----------
txt = io.open(DR, encoding='utf-8', newline='').read()
raw = [l for l in txt.split('\n') if l]
rows = [l.split('\t') for l in raw[1:]]
P('')
P('  DISC_RECHECK rows           : %d (表头 %d 行)' % (len(rows), 1))
freeze_ids = set()
if os.path.isfile(FREEZE):
    for l in io.open(FREEZE, encoding='utf-8', newline='').read().split('\n')[1:]:
        p = l.split('\t')
        if p and p[0].strip().isdigit():
            freeze_ids.add(int(p[0]))
P('  DISC_UNVERIFIABLE 冻结 id   : %s' % sorted(freeze_ids))

gap_now = sorted(int(r[0]) for r in rows
                 if len(r) == 7 and r[0].strip().isdigit()
                 and int(r[0]) in C11_LANDABLE and not r[6].strip().startswith('有'))
P('  C11B 实测 gap (col7!=有)    : %d ids=%s' % (len(gap_now), gap_now))
P('  gap == C11B_PIN_GAP 钉住    : %s' % (gap_now == sorted(C11B_PIN_GAP)))
claims_you = sum(1 for r in rows if len(r) == 7 and r[6].strip().startswith('有'))
P('  claims-有 行数实测          : %d (C18 pinned=%s)' % (claims_you, C18.get('claims_you_rows')))
P('  claims-无 行数实测          : %d (C18 pinned=%s)' % (
    sum(1 for r in rows if len(r) == 7 and r[6].strip().startswith('无')), C18.get('claims_none_rows')))

# ---------- [3] R14_COMMON 现态节数 / C16b 未钉节 ----------
P('')
P('[3] R14_COMMON 现态（只读）')
rc = io.open(RC, encoding='utf-8', newline='').read()
heads = re.findall(r'(?m)^##\s+2\.(\d+)\b', rc)
head_ids = [int(h) for h in heads]
seen = set(head_ids)
# 与 check_disc.py C16 段完全一致的切分/字节口径
c16_b = []
buf, cur = [], None
for line in rc.split('\n'):
    m = re.match(r'^##\s+2\.(\d+)\b', line)
    if m:
        if cur is not None:
            c16_b.append((cur, len('\n'.join(buf).encode('utf-8'))))
        cur = int(m.group(1))
        buf = [line]
    elif cur is not None:
        buf.append(line)
if cur is not None:
    c16_b.append((cur, len('\n'.join(buf).encode('utf-8'))))
unp = sorted(seen - set(C16_FLOORS))
missing = sorted(set(C16_FLOORS) - seen)
deficient = [(n, sz, C16_FLOORS.get(n, C16_NEW_MIN)) for n, sz in c16_b
             if sz < C16_FLOORS.get(n, C16_NEW_MIN)]
margins = [sz - C16_FLOORS.get(n, C16_NEW_MIN) for n, sz in c16_b]
P('  ## 2.x 标题行总数           : %d' % len(head_ids))
P('  唯一节号数                  : %d (min=%d max=%d)' % (
    len(seen), min(seen), max(seen)))
P('  重复标题                    : %s' % sorted({n for n in head_ids if head_ids.count(n) > 1}))
P('  C16 分节实测节数            : %d (C16_FLOORS 钉住 %d)' % (len(c16_b), len(C16_FLOORS)))
P('  C16b 未钉节 (表外新节)      : %d ids=%s' % (len(unp), unp))
P('  C16 缺节 (钉住但盘面没有)   : %d ids=%s' % (len(missing), missing[:12]))
P('  C16 空壳/低于 floor 节数    : %d %s' % (len(deficient), deficient[:8]))
P('  C16 最小 margin             : %s' % (min(margins) if margins else 'n/a'))
P('  C16b 未钉节 vs MAX=%s       : %s' % (C16_UNPINNED_MAX, len(unp) <= C16_UNPINNED_MAX))

# ---------- [4] 实跑门禁 ----------
P('')
P('[4] 实跑 check_disc.py（只读运行；cwd=%s）' % R14)
proc = subprocess.Popen([sys.executable, GATE], cwd=R14,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
so, se = proc.communicate(timeout=180)
try:
    so_s = so.decode('utf-8')
    se_s = se.decode('utf-8')
except UnicodeDecodeError:
    so_s = so.decode('utf-8', 'replace')
    se_s = se.decode('utf-8', 'replace')
# 门禁真实 FAIL 行以 '  FAIL  ' 开头（NOTE 行内可能含 "FAIL" 字样，不可按子串计数）
fail_lines = [l for l in so_s.split('\n') if l.startswith('  FAIL  ')]
warn_lines = [l for l in so_s.split('\n') if l.startswith('  WARN  ') or ' WARN ' in l]
P('  rc                          : %d' % proc.returncode)
P('  FAIL 行数                   : %d' % len(fail_lines))
P('  WARN 行数                   : %d' % len(warn_lines))
for l in fail_lines:
    P('  FAIL> ' + l.strip())
for l in warn_lines:
    P('  WARN> ' + l.strip())
for l in so_s.split('\n'):
    if l.strip().startswith('NOTE  C11') or l.strip().startswith('NOTE  C16') \
       or l.strip().startswith('NOTE  C17') or l.strip().startswith('NOTE  C18'):
        P('  GATE_NOTE> ' + l.strip())
if se_s.strip():
    P('  stderr(前500)               : ' + repr(se_s[:500]))
P('  check_disc.py 被本脚本仅执行，未修改')

# ---------- [5] 预演：补齐十二 id 后的各钉常量变化（纯内存） ----------
P('')
P('[5] 预演：按 R449 路径补齐 C11 十二 id（纯内存，不写盘）')
P('  R449 路径 = 十二 id 各写一条合规自述行 + col7 改「有」+ 同步重钉三常量')
# 5a C11B gap：十二 id 全部改「有」后 gap 应为 0
sim_rows = []
for r in rows:
    rr = list(r)
    if len(rr) == 7 and rr[0].strip().isdigit() and int(rr[0]) in C11_LANDABLE:
        rr[6] = '有（模拟补齐）'
    sim_rows.append(rr)
sim_gap = sorted(int(r[0]) for r in sim_rows
                 if len(r) == 7 and r[0].strip().isdigit()
                 and int(r[0]) in C11_LANDABLE and not r[6].strip().startswith('有'))
P('  5a C11B gap 预演            : %d ids=%s' % (len(sim_gap), sim_gap))
P('     若重钉 C11B_PIN_GAP=[]  : %s' % (sim_gap == sorted([])))
# 5b C18_VACUOUS 各量预演
sim_claims_you = sum(1 for r in sim_rows if len(r) == 7 and r[6].strip().startswith('有'))
sim_claims_none = sum(1 for r in sim_rows if len(r) == 7 and r[6].strip().startswith('无'))
P('  5b C18 claims-有 预演       : %d (原 %d, 原钉 %s)' % (
    sim_claims_you, claims_you, C18.get('claims_you_rows')))
P('     C18 claims-无 预演       : %d (原钉 %s)' % (
    sim_claims_none, C18.get('claims_none_rows')))
P('     c17_checked / c11_ok 预演: 取决于自述行是否真合规；R449 路径含合规行 ⇒ >0')
P('     ⇒ C18_VACUOUS 必须显式重钉（否则 C18 vacuity pin drifted FAIL）')
# 5c C16b 未钉节：补写只改 DISC_RECHECK.tsv col7 与产物自述行，不新增 ## 2.x 节
P('  5c C16b 未钉节预演          : %d（补写不涉及 R14_COMMON 节号增减）' % len(unp))
P('     C16b 超界?               : %s (MAX=%d)' % (len(unp) > C16_UNPINNED_MAX, C16_UNPINNED_MAX))
# 5d C16_FLOORS 与 sha：补写不改 C16_FLOORS，sha 不变
P('  5d C16_FLOORS sha 预演      : %s (不变；整表现算仍=%s)' % (C16_SHA_CONST[:16], c16_sha[:16]))
# 5e C17 / verifier R4：合规自述行的 round 必须落在 ROUND_WINDOWS 且有窗口
# recheck_verify.ROUND_WINDOWS 实测仅 R36..R65；R4 对无窗口轮次 fail-closed。
try:
    sys.path.insert(0, R14)
    import recheck_verify as _rv
    _win_keys = sorted(_rv.ROUND_WINDOWS)
except Exception as _e:
    _win_keys, _ = [], str(_e)
PATHR = re.compile(r'(?:^|[/\\])R(?:17_)?R?(\d+)_')
P('  5e verifier R4 可用窗口轮次: %d 个 [%s..%s] (%s)' % (
    len(_win_keys), _win_keys[0] if _win_keys else '?',
    _win_keys[-1] if _win_keys else '?', _win_keys))
no_window_ids = []
for r in rows:
    if len(r) != 7 or not r[0].strip().isdigit() or int(r[0]) not in C11_LANDABLE:
        continue
    prs = sorted(set(int(m.group(1)) for m in PATHR.finditer(r[4].strip().replace('\\', '/'))))
    if not prs or min(prs) not in _win_keys:
        no_window_ids.append((int(r[0]), prs))
P('  5e 路径轮次无窗口的 id      : %s' % sorted(no_window_ids))
# 真正的 R4 阻断：可用 round 必须同时满足 (a) 在 R36..R65 窗口内 (b) > establish round
# (c) C17a 要求 round >= 路径最小轮次（仅当路径含轮次时）。三者交集为空 ⇒ 不可补。
est_path = os.path.join(R14, 'DISC_ESTABLISH.tsv')
est_round = {}
for l in io.open(est_path, encoding='utf-8', newline='').read().split('\n')[1:]:
    p = l.split('\t')
    if p and p[0].strip().isdigit():
        m = re.search(r'R(\d+)', p[2]) if len(p) > 2 else None
        if m:
            est_round[int(p[0])] = int(m.group(1))
blocked = []
for i in sorted(C11_LANDABLE):
    p_row = next((r for r in rows if len(r) == 7 and r[0].strip() == str(i)), None)
    prs = sorted(set(int(m.group(1)) for m in PATHR.finditer(
        p_row[4].strip().replace('\\', '/'))) ) if p_row else []
    lo_c17 = max(prs) if prs else 0                 # C17a: round >= 路径最小轮次(取最大更保守)
    lo_ver = est_round.get(i, 0) + 1                # verifier R4: round > establish round
    lo = max(lo_c17, lo_ver, min(_win_keys) if _win_keys else 0)
    hi = max(_win_keys) if _win_keys else 0
    ok_rounds = [n for n in _win_keys if lo <= n <= hi]
    if not ok_rounds:
        blocked.append((i, sorted(prs), est_round.get(i), lo, hi))
P('  5e establish round 实测     : %s' % {k: est_round.get(k) for k in sorted(C11_LANDABLE)})
P('  5e R4/C17a 交集为空的 id    : %s' % [b[0] for b in blocked])
for i, prs, er, lo, hi in blocked:
    P('     id %-3d path=%-10s est=%-4s need round in [%d..%d] but window=[%d..%d]' % (
        i, repr(prs), er, lo, hi, min(_win_keys), max(_win_keys)))
P('     ⇒ 这些 id 无法产出 verify 通过的 R4 自述行（除非扩窗口表＝改判据，须显式重钉）')
P('  5e C17a 时间判据            : 合规行 round 须 >= 路径最小轮次，否则 C17a FAIL')
P('     C17_PIN 现为空集；重钉后若出现新的跨轮复用 at ⇒ C17b FAIL')
# 修正 5b 预演：只有能过 R4 的 id 才计入 c17_checked/c11_ok 增量
landable_ids = sorted(int(r[0]) for r in rows
                      if len(r) == 7 and r[0].strip().isdigit() and int(r[0]) in C11_LANDABLE)
no_win_set = set(b[0] for b in blocked)
P('  5b 修正: 12 id 中 R4/C17a 可过 = %d 个, 阻断 = %d 个 %s' % (
    len(landable_ids) - len(no_win_set), len(no_win_set), sorted(no_win_set)))
P('     ⇒ 即使重钉 C18，最多只有 %d 条新 ok 自述行可落；另 %d 条受 verifier R4/C17a 阻断' % (
    len(landable_ids) - len(no_win_set), len(no_win_set)))
# 5f 汇总预演
sim_fail_sources = []   # 同步重钉后的 FAIL 来源（预期为空）
# 不重钉时会漂移的量（仅作说明，不属于卡片所问的「同步重钉」态）
no_repin_fail_sources = []
if sim_claims_you != C18.get('claims_you_rows'):
    no_repin_fail_sources.append('C18 claims-有 drifted')
if sim_claims_none != C18.get('claims_none_rows'):
    no_repin_fail_sources.append('C18 claims-无 drifted')
if sim_gap != sorted(C11B_PIN_GAP):
    no_repin_fail_sources.append('C11b gap drifted')
if len(unp) > C16_UNPINNED_MAX:
    sim_fail_sources.append('C16b unpinned over bound')
P('  5f 若不同步重钉三常量       : FAIL 来源 = %s' % (
    no_repin_fail_sources or '无'))
P('  5f 若同步重钉 C11B_PIN_GAP=[]/C18_VACUOUS 新值/C17_PIN 新值:')
P('     数值预演 FAIL 来源 = %s ; C16b unpinned=%d <= %d' % (
    sim_fail_sources or '无', len(unp), C16_UNPINNED_MAX))

# ---------- [6] 正反控 ----------
P('')
P('[6] 正反控')
P('  虚构 id 9999 in C11_LANDABLE : %s (期望 False)' % (9999 in C11_LANDABLE))
P('  虚构 id 9999 in C11B_PIN_GAP : %s (期望 False)' % (9999 in C11B_PIN_GAP))
P('  虚构 id 9999 in DISC_RECHECK : %s (期望 False)' % (
    any(len(r) == 7 and r[0].strip() == '9999' for r in rows)))
P('  虚构 id 9999 in 冻结档       : %s (期望 False)' % (9999 in freeze_ids))
P('  虚构 floor 9999 in C16_FLOORS: %s (期望 False)' % (9999 in C16_FLOORS))
P('  实控 C16_FLOORS[736]         : %s (期望 1426)' % C16_FLOORS.get(736))
P('  实控 734/735/737 floor       : %s/%s/%s' % (
    C16_FLOORS.get(734), C16_FLOORS.get(735), C16_FLOORS.get(737)))
P('  反控 C16 sha 常量 vs 现算    : %s (期望 True)' % (C16_SHA_CONST == c16_sha))

# ---------- [7] 判定 ----------
P('')
P('[7] 判定与最小写入后门禁回归清单')
P('  H1 条件: 预演 exit=0 / FAIL=0 / unpinned<=2')
P('  H2 条件: 出现 FAIL 或超界')
P('  H3 条件: 缺材料不能模拟')
# 判定：区分「数值预演态」与「R449 路径完整可执行性」
# 卡片 H1 条件指同步重钉后的数值预演态：FAIL=0/unpinned<=2
repin_ok = (proc.returncode == 0 and not sim_fail_sources
            and len(unp) <= C16_UNPINNED_MAX and len(sim_gap) == 0)
r4_blocker = bool(no_win_set)
verdict = 'H1' if (repin_ok and not r4_blocker) else 'H2'
P('  当前门禁实测 exit=%d FAIL=%d ; C16b unpinned=%d<=%d' % (
    proc.returncode, len(fail_lines), len(unp), C16_UNPINNED_MAX))
P('  同步重钉后数值预演: gap=0 / unpinned=%d<=%d / C16 sha 不变 / FAIL 来源=%s ⇒ %s' % (
    len(unp), C16_UNPINNED_MAX, sim_fail_sources or '无',
    '满足 H1 数值条件' if repin_ok else '不满足'))
P('  但 R449 路径有实质阻断: %d 个 id (%s) 的 R4/C17a round 交集为空 ⇒ 不可通过' % (
    len(no_win_set), sorted(no_win_set)))
P('     ⇒ 仅按 R449「写自述行 + 重钉三常量」执行时，这 %d id 的 claims-有 仍 verify 失败 ⇒ 新 FAIL' % len(no_win_set))
P('  判定: %s（数值预演过 H1 门；R449 完整路径因 R4 窗口阻断而 H2）' % verdict)
P('  说明: 当前 C16_FLOORS 734/735/736/737 = %s/%s/%s/%s，sha=%s 与盘面一致；' % (
    C16_FLOORS.get(734), C16_FLOORS.get(735), C16_FLOORS.get(736),
    C16_FLOORS.get(737), C16_SHA_CONST[:16]))
P('        R449 记录的 775fc4c6 是旧值，已被 R16x 显式重钉为 07be379e（与整表现算一致）。')
P('        C16_FLOORS[736]=1426 与 R449 盘面一致 ⇒ C16 现态 H1（floor/sha 均一致）。')
P('  最小写入后门禁回归清单（本卡只读，均未执行）:')
P('    0) H2 阻断项: id %s 的 R4/C17a round 交集为空；需 Lead 先扩 ROUND_WINDOWS 并重钉，' % sorted(no_win_set))
P('       或改走「保留 claims-无 + 把 gap 显式登记为不可补」的裁定路径（不能直接写自述行）')
P('    2) DISC_RECHECK.tsv 十二行 col7 改「有（后续轮回跑）」')
P('    3) 重钉 C11B_PIN_GAP=[]（gap 预演=0）')
P('    4) 重钉 C18_VACUOUS: claims-有=%d, claims-无=%d, c17_checked/c11_ok 按实跑新值' % (
    sim_claims_you, sim_claims_none))
P('    5) 重钉 C17_PIN / C17_PIN_SHA256（如出现新时间不可能行）与 C17_REUSED_ATS（如新 at 复用）')
P('    6) 不改 C16_FLOORS / C16_FLOORS_SHA256（补写不触及 R14_COMMON 节体）⇒ sha 仍 07be379e')
P('    7) 重跑 python3 check_disc.py，要求 exit=0 / FAIL=0 / C16b unpinned=%d<=%d' % (
    len(unp), C16_UNPINNED_MAX))
P('  本卡只读：未修改 check_disc.py / C16_FLOORS / DISC_RECHECK.tsv / R14_COMMON.md / FACT_INDEX / EXE。')

P('')
P('RESULT_SHA256_PLACEHOLDER')
P('RESULT_LINES_PLACEHOLDER')

# ---------- 写 result.txt（仅本卡产物目录） ----------
result = '\n'.join(out) + '\n'
result = result.replace('RESULT_SHA256_PLACEHOLDER',
                        'RESULT_SHA256 ' + hashlib.sha256(result.encode('utf-8')).hexdigest())
result = result.replace('RESULT_LINES_PLACEHOLDER',
                        'RESULT_LINES ' + str(len(result.split('\n')) - 1))
here = os.path.dirname(os.path.abspath(__file__))
with io.open(os.path.join(here, 'result.txt'), 'w', encoding='utf-8', newline='\n') as f:
    f.write(result)
print(result)
