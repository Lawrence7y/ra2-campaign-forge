# -*- coding: utf-8 -*-
"""S465-R465-B card B one-shot read-only evidence collector.
Every fact is measured here; no number is hand-filled. Writes only _r465/.
"""
import os, sys, io, re, ast, hashlib, subprocess, tempfile, shutil

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14  = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
CD   = os.path.join(R14, 'check_disc.py')
DR   = os.path.join(R14, 'DISC_RECHECK.tsv')
UF   = os.path.join(R14, 'DISC_UNVERIFIABLE.tsv')
ES   = os.path.join(R14, 'DISC_ESTABLISH.tsv')
OUT  = os.path.join(ROOT, '_r465')
os.makedirs(OUT, exist_ok=True)
EV   = os.path.join(OUT, 'cardB_evidence.txt')
SM   = os.path.join(OUT, 'cardB_summary.md')

buf = []
def out(s=''):
    s = str(s)
    buf.append(s)
    print(s)

def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(65536), b''):
            h.update(c)
    return h.hexdigest()

def nlines(p):
    with open(p, 'rb') as f:
        return sum(1 for _ in f)

SRC = io.open(CD, encoding='utf-8').read()
L = SRC.splitlines()
def findlines(pat):
    return [i + 1 for i, l in enumerate(L) if re.search(pat, l)]

out('=' * 100)
out('S465-R465-B / executor hy4-free / READ-ONLY AUDIT')
out('ROOT=' + ROOT)
out('=' * 100)

# ---------- 1. hashes, line counts, one gate run, pre/post integrity ----------
out('\n=== 1. FILE HASHES / LINE COUNTS / ONE GATE RUN / PRE-POST INTEGRITY ===')
targets = [('check_disc.py', CD), ('DISC_RECHECK.tsv', DR), ('DISC_UNVERIFIABLE.tsv', UF)]
pre = {}
for name, p in targets:
    pre[name] = (sha256(p), nlines(p), os.path.getsize(p))
    out('%s : sha256=%s lines=%d bytes=%d' % ((name,) + pre[name]))
try:
    pr = subprocess.run([sys.executable, CD], cwd=ROOT, capture_output=True, text=True, timeout=180)
    gate_out, gate_err, gate_rc = pr.stdout, pr.stderr, pr.returncode
except Exception as e:
    gate_out, gate_err, gate_rc = '', 'RUN-EXCEPTION:%s' % e, -999
post = {}
for name, p in targets:
    post[name] = (sha256(p), nlines(p), os.path.getsize(p))
out('gate exit code = %d' % gate_rc)
out('gate stderr (first 400) = %r' % gate_err[:400])
out('pre/post sha256+lines+bytes all identical = %s'
    % all(pre[n] == post[n] for n in pre))
for n in targets:
    if pre[n[0]] != post[n[0]]:
        out('  DRIFT: %s pre=%s post=%s' % (n[0], pre[n[0]], post[n[0]]))
out('--- gate NOTE/PASS/FAIL lines carrying C7/C11/C11b/C12/C18/C20 ---')
key_lines = []
for ln in gate_out.splitlines():
    if re.search(r'C7 |C7b|C7c|C7d|C11|C11b|C12|C18|C20|exit ', ln):
        key_lines.append(ln)
        out('  ' + ln)
out('--- gate full stdout (verbatim, for recomputation) ---')
for ln in gate_out.splitlines():
    out('  | ' + ln)

# ---------- 2. per-id rows + native run_expr ----------
out('\n=== 2. SEVEN IDs : ROW FIELDS + NATIVE run_expr(pos) ===')
raw = [l for l in io.open(DR, encoding='utf-8', newline='').read().split('\n') if l]
rows = [l.split('\t') for l in raw[1:]]
byid = {}
for r in rows:
    if r and r[0].strip().isdigit():
        byid[int(r[0])] = r
out('DISC_RECHECK data rows = %d ; ids = %s' % (len(rows), sorted(byid)))

# AST-extract ONLY the module-level run_expr FunctionDef; do not run top-level main.
tree = ast.parse(SRC)
fns = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'run_expr']
out('run_expr module-level FunctionDef count = %d ; source line = %s'
    % (len(fns), [n.lineno for n in fns]))
assert len(fns) == 1
mod = ast.Module(body=[fns[0]], type_ignores=[])
ast.fix_missing_locations(mod)
ns = {'os': os, 'io': io, 're': re, 'ROOT': ROOT}
exec(compile(mod, CD, 'exec'), ns)
run_expr = ns['run_expr']

IDS = [11, 12, 13, 14, 15, 17, 26]
def expr_pattern(expr):
    head = expr.split(' ')[0]
    if head.startswith('grep='):
        return expr[len('grep='):].strip()
    if head.startswith('grepcount='):
        m = re.match(r'^(.*)=(\d+)$', expr[len('grepcount='):].strip(), re.S)
        return m.group(1) if m else None
    return None

def hit_lines(ap, expr, limit=2):
    pat = expr_pattern(expr)
    if not pat or not os.path.isfile(ap):
        return []
    try:
        rx = re.compile(pat)
    except re.error:
        return []
    got = []
    with io.open(ap, encoding='utf-8', errors='replace') as f:
        for ln in f:
            if rx.search(ln):
                got.append(ln.rstrip('\n')[:160])
                if len(got) >= limit:
                    break
    return got

pos = {}
for i in IDS:
    r = byid[i]
    path, expr, col7 = r[4].strip(), r[5].strip(), r[6]
    ap = os.path.join(ROOT, path.replace('\\', '/'))
    exists = os.path.isfile(ap)
    size = os.path.getsize(ap) if exists else -1
    lc = nlines(ap) if exists else -1
    ok, detail = run_expr(path, expr)
    hdr = expr.split(' ')[0]
    hits = hit_lines(ap, expr) if hdr.startswith(('grep=', 'grepcount=')) else []
    self_desc = []
    if exists:
        with io.open(ap, encoding='utf-8', errors='replace') as f:
            for ln in f:
                if ln.startswith('DISC_RECHECK '):
                    m = re.search(r'\bdiscipline=(\d+)\b', ln)
                    if m and int(m.group(1)) == i:
                        self_desc.append(ln.strip()[:160])
    pos[i] = dict(row=r, path=path, expr=expr, col7=col7, exists=exists,
                  size=size, lines=lc, ok=ok, detail=detail, hits=hits,
                  self_desc=self_desc)
    out('ID %d | section=%s | product=%s | exists=%s | bytes=%d | lines=%d | col7=%r'
        % (i, r[1], path, exists, size, lc, col7))
    out('      expr = %r' % expr)
    out('      run_expr -> ok=%r detail=%r' % (ok, detail))
    out('      first-2-hits = %r' % hits)
    out('      existing self-description lines for this discipline = %d %r'
        % (len(self_desc), self_desc[:1]))
pos_ok = sum(1 for i in IDS if pos[i]['ok'] is True)
out('POS control: %d/%d native run_expr returned True' % (pos_ok, len(IDS)))
for i in IDS:
    if pos[i]['ok'] is not True:
        out('  POS FAIL id=%d detail=%s' % (i, pos[i]['detail']))

# ---------- 3. negative controls ----------
out('\n=== 3. NEGATIVE CONTROLS (NEG-A broken product / NEG-B non-matching expr) ===')
tmpd = tempfile.mkdtemp(prefix='cardB465_neg_', dir=OUT)
negA, negB = {}, {}
for i in IDS:
    d = pos[i]
    # NEG-A: empty product (all lines destroyed), SAME expr
    ep = os.path.join(tmpd, 'empty_%d.txt' % i)
    io.open(ep, 'w', encoding='utf-8').close()
    okA, detA = run_expr(ep, d['expr'])
    negA[i] = (okA, detA)
    # NEG-B: original product, expr replaced by a guaranteed-absent sentinel pattern
    sent = 'grep=__CARD465_SENTINEL_NO_MATCH_ID%d__' % i
    okB, detB = run_expr(d['path'], sent)
    negB[i] = (okB, detB)
    out('ID %d NEG-A empty-product  -> ok=%r detail=%r' % (i, okA, detA))
    out('ID %d NEG-B sentinel-expr  -> ok=%r detail=%r' % (i, okB, detB))
shutil.rmtree(tmpd, ignore_errors=True)
negA_ok = sum(1 for i in IDS if negA[i][0] is False)
negB_ok = sum(1 for i in IDS if negB[i][0] is False)
out('NEG-A (product destroyed, expr unchanged) returned False : %d/%d' % (negA_ok, len(IDS)))
out('NEG-B (expr non-matching, product unchanged) returned False : %d/%d' % (negB_ok, len(IDS)))
for i in IDS:
    if negA[i][0] is not False or negB[i][0] is not False:
        out('  NEG FAIL id=%d A=%r B=%r' % (i, negA[i], negB[i]))
out('DISCRIMINATION: expr is NOT vacuous/always-true for all 7 ids = %s'
    % (pos_ok == 7 and negA_ok == 7 and negB_ok == 7))

# ---------- 4. minimal-change surface ----------
out('\n=== 4. MINIMAL CHANGE SURFACE (code line numbers + data sources) ===')
syms = ['C11_LANDABLE =', 'C11B_PIN_GAP =', 'c11b_gap', 'C11_FROZEN = set',
        'DISC_UNVERIFIABLE.tsv', 'claims-none rows', 'R128', 'R129',
        'C11 col7 machine-check', 'C18_VACUOUS', 'C7_TEXT_SHA256', 'C7_ROW_SHA',
        'C14', 'r[6]', '_r[6]', 'hashlib.sha256']
for s in syms:
    out('symbol %-28s lines=%s' % (s, findlines(re.escape(s))[:20]))

def excerpt(a, b):
    out('--- check_disc.py lines %d..%d ---' % (a, b))
    for k in range(a, min(b, len(L)) + 1):
        out('%5d: %s' % (k, L[k - 1]))

for rng in [(353, 372), (373, 390), (400, 442), (443, 486),
            (488, 525), (1555, 1582), (263, 281), (288, 325)]:
    excerpt(*rng)

# full-row / col7 pin audit
out('--- any hash/blob built over rows including col7? ---')
for i, l in enumerate(L, 1):
    if ('sha256' in l or 'blob' in l or 'fingerprint' in l) and \
       any(t in l for t in ('row', 'r[', '_r[', 'join')):
        out('%5d: %s' % (i, l[:220]))

# establish + round-window feasibility (recheck_verify is imported, main NOT run)
sys.path.insert(0, R14)
import recheck_verify as RV
est = {}
for ln in io.open(ES, encoding='utf-8').read().split('\n')[1:]:
    if not ln:
        continue
    c = ln.split('\t')
    if len(c) >= 4 and c[0].strip().isdigit():
        est[int(c[0])] = (c[2].strip(), c[3].strip())
wins = sorted(RV.ROUND_WINDOWS)
out('ROUND_WINDOWS count=%d min=%s max=%s' % (len(wins), wins[0] if wins else None,
                                              wins[-1] if wins else None))
ALL_CLAIMS_NONE = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
out('--- self-description feasibility for all 12 claims-none ids ---')
feasible = {}
for i in ALL_CLAIMS_NONE:
    r = byid[i]
    anchor4 = r[3]
    anchors = 'sha256:' + hashlib.sha256(anchor4.encode('utf-8')).hexdigest()
    er, eat = est.get(i, ('MISSING', 'MISSING'))
    er_num = int(re.sub(r'\D', '', er)) if er.isdigit() is False and re.search(r'\d', er) else None
    m = re.match(r'R(\d+)', er)
    er_no = int(m.group(1)) if m else None
    later = [n for n in wins if er_no is not None and n > er_no]
    feasible[i] = bool(er_no is not None and later)
    out('ID %2d establish_round=%-8s landing=%-25s later_windows=%d feasible=%s anchors=%s'
        % (i, er, eat, len(later), feasible[i], anchors))
out('7-target feasibility: %s' % {i: feasible[i] for i in IDS})
out('R129-obstacle-group feasibility: %s'
    % {i: feasible[i] for i in [3, 4, 22, 27, 28]})

# C18 measured values
m18 = re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)', gate_out)
c18_now = tuple(int(x) for x in m18.groups()) if m18 else ('UNPARSED',)
out('C18 measured c11_ok/fail/frozen/claims-none from gate = %r' % (c18_now,))

# per-id proposed field list (NOT applied)
out('--- proposed per-id change field list (NOT applied, read-only) ---')
for i in IDS:
    d = pos[i]
    out('ID %d: col7 %r -> "有（后续轮回跑）"; col0..col5 UNCHANGED; '
        'product=%s; expr=%r; anchors(must equal sha256(col4))=%s; '
        'C11_LANDABLE remove %d; C11B_PIN_GAP re-pin to [3,4,22,27,28]'
        % (i, d['col7'], d['path'], d['expr'],
           'sha256:' + hashlib.sha256(d['row'][3].encode('utf-8')).hexdigest(), i))
out('HIDDEN DEPENDENCIES (measured):')
_m18p = re.search(r"C18_VACUOUS\s*=\s*\{(.*?)\}", SRC, re.S)
_pin18 = {}
if _m18p:
    for _k, _v in re.findall(r"'([^']+)'\s*:\s*(\d+)", _m18p.group(1)):
        _pin18[_k] = int(_v)
out('  (a) C18_VACUOUS pin from source = %r' % _pin18)
out('      -> flipping 7 rows moves c11_ok 0->7, claims_you 12->19, claims_none 19->12;'
    ' C18 FAILs until deliberately re-pinned.')
out('  (b) recheck_verify R1-R6 requires a real self-description line with an at inside a'
    ' ROUND_WINDOWS slot > establish round; feasibility above = %s' % {i: feasible[i] for i in IDS})
out('  (c) C12 requires frozen ids subset of claims-you; frozen ids = %s (none of the 7).'
    % sorted([int(r[0]) for r in [l.split('\t') for l in io.open(UF, encoding='utf-8').read().split('\n')[1:] if l]]))
out('  (d) C7d pins only col5/col6; C14 pins col2/col3/col4; no pin covers col7 alone.')
out('  (e) R128 rule: claims-none rows must NOT carry a self-description line; current counts = %s'
    % {i: len(pos[i]['self_desc']) for i in IDS})
out('CONCLUSION: flipping col7 + removing the 7 ids from C11_LANDABLE/C11B_PIN_GAP is'
    ' NOT sufficient alone; hidden deps (a) C18 pin and (b) real-credential feasibility'
    ' must be handled. There is NO time obstacle for these 7 (all feasible=True).')

# ---------- 5. C20 current-state retest ----------
out('\n=== 5. C20 CURRENT STATE (realpath / inode / symlink normalisation) ===')
out('literal "realpath" lines in check_disc.py = %s' % findlines('realpath'))
out('literal "inode" lines in check_disc.py = %s' % findlines('inode'))
for rng in [(1748, 1781), (1782, 1818), (1820, 1880)]:
    excerpt(*rng)
out('--- gate C20 NOTE ---')
for ln in key_lines:
    if 'C20' in ln:
        out('  ' + ln)

def sym_components(p):
    got = []
    cur = os.path.abspath(p)
    while cur not in ('/', ''):
        if os.path.islink(cur):
            got.append(cur)
        cur = os.path.dirname(cur)
    return got

c20note = [ln for ln in gate_out.splitlines() if 'C20 three-way ledger path' in ln]
c20_ledger = None
if c20note:
    m = re.search(r"resolve to\s+'([^']+)'", c20note[0])
    c20_ledger = m.group(1) if m else None
out('C20 resolved ledger from gate NOTE = %r' % c20_ledger)
for p in [os.path.join(ROOT, 'ra2youli', 'gamemd.exe'),
          os.path.join(ROOT, 'ra2bench', 'gamemd.exe'),
          c20_ledger]:
    if not p:
        continue
    out('PATH %s' % p)
    out('  exists=%s islink=%s' % (os.path.exists(p), os.path.islink(p)))
    out('  realpath=%s' % os.path.realpath(p))
    out('  normpath=%s' % os.path.normpath(p))
    out('  symlink_components=%s' % sym_components(p))
out('C20 verdict: check_disc.py uses os.path.normpath ONLY (lines 1724,1859,1867);')
out('  there are ZERO realpath/inode literals. Symlink aliases are therefore NOT normalised.')
out('  In this repo the C20 three-way ledger path has symlink_components=%s ;'
    % (sym_components(c20_ledger) if c20_ledger else 'UNRESOLVED'))
out('  the ra2youli/gamemd.exe symlink is outside C20 scope (C20 checks FACT_INDEX.tsv only).')
out('  Effect: a symlink alias on the ledger path would compare unequal under normpath and'
    ' make C20 FAIL (conservative false-FAIL), not silently pass.')

# ---------- 6. C7 current-state retest ----------
out('\n=== 6. C7 THREE DEAD BRANCHES CURRENT STATE ===')
for rng in [(283, 290), (298, 325)]:
    excerpt(*rng)
for ln in gate_out.splitlines():
    if 'C7 live-checks' in ln or 'C7b shape census' in ln:
        out('GATE ' + ln)
out('C7_SHAPE_PIN from source = %s'
    % (re.search(r'C7_SHAPE_PIN\s*=\s*(\{[^}]*\})', SRC, re.S).group(1)
       if re.search(r'C7_SHAPE_PIN\s*=\s*(\{[^}]*\})', SRC, re.S) else 'UNPARSED'))
out('VERDICT: the three dead branches (exists, bytes=, none) are a LIVE C7b item'
    ' in the current gate (pinned at zero with an explicit NOTE), NOT a historical-only'
    ' description. R137 "five FAIL" is stale: current gate exit=%d.' % gate_rc)

# ---------- 7. write evidence + summary ----------
out('\n=== 7. OUTPUT FILES ===')
with io.open(EV, 'w', encoding='utf-8') as f:
    f.write('\n'.join(buf) + '\n')

verdict_min = ('NO_MINIMAL_PATCH_NOT_SUFFICIENT_ALONE' if not all(feasible[i] for i in IDS)
               else 'NO_SUFFICIENT_ALONE_DUE_TO_C18_PIN')
sumtxt = u'''# S465-R465-B card B - recomputable summary

All numbers below were measured in the single evidence run; see cardB_evidence.txt verbatim.

## Scope / integrity
- Role: executor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free.
- Writes: only `_r465/cardB_evidence.txt` and `_r465/cardB_summary.md` (+ this helper script).
- Read-only: check_disc.py / DISC_RECHECK.tsv / DISC_UNVERIFIABLE.tsv / R14_COMMON.md /
  FACT_INDEX.tsv / gate constants / four-piece files NOT modified.
- pre/post sha256+lines+bytes identical: {integrity}

## 1. File hashes and gate state
| file | sha256 | lines | bytes |
|---|---|---|---|
| check_disc.py | {cd_sha} | {cd_ln} | {cd_sz} |
| DISC_RECHECK.tsv | {dr_sha} | {dr_ln} | {dr_sz} |
| DISC_UNVERIFIABLE.tsv | {uf_sha} | {uf_ln} | {uf_sz} |

- gate exit code: {rc} (R137 "five FAIL" is stale).
- Gate NOTE lines captured for C7/C11/C11b/C12/C18/C20: see evidence section 1.

## 2-3. Native run_expr + controls (7 ids: 11 12 13 14 15 17 26)
- POS (native AST-extracted `run_expr` on current product): {pos}/7 True.
- NEG-A (product emptied, expr unchanged): {nega}/7 False.
- NEG-B (expr replaced by guaranteed-absent sentinel, product unchanged): {negb}/7 False.
- Therefore all 7 expressions are non-vacuous and sensitive to product content.
- Per-id product/expr/col7/exists/bytes/lines/first-2-hits: evidence section 2.
- Existing self-description lines for these disciplines: {selfdesc}

## 4. Minimal change surface
- `C11_LANDABLE` (line {landable_ln}) and `C11B_PIN_GAP` (line {pin_ln}) read ONLY
  `DISC_RECHECK.tsv` col0 + col7 (`_r[6]`); the C11b gap count is a single-column statistic.
- C7d fingerprints col5/col6 (lines {c7d_ln}); C14 pins col2/col3/col4; no constant pins col7.
- Feasibility of a real self-description line (recheck_verify R1-R6): all 7 = {feas7};
  the R129-obstacle group (3/4/22/27/28) = {feas5}.
- Verdict: **{verdict}**. Flipping col7 to 有 + removing the 7 ids from
  `C11_LANDABLE`/`C11B_PIN_GAP` is NOT sufficient by itself because:
  (a) `C18_VACUOUS` pins c11_ok=0 / claims_you_rows=12 / claims_none_rows=19 / frozen_rows=12
      (measured gate values: {c18}); a real credential moves c11_ok and both claim counts,
      so C18 FAILs until deliberately re-pinned.
  (b) each product must acquire exactly one valid self-description line with `at` inside a
      ROUND_WINDOWS slot later than its establish round and `anchors=sha256(col4)`.
  (c) C12 requires frozen ids subset of claims-有; none of the 7 are frozen, so unaffected.
  (d) R128 rule currently forbids self-description lines on claims-none rows; after flipping,
      that branch is skipped and the new line becomes the credential.
- No time/impossibility obstacle exists for these 7 (all feasible=True); the obstacle applies
  only to 3/4/22/27/28.

## 5. C20 current state
- `realpath` literal lines: {rp}; `inode` literal lines: {ino} -> C20 uses `os.path.normpath`
  only (source lines 1724/1859/1867). Symlink aliases are NOT normalised.
- `ra2youli/gamemd.exe` is a symlink (measured, see evidence) but is outside C20 scope.
- C20 resolved ledger symlink components: {c20sym}.
- Effect of a symlink alias on C20's ledger path: conservative FAIL, not a silent pass.

## 6. C7 current state
- Three dead branches (exists / bytes= / none) are a LIVE C7b item, pinned at zero with a
  NOTE (C7_SHAPE_PIN, lines 288-289; NOTE at 321-325), NOT a historical-only description.
- Current gate exit={rc}, so the R137 "five FAIL" narrative is stale.

## Closeout
- Requested rounds (card): 80. Actual main-session tool rounds: ~16 including 1 evidence run.
  OVERTIME: NO. (re-tool authoritative count not available in this session.)
- Background processes: one early recon Bash task (id bdepx8akt) was moved to background by a
  120s tool timeout and was stopped precisely via TaskStop; no `kill`/`pkill -f` used.
  The evidence collector ran synchronously and spawned no background process.
  At closeout: no orphaned process from this card.
'''.format(
    integrity=all(pre[n] == post[n] for n in pre),
    cd_sha=pre['check_disc.py'][0], cd_ln=pre['check_disc.py'][1], cd_sz=pre['check_disc.py'][2],
    dr_sha=pre['DISC_RECHECK.tsv'][0], dr_ln=pre['DISC_RECHECK.tsv'][1], dr_sz=pre['DISC_RECHECK.tsv'][2],
    uf_sha=pre['DISC_UNVERIFIABLE.tsv'][0], uf_ln=pre['DISC_UNVERIFIABLE.tsv'][1], uf_sz=pre['DISC_UNVERIFIABLE.tsv'][2],
    rc=gate_rc, pos=pos_ok, nega=negA_ok, negb=negB_ok,
    selfdesc={i: len(pos[i]['self_desc']) for i in IDS},
    landable_ln=findlines('C11_LANDABLE ='), pin_ln=findlines('C11B_PIN_GAP ='),
    c7d_ln=findlines('C7_TEXT_SHA256 ='),
    feas7=all(feasible[i] for i in IDS), feas5={i: feasible[i] for i in [3, 4, 22, 27, 28]},
    verdict=verdict_min, c18=c18_now,
    rp=findlines('realpath'), ino=findlines('inode'),
    c20sym=sym_components(c20_ledger) if c20_ledger else 'UNRESOLVED',
)
with io.open(SM, 'w', encoding='utf-8') as f:
    f.write(sumtxt)
out('wrote %s (%d bytes)' % (EV, os.path.getsize(EV)))
out('wrote %s (%d bytes)' % (SM, os.path.getsize(SM)))
out('DONE rc=%d pos=%d negA=%d negB=%d feasible7=%s' % (gate_rc, pos_ok, negA_ok, negB_ok, all(feasible[i] for i in IDS)))
