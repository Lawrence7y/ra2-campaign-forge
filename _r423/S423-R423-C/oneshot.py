# -*- coding: utf-8 -*-
"""S423-R423-C 一次取证：所有数字由本脚本一次运行输出。只读业务文件；仅写 _r423/S423-R423-C/。"""
import io, os, re, sys, ast, hashlib, subprocess, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14  = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
OUT  = os.path.join(ROOT, '_r423', 'S423-R423-C')
GATE = os.path.join(R14, 'check_disc.py')
FILES = {
    'check_disc.py': GATE,
    'DISC_RECHECK.tsv': os.path.join(R14, 'DISC_RECHECK.tsv'),
    'DISC_UNVERIFIABLE.tsv': os.path.join(R14, 'DISC_UNVERIFIABLE.tsv'),
    'R129_RETRACTED.tsv': os.path.join(R14, 'R129_RETRACTED.tsv'),
    'R14_COMMON.md': os.path.join(R14, 'R14_COMMON.md'),
    'FACT_INDEX_CURRENT.md': os.path.join(R14, 'FACT_INDEX_CURRENT.md'),
}

def sha(b): return hashlib.sha256(b).hexdigest()
def readb(p):
    with io.open(p, 'rb') as f: return f.read()
def out(s=''):
    sys.stdout.write(s + '\n')

out('===== S423-R423-C ONE-SHOT EVIDENCE (UTC start) =====')
out('START_TS=' + time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))

# ---- 1. five files sha256 / bytes / CR count ----
out('\n===== SECTION 1: FILE STATS (check_disc.py + 4 tsv/md + pointer) =====')
out('FILE\tBYTES\tCR_COUNT\tSHA256')
stats = {}
for name, path in FILES.items():
    b = readb(path)
    stats[name] = (len(b), b.count(b'\r'), sha(b))
    out('%s\t%d\t%d\t%s' % (name, len(b), b.count(b'\r'), sha(b)))

# ---- run gate once, capture stdout/stderr, write gate_after.txt ----
out('\n===== SECTION 2: GATE RUN (once) =====')
t0 = time.time()
proc = subprocess.run([sys.executable, GATE], cwd=R14, stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE)
gate_elapsed = time.time() - t0
gate_out_b = proc.stdout
gate_err_b = proc.stderr
gate_blob = (gate_out_b + b'\n--STDERR--\n' + gate_err_b + b'\n--EXIT--\n'
             + str(proc.returncode).encode('ascii') + b'\n')
with io.open(os.path.join(OUT, 'gate_after.txt'), 'wb') as f:
    f.write(gate_blob)
out('GATE_EXIT=%d' % proc.returncode)
out('GATE_ELAPSED_SEC=%.3f' % gate_elapsed)
out('GATE_STDOUT_LINES=%d GATE_STDERR_LINES=%d' % (
    gate_out_b.count(b'\n'), gate_err_b.count(b'\n')))
out('GATE_AFTER_SHA256=%s' % sha(gate_blob))
out('GATE_AFTER_BYTES=%d' % len(gate_blob))
gate_text = gate_out_b.decode('utf-8', 'replace')
gate_lines = gate_text.splitlines()
fail_lines = [l for l in gate_lines if l.strip().startswith('FAIL')]
out('FAIL_COUNT=%d' % len(fail_lines))
for l in fail_lines:
    out('FAIL_LINE=' + l)
# any line containing FAIL (for transparency)
for l in gate_lines:
    if 'FAIL' in l:
        out('FAIL_SUBSTR_LINE=' + l)
# NOTE lines of interest
for l in gate_lines:
    if l.startswith('  NOTE  ') and any(k in l for k in
        ('C16', 'C7', 'C11', 'C19', 'C20', 'C18', 'C15')):
        out('GATE_NOTE=' + l)
for l in gate_lines:
    if l.startswith(('C7 live-checks', 'C8 section', 'C10 self-check',
                     'C19 fact-layer', 'C20 three-way', '  PASS', '[exit')):
        out('GATE_SUMMARY=' + l)

# ---- 3. C16_FLOORS constant: item count, table sha, R420 checks ----
out('\n===== SECTION 3: C16_FLOORS CONSTANT =====')
src = readb(GATE).decode('utf-8', 'replace')
tree = ast.parse(src)
c16 = None
consts = {}
for node in ast.walk(tree):
    if isinstance(node, ast.Assign):
        for t in node.targets:
            if isinstance(t, ast.Name) and t.id in (
                'C16_FLOORS_SHA256', 'C16_NEW_MIN', 'C16_UNPINNED_MAX',
                'C7_SHAPE_PIN', 'C11_LANDABLE', 'C11B_PIN_GAP', 'C11_FROZEN'):
                try: consts[t.id] = ast.literal_eval(node.value)
                except Exception: pass
            if isinstance(t, ast.Name) and t.id == 'C16_FLOORS':
                try: c16 = ast.literal_eval(node.value)
                except Exception as e: out('C16_LITERAL_EVAL_ERR=' + repr(e))
out('C16_FLOORS_ITEM_COUNT=%s' % (len(c16) if c16 is not None else 'ERR'))
if c16 is not None:
    norm = '\n'.join('%d:%d' % (k, c16[k]) for k in sorted(c16))
    tsha = sha(norm.encode('utf-8'))
    out('C16_FLOORS_CONTENT_SHA256=%s' % tsha)
    out('C16_FLOORS_SHA_FIRST8=%s' % tsha[:8])
    out('C16_FLOORS_SHA_CONST=%s' % consts.get('C16_FLOORS_SHA256', 'ERR'))
    out('C16_FLOORS_SHA_CONST_MATCH=%s' % (
        tsha == consts.get('C16_FLOORS_SHA256')))
    out('R420_PROPOSED_SHA=bfac7c2896484b0858e9a12cd46cbc901b0d4cd425db476c9faf7f77017b97cd')
    out('R420_PROPOSED_SHA_FIRST8=bfac7c28')
    out('MATCH_R420_PROPOSED_SHA=%s' % tsha.startswith('bfac7c28'))
    for k in (348, 350, 474, 707):
        out('C16_FLOORS[%d]=%s' % (k, c16.get(k, 'NOT_PRESENT')))
out('C16_NEW_MIN=%s C16_UNPINNED_MAX=%s' % (
    consts.get('C16_NEW_MIN', 'ERR'), consts.get('C16_UNPINNED_MAX', 'ERR')))
# R422 measured section census: parse C16 NOTE
note16 = [l for l in gate_lines if 'NOTE  C16 per-section floors:' in l]
note16d = [l for l in gate_lines if 'NOTE  C16d floor-table pin:' in l]
out('C16_NOTE_SECTIONS=%s' % (note16[0] if note16 else 'NOT_FOUND'))
out('C16D_NOTE_PIN=%s' % (note16d[0] if note16d else 'NOT_FOUND'))

# ---- 4. C7 shape census / C11 counts / NOTE lines ----
out('\n===== SECTION 4: C7/C11/C16/C16b/C19/C20 NOTES =====')
note_c7 = [l for l in gate_lines if 'C7b shape census:' in l]
note_c7live = [l for l in gate_lines if l.startswith('C7 live-checks')]
note_c11 = [l for l in gate_lines if 'C11 col7 machine-check:' in l]
out('C7_SHAPE_NOTE=%s' % (note_c7[0] if note_c7 else 'NOT_FOUND'))
out('C7_LIVE_LINE=%s' % (note_c7live[0] if note_c7live else 'NOT_FOUND'))
out('C11_COUNT_NOTE=%s' % (note_c11[0] if note_c11 else 'NOT_FOUND'))
# shape census pinned values from source
out('C7_SHAPE_PIN=%s' % consts.get('C7_SHAPE_PIN', 'ERR'))
out('C11_LANDABLE=%s' % sorted(consts.get('C11_LANDABLE', [])))
out('C11B_PIN_GAP=%s' % sorted(consts.get('C11B_PIN_GAP', [])))
out('C11_FROZEN=%s' % sorted(consts.get('C11_FROZEN', [])))
for pref in ('C16 ', 'C16b ', 'C16c ', 'C16d ', 'C19 ', 'C20 '):
    hit = [l for l in gate_lines if l.startswith('  NOTE  ' + pref)]
    out('NOTE_PREFIX[%s]=%s' % (pref.strip(), ' || '.join(hit) if hit else 'NOT_FOUND'))

# ---- 5. R14_COMMON.md natural-line recheck (R422 口径) ----
out('\n===== SECTION 5: R14_COMMON NATURAL-LINE RECHECK =====')
rc_bytes = readb(FILES['R14_COMMON.md'])
rc = rc_bytes.decode('utf-8', 'replace')
rc_lines = rc.split('\n')
# R1 正文区: ## 2.x sections from first '## 2.7' (L1581 per R422) to EOF
sec_re = re.compile(r'^##\s+2\.(\d+)\b')
sec_starts = []
for i, l in enumerate(rc_lines):
    m = sec_re.match(l)
    if m: sec_starts.append((i, int(m.group(1))))
# R422 definition: start at L1581 (1-indexed) = index 1580; find nearest 2.7 section
zone_start = None
for i, n in sec_starts:
    if n == 7 and i >= 1500:
        zone_start = i; break
if zone_start is None and sec_starts:
    zone_start = sec_starts[0][0]
out('R1_ZONE_START_LINE_1BASED=%d' % (zone_start + 1))
out('R1_ZONE_END_LINE_1BASED=%d' % len(rc_lines))
out('R1_ZONE_2X_SECTIONS=%d' % sum(1 for i, n in sec_starts if i >= zone_start))
# frozen ids from DISC_UNVERIFIABLE
unver = readb(FILES['DISC_UNVERIFIABLE.tsv']).decode('utf-8', 'replace')
frozen_ids = set()
for l in unver.splitlines()[1:]:
    p = l.split('\t')
    if p and p[0].strip().isdigit(): frozen_ids.add(int(p[0].strip()))
out('FROZEN_IDS=%s' % sorted(frozen_ids))
# retracted self-lines
retr = readb(FILES['R129_RETRACTED.tsv']).decode('utf-8', 'replace')
retr_ids = set()
retr_texts = []
for l in retr.splitlines()[1:]:
    p = l.split('\t')
    if p and p[0].strip().isdigit(): retr_ids.add(int(p[0].strip()))
    if len(p) >= 4: retr_texts.append(p[3])
out('R129_RETRACTED_IDS=%s' % sorted(retr_ids))
landable = sorted(consts.get('C11_LANDABLE', []))
# natural definition line: match '纪律 N ·' in R1 zone, exclude frozen/retracted self-report
canon = re.compile(r'纪律\s*%d\s*·' )
for nid in landable:
    pat = re.compile(r'纪律\s*%d\s*[·•]' % nid)
    hits = []
    for i in range(zone_start, len(rc_lines)):
        line = rc_lines[i]
        if pat.search(line):
            if 'DISC_RECHECK discipline=' in line or 'conclusion=PASS' in line:
                continue  # self-report / frozen摘帽
            hits.append((i + 1, line.strip()))
    out('C11_NATURAL_ID=%d\tHITS=%d\tLINES=%s' % (
        nid, len(hits), ','.join(str(h[0]) for h in hits[:6])))
    for ln, txt in hits[:2]:
        out('C11_NATURAL_ID=%d\tL%d\t%s' % (nid, ln, txt[:200]))
# C7 three branches: find DISC_RECHECK rows whose col6 expression uses prefix
dr = readb(FILES['DISC_RECHECK.tsv']).decode('utf-8', 'replace')
dr_lines = dr.splitlines()
prefixes = {}
for l in dr_lines[1:]:
    p = l.split('\t')
    if len(p) < 6: continue
    expr = p[5].strip()
    key = expr.split('=', 1)[0].strip() if '=' in expr else expr.split(' ', 1)[0]
    prefixes[key] = prefixes.get(key, 0) + 1
out('DISC_RECHECK_EXPR_PREFIX_COUNTS=%s' % sorted(prefixes.items()))
for branch in ('exists', 'bytes=', 'none'):
    data_rows = []
    for l in dr_lines[1:]:
        p = l.split('\t')
        if len(p) >= 6 and p[5].strip().startswith(branch):
            data_rows.append((p[0], p[5].strip()))
    out('C7_BRANCH=%s\tDISC_RECHECK_DATA_ROWS=%d\t%s' % (
        branch, len(data_rows), data_rows[:3]))
    # natural real-line in R14 R1 zone: expression field literally 'exists=' / 'bytes=' / 'none'
    nat = []
    for i in range(zone_start, len(rc_lines)):
        line = rc_lines[i]
        if re.search(r'(校验式|表达式)[^\n]{0,12}' + re.escape(branch), line):
            if 'DISC_RECHECK discipline=' in line or 'conclusion=PASS' in line:
                continue
            nat.append((i + 1, line.strip()))
    out('C7_BRANCH=%s\tR14_NATURAL_REAL_ROWS=%d\tLINES=%s' % (
        branch, len(nat), ','.join(str(h[0]) for h in nat[:6])))
    for ln, txt in nat[:2]:
        out('C7_BRANCH=%s\tL%d\t%s' % (branch, ln, txt[:200]))

# ---- 6. FACT_INDEX pointer recheck ----
out('\n===== SECTION 6: FACT_INDEX_CURRENT POINTER =====')
ptr = readb(FILES['FACT_INDEX_CURRENT.md']).decode('utf-8', 'replace')
def field(label):
    m = re.search(r'^\|\s*' + re.escape(label) + r'\s*\|\s*([^|]+?)\s*\|', ptr, re.M)
    return m.group(1).strip() if m else None
vd = field('版本目录'); rel = field('相对路径')
sha_decl = field('sha256'); bytes_decl = field('字节数')
out('PTR_VERSION_DIR=%s' % vd)
out('PTR_RELPATH=%s' % rel)
out('PTR_SHA_DECL=%s' % sha_decl)
out('PTR_BYTES_DECL=%s' % bytes_decl)
if rel:
    full = os.path.join(ROOT, rel.replace('\\', '/'))
    out('PTR_FULLPATH=%s' % full)
    out('PTR_EXISTS=%s' % os.path.exists(full))
    if os.path.exists(full):
        rp = os.path.realpath(full)
        st = os.stat(full)
        b = readb(full)
        out('PTR_REALPATH=%s' % rp)
        out('PTR_INODE=%d' % st.st_ino)
        out('PTR_SHA_ONDISK=%s' % sha(b))
        out('PTR_BYTES_ONDISK=%d' % len(b))
        out('PTR_SHA_MATCH=%s' % (sha(b) == sha_decl))
        out('PTR_BYTES_MATCH=%s' % (len(b) == int(bytes_decl) if bytes_decl and bytes_decl.isdigit() else 'NA'))
        out('PTR_DIR_CONSISTENCY=%s' % (vd in rp))
        out('PTR_IS_V657=%s' % ('V657' in vd or 'V657' in rp))

# ---- 7. positive/negative controls ----
out('\n===== SECTION 7: POSITIVE/NEGATIVE CONTROLS =====')
# positive: known C16 values and C19/C20 ok lines
for k, v in ((348, 13706), (350, 12664), (474, 1301)):
    actual = c16.get(k) if c16 else None
    out('POS_C16_FLOORS[%d]=%s EXPECTED=%s MATCH=%s' % (k, actual, v, actual == v))
for l in gate_lines:
    if l.startswith(('C19 fact-layer link:', 'C20 three-way ledger path:')):
        out('POS_GATE_LINE=' + l)
# negative: id 999999
id999 = '999999'
dr_hits = sum(1 for l in dr_lines if l.split('\t')[0].strip() == id999)
un_hits = sum(1 for l in unver.splitlines() if l.split('\t')[0].strip() == id999)
rc_hits = sum(1 for l in rc_lines if re.search(r'纪律\s*999999\b', l))
out('NEG_ID999999_DISC_RECHECK_ROWS=%d' % dr_hits)
out('NEG_ID999999_DISC_UNVERIFIABLE_ROWS=%d' % un_hits)
out('NEG_ID999999_R14_DISCIPLINE_LINES=%d' % rc_hits)
out('NEG_ID999999_VERDICT=%s' % ('NOT_FOUND' if (dr_hits + un_hits + rc_hits) == 0 else 'FOUND'))
bad = os.path.join(ROOT, 'NO_SUCH_PATH_S423_R423_C')
out('NEG_PATH_EXISTS=%s' % os.path.exists(bad))
out('NEG_PATH_VERDICT=%s' % ('NOT_FOUND' if not os.path.exists(bad) else 'FOUND'))

out('\nEND_TS=' + time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
out('===== END ONE-SHOT EVIDENCE =====')
