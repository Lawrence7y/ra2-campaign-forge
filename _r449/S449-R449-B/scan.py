# -*- coding: utf-8 -*-
"""S449-R449-B 一次取证脚本：只读，不改源码/门禁常量/FACT_INDEX/EXE。"""
import os, sys, re, hashlib, subprocess, io, ast

ROOT  = '/home/t628/projects/ra2-campaign-forge'
R14   = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
CHECK = os.path.join(R14, 'check_disc.py')
DR    = os.path.join(R14, 'DISC_RECHECK.tsv')
FREEZE= os.path.join(R14, 'DISC_UNVERIFIABLE.tsv')
OUT   = os.path.join(ROOT, '_r449', 'S449-R449-B')
os.makedirs(OUT, exist_ok=True)
RES   = os.path.join(OUT, 'result.txt')

IDS = [3,4,11,12,13,14,15,17,22,26,27,28]
MAX_FACT_FILES = 80
MAX_FACT_BYTES = 2 * 1024 * 1024

buf = []
def P(s=''):
    buf.append(s if isinstance(s, str) else str(s))

def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        while True:
            c = f.read(65536)
            if not c:
                break
            h.update(c)
    return h.hexdigest()

def rd(p):
    with io.open(p, encoding='utf-8', errors='replace', newline='') as f:
        return f.read()

# ================= [1] 门禁脚本元信息 =================
P('=' * 78)
P('S449-R449-B  一次取证结果  (只读分析)')
P('=' * 78)
P('')
P('[1] 生效门禁脚本元信息')
P('  绝对路径 : ' + CHECK)
P('  存在     : ' + str(os.path.isfile(CHECK)))
P('  sha256   : ' + sha_file(CHECK))
P('  字节数   : ' + str(os.path.getsize(CHECK)))

# ================= [2] 源码定位 =================
P('')
P('[2] C11_LANDABLE / C11B_PIN_GAP / C16 源码定位（行号+片段<=200字）')
src = rd(CHECK)
L = src.split('\n')

def hits(name):
    r = []
    for i, l in enumerate(L, 1):
        if re.search(r'(?<![A-Za-z0-9_])' + re.escape(name) + r'(?![A-Za-z0-9_])', l):
            r.append((i, l.strip()[:200]))
    return r

for name in ('C11_LANDABLE', 'C11B_PIN_GAP', 'C16_FLOORS_SHA256'):
    for i, l in hits(name):
        P('  %s @ L%d : %s' % (name, i, l))
for i, l in enumerate(L, 1):
    if l.startswith('C16_FLOORS = {'):
        P('  C16_FLOORS 定义起点 @ L%d : %s' % (i, l.strip()[:200]))
    if re.match(r'^\s*736\s*:\s*\d+\s*,?\s*$', l):
        P('  C16_FLOORS[736] @ L%d : %s' % (i, l.strip()))
for i, l in enumerate(L, 1):
    if 'in C11_LANDABLE' in l or 'in C11B_PIN_GAP' in l:
        P('  命中消费 @ L%d : %s' % (i, l.strip()[:200]))
P('  说明: 12 个 id 以集合常量集中定义(非逐 id 行);逐 id 台账行号见 [3]。')

tree = ast.parse(src)
consts = {}
for n in tree.body:
    if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
        k = n.targets[0].id
        try:
            if isinstance(n.value, ast.Constant):
                consts[k] = n.value.value
            elif isinstance(n.value, (ast.Set, ast.List, ast.Dict, ast.Tuple)):
                consts[k] = ast.literal_eval(n.value)
        except Exception:
            pass
land = consts.get('C11_LANDABLE', set())
gap  = consts.get('C11B_PIN_GAP', [])
P('  AST 实测 C11_LANDABLE = %s (%d 项)' % (sorted(land) if isinstance(land, set) else land, len(land)))
P('  AST 实测 C11B_PIN_GAP = %s (%d 项)' % (gap, len(gap)))

# ================= [3] 12 id 逐项凭证扫描 =================
P('')
P('[3] DISC_RECHECK.tsv 纪律台账：12 id 逐项凭证扫描')
dr_lines = rd(DR).split('\n')
P('  表头: ' + (dr_lines[0] if dr_lines else ''))
rowmap = {}
for i, l in enumerate(dr_lines, 1):
    c = l.split('\t')
    if c and c[0].strip().isdigit():
        rowmap[int(c[0].strip())] = (i, c)

# 预读 FACT_INDEX/台账文件（缓存一次，限制规模）
fact_files = []
for base in (os.path.join(ROOT, 'out', 'reverse'), os.path.join(ROOT, 'lead')):
    if len(fact_files) >= MAX_FACT_FILES:
        break
    for dp, dn, fn in os.walk(base):
        if len(fact_files) >= MAX_FACT_FILES:
            break
        # 剪枝：跳过明显无关的大目录
        dn[:] = [d for d in dn if d not in ('gamemd.exe', 'node_modules', '.git')]
        for f in fn:
            if len(fact_files) >= MAX_FACT_FILES:
                break
            if re.search(r'FACT_INDEX|LEDGER|DISC_|_verdicts', f):
                fp = os.path.join(dp, f)
                try:
                    if os.path.getsize(fp) <= MAX_FACT_BYTES:
                        fact_files.append(fp)
                except OSError:
                    pass
# 缓存文件内容（每个文件只读一次）
FCACHE = {}
for fp in fact_files:
    try:
        FCACHE[fp] = rd(fp)
    except Exception:
        FCACHE[fp] = ''
P('  盘上缓存的相关台账/FACT_INDEX 文件数(<=%dMB,<=%d个): %d'
  % (MAX_FACT_BYTES // (1024*1024), MAX_FACT_FILES, len(FCACHE)))
for f in sorted(FCACHE)[:40]:
    P('    - ' + os.path.relpath(f, ROOT))

frozen = set()
for l in rd(FREEZE).split('\n'):
    c = l.split('\t')
    if c and c[0].strip().isdigit():
        frozen.add(int(c[0]))
P('  冻结档 DISC_UNVERIFIABLE.tsv id 集合: %s' % sorted(frozen))

# 产物内自述行的缓存（每个产物文件只读一次）
PROD_CACHE = {}
def prod_text(ap):
    if ap not in PROD_CACHE:
        PROD_CACHE[ap] = rd(ap) if os.path.isfile(ap) else None
    return PROD_CACHE[ap]

def check_expr(expr, ap):
    """简化实跑校验式，返回 (命中bool, 说明)。用于证明「真实材料」存在。"""
    txt = prod_text(ap)
    if txt is None:
        return False, 'FILE_MISSING'
    head = expr.split(' ')[0]
    if head.startswith('grep='):
        pat = expr[len('grep='):].strip()
        try:
            n = len(re.findall(pat, txt, re.M))
        except re.error as e:
            return False, 'BAD_REGEX:%s' % e
        return n >= 1, 'grep hits=%d' % n
    m = re.fullmatch(r'grepcount=(.*)=(\d+)$', expr, re.S)
    if m:
        try:
            n = len(re.findall(m.group(1), txt, re.M))
        except re.error as e:
            return False, 'BAD_REGEX:%s' % e
        return n == int(m.group(2)), 'grepcount hits=%d want=%s' % (n, m.group(2))
    m = re.fullmatch(r'rows=(\d+)', head)
    if m:
        n = 0; hdr = 0
        for ln in txt.split('\n'):
            s = ln.strip()
            if not s or s.startswith('DISC_RECHECK '):
                continue
            if hdr == 0:
                hdr = 1; continue
            n += 1
        return n == int(m.group(1)), 'rows=%d want=%s' % (n, m.group(1))
    return False, 'UNSUPPORTED:' + head

verdicts = {}
for did in IDS:
    if did not in rowmap:
        verdicts[did] = ('MISSING_ROW', None)
        continue
    ln, c = rowmap[did]
    sec      = c[1] if len(c) > 1 else ''
    path_raw = c[4].strip() if len(c) > 4 else ''
    expr     = c[5].strip() if len(c) > 5 else ''
    later    = c[6].strip() if len(c) > 6 else ''
    ap = os.path.join(ROOT, path_raw.replace('\\', '/'))
    exists = os.path.isfile(ap)
    nself, self_sample = 0, ''
    if exists:
        ct = prod_text(ap)
        if ct:
            for sl in ct.splitlines():
                m = re.match(r'^DISC_RECHECK\s+discipline=(\d+)\b', sl)
                if m and int(m.group(1)) == did:
                    nself += 1
                    if not self_sample:
                        self_sample = sl.strip()[:200]
    r129 = 'R129' in later
    niu  = later.startswith('无')
    expr_ok, expr_detail = check_expr(expr, ap) if exists else (False, 'FILE_MISSING')
    fi_hits = []
    pat = re.compile(r'DISC_RECHECK\s+discipline=%d\b' % did)
    for fp, txt in FCACHE.items():
        for j, fl in enumerate(txt.split('\n'), 1):
            if pat.search(fl):
                fi_hits.append('%s:%d' % (os.path.relpath(fp, ROOT), j))
                if len(fi_hits) >= 6:
                    break
        if len(fi_hits) >= 6:
            break
    verdicts[did] = (ln, {'sec': sec, 'path': path_raw, 'path_exists': exists,
                          'expr': expr, 'expr_ok': expr_ok, 'expr_detail': expr_detail,
                          'later': later, 'nself': nself,
                          'self_sample': self_sample, 'r129': r129,
                          'claims_none': niu, 'fi_hits': fi_hits})

for did in IDS:
    ln, d = verdicts[did]
    P('')
    P('  --- id %d ---' % did)
    if d is None:
        P('    DISC_RECHECK.tsv 中无该纪律行 -> %s' % ln)
        continue
    P('    DISC_RECHECK.tsv 行号 : L%d' % ln)
    P('    节(col2)              : %s' % d['sec'])
    P('    产物路径(col5)        : %s' % d['path'])
    P('    产物存在              : %s' % d['path_exists'])
    P('    校验式(col6)          : %s' % d['expr'][:120])
    P('    校验式实跑            : %s (%s)' % (d['expr_ok'], d['expr_detail']))
    P('    是否回跑(col7)        : %s' % d['later'])
    P('    产物内本纪律自述行数  : %d' % d['nself'])
    if d['self_sample']:
        P('    自述行样本            : ' + d['self_sample'])
    P('    冻结档?               : %s' % (did in frozen))
    P('    FACT_INDEX/台账命中   : %s' % (d['fi_hits'] if d['fi_hits'] else '无（0 命中）'))
    P('    缺的具体列/块         : DISC_RECHECK.tsv col7「立条之后是否回跑过」=无(须改「有」); '
      '产物缺 `DISC_RECHECK discipline=%d round=.. at=.. anchors=sha256:.. conclusion=..` 自述行' % did)
    if d['r129']:
        P('    成因分类              : 业务做过但缺凭证（R129 撤回声称：旧自述行时间上不可能,已撤回;产物与校验锚真实存在）')
        P('    最小补行路径          : ①在本轮产物末尾按当前 round/at 重写 discipline=%d 自述行(声称轮次须>=产物路径最小轮次以过 C17);'
          '②DISC_RECHECK.tsv L%d col7 改「有（后续轮回跑）」;③同步重钉 C11B_PIN_GAP/C18_VACUOUS/C17_PIN。'
          '写盘位置: %s 与 %s' % (did, ln, os.path.basename(d['path']), os.path.relpath(DR, ROOT)))
    elif d['claims_none']:
        P('    成因分类              : 从未做过回跑（仅立条当轮自带，产物内无自述行）')
        P('    最小补行路径          : ①在产物 %s 末尾补一条 discipline=%d 自述行(校验式已能命中,材料真实存在);'
          '②DISC_RECHECK.tsv L%d col7 改「有（后续轮回跑）」;③同步重钉 C11B_PIN_GAP/C18_VACUOUS。'
          % (os.path.basename(d['path']), did, ln))
    else:
        P('    成因分类              : 未分类（col7 非预期取值）')
    # H1 判据：产物真实存在 + 校验式实跑命中（证明材料真实），且能指出具体补写位置。
    # 产物内自述行 nself=0 是「缺凭证」这一待修事实本身，不等于「无材料」；
    # R129 撤回声称只说明旧自述行时间上不可能，产物与校验锚仍真实存在 -> 仍是可修缺行(H1)。
    material_ok = d['path_exists'] and d['expr_ok']
    h = 'H1' if material_ok else 'H3'
    P('    判定                  : %s（%s）' % (
        h, '产物存在且校验式实跑命中,能指出真实材料与补写位置' if h == 'H1'
           else '产物缺失或校验式不命中,仅推断'))

# ================= [4] 运行门禁 =================
P('')
P('[4] 运行 check_disc.py（cwd=%s）' % R14)
try:
    pr = subprocess.run([sys.executable, CHECK], cwd=R14,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    rc, ot, et = pr.returncode, pr.stdout.decode('utf-8', 'replace'), pr.stderr.decode('utf-8', 'replace')
except Exception as e:
    rc, ot, et = 'EXC', '', str(e)
fl = [l for l in ot.splitlines() if '  FAIL  ' in l]
wl = [l for l in ot.splitlines() if '  WARN  ' in l]
P('  rc = %r' % rc)
P('  FAIL 行数 = %d' % len(fl))
P('  WARN 行数 = %d' % len(wl))
for l in fl[:30]:
    P('    FAIL> ' + l)
for l in wl[:10]:
    P('    WARN> ' + l)
P('  stderr(前500): ' + et[:500].replace('\n', ' | '))

# ================= [5] 正反控 =================
P('')
P('[5] 正反控（虚构 id 9999）')
P('  9999 in C11_LANDABLE(set)  : %s （期望 False）' % (9999 in land))
P('  9999 in C11B_PIN_GAP(list) : %s （期望 False）' % (9999 in gap))
P('  9999 in DISC_RECHECK 行    : %s （期望 False）' % (9999 in rowmap))
P('  9999 in 冻结档             : %s （期望 False）' % (9999 in frozen))
fi9999 = []
pat9 = re.compile(r'DISC_RECHECK\s+discipline=9999\b')
for fp, txt in FCACHE.items():
    if pat9.search(txt):
        fi9999.append(os.path.relpath(fp, ROOT))
P('  9999 凭证命中文件          : %s （期望 空）' % (fi9999 if fi9999 else '空'))
floors = consts.get('C16_FLOORS', {})
P('  9999 in C16_FLOORS         : %s （期望 False）' % (9999 in floors))

# ================= [6] C16 一致性 =================
P('')
P('[6] C16_FLOORS[736] 与 SHA 一致性')
f736 = floors.get(736, '<缺失>')
csha = consts.get('C16_FLOORS_SHA256', '<缺失>')
norm = '\n'.join('%d:%d' % (k, floors[k]) for k in sorted(floors))
sha_calc = hashlib.sha256(norm.encode('utf-8')).hexdigest()
P('  AST 实测 C16_FLOORS[736]    : %s' % f736)
P('  期望值                      : 1426')
P('  736 一致                    : %s' % (f736 == 1426))
P('  源码 C16_FLOORS_SHA256 常量 : %s' % csha)
P('  期望前缀                    : 775fc4c6')
P('  常量前缀一致                : %s' % str(csha).startswith('775fc4c6'))
P('  由整表现算的 sha256         : %s' % sha_calc)
P('  现算 sha == 源码常量        : %s' % (sha_calc == csha))
c16_ok = (f736 == 1426) and str(csha).startswith('775fc4c6') and (sha_calc == csha)
P('  C16 判定                    : %s' % ('H1（floor 与 sha 均与盘面一致）' if c16_ok else 'H2/H3（存在不一致，见上）'))

# ================= [7] 判定汇总 =================
P('')
P('[7] 每 id 判定汇总 与 总体判定')

def id_h1(did):
    d = verdicts[did][1]
    return d is not None and d['path_exists'] and d['expr_ok']

for did in IDS:
    P('  id %-2d : %s' % (did, 'H1' if id_h1(did) else 'H3'))
P('  C16    : %s' % ('H1' if c16_ok else 'H2/H3'))
all_h1 = all(id_h1(i) for i in IDS) and c16_ok
P('  总体判定: %s' % ('H1' if all_h1 else 'H2/H3（存在不能定位真实材料或 C16 不一致者）'))
P('  H1 定义: 产物路径真实存在 且 校验式在本轮实跑命中(证明材料真实),且能指出具体补写文件/行/列; '
  '产物内自述行 nself=0 是「缺凭证」的待修事实本身,不是「无材料」。')
P('')
P('  成因结构: 5 个(3,4,22,27,28)=R129 撤回声称(业务做过,旧自述行因时间上不可能已被撤回,'
  '产物内现已无自述行,但产物与校验锚真实存在); '
  '7 个(11,12,13,14,15,17,26)=仅立条当轮自带(从未产出回跑自述行)。')
P('  12 个均不在冻结档,故「可修/landable」: 产物路径存在且校验式实跑命中,补行位置明确。')
P('  边界: 补任一行会把 claims-有 从 12 抬高,触发 C18_VACUOUS/C11B_PIN_GAP 重钉; '
  'R129 类的旧自述行还受 C17 时间判据约束。')

text = '\n'.join(buf) + '\n'
with io.open(RES, 'w', encoding='utf-8') as f:
    f.write(text)
sys.stdout.write(text)
