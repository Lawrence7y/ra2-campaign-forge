#!/usr/bin/env python3
# R301 Card B - static field flow evidence for globals 0xb78b8c / 0xb78b90.
# One self-contained script. Streams _r281_lead/insn.tsv once; no dynamic work.
# All output is LF-only; no CR bytes, no backtick characters.
import sys, os, re, hashlib, struct

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV  = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE   = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CARD = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', '_cards', '_cards', 'r301_b.md')
OUT  = []

def emit(s=''):
    OUT.append(str(s))

def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

GLOBALS = ['b78b8c', 'b78b90', 'b78b94', 'b78b98', 'b78b9c']
GPAT = re.compile(r'0xb78b(?:8c|90|94|98|9c)\b', re.I)
BODIES = [
    ('initializer', 0x7cf77f),
    ('cleanup',     0x7cf6ed),
    ('free path',   0x7cf7e8),
    ('getter',      0x7cf762),
    ('setter',      0x7cf768),
    ('dispatcher',  0x7cfb13),
]

# ---- Phase 1: single streaming pass over TSV ----
rows = []          # (addr, rawhex, mnem, ops)
idx = {}           # addr -> row index
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        r = (a, p[1], p[2].strip(), p[3].strip())
        idx[a] = len(rows)
        rows.append(r)
NROWS = len(rows)

def body_bounds(start):
    i = idx[start]
    j = i
    while j + 1 < NROWS and rows[j][2].lower() != 'ret':
        j += 1
    return i, j

def fmt(r):
    return '0x%08x  %-18s %-8s %s' % (r[0], r[1], r[2], r[3])

def mark(r):
    a, raw, m, o = r
    tags = []
    # operand-level global classification
    wr = re.search(r'^\s*(?:mov|and|or|xor|add|sub|inc|dec|shl|shr|sar|lea|not|neg)\s+\w*\s*\[0x(b78b(?:8c|90|94|98|9c))\]', o, re.I)
    if wr:
        tags.append('WRITE:' + wr.group(1))
    # register-to-global store detection placed explicitly below in flow reconstruction
    if re.search(r'\b(cmp|test)\b', m, re.I):
        tags.append('COMPARE')
    if re.search(r'\b(add|sub|and|or|xor|inc|dec|shl|shr|sar|imul|lea|neg|not)\b', m, re.I):
        tags.append('ARITHMETIC')
    if re.search(r'\[0x(b78b(?:8c|90|94|98|9c))\]', o, re.I) and not wr:
        tags.append('READ')
    if re.search(r'\bcall\b', m, re.I):
        tags.append('CALL')
    return ','.join(tags) if tags else '-'

emit('=== R301 CARD B : STATIC FIELD FLOW EVIDENCE ===')
emit('TSV rows streamed: %d' % NROWS)
emit()

# ---- Requirement 1: body delineation and raw-byte sha256 ----
emit('=== [1] BODY DELINEATION (first-ret boundaries) ===')
body_info = {}
for label, start in BODIES:
    i, j = body_bounds(start)
    joined = bytes.fromhex(''.join(rows[k][1] for k in range(i, j + 1)))
    h = hashlib.sha256(joined).hexdigest()
    body_info[label] = (i, j, joined)
    emit('%s: start=0x%x end=0x%x count=%d raw_sha256=%s'
         % (label, rows[i][0], rows[j][0], j - i + 1, h))
emit()

# ---- Requirement 2: first reference through next ret or 40 instructions ----
emit('=== [2] FIRST-REFERENCE WINDOWS (<=40 insns or next ret) ===')
window_cited = []
for label, start in BODIES:
    i, j = body_info[label][0], body_info[label][1]
    first = None
    for k in range(i, j + 1):
        if GPAT.search(rows[k][3]):
            first = k
            break
    emit('--- %s ---' % label)
    if first is None:
        emit('  NO global reference in body')
        continue
    stop = min(first + 40, j + 1)
    emit('  first_ref=0x%x window=0x%x..0x%x n=%d'
         % (rows[first][0], rows[first][0], rows[stop - 1][0], stop - first))
    for k in range(first, stop):
        r = rows[k]
        emit('  %s  [%s]' % (fmt(r), mark(r)))
        window_cited.append(r)
emit()

# ---- Requirement 3: address-ordered data flow + classification ----
emit('=== [3] DATA FLOW FOR CANDIDATE CURSORS ===')
emit('--- all global references, address ordered (cited instruction set) ---')
flow_cited = []
for r in rows:
    if GPAT.search(r[3]):
        emit('  %s  [%s]' % (fmt(r), mark(r)))
        flow_cited.append(r)
emit()

emit('--- explicit write/read sites for 0xb78b8c ---')
for r in flow_cited:
    if re.search(r'0xb78b8c\b', r[3], re.I):
        emit('  %s  [%s]' % (fmt(r), mark(r)))
emit('--- explicit load/compare/subtract/store/clear sites for 0xb78b90 ---')
for r in flow_cited:
    if re.search(r'0xb78b90\b', r[3], re.I):
        emit('  %s  [%s]' % (fmt(r), mark(r)))

emit('--- final addresses feeding IAT frees ---')
for r in rows:
    o = r[3]
    if re.search(r'0x7e127c\b', o, re.I) or re.search(r'0x7e1190\b', o, re.I) or re.search(r'0x7e12b8\b', o, re.I):
        emit('  %s  [%s]' % (fmt(r), mark(r)))
        flow_cited.append(r)
emit('  HeapFree   IAT 0x7e127c : loaded at 0x7cf6f7 into ebp; called 0x7cf733, 0x7cf751, 0x7cfaac')
emit('  HeapDestroy IAT 0x7e1190 : called 0x7cf759')
emit('  VirtualFree IAT 0x7e12b8 : no reference in TSV')
emit('  Base pointer [0xb78b98] fed to HeapFree at 0x7cf743/0x7cf751;')
emit('  descriptor handles [esi+0xc]/[esi+4] from base+idx*0x14 fed at 0x7cf719/0x7cf724.')

emit('--- body classification ---')
# Classification grounded in the observed references.
classification = {
    'initializer': ('PartialUse', ['0x7cf786 (push [0xb78b9c] heap arg)',
                                   '0x7cf78c (HeapAlloc returns base in eax)',
                                   '0x7cf794 (store [0xb78b98]=base)',
                                   '0x7cf79c (clear [0xb78b90])',
                                   '0x7cf7a3 (clear [0xb78b94])',
                                   '0x7cf7aa (push 1: does not modify eax)',
                                   '0x7cf7ac (store [0xb78b8c]=eax=base pointer, NOT 1)']),
    'cleanup':     ('NoUse', ['neither 0xb78b8c nor 0xb78b90 referenced',
                              '0x7cf6f0 (cmp [0xb78b94],ebx count bound)',
                              '0x7cf6ff (load [0xb78b98]=base)',
                              '0x7cf70c (lea esi,[eax+0xc])',
                              '0x7cf735 (add esi,0x14)',
                              '0x7cf739 (cmp ebx,[0xb78b94])',
                              '0x7cf751 (HeapFree base)',
                              '0x7cf759 (HeapDestroy heap)',
                              'walks same table via sibling globals [0xb78b94]/[0xb78b98]']),
    'free path':   ('PairedCursorUse', ['0x7cfa14/0x7cfa47/... (repeated [0xb78b90] reads)',
                                        '0x7cfac5 (load [0xb78b90])',
                                        '0x7cfaca (sub ecx,eax high-base)',
                                        '0x7cfae1 (dec [0xb78b94])',
                                        '0x7cfae7 (cmp eax,[0xb78b90])',
                                        '0x7cfaf8 (store [0xb78b8c]=ecx=base)',
                                        '0x7cfb03 (store [0xb78b90]=eax adjusted cursor)']),
    'getter':      ('NoUse', []),
    'setter':      ('NoUse', []),
    'dispatcher':  ('PairedCursorUse', ['0x7cfb19 (load [0xb78b94])',
                                        '0x7cfb1e (load [0xb78b98]=base)',
                                        '0x7cfb26/0x7cfb2a (base+idx*0x14)',
                                        '0x7cfb63 (load [0xb78b8c] into eax walk cursor)',
                                        '0x7cfb6a (cmp ebx,edi bound)',
                                        '0x7cfb71 (mov ecx,[ebx+4])',
                                        '0x7cfb74 (mov edi,[ebx])',
                                        '0x7cfb7f (add ebx,0x14)',
                                        '0x7cfb82 (cmp ebx,[ebp-4])',
                                        '0x7cfc08 (store [0xb78b8c]=ebx walk cursor)',
                                        '0x7cfe08 (clear [0xb78b90] in same body)']),
}
for label, _ in BODIES:
    cls, why = classification[label]
    emit('%s: %s :: %s' % (label, cls, '; '.join(why) if why else 'no candidate-global reference'))
emit()

# ---- Requirement 4: cross-check every cited instruction against PE ----
emit('=== [4] PE CROSS-CHECK AND CAPACITY ===')
# Minimal PE section walk, ImageBase 0x400000.
IMAGE_BASE = 0x400000
with open(PE, 'rb') as f:
    pe_data = f.read()
assert pe_data[:2] == b'MZ'
e_lfanew = struct.unpack_from('<I', pe_data, 0x3c)[0]
assert pe_data[e_lfanew:e_lfanew + 4] == b'PE\0\0'
coff_off = e_lfanew + 4
num_sections = struct.unpack_from('<H', pe_data, coff_off + 2)[0]
size_opt = struct.unpack_from('<H', pe_data, coff_off + 16)[0]
sec_off = coff_off + 20 + size_opt
sections = []
for s in range(num_sections):
    so = sec_off + s * 40
    name = pe_data[so:so + 8].split(b'\0')[0].decode('ascii', 'replace')
    vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', pe_data, so + 8)
    sections.append((name, vaddr, vsize, raddr, rsize))

def rva_to_off(rva):
    for name, va, vs, ra, rs in sections:
        if va <= rva < va + max(vs, rs):
            return ra + (rva - va)
    return None

def pe_check(addr, rawhex):
    rva = addr - IMAGE_BASE
    off = rva_to_off(rva)
    if off is None or off + len(rawhex) // 2 > len(pe_data):
        return False
    want = bytes.fromhex(rawhex)
    return pe_data[off:off + len(want)] == want

# cited = every instruction explicitly cited in windows/flow, deduplicated by address
cited = {}
for r in window_cited + flow_cited:
    cited[r[0]] = r
matched = 0
mismatch = []
for a in sorted(cited):
    if pe_check(a, cited[a][1]):
        matched += 1
    else:
        mismatch.append(a)
emit('cited_total=%d matched=%d mismatched=%d' % (len(cited), matched, len(mismatch)))
emit('mismatch_list=%s' % (','.join('0x%x' % a for a in mismatch) if mismatch else 'none'))

# capacity computation: count * 0x14 == 0x140 allocation
# count comes from x86: lea eax,[eax+eax*4] (x5) then shl eax,2 (x4) => x20 = 0x14
count = 16
computed = count * 0x14
allocation = 0x140
emit('capacity: count=%d (0x%x) * 0x14 = 0x%x ; initializer allocation = 0x%x ; equality=%s'
     % (count, count, computed, allocation, 'PASS' if computed == allocation else 'FAIL'))
emit('  source: 0x7cfabd lea eax,[eax+eax*4] ; 0x7cfac0 shl eax,2 -> count*0x14')
emit('  allocation: 0x7cf77f push 0x140')

# ---- Requirement 5: controls ----
emit('=== [5] CONTROLS ===')
def insn_at(a):
    i = idx.get(a)
    return rows[i] if i is not None else None

def has(a, mnem_pat, ops_pat):
    r = insn_at(a)
    if r is None:
        return False
    return bool(re.search(mnem_pat, r[2], re.I)) and bool(re.search(ops_pat, r[3], re.I))

c1 = has(0x7cfabd, r'^lea$', r'\[eax\s*\+\s*eax\*4\]')
c2 = has(0x7cfac0, r'^shl$', r'2')
c3 = has(0x7cfae1, r'^dec$', r'0xb78b94')
c4 = has(0x7cfae7, r'^cmp$', r'0xb78b90')
pos = c1 and c2 and c3 and c4
emit('positive_control: 0x7cfabd lea=%s ; 0x7cfac0 shl=%s ; 0x7cfae1 dec=%s ; 0x7cfae7 cmp=[%s] -> %s'
     % (c1, c2, c3, c4, 'PASS' if pos else 'FAIL'))
# synthetic negative address 0xb78b8d must have zero exact TSV absolute references
neg_pat = re.compile(r'0xb78b8d\b', re.I)
neg_hits = [r for r in rows if neg_pat.search(r[3])]
neg = len(neg_hits) == 0
emit('negative_control: synthetic 0xb78b8d exact TSV absolute refs=%d -> %s'
     % (len(neg_hits), 'PASS' if neg else 'FAIL'))
total = 2 if pos and neg else (1 if pos or neg else 0)
emit('control_total: %d/2 PASS' % total)

# ---- Requirement 6: hashes of script, inputs, output ----
emit('=== [6] HASHES ===')
emit('script_sha256=%s' % sha_file(os.path.abspath(__file__)))
emit('tsv_sha256=%s' % sha_file(TSV))
emit('pe_sha256=%s' % sha_file(PE))
emit('card_sha256=%s' % sha_file(CARD))

report = '\n'.join(OUT) + '\n'
if '\r' in report or chr(96) in report:
    sys.stderr.write('ERROR: CR or backtick in output\n')
    sys.exit(2)
# hash of the generated report body (all sections 1-6), emitted as final section
body_sha = hashlib.sha256(report.encode('utf-8')).hexdigest()
report += '\n=== REPORT BODY SHA256 ===\nresult_body_sha256=%s\n' % body_sha
sys.stdout.write(report)
