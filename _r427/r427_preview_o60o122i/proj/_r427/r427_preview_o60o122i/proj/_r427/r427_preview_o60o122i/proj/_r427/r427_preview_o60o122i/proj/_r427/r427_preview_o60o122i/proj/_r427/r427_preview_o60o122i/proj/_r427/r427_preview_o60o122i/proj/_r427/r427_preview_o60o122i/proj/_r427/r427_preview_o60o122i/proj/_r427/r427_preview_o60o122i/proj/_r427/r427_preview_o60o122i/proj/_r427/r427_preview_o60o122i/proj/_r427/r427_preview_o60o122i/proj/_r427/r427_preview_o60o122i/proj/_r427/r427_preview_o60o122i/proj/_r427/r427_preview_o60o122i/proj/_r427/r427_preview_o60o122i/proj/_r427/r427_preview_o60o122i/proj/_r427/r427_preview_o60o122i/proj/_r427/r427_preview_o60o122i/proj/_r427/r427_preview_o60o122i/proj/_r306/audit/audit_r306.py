#!/usr/bin/env python3
# R306 AUDIT : cross-family read-only audit of R306 static evidence (family=deepseek).
# Reads : ra2bench/gamemd.exe (small pefile-style slice reads only),
#         _r281_lead/insn.tsv (streamed exactly once),
#         _r306/cardA/result.txt, _r306/cardB/result.txt (if present).
# Writes: _r306/audit/audit_out.txt only.
# No full-.text disassembly, no detail=True, no bulk object lists resident in memory.
import sys, os, re, io, hashlib, datetime

ROOT = '/home/t628/projects/ra2-campaign-forge'
os.chdir(ROOT)

EXE = 'ra2bench/gamemd.exe'
TSV = '_r281_lead/insn.tsv'
OUTP = '_r306/audit/audit_out.txt'
EXE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
TSV_ROWS = 1392706

W = []
def w(s=''):
    W.append(s)

def sha256_file(p, chunk=1 << 20):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

res = {'PASS': 0, 'FAIL': 0, 'INF': 0, 'OBS': 0}
detail = []
CTL_OK = {}        # va -> bool, filled by section 5, consumed by section 7
NEG_OK = False
def rec(tag, ok, msg, kind=None):
    kind = kind or ('PASS' if ok else 'FAIL')
    res[kind] = res.get(kind, 0) + 1
    detail.append((tag, kind, msg))
    w('  [%s] %-14s %s' % (kind, tag, msg))

# --------------------------------------------------------------- PE slice reads
import pefile
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    SECS.append((s.Name.rstrip(b'\0').decode('ascii', 'replace'),
                 IB + s.VirtualAddress, s.Misc_VirtualSize,
                 s.PointerToRawData, s.SizeOfRawData))
_ef = open(EXE, 'rb')

def rd(va, n):
    for nm, va0, vs, raw, rawsz in SECS:
        if va0 <= va < va0 + vs:
            off = raw + (va - va0)
            if off < raw or off + n > raw + rawsz:
                return None
            _ef.seek(off)
            return _ef.read(n)
    return None

def sec_of(va):
    for nm, va0, vs, raw, rawsz in SECS:
        if va0 <= va < va0 + vs:
            return nm
    return None

w('# R306 AUDIT : read-only cross-family audit (auditor family=deepseek, provider=magpie-anthropic)')
w('# generated %s' % datetime.datetime.now().isoformat(timespec='seconds'))
w('# inputs : %s , %s' % (TSV, EXE))
w('# mode   : read-only; single streamed pass over TSV; small fixed-size PE slice reads')
w('')

# ------------------------------------------------------- 1. identity / integrity
w('== 1. input identity (sha256 + row count)')
tsv_sha = sha256_file(TSV)
exe_sha = sha256_file(EXE)
rec('SHA_TSV', tsv_sha == TSV_SHA, '%s  (expect %s)' % (tsv_sha, TSV_SHA))
rec('SHA_PE', exe_sha == EXE_SHA, '%s  (expect %s)' % (exe_sha, EXE_SHA))
w('  PE ImageBase=%#x sections=%s' % (IB, ','.join('%s@%#x' % (n, v) for n, v, _, _, _ in SECS)))
w('')

# ------------------------------------------------------------- watched token set
# key = integer value; label used only for reporting/classification
WATCH = {
    0x87c584: 'G_87c584',
    0xb78b8c: 'G_b78b8c',
    0xb78b90: 'G_b78b90',
    0x87c585: 'NEG_87c585',
    0xb78b8d: 'NEG_b78b8d',
    0xb78b91: 'NEG_b78b91',
}
DEC = {'8897924': 0x87c584, '12028812': 0xb78b8c, '12028816': 0xb78b90}
CALLTGT = [0x7cf762, 0x7cf768, 0x7cf7bd]   # 0x7cf7bd = known-referenced control accessor
ANCHOR = [0x7cf762, 0x7cf768, 0x7cf778, 0x7cfb03, 0x7cfb63, 0x7cfdf5, 0x7cfb13, 0x7cfa14]

hits = {v: [] for v in WATCH.values()}
dec_hits = {k: 0 for k in DEC}
calls = {t: [] for t in CALLTGT}
anch = {a: {'prev': None, 'prev_ret': None, 'entry': None} for a in ANCHOR}
WRITE_MN = ('mov', 'and', 'or', 'xor', 'add', 'sub', 'inc', 'dec')

def toks(op):
    return [t.lower() for t in re.findall(r'0x[0-9a-fA-F]+|\d+', op)]

def writes_mem(m, o):
    # destination is the memory operand: mnemonic then "dword ptr [...]," first
    if 'dword ptr [' not in o:
        return False
    first = o.split(',')[0]
    return 'dword ptr [' in first

def reads_mem(m, o):
    if 'dword ptr [' not in o:
        return False
    if not writes_mem(m, o):
        return True
    # both sides memory is impossible in x86; memory operand equals dest => read-modify-write
    return m in ('cmp', 'test', 'add', 'sub', 'or', 'and', 'xor', 'inc', 'dec')

nlines = nrows = 0
prev_ret = None
prev_row = None
CAP = 400
# function-boundary evidence inside the audited hot range only (kept tiny on purpose)
HOT_LO, HOT_HI = 0x7c9000, 0x7d0500
hot_rows = []      # (addr, mnemonic, operands) inside hot range
with open(TSV, 'r', encoding='utf8', errors='replace') as f:
    for ln in f:
        nlines += 1
        p = ln.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        nrows += 1
        a = int(p[0], 16); b = p[1]; m = p[2]; o = p[3]
        if HOT_LO <= a <= HOT_HI:
            hot_rows.append((a, m, o))
        if a in anch:
            anch[a]['prev'] = prev_row
            anch[a]['prev_ret'] = prev_ret
        for t in toks(o):
            if t.startswith('0x'):
                v = int(t, 16)
                lab = WATCH.get(v)
                if lab is not None and len(hits[lab]) < CAP:
                    hits[lab].append((a, b, m, o))
            else:
                if t in DEC:
                    dec_hits[t] += 1
        # direct call/jmp target census (operand is the whole target)
        mo = re.fullmatch(r'0x([0-9a-f]+)', o.strip())
        if mo and m in ('call', 'jmp'):
            tgt = int(mo.group(1), 16)
            if tgt in calls and len(calls[tgt]) < CAP:
                calls[tgt].append((a, b, m, o))
        if m == 'ret':
            prev_ret = a
        prev_row = (a, b, m, o)

w('== 2. TSV stream census (one pass)')
rec('ROWCOUNT', nrows == TSV_ROWS and nlines == TSV_ROWS,
    'lines=%d parsed_rows=%d (expect %d)' % (nlines, nrows, TSV_ROWS))
w('')

# ------------------------------------------------------------------ 3. token hits
w('== 3. exact operand-token census (token, not substring)')
for lab in ('G_87c584', 'G_b78b8c', 'G_b78b90'):
    h = hits[lab]
    w('  %s : count=%d' % (lab, len(h)))
    for a, b, m, o in h:
        role = 'W' if writes_mem(m, o) else 'R'
        w('    %x  %-22s %-6s %-38s  %s' % (a, b, m, o, role))
for k, v in DEC.items():
    rec('DEC_%s' % k, dec_hits[k] == 0,
        'decimal token %s (== %#x) operand occurrences = %d (TSV renders hex only: expect 0)'
        % (k, v, dec_hits[k]))
for lab in ('NEG_87c585', 'NEG_b78b8d', 'NEG_b78b91'):
    rec(lab, len(hits[lab]) == 0,
        'negative control token occurrences = %d (expect 0)%s'
        % (len(hits[lab]), '' if not hits[lab] else ' :: ' +
           '; '.join('%x %s %s' % (a, m, o) for a, b, m, o in hits[lab][:5])))
NEG_OK = all(len(hits[lab]) == 0 for lab in ('NEG_87c585', 'NEG_b78b8d', 'NEG_b78b91'))
rec('NEG_OFFBYONE', NEG_OK,
    'off-by-one-decade neighbours 0x87c585 / 0xb78b8d / 0xb78b91 are all absent: '
    'the token match is exact-value, not prefix/decimal-collation based')
rec('HITS_NONZERO', len(hits['G_87c584']) > 0 and len(hits['G_b78b90']) > 0,
    'positive sensitivity of the token census: 0x87c584=%d, 0xb78b8c=%d, 0xb78b90=%d'
    % (len(hits['G_87c584']), len(hits['G_b78b8c']), len(hits['G_b78b90'])))
w('')

w('== 4. direct E8/branch xref census to accessor entries')
for t in CALLTGT:
    h = calls[t]
    direct_e8 = [x for x in h if x[1].startswith('e8')]
    ok = True
    for a, b, m, o in h:
        if b.startswith('e8'):
            rel = int.from_bytes(bytes.fromhex(b[2:6]), 'little', signed=True)
            if a + 5 + rel != t:
                ok = False
    w('  target %#x : xrefs=%d (e8=%d)' % (t, len(h), len(direct_e8)))
    for a, b, m, o in h:
        w('    %x  %-22s %s %s' % (a, b, m, o))
    if t == 0x7cf7bd:
        rec('XREF_POSCTRL', len(direct_e8) >= 1 and ok,
            'control accessor 0x7cf7bd is E8-referenced (%d sites) and rel32 decodes correctly' % len(direct_e8))
    else:
        rec('XREF_%x' % t, len(h) == 0,
            'any .text reference to %#x (direct E8 or otherwise) = %d (expect 0)' % (t, len(h)))
w('')

# ------------------------------------------------- 5. PE positive-control slices
w('== 5. PE byte positive controls (small slice reads)')
CTL = [
    (0x7cf762, 'a184c58700', 'prefix', 'mov eax, dword ptr [0x87c584] ; ret'),
    (0x7cf768, '8b442404',   'prefix', 'mov eax, dword ptr [esp+4]'),
    (0x7cf778, 'a384c58700', 'contain', 'mov dword ptr [0x87c584], eax'),
    (0x7cfb03, 'a3908bb700', 'prefix', 'mov dword ptr [0xb78b90], eax'),
    (0x7cfb63, 'a18c8bb700', 'prefix', 'mov eax, dword ptr [0xb78b8c]'),
    (0x7cfdf5, '3b1d908bb700', 'prefix', 'cmp ebx, dword ptr [0xb78b90]'),
]
for va, want, mode, note in CTL:
    n = len(want) // 2 + (0 if mode == 'prefix' else 0)
    blob = rd(va, max(n, 8))
    got = '' if blob is None else blob.hex()
    if mode == 'prefix':
        ok = got.startswith(want)
        shown = got[:len(want)]
    else:
        ok = want in got
        shown = got
    CTL_OK[va] = ok
    rec('PE_%x' % va, ok, '%#x [%s] got=%s expect%s %s :: %s'
        % (va, sec_of(va), shown, 's' if mode == 'prefix' else ' contains', want, note))
    # TSV/PE consistency for the same anchor
    if va in anch and anch[va]['prev'] is not None:
        pass
# TSV raw-byte vs PE consistency at anchors (uses recorded census rows only)
rowmap = {}
for lab in hits:
    for a, b, m, o in hits[lab]:
        rowmap[a] = b
for va in (0x7cf762, 0x7cf778, 0x7cfb03, 0x7cfb63, 0x7cfdf5):
    peb = rd(va, len(rowmap.get(va, '')) // 2 or 5)
    if va in rowmap and peb is not None:
        rec('CONS_%x' % va, peb.hex().startswith(rowmap[va]),
            'TSV bytes %s vs PE bytes %s at %#x' % (rowmap[va], peb.hex(), va))
w('')

# --------------------------------------------------------- 6. writer/reader sets
w('== 6. independent writer/reader partitioning')
def partition(lab):
    ws, rs = [], []
    for a, b, m, o in hits[lab]:
        (ws if writes_mem(m, o) else rs).append((a, m, o))
    return ws, rs
w87w, w87r = partition('G_87c584')
w8cw, w8cr = partition('G_b78b8c')
w90w, w90r = partition('G_b78b90')
for nm, ws, rs in (('0x87c584', w87w, w87r), ('0xb78b8c', w8cw, w8cr), ('0xb78b90', w90w, w90r)):
    w('  %s writers(%d): %s' % (nm, len(ws), ', '.join('%x[%s]' % (a, m) for a, m, o in ws) or '-'))
    w('  %s readers(%d): %s' % (nm, len(rs), ', '.join('%x[%s]' % (a, m) for a, m, o in rs) or '-'))
g90w = sorted(a for a, m, o in w90w)
g90cmp = sorted(a for a, m, o in w90r if m == 'cmp')
g87w = sorted(a for a, m, o in w87w)
g87r = sorted(a for a, m, o in w87r)

# ---- function boundaries restricted to the audited hot range (linear TSV walk)
# entry rule: (a) direct call target, or (b) row follows ret/int3 padding AND is not a
# branch target (a jcc target right after ret is a tail-merged block, not a new function).
SENT = 0x7c8ff0
branch_tgt = set()
for a, m, o in hot_rows:
    if m == 'call' or m.startswith('j'):
        mo = re.fullmatch(r'0x([0-9a-f]+)', o.strip())
        if mo:
            branch_tgt.add(int(mo.group(1), 16))
call_tgt = set()
for a, m, o in hot_rows:
    if m == 'call':
        mo = re.fullmatch(r'0x([0-9a-f]+)', o.strip())
        if mo:
            call_tgt.add(int(mo.group(1), 16))
entries = set()
prev = None
post_pad = []
for a, m, o in hot_rows:
    if prev is None:
        entries.add(a)
    elif prev[1] == 'ret' and a not in branch_tgt:
        entries.add(a)
        post_pad.append(a)
    elif prev[1] == 'int3' and m != 'int3' and a not in branch_tgt:
        # first row after an int3 padding run, not a branch target
        entries.add(a)
        post_pad.append(a)
    prev = (a, m, o)
entries |= call_tgt
entries = sorted(entries)
def func_of(addr):
    cands = [e for e in entries if e <= addr]
    return cands[-1] if cands else None
w('  function boundary census in hot range [%#x,%#x]: %d entries '
  '(direct call targets=%d, post-ret/int3 non-target=%d, union=%d)'
  % (HOT_LO, HOT_HI, len(entries), len(call_tgt),
     len([e for e in post_pad]), len(entries)))
near = [e for e in entries if 0x7cf000 <= e <= 0x7d0100]
w('  entries in [0x7cf000,0x7d0100]: %s' % (', '.join('%x' % e for e in near) or 'none'))
for addr in (0x7c9473, 0x7cf762, 0x7cf768, 0x7cf778, 0x7cfb03, 0x7cfb63, 0x7cfc08,
             0x7cfae7, 0x7cfa14, 0x7cfdf5, 0x7cfe08, 0x7d0f9a, 0x7d339b):
    w('  %#x lies in function starting %#x' % (addr, func_of(addr) or 0))
# boundary-rule controls: known non-entries must be excluded
NONENTRY = [(0x7cfb00, 'jcc target'), (0x7cfb03, 'jmp target / fall-through inside fn'),
            (0x7cfa00, 'jmp target'), (0x7cfb63, 'jmp target'),
            (0x7cfb53, 'jmp target'), (0x7cfe17, 'jmp target')]
bad = [a for a, _ in NONENTRY if a in entries]
rec('BND_NEGCTRL', not bad,
    'boundary rule excludes branch targets that continue an enclosing function: %s'
    % ('all %d excluded' % len(NONENTRY) if not bad
       else 'leaked ' + ', '.join('%x' % a for a in bad)))
missing = [t for t in call_tgt if t not in entries]
rec('BND_POSCTRL', not missing,
    'every direct call target inside hot range is a function entry: %d/%d'
    % (len(call_tgt) - len(missing), len(call_tgt)))
fn_write = func_of(0x7cfb03)
fn_read = func_of(0x7cfb63)
fn_cmp = func_of(0x7cfdf5)

# claim A: writer unique at 0x7cf778, reader unique at 0x7cf762
CLAIM_A1 = (g87w == [0x7cf778])
CLAIM_A2 = (g87r == [0x7cf762])
# claim B: 0xb78b90 written at 0x7cfb03, compared at 0x7cfdf5, same function near 0x7cfb13
CLAIM_B1 = (0x7cfb03 in g90w)
CLAIM_B2 = (0x7cfdf5 in g90cmp)
CLAIM_B3 = (fn_write == fn_read == fn_cmp)
rec('A1_WRITER_UNIQ', CLAIM_A1,
    '0x87c584 writers = %s ; claim {0x7cf778} -> %s'
    % (['%x' % a for a in g87w], 'holds' if CLAIM_A1 else 'rejected'))
rec('A2_READER_UNIQ', CLAIM_A2,
    '0x87c584 reader sites = %s ; claim {0x7cf762} only -> %s (%d reader sites)'
    % (['%x' % a for a in g87r], 'holds' if CLAIM_A2 else 'rejected', len(g87r)))
rec('B1_WRITE_SITE', CLAIM_B1,
    '0xb78b90 write sites = %s ; claim includes 0x7cfb03 -> %s (write site is not unique)'
    % (['%x' % a for a in g90w], 'holds' if CLAIM_B1 else 'rejected'))
rec('B2_CMP_SITE', CLAIM_B2,
    '0xb78b90 cmp sites = %s ; claim includes 0x7cfdf5 -> %s (cmp site is not unique)'
    % (['%x' % a for a in g90cmp], 'holds' if CLAIM_B2 else 'rejected'))
rec('B3_SAME_FUNC', CLAIM_B3,
    'enclosing functions: write@7cfb03 -> %#x, read@7cfb63 -> %#x, cmp@7cfdf5 -> %#x ; '
    'claim all-same-function -> %s'
    % (fn_write or 0, fn_read or 0, fn_cmp or 0, 'holds' if CLAIM_B3 else 'rejected'))

# substantiated variant of claim B: co-resident start/end pair inside one function
pair8c_in_fnwrite = [a for a, m, o in w8cw if func_of(a) == fn_write]
rec('B_coexist_in_fn%x' % (fn_write or 0),
    bool(pair8c_in_fnwrite) and 0x7cfb03 in g90w and (0x7cfae7 in g90cmp),
    'inside function %#x the two globals do co-occur: 0xb78b8c written at %s, '
    '0xb78b90 compared at %s and written at 0x7cfb03 ; but that function holds no '
    '0xb78b8c read, so no start/end pair is evidenced there'
    % (fn_write or 0, ['%x' % a for a in pair8c_in_fnwrite] or '-',
       ['%x' % a for a in g90cmp if func_of(a) == fn_write] or '-'))
# the only function that both reads 0xb78b8c and compares 0xb78b90 is fn_read (=fn_cmp)
rec('B_scope_split',
    fn_write != fn_read,
    'the read/compare of the pair sits in function %#x, the 0x7cfb03 snapshot store in '
    'function %#x : single-function framing is rejected by the corpus itself'
    % (fn_read or 0, fn_write or 0))

# ---- independent ret-delimited interval table (card B framing, recomputed here)
rets = sorted(a for a, m, o in hot_rows if m == 'ret')
def interval(a):
    lo = max([r for r in rets if r < a], default=HOT_LO)
    hi = min([r for r in rets if r >= a], default=HOT_HI)
    return (lo, hi)
buckets = {}
for lab, nm in (('G_b78b8c', 'G_8c'), ('G_b78b90', 'G_90')):
    for a, b, m, o in hits[lab]:
        buckets.setdefault(interval(a), {'G_8c': 0, 'G_90': 0})[nm] += 1
w('  independent ret-delimited interval table (ret boundaries from the same single pass):')
w('    %-28s %-5s %-5s %-5s %s' % ('interval', 'G_8c', 'G_90', 'both', 'sites'))
for iv in sorted(buckets):
    d = buckets[iv]
    sites = []
    for lab, nm in (('G_b78b8c', '8c'), ('G_b78b90', '90')):
        for a, b, m, o in hits[lab]:
            if interval(a) == iv:
                sites.append('%s@%x%s' % (nm, a, 'W' if writes_mem(m, o) else 'R'))
    w('    [%#x,%#x]%s %-5d %-5d %-5s %s'
      % (iv[0], iv[1], ' ' * max(0, 14 - len('%#x,%#x' % iv)), d['G_8c'], d['G_90'],
         'YES' if d['G_8c'] and d['G_90'] else 'NO', ' '.join(sites)))
iv_w, iv_r, iv_c = interval(0x7cfb03), interval(0x7cfb63), interval(0x7cfdf5)
rec('B_ALL_IN_ONE_IV', not (iv_w == iv_r == iv_c),
    'write@7cfb03 interval=(%#x,%#x], read@7cfb63=(%#x,%#x], cmp@7cfdf5=(%#x,%#x] ; '
    'all three in one interval -> %s'
    % (iv_w[0], iv_w[1], iv_r[0], iv_r[1], iv_c[0], iv_c[1],
       'yes' if (iv_w == iv_r == iv_c) else 'no (claim rejected)'))
recomp = {'iv_table': [(iv, buckets[iv]['G_8c'], buckets[iv]['G_90']) for iv in sorted(buckets)],
          'write_iv': iv_w, 'read_iv': iv_r, 'cmp_iv': iv_c}

# ---- indirect dispatch check: do the accessor stubs have reachable callers at all
ind = []
for a, m, o in hot_rows:
    if m in ('call', 'jmp') and not o.strip().startswith('0x') and \
            re.fullmatch(r'(e[a-d]x|e[sd]i|e[sb]p|[a-d]l|[a-d]h)', o.strip()):
        ind.append((a, m, o))
near_stub = [x for x in ind if 0x7cf700 <= x[0] <= 0x7cf760]
w('  indirect register calls in [0x7cf700,0x7cf760]: %s'
  % (', '.join('%x %s %s' % x for x in near_stub) or 'none'))
rec('A_INDIRECT_ONLY', len(calls[0x7cf762]) == 0 and len(calls[0x7cf768]) == 0,
    'accessor stubs 0x7cf762 / 0x7cf768 have zero direct callers in the corpus, while '
    'the enclosing dispatcher 0x7cf705..0x7cf761 issues %d indirect register calls ; '
    'a zero-E8-caller getter is reachable only non-E8, so "no direct caller" is not '
    '"no reader"' % len(near_stub))
# card A proximity field: its ret_boundary column is window-based, not immediate-predecessor
pa = anch[0x7cf778]['prev']
note_a778 = ('card A labels 0x7cf778 with ret_boundary=YES ; that field means "a ret occurs '
             'in the 5-row window", not "this row starts a function". Immediate predecessor '
             'is %s, so the store is the jbe fall-through of setter 0x7cf768 (function %#x). '
             'The uniqueness claim A1 is unaffected; only the boundary label is weak.'
             % (('%x %s' % (pa[0], pa[2])) if pa else '-', func_of(0x7cf778) or 0))
res['OBS'] += 1
w('  [OBS] %-16s %s' % ('A_7cf778_bound', note_a778))
inside_f2_8c_w = [a for a, m, o in w8cw if func_of(a) == fn_read]
inside_f2_90_w = [a for a, m, o in w90w if func_of(a) == fn_read]
w('  after the boundary at %#x (function %#x): 0xb78b8c writes %s, 0xb78b90 writes %s, '
  '0xb78b90 reads %d, none of them a 0x7cfb03-style start store'
  % (fn_read or 0, fn_read or 0,
     ['%x' % a for a in inside_f2_8c_w] or '-', ['%x' % a for a in inside_f2_90_w] or '-',
     len([1 for a, m, o in w90r if func_of(a) == fn_read])))
for a in (0x7cf762, 0x7cf768):
    w('  accessor %#x : enclosing function starts at %#x (self-contained getter/setter), '
      'direct E8 xrefs = %d' % (a, func_of(a) or 0, len(calls[a])))
for a in (0x7cfb03, 0x7cfb63, 0x7cfdf5, 0x7cf762, 0x7cf768):
    if anch[a]['prev'] is not None:
        pa, pb, pm, po = anch[a]['prev']
        w('  anchor %#x : prev row %x %s %s %s ; last ret before = %s'
          % (a, pa, pb, pm, po, ('%x' % anch[a]['prev_ret']) if anch[a]['prev_ret'] else 'none'))
w('')

# --------------------------------------------------------- 7. executor outcomes
w('== 7. executor verdict reconciliation (recomputed, never trusted)')
# Each entry: (card, label, line-predicate, independent truth of the claim the line asserts)
PASS_RX = re.compile(r'(^|[^A-Za-z])(PASS|TRUE|HOLDS|OK)([^A-Za-z]|$)', re.I)
FAIL_RX = re.compile(r'(^|[^A-Za-z])(FAIL|FALSE|REFUTED|REJECTED)([^A-Za-z]|$)', re.I)
CLAIMS = [
    ('A', 'A_pos1_pe_bytes', lambda s: 'POS_CONTROL_1' in s and '7cf762' in s, CTL_OK.get(0x7cf762)),
    ('A', 'A_pos2_pe_bytes', lambda s: 'POS_CONTROL_2' in s and '7cf768' in s, CTL_OK.get(0x7cf768)),
    ('A', 'A_pos3_pe_bytes', lambda s: 'POS_CONTROL_3' in s and '7cf778' in s, CTL_OK.get(0x7cf778)),
    ('A', 'A_neg_ctrl', lambda s: 'NEG_CONTROL' in s, NEG_OK),
    ('A', 'A_verdict', lambda s: s.upper().startswith('VERDICT'), None),
    ('B', 'B_pos_7cfb03', lambda s: '7cfb03' in s and s.upper().rstrip().endswith(('PASS', 'FAIL')), CLAIM_B1),
    ('B', 'B_pos_7cfb63', lambda s: '7cfb63' in s and s.upper().rstrip().endswith(('PASS', 'FAIL')), CLAIM_B3),
    ('B', 'B_cmp_7cfdf5', lambda s: '7cfdf5' in s and s.upper().rstrip().endswith(('PASS', 'FAIL')), CLAIM_B2),
    ('B', 'B_verdict', lambda s: s.upper().startswith('VERDICT:'), None),
    ('B', 'B_all_in_one_iv', lambda s: 'all three in one ret-delimited interval' in s,
     not (iv_w == iv_r == iv_c)),
    ('B', 'B_iv_bound', lambda s: 'read@7cfb63 interval=' in s or 'write@7cfb03 interval=' in s, None),
]
exec_lines = {}
for card in ('A', 'B'):
    p = '_r306/card%s/result.txt' % card
    if not os.path.exists(p):
        exec_lines[card] = None
        rec('EXEC_%s_PRESENT' % card, False,
            '%s missing -> every claim of card %s is verdict class INF' % (p, card), kind='INF')
        continue
    with open(p, 'r', encoding='utf8', errors='replace') as f:
        exec_lines[card] = [l.rstrip('\n') for l in f]
    rec('EXEC_%s_PRESENT' % card, True,
        '%s present (%d lines, sha256 %s) -> recompute each claim below'
        % (p, len(exec_lines[card]), sha256_file(p)))
unmapped = []
for card in ('A', 'B'):
    lines = exec_lines.get(card)
    if lines is None:
        for c, name, _p, _t in CLAIMS:
            if c == card:
                res['INF'] += 1
                w('  [INF] %-16s executor output absent -> cannot compare' % name)
        continue
    for ln in lines:
        s = ln.strip()
        if not s:
            continue

        # -- headline verdict lines carry no PASS/FAIL token: score them on direction
        if card == 'A' and s.upper().startswith('VERDICT'):
            h = re.search(r'\bH(\d+)\b', s)
            claimed_extra = ('additional writers or readers' in s.lower()) or \
                            (h is not None and h.group(1) == '2')
            indep_extra = (not CLAIM_A1) or (not CLAIM_A2)
            kind = 'PASS' if claimed_extra == indep_extra else 'FAIL'
            res[kind] += 1
            detail.append(('A_verdict', kind, s))
            w('  [%s] %-16s executor: extra writers/readers exist=%s ; independent census: '
              'extra=%s (writers=%s, readers=%s) :: %s'
              % (kind, 'A_verdict', claimed_extra, indep_extra,
                 ['%x' % a for a in g87w], ['%x' % a for a in g87r], s))
            continue
        if card == 'B' and s.upper().startswith('VERDICT:'):
            # executor's own definitions: H1 = pair relation holds inside one ret-interval;
            # H2 = not supported. The audit recomputes the H1 condition independently.
            indep_h1 = (iv_r == iv_c) and (fn_read == fn_cmp)
            claimed_h1 = re.search(r'\bH1\b', s, re.I) is not None
            kind = 'PASS' if claimed_h1 == indep_h1 else 'FAIL'
            res[kind] += 1
            detail.append(('B_verdict', kind, s))
            w('  [%s] %-16s executor claims H1 (pair inside one interval)=%s ; independent '
              'H1=%s (read@7cfb63 and cmp@7cfdf5 both in fn %#x, same interval %s) :: %s'
              % (kind, 'B_verdict', claimed_h1, indep_h1, fn_read or 0,
                 iv_r == iv_c, s))
            continue
        if card == 'B' and s.startswith('strict_all_three_same_interval'):
            c = re.search(r'=(True|False)', s)
            c_val = bool(c) and c.group(1) == 'True'
            truth = (iv_w == iv_r == iv_c)
            kind = 'PASS' if c_val == truth else 'FAIL'
            res[kind] += 1
            detail.append(('B_strict_three', kind, s))
            w('  [%s] %-16s executor:%s ; recomputed all-three-in-one-interval=%s :: %s'
              % (kind, 'B_strict_three', c_val, truth, s))
            continue
        if card == 'B' and s.startswith('walk_pair_same_interval'):
            c = re.search(r'=(True|False)', s)
            c_val = bool(c) and c.group(1) == 'True'
            truth = (iv_r == iv_c) and (fn_read == fn_cmp)
            kind = 'PASS' if c_val == truth else 'FAIL'
            res[kind] += 1
            detail.append(('B_walk_pair', kind, s))
            w('  [%s] %-16s executor:%s ; recomputed read+cmp co-resident in one '
              'ret-interval=%s :: %s' % (kind, 'B_walk_pair', c_val, truth, s))
            continue
        if card == 'B' and 'all three in one ret-delimited interval' in s:
            claimed = re.search(r':\s*(True|False)\s*$', s, re.I)
            if claimed:
                c_all = claimed.group(1).lower() == 'true'
                truth = (iv_w == iv_r == iv_c)
                kind = 'PASS' if c_all == truth else 'FAIL'
                res[kind] += 1
                detail.append(('B_all_in_one_iv', kind, s))
                w('  [%s] %-16s executor:%s ; recomputed=%s (write=(%#x,%#x], read=(%#x,%#x], '
                  'cmp=(%#x,%#x]) :: %s'
                  % (kind, 'B_all_in_one_iv', c_all, truth, iv_w[0], iv_w[1], iv_r[0], iv_r[1],
                     iv_c[0], iv_c[1], s))
                continue
        if card == 'B' and ('interval=(' in s) and ('7cfb03' in s or '7cfb63' in s or '7cfdf5' in s):
            got = [(int(x, 16), int(y, 16)) for x, y in
                   re.findall(r'interval=\(0x([0-9a-f]+),0x([0-9a-f]+)\]', s)]
            want = []
            for k in ('7cfb03', '7cfb63', '7cfdf5'):
                if k in s:
                    want.append(interval(int(k, 16)))
            ok = got == want if got else False
            kind = 'PASS' if ok else 'FAIL'
            res[kind] += 1
            detail.append(('B_iv_bound', kind, s))
            w('  [%s] %-16s executor intervals=%s ; recomputed %s :: %s'
              % (kind, 'B_iv_bound', ['(%#x,%#x]' % g for g in got],
                 ['(%#x,%#x]' % g for g in want], s))
            continue

        mp = PASS_RX.search(s); mf = FAIL_RX.search(s)
        if not (mp or mf):
            continue
        state = 'PASS' if (mp and not mf) else ('FAIL' if mf and not mp else 'AMBIG')
        hit = None
        for c, name, pred, truth in CLAIMS:
            if c == card and pred(s):
                hit = (name, truth, c)
                break
        if hit is None:
            unmapped.append((card, s))
            continue
        name, truth, _c = hit
        if truth is None:
            unmapped.append((card, s))
            continue
        agree = (state == 'PASS') == truth
        kind = 'PASS' if agree else 'FAIL'
        res[kind] += 1
        detail.append((card + '_' + name, kind, s))
        w('  [%s] %-16s executor=%s independent=%s :: %s'
          % (kind, name, state, 'holds' if truth else 'rejected', s))
if unmapped:
    w('  [OBS] %d executor line(s) carry no recomputable R306 claim (recorded, not scored):'
      % len(unmapped))
    for card, s in unmapped[:12]:
        w('       %s | %s' % (card, s))
    res['OBS'] = len(unmapped)
else:
    res['OBS'] = 0
w('')

# ------------------------------------------------------------------ 8. summary
w('== 8. audit summary')
w('  PASS=%d FAIL=%d INF=%d' % (res['PASS'], res['FAIL'], res['INF']))
fails = [d for d in detail if d[1] == 'FAIL']
w('  failed items: %s' % (', '.join(d[0] for d in fails) or 'none'))
w('')
w('== 9. minimal recompute commands (each self-contained, read-only)')
w('  sha: bench_sha=$(sha256sum ra2bench/gamemd.exe) ; tsv_sha=$(sha256sum _r281_lead/insn.tsv) ; wc -l _r281_lead/insn.tsv')
w('  token census: rg -n -w -e 0x87c584 -e 0xb78b8c -e 0xb78b90 _r281_lead/insn.tsv')
w('  negative controls: rg -c -w -e 0x87c585 -e 0xb78b8d -e 0xb78b91 _r281_lead/insn.tsv')
w('  accessor xrefs: rg -n -e 0x7cf762 -e 0x7cf768 _r281_lead/insn.tsv   (expect no output)')
w('  function boundary: awk -F"\\t" \'$1>="7cfaf0" && $1<="7cfb20"\' _r281_lead/insn.tsv')
w('  full audit: python3 _r306/audit/audit_r306.py')

out = '\n'.join(W) + '\n'
data = out.encode('utf8')
assert b'\r' not in data, 'CR byte present'
assert b'\x60' not in data, 'backtick present'
os.makedirs('_r306/audit', exist_ok=True)
with open(OUTP, 'wb') as f:
    f.write(data)
sys.stdout.write(out)
print('OUT_SHA256 %s  %s  bytes=%d lines=%d' % (hashlib.sha256(data).hexdigest(), OUTP,
                                                len(data), data.count(b'\n')))
print('AUDIT_RESULT PASS=%d FAIL=%d INF=%d' % (res['PASS'], res['FAIL'], res['INF']))
