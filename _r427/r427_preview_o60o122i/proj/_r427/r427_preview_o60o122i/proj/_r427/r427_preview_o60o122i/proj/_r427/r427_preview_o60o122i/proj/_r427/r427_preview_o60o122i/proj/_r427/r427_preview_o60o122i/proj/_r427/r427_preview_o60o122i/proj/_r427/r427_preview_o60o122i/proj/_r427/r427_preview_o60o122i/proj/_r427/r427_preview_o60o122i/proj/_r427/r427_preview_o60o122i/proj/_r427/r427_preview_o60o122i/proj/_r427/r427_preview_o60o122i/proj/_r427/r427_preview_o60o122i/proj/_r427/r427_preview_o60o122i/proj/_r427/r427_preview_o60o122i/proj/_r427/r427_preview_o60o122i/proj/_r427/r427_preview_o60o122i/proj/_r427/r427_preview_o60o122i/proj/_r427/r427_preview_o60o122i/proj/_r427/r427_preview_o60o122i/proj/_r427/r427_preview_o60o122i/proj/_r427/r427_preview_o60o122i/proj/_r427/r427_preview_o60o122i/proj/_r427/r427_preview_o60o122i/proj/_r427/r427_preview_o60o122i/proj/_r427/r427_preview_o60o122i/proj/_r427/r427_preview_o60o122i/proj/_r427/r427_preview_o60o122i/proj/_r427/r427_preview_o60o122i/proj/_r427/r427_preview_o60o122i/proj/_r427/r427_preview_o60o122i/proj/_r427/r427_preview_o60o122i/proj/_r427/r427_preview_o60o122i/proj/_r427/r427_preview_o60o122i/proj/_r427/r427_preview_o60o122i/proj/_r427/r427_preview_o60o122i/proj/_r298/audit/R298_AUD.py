#!/usr/bin/env python3
# R298-AUD independent read-only recomputation. Static bytes only. No game launch.
import re, hashlib, collections, sys
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PE  = ROOT + '/ra2bench/gamemd.exe'
EXP_PE  = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'

def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

out = []
def P(*a):
    s = ' '.join(str(x) for x in a)
    out.append(s)
    print(s)

# ---------------- V1 ----------------
P('=== V1 HASHES ===')
pe_sha, tsv_sha = sha256(PE), sha256(TSV)
P('PE_SHA256', pe_sha, 'EXPECT', EXP_PE, 'MATCH', pe_sha == EXP_PE)
P('TSV_SHA256', tsv_sha, 'EXPECT', EXP_TSV, 'MATCH', tsv_sha == EXP_TSV)

data = open(PE, 'rb').read()
pe = pefile.PE(data=data, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    nm = s.Name.decode('latin1').rstrip('\x00')
    vs = s.VirtualAddress + IB
    ve = vs + s.Misc_VirtualSize
    secs.append((nm, vs, ve, s.PointerToRawData, s.SizeOfRawData))
    P('SECTION', nm, hex(vs), hex(ve), 'raw', hex(s.PointerToRawData), hex(s.SizeOfRawData))

def va2off(va):
    for nm, vs, ve, rp, rs in secs:
        if vs <= va < ve:
            d = va - vs
            return rp + d if d < rs else None
    return None

def raw(va, n):
    o = va2off(va)
    return None if o is None else data[o:o+n]

pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
iat = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll = e.dll.decode()
    for imp in e.imports:
        if imp.address:
            iat[imp.address] = dll + '!' + (imp.name.decode() if imp.name else '#%d' % imp.ordinal)
P('IAT_ENTRIES', len(iat))
P('IAT 0x7e11ec =', iat.get(0x7e11ec), '| 0x7e11e8 =', iat.get(0x7e11e8), '| 0x7e127c =', iat.get(0x7e127c),
  '| 0x7e1278 =', iat.get(0x7e1278))

# ---------------- single TSV stream ----------------
CAP = [(0x7c93e0, 0x7c9520), (0x7c8b30, 0x7c8b50), (0x7c8e10, 0x7c8ea0),
       (0x4015a0, 0x401610), (0x734e40, 0x734ed0),
       (0x7cd900, 0x7cdb00), (0x7cf700, 0x7cfc80),
       (0x7d06c0, 0x7d0800), (0x7c8d10, 0x7c8d30)]
rows = {}
E8 = collections.defaultdict(list)
CALLS = collections.defaultdict(list)
push_cb, call_cb = [], []
WIN = 16
e17_sites, e25_sites = [], []
e18_count = 0
bad = 0
nlines = 0
callre = re.compile(r'^0x([0-9a-f]+)$')
win = collections.deque(maxlen=WIN)
SITEBYTES = {}
with open(TSV, 'r', errors='replace') as f:
    for line in f:
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            bad += 1
            continue
        line = None
        nlines += 1
        a_s, b, m, o = parts[0], parts[1], parts[2], parts[3].strip()
        try:
            a = int(a_s, 16)
        except ValueError:
            bad += 1
            continue
        if m == 'call':
            SITEBYTES[a] = b
            mt = callre.match(o)
            if mt:
                t = int(mt.group(1), 16)
                CALLS[t].append(a)
                if b[:2].lower() == 'e8':
                    E8[t].append(a)
                if t == 0x7c8e17:
                    e17_sites.append((a, list(win)))
                elif t == 0x7c8e18:
                    e18_count += 1
                elif t == 0x7c8e25:
                    e25_sites.append((a, list(win)))
                if t == 0x7c8d20:
                    call_cb.append((a, b))
        if m == 'push' and o == '0x7c8d20':
            push_cb.append(a)
        if not rows:
            pass
        for lo, hi in CAP:
            if lo <= a < hi:
                rows[a] = (b, m, o)
                break
        win.append((a, b, m, o))

P('TSV_LINES', nlines, 'BAD_LINES', bad)
P('CAPTURED_ROWS', len(rows))
P('DISTINCT_CALL_TARGETS', len(CALLS), 'TOTAL_CALL_INSNS', sum(len(v) for v in CALLS.values()))

def body(start, maxn=400):
    r = []
    a = start
    while a in rows and len(r) < maxn:
        b, m, o = rows[a]
        r.append((a, b, m, o))
        if m == 'ret':
            break
        L = len(b) // 2
        a += L if L else 1
    return r

def show(tag, r):
    for a, b, m, o in r:
        P('  %06x %-12s %-6s %s' % (a, b, m, o))

# ---------------- V2 ----------------
P('=== V2 FREE BODY 0x7c93e8 ===')
fb = body(0x7c93e8)
show('body', fb)
P('BODY_INSN_COUNT', len(fb), 'BODY_END', hex(fb[-1][0]) if fb else None,
  'BODY_BYTES', (fb[-1][0] + len(fb[-1][1]) // 2 - 0x7c93e8) if fb else None)
rb5 = raw(0x7c93e8, 5).hex()
P('RAW_FIRST_BYTES', rb5, 'EXPECT 568b742408', rb5 == '568b742408',
  '(concat of 0x7c93e8=56 + 0x7c93e9=8b742408)')
tail = body(0x7c9417)
show('tail', tail)
P('TAIL_END', hex(tail[-1][0]) if tail else None, 'TAIL_INSN', len(tail))
ind_body = [(a, b, o) for a, b, m, o in fb if m == 'call' and '[' in o]
ind_tail = [(a, b, o) for a, b, m, o in tail if m == 'call' and '[' in o]
P('INDIRECT_CALLS_IN_BODY', ind_body)
for a, b, o in ind_tail:
    mm = re.search(r'\[([^\]]+)\]', o)
    v = int(mm.group(1), 16) if mm and re.fullmatch(r'0x[0-9a-f]+', mm.group(1)) else None
    P('TAIL_INDIRECT_CALL', hex(a), b, o, 'IAT=', iat.get(v))

# ---------------- V3 ----------------
P('=== V3 ARGUMENT / CALLS ===')
def stack_reads(r):
    res = []
    esp_off = 0  # tracked only for push/pop/add esp
    for a, b, m, o in r:
        cur = esp_off
        if m == 'push':
            esp_off -= 4
        elif m == 'pop':
            esp_off += 4
        elif m == 'add' and o.startswith('esp,'):
            esp_off += int(o.split(',')[1].strip(), 0)
        elif m == 'sub' and o.startswith('esp,'):
            esp_off -= int(o.split(',')[1].strip(), 0)
        if '[esp' in o:
            mm = re.search(r'\[esp\s*([+-])\s*(0x[0-9a-f]+|\d+)', o)
            if mm:
                d = int(mm.group(2), 0)
                if mm.group(1) == '-':
                    d = -d
                res.append((a, o, cur + d))
    return res
sr = stack_reads(fb)
for a, o, ent in sr:
    P('STACK_REF', hex(a), o, 'entry_disp', ent)
P('ARG_READ_COUNT', len(sr))
dcalls = [(a, o) for a, b, m, o in fb if m == 'call' and b[:2].lower() == 'e8']
P('DIRECT_CALLS_IN_BODY', [(hex(a), o) for a, o in dcalls], 'COUNT', len(dcalls),
  'TARGETS', sorted(set(o for a, o in dcalls)))

# ---------------- V4 ----------------
P('=== V4 CALLERS OF 0x7c93e8 / STUB ===')
c93 = sorted(set(E8[0x7c93e8]))
P('E8_CALLERS_0x7c93e8', len(c93))
P('HAS_0x7c8b41', 0x7c8b41 in c93, 'HAS_0x7c8b3d', 0x7c8b3d in c93)
P('E8_CALLERS_FAKE_0x7c93e9', len(E8[0x7c93e9]))
stub = body(0x7c8b3d)
show('stub', stub)
sb = raw(0x7c8b3d, 11).hex()
P('STUB_BYTES', sb, 'MATCH ff742404e8a208000059c3', sb == 'ff742404e8a208000059c3')

# ---------------- V5 ----------------
P('=== V5 BRIDGE 0x7c9442 / CALLEE 0x7c946e ===')
br = body(0x7c9442)
show('bridge', br)
P('BRIDGE_INSN_COUNT', len(br), 'BRIDGE_FIRST_RET', hex(br[-1][0]) if br else None)
bdc = [o for a, b, m, o in br if m == 'call' and b[:2].lower() == 'e8']
P('BRIDGE_DIRECT_CALLS', bdc)
c46 = body(0x7c946e)
show('callee_0x7c946e', c46)
P('CALLEE_0x7c946e_INSN_COUNT', len(c46), 'END', hex(c46[-1][0]) if c46 else None)
cdc = [o for a, b, m, o in c46 if m == 'call' and b[:2].lower() == 'e8']
P('CALLEE_DIRECT_CALLS', cdc, 'HAS_7cd9f5', '0x7cd9f5' in cdc, 'HAS_7cda56', '0x7cda56' in cdc)
for t in (0x7cd9f5, 0x7cda56):
    bd = body(t, maxn=24)
    P('--- callee body', hex(t), '---')
    show('', bd)
    for a, b, m, o in bd:
        if m == 'call' and '[' in o:
            mm = re.search(r'\[([^\]]+)\]', o)
            v = int(mm.group(1), 16) if mm and re.fullmatch(r'0x[0-9a-f]+', mm.group(1)) else None
            P('   INDIRECT at', hex(a), o, 'IAT=', iat.get(v))
P('CALLERS_OF_BRIDGE_0x7c9442', len(set(E8[0x7c9442])))

# ---------------- V6 ----------------
P('=== V6 CALLERS OF 0x7c8e17 ===')
c17 = sorted(set(E8[0x7c8e17]))
P('E8_CALLERS_0x7c8e17', len(c17), 'ALL_CALL_INSNS_TO_0x7c8e17', len(CALLS[0x7c8e17]))
P('E8_CALLERS_FAKE_0x7c8e18', e18_count)
for s in (0x5d85b6, 0x5d8704, 0x5d8752):
    P('SITE', hex(s), 'count_in_e8_callers', c17.count(s))
b17 = body(0x7c8e17)
P('BODY_0x7c8e17_INSN_COUNT', len(b17), 'END', hex(b17[-1][0]) if b17 else None)
P('RAW_0x7c8e17', raw(0x7c8e17, 8).hex(), 'RAW_0x7c8e18', raw(0x7c8e18, 8).hex())

# ---------------- V7 classifier ----------------
P('=== V7 HISTOGRAM (independent classifier) ===')
REG32 = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'}
STK = {'esp', 'ebp'}
ARITH = {'add', 'sub', 'and', 'or', 'xor', 'shl', 'shr', 'sar', 'imul', 'inc', 'dec', 'neg', 'not'}
NOWRITE = {'push', 'cmp', 'test', 'nop', 'leave', 'ret', 'cld', 'std', 'int3', 'bt', 'movzx', 'movsx'}

def cls_mem(inner):
    inner = inner.strip()
    if re.fullmatch(r'0x[0-9a-f]+', inner):
        return ('global_memory', inner)
    regs = re.findall(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b', inner)
    if not regs:
        return ('other', inner)
    if regs[0] in STK:
        return ('stack_parameter', inner)
    return ('this_field', inner)

def trace(w, idx, reg, depth=0):
    if depth > 6:
        return ('unknown', 'depth')
    seen = set([reg])
    j = idx - 1
    while j >= 0:
        a, b, m, o = w[j]
        if m == 'call':
            if reg in ('eax', 'ecx', 'edx'):
                return ('register_or_call', 'call@%x' % a)
            j -= 1
            continue
        if ',' in o:
            dst, rhs = [x.strip() for x in o.split(',', 1)]
        else:
            dst, rhs = o.strip(), ''
        if m in NOWRITE or m.startswith('j'):
            j -= 1
            continue
        if dst != reg:
            j -= 1
            continue
        if m == 'mov':
            if re.fullmatch(r'0x[0-9a-f]+|-?\d+', rhs):
                return ('exact_immediate', rhs)
            if '[' in rhs:
                return cls_mem(re.search(r'\[([^\]]+)\]', rhs).group(1))
            if rhs in REG32:
                if rhs in seen:
                    return ('unknown', 'cycle')
                seen.add(rhs)
                reg = rhs
                j -= 1
                continue
            return ('other', 'mov ' + rhs)
        if m == 'lea':
            if rhs and '[' in rhs:
                inner = re.search(r'\[([^\]]+)\]', rhs).group(1).strip()
                if re.fullmatch(r'0x[0-9a-f]+', inner):
                    return ('global_memory', inner)
                return ('register_derived', 'lea ' + inner)
            return ('register_derived', 'lea')
        if m == 'pop':
            return ('stack_parameter', 'pop')
        if m in ARITH:
            return ('register_derived', m + ' ' + o)
        return ('unknown', m)
    return ('unknown', 'no-writer')

def classify(w):
    if not w:
        return ('unknown', 'empty')
    idx = None
    for i in range(len(w) - 1, -1, -1):
        if w[i][2] == 'push':
            idx = i
            break
    if idx is None:
        return ('unknown', 'no-push')
    o = w[idx][3].strip()
    if re.fullmatch(r'0x[0-9a-f]+|-?\d+', o):
        return ('exact_immediate', o)
    if '[' in o:
        return cls_mem(re.search(r'\[([^\]]+)\]', o).group(1))
    if o in REG32:
        return trace(w, idx, o)
    return ('other', o)

def window_strict(snap, maxn=16):
    w = []
    for i in range(len(snap) - 1, -1, -1):
        r = snap[i]
        if w and r[0] + len(r[1]) // 2 != w[0][0]:
            break
        if r[2] in ('ret', 'jmp'):
            break
        w.insert(0, r)
        if len(w) >= maxn:
            break
    return w

def window_raw(snap, maxn=16):
    return list(snap)[-maxn:]

hist = collections.Counter(); hist_raw = collections.Counter()
imm = collections.Counter(); glob = collections.Counter()
imm_raw = collections.Counter(); glob_raw = collections.Counter()
diff_examples = []
for a, snap in e17_sites:
    w1 = window_strict(snap); w2 = window_raw(snap)
    k1, d1 = classify(w1); k2, d2 = classify(w2)
    hist[k1] += 1; hist_raw[k2] += 1
    if k1 == 'exact_immediate':
        imm[d1] += 1
    if k1 == 'global_memory':
        glob[d1] += 1
    if k2 == 'exact_immediate':
        imm_raw[d2] += 1
    if k2 == 'global_memory':
        glob_raw[d2] += 1
    if k1 != k2 and len(diff_examples) < 8:
        diff_examples.append((a, k1, d1, k2, d2, [(hex(x[0]), x[2], x[3]) for x in w1]))
P('WIN_RULE A (strict: address-contiguous, stop at ret/jmp, <=16)')
for k in ['exact_immediate', 'register_derived', 'stack_parameter', 'global_memory',
          'this_field', 'register_or_call', 'unknown', 'other']:
    P('  HIST_A %-20s %d' % (k, hist[k]))
P('HIST_A_SUM', sum(hist.values()), 'SITES', len(e17_sites))
P('WIN_RULE B (naive: last 16 TSV rows, no boundary check)')
for k in ['exact_immediate', 'register_derived', 'stack_parameter', 'global_memory',
          'this_field', 'register_or_call', 'unknown', 'other']:
    P('  HIST_B %-20s %d' % (k, hist_raw[k]))
P('HIST_B_SUM', sum(hist_raw.values()))
P('SITES_DIFFERING_A_vs_B', sum(1 for a, s in e17_sites if classify(window_strict(s))[0] != classify(window_raw(s))[0]))
for ex in diff_examples:
    P('  DIFF site=%x A=%s(%s) B=%s(%s) winA=%s' % ex)

# ---------------- V8 ----------------
P('=== V8 IMMEDIATES / GLOBALS ===')
P('IMM_DISTINCT_A', len(imm), 'IMM_DISTINCT_B', len(imm_raw))
top = sorted(imm.items(), key=lambda kv: (-kv[1], int(kv[0], 0)))
P('IMM_TOP10_A', [(k, v) for k, v in top[:10]])
P('IMM_TOP40_A', [(k, v) for k, v in top[:40]])
P('IMM_ALL_A', sorted([(k, v) for k, v in imm.items()], key=lambda kv: (-kv[1], int(kv[0], 0))))
P('GLOB_DISTINCT_A', len(glob), 'GLOB_ALL_A', sorted(glob.items(), key=lambda kv: -kv[1]))
P('GLOB_DISTINCT_B', len(glob_raw), 'GLOB_ALL_B', sorted(glob_raw.items(), key=lambda kv: -kv[1]))

# ---------------- V9 ----------------
P('=== V9 CALLBACK PATTERN / 0x7c8e25 ===')
P('TSV_PUSH_0x7c8d20_COUNT', len(push_cb), [hex(x) for x in push_cb])
P('TSV_CALL_0x7c8d20_COUNT', len(call_cb), 'E8_ONLY', len(E8[0x7c8d20]))
viol = []
for a, snap in e17_sites:
    for w, tag in ((window_strict(snap), 'A'), (window_raw(snap), 'B')):
        if any(x[2] == 'push' and x[3].strip() == '0x7c8d20' for x in w):
            viol.append((a, tag))
P('E17_SITES_WITH_PUSH_0x7c8d20_IN_WINDOW', len(viol), viol[:10])
e25 = sorted(set(E8[0x7c8e25]))
P('E8_CALLERS_0x7c8e25', len(e25), [hex(x) for x in e25], 'ALL_CALLS', len(CALLS[0x7c8e25]))
for a, snap in e25_sites:
    P('E25 site', hex(a), 'window12=', ['%x %s %s' % (x[0], x[2], x[3]) for x in snap[-12:]])
b25 = body(0x7c8e25)
P('BODY_0x7c8e25_INSN', len(b25), 'END', hex(b25[-1][0]) if b25 else None)
for s, lo, hi in ((0x4015d2, 0x4015a0, 0x401610), (0x734e93, 0x734e40, 0x734ed0)):
    rr = [(a, rows[a]) for a in sorted(rows) if lo <= a < hi]
    hits = [(a, b, m, o) for a, (b, m, o) in rr if m == 'call' and '0x7c8e17' in o]
    P('REGION around %x: rows=%d 0x7c8e17_calls=%s' % (s, len(rr), [(hex(a), o) for a, b, m, o in hits]))
    P('  region rows:', ['%x %s %s' % (a, m, o) for a, (b, m, o) in rr])


# ---------------- V5b: full callee bodies + IAT resolution ----------------
P('=== V5b FULL CALLEE BODIES (ret-bounded) ===')
for t in (0x7cf7bd, 0x7cf7e8, 0x7cfb13, 0x7d06e8, 0x7cd917):
    bb = body(t)
    P('--- body', hex(t), 'insns=', len(bb), 'end=', hex(bb[-1][0]) if bb else None, '---')
    show('', bb)
    for a, b_, m_, o_ in bb:
        if m_ == 'call' and '[' in o_:
            mm = re.search(r'\[([^\]]+)\]', o_)
            v = int(mm.group(1), 16) if mm and re.fullmatch(r'0x[0-9a-f]+', mm.group(1)) else None
            P('   INDIRECT at', hex(a), o_, 'IAT=', iat.get(v))
        if m_ == 'call' and b_[:2].lower() == 'e8':
            P('   DIRECT at', hex(a), '->', o_)
# bridge instruction count, independent recount
P('BRIDGE_RECOUNT_FROM_BYTES 0x7c9442..0x7c946d bytes=', (0x7c946e - 0x7c9442))
n = 0
a = 0x7c9442
while a in rows:
    n += 1
    if rows[a][1] == 'ret':
        break
    a += max(1, len(rows[a][0]) // 2)
P('BRIDGE_INSNS_TO_FIRST_RET', n, 'FIRST_RET_VA', hex(a))

# ---------------- V7b: verbatim reproduction of card-B classifier ----------------
P('=== V7b VERBATIM CARD-B CLASSIFIER (their code, both window rules) ===')
cbsrc = open(ROOT + '/_r298/cardB_call_class/evidence.py', errors='replace').read()
head = cbsrc.split('def main(')[0]
ns = {'__name__': 'cardb_head'}
exec(compile(head, 'cardB_head', 'exec'), ns)
cb_cls = ns['classify_one']
hcbA = collections.Counter(); hcbB = collections.Counter()
immA = collections.Counter(); globA = collections.Counter()
immB = collections.Counter(); globB = collections.Counter()
for a, snap in e17_sites:
    for tag, w, h, ii, gg in (('A', window_strict(snap), hcbA, immA, globA),
                              ('B', window_raw(snap), hcbB, immB, globB)):
        k, d, i_, g_ = cb_cls(w)
        h[k] += 1
        for x in i_:
            ii[x] += 1
        for x in g_:
            gg[x] += 1
for tag, h in (('A_strict', hcbA), ('B_naive', hcbB)):
    P('CARD_B_CLASSIFIER %s' % tag,
      {k: h[k] for k in ['exact_immediate', 'register_derived', 'stack_parameter', 'global_memory',
                         'this_field', 'register_or_call', 'unknown', 'other']},
      'SUM', sum(h.values()))
P('CARD_B_CLASSIFIER_IMM_DISTINCT A', len(immA), 'B', len(immB))
P('CARD_B_CLASSIFIER_IMM_TOP10 A', sorted(immA.items(), key=lambda kv: (-kv[1], kv[0]))[:10])
P('CARD_B_CLASSIFIER_GLOB A', sorted(globA.items(), key=lambda kv: -kv[1]),
  'B', sorted(globB.items(), key=lambda kv: -kv[1]))
CARD = {'exact_immediate': 1682, 'register_derived': 1032, 'stack_parameter': 33,
        'global_memory': 2, 'this_field': 15, 'register_or_call': 31, 'unknown': 37, 'other': 0}
P('CARD_HIST', CARD)
P('CARD_HIST_MATCHES_CARDB_A', {k: (CARD[k], hcbA[k]) for k in CARD if CARD[k] != hcbA[k]} or 'EXACT')
P('CARD_HIST_MATCHES_CARDB_B', {k: (CARD[k], hcbB[k]) for k in CARD if CARD[k] != hcbB[k]} or 'EXACT')
# where do cardB-window and my-strict-window classify differently, per site, with reasons
P('--- sites where window rule A vs B changes classification (card-B classifier) ---')
cnt = 0
for a, snap in e17_sites:
    ka = cb_cls(window_strict(snap))[0]; kb = cb_cls(window_raw(snap))[0]
    if ka != kb:
        cnt += 1
        if cnt <= 20:
            wb = window_raw(snap); wa = window_strict(snap)
            cross = [('%x' % x[0], x[2], x[3]) for x in wb if x[0] not in set(y[0] for y in wa)]
            P('  CB_DIFF site=%x A=%s B=%s dropped_by_boundary=%s' % (a, ka, kb, cross))
P('CB_DIFF_TOTAL', cnt)

# ---------------- V9b: ret-bounded function region of e25 sites ----------------
P('=== V9b RET-BOUNDED FUNCTION REGIONS OF 0x7c8e25 SITES ===')
allrows_sorted = None
for s_, lo_, hi_ in ((0x4015d2, 0x4015a0, 0x401610), (0x734e93, 0x734e40, 0x734ed0)):
    rr = [a for a in sorted(rows) if lo_ <= a < hi_]
    # region = contiguous walk backwards from site until ret/jmp, forwards until ret
    lo = s_
    while lo - 1 in rows or True:
        prev = None
        for a in rr:
            if a < lo:
                prev = a
        if prev is None:
            break
        if rows[prev][1] in ('ret', 'jmp'):
            break
        lo = prev
    hi = s_
    while True:
        nxt = None
        for a in rr:
            if a > hi:
                nxt = a
                break
        if nxt is None:
            break
        hi = nxt
        if rows[nxt][1] in ('ret', 'jmp'):
            break
    inreg = [a for a in sorted(set(E8[0x7c8e17])) if lo <= a <= hi]
    P('E25_SITE %x ret_bounded_region=[%x,%x] rows=%d e17_sites_inside=%s'
      % (s_, lo, hi, len([a for a in rr if lo <= a <= hi]), [hex(x) for x in inreg]))
    P('  nearest e17 site overall:', [hex(x) for x in sorted(set(E8[0x7c8e17])) if abs(x - s_) < 0x120])


# ---------------- V6b bodies of 0x7c8e17 / 0x7c8e25 ----------------
P('=== V6b BODIES 0x7c8e17 / 0x7c8e25 (window 0x7c8e10..0x7c8e40) ===')
for a in sorted(x for x in rows if 0x7c8e10 <= x < 0x7c8e40):
    P('  %06x %-12s %-6s %s' % (a, rows[a][0], rows[a][1], rows[a][2]))
P('BODY_0x7c8e17_END', hex(b17[-1][0]), 'INSNS', len(b17),
  'DIRECT_TARGET', [rows[a][2] for a, b_, m_, o_ in b17 if m_ == 'call'])

# ---------------- V8b immediate set difference A vs B ----------------
P('=== V8b IMMEDIATE SET DIFF (strict vs naive window) ===')
def norm(k):
    return int(k, 0)
sa = {norm(k) for k in imm}
sb = {norm(k) for k in imm_raw}
P('DISTINCT_STRICT', len(sa), 'DISTINCT_NAIVE', len(sb))
P('ONLY_IN_NAIVE', sorted(hex(x) for x in (sb - sa)))
P('ONLY_IN_STRICT', sorted(hex(x) for x in (sa - sb)))
P('COUNT_0x100 strict=%d naive=%d' % (imm.get('0x100', 0), imm_raw.get('0x100', 0)))
for a, snap in e17_sites:
    if classify(window_strict(snap))[0] != classify(window_raw(snap))[0]:
        pass
P('NAIVE_ONLY_SITES', [(hex(a), classify(window_strict(snap))[0], classify(window_raw(snap))[0])
                       for a, snap in e17_sites
                       if set(x[0] for x in window_raw(snap)) - set(x[0] for x in window_strict(snap))])

# ---------------- V10b referenced globals / sections ----------------
P('=== V10b REFERENCED GLOBALS (section mapping, raw presence) ===')
for g in (0xb78b94, 0xb78b98, 0xb78b9c, 0x87c2a8, 0xabed14, 0x7e11ec, 0x7e11f4, 0x7e127c, 0x7e1278, 0x7c8d20, 0x7c8e17, 0x7c93e8, 0x7c946e):
    sec = None
    for nm, vs, ve, rp, rs in secs:
        if vs <= g < ve:
            sec = nm
            break
    P('  GLOBAL %08x section=%s raw_first16=%s' % (g, sec, (raw(g, 16).hex() if raw(g, 16) else 'BSS/none')))
P('BRIDGE_CALLERS', [hex(x) for x in sorted(set(E8[0x7c9442]))])
P('CALLERS_OF_FREE_BODY_BY_TARGET', {hex(t): len(set(E8[t])) for t in (0x7c93e8, 0x7c8e17, 0x7c9442, 0x7c946e, 0x7cd9f5, 0x7cda56, 0x7cf7bd, 0x7cf7e8, 0x7d06e8)})


# ---------------- V3b/V5c: CS wrapper evidence ----------------
P('=== V5c CRITICAL-SECTION WRAPPER 0x7cd9f5 ==  ===')
cs = body(0x7cd9f5)
P('CS_ENTER_BODY_INSNS', len(cs), 'END', hex(cs[-1][0]) if cs else None)
for a, b_, m_, o_ in cs:
    if m_ in ('call', 'jmp') or '[' in o_ and '0x7e11' in o_:
        mm = re.search(r'\[([^\]]+)\]', o_)
        v = int(mm.group(1), 16) if mm and re.fullmatch(r'0x[0-9a-f]+', mm.group(1)) else None
        P('  %06x %-12s %-6s %-28s IAT=%s' % (a, b_, m_, o_, iat.get(v)))
P('CS_GLOBALS', '0x87c2a8 in body?', any('0x87c2a8' in o_ for a, b_, m_, o_ in cs))
P('CS#9 USERS 0x7cd9f5 callers', len(set(E8[0x7cd9f5])), '0x7cda56 callers', len(set(E8[0x7cda56])))
P('CS_PAIRED_IN_0x7c93e8', [hex(a) for a, b_, m_, o_ in fb if m_ == 'call' and o_ in ('0x7cd9f5','0x7cda56')])
P('CS_PAIRED_IN_0x7c946e', [hex(a) for a, b_, m_, o_ in c46 if m_ == 'call' and o_ in ('0x7cd9f5','0x7cda56')])
P('BRIDGE_BYTES', 0x7c946e - 0x7c9442, 'BRIDGE_INSNS', len(br))

# ---------------- V7c: branch-target fragility of the naive window ----------------
P('=== V7c BRANCH-TARGET FRAGILITY ===')
brmn = {'je','jne','jz','jnz','jae','jb','jbe','ja','jg','jge','jl','jle','js','jns','jo','jno','jp','jnp','jecxz','jmp'}
frag = 0; frag_sites = []; tgt_sites = 0
for a, snap in e17_sites:
    wb = window_raw(snap)
    is_t = any(x[2] in brmn and x[3].strip().lower() == hex(a) for x in wb)
    if is_t:
        tgt_sites += 1
        kA = classify(window_strict(snap))[0]; kB = classify(window_raw(snap))[0]
        if kA != kB:
            frag += 1
            if len(frag_sites) < 20:
                frag_sites.append((hex(a), kA, kB))
P('SITES_THAT_ARE_BRANCH_TARGETS_IN_OWN_WINDOW', tgt_sites)
P('SITES_WHOSE_CLASS_CHANGES_AND_ARE_BRANCH_TARGETS', frag)
P('FRAG_EXAMPLES', frag_sites)
P('SITES_CLASS_CHANGED_TOTAL', sum(1 for a, s in e17_sites if classify(window_strict(s))[0] != classify(window_raw(s))[0]))
# same fragility under card-B classifier
P('CB_SITES_CLASS_CHANGED_TOTAL', sum(1 for a, s in e17_sites if cb_cls(window_strict(s))[0] != cb_cls(window_raw(s))[0]))
P('CB_HIST_NAIVE_EQUALS_CARD', {k: hcbB[k] for k in CARD} == CARD)
P('CB_HIST_STRICT_VS_CARD', {k: (CARD[k], hcbA[k]) for k in CARD if CARD[k] != hcbA[k]})
P('MY_HIST_STRICT', {k: hist[k] for k in CARD})
P('MY_HIST_STRICT_VS_CARD', {k: (CARD[k], hist[k]) for k in CARD if CARD[k] != hist[k]})
P('SITE_0x406cb7_IS_OWN_WINDOW_BRANCH_TARGET',
  any(x[2].startswith('j') and x[3].strip().lower() == '0x406cb7' for x in window_raw(dict(e17_sites)[0x406cb7])))

# ---------------- V7d: rule C (naive window truncated at last ret/jmp) + per-site reasons ----------------
P('=== V7d WINDOW RULE C AND PER-SITE REASON TABLE ===')
def window_C(snap, maxn=16):
    w = []
    for i in range(len(snap) - 1, -1, -1):
        r = snap[i]
        if r[2] in ('ret', 'jmp'):
            break
        w.insert(0, r)
        if len(w) >= maxn:
            break
    return w
hC = collections.Counter(); hCcb = collections.Counter(); immC = collections.Counter()
for a, snap in e17_sites:
    w = window_C(snap)
    hC[classify(w)[0]] += 1
    k, d, i_, g_ = cb_cls(w)
    hCcb[k] += 1
    if k == 'exact_immediate':
        immC[int(d, 16)] += 1
P('RULE_C mine', {k: hC[k] for k in CARD})
P('RULE_C card_B_verbatim', {k: hCcb[k] for k in CARD})
P('RULE_C imm_distinct', len(immC), '0x816280=', immC[0x816280], '0x100=', immC[0x100])
BRT = {'je','jne','jz','jnz','jae','jb','jbe','ja','jg','jge','jl','jle','js','jns','jz','jecxz'}
rows_html = []
crosses_ret = 0
naive_has_ret = 0
for a, snap in e17_sites:
    wb = window_raw(snap)
    if any(x[2] == 'ret' for x in wb):
        naive_has_ret += 1
    wa = window_strict(snap)
    ka = cb_cls(wa)[0]; kb = cb_cls(wb)[0]
    if ka == kb:
        continue
    is_tgt = any(x[2] in BRT and x[3].strip().lower() == hex(a) for x in wb)
    crosses = any(x[2] in ('ret', 'jmp') for x in wb)
    rows_html.append((hex(a), ka, kb, is_tgt, crosses,
                      'branch-target' if is_tgt else ('boundary-crossed' if crosses else 'other')))
P('NAIVE_WINDOWS_CONTAINING_A_RET_OR_JMP', naive_has_ret)
P('DIFF_SITES_TABLE (site, strict_class, naive_class, site_is_own_window_branch_target, naive_has_ret_or_jmp, reason)')
for r in rows_html:
    P('   ', r)
P('DIFF_SITES_COUNT', len(rows_html))
P('DIFF_BRANCH_TARGET', sum(1 for r in rows_html if r[3]))
P('DIFF_BOUNDARY_CROSSED', sum(1 for r in rows_html if r[4]))

# ---------------- V7e: classifier rule divergence mine vs card-B verbatim ----------------
P('=== V7e CLASSIFIER RULE DIVERGENCE (same strict window) ===')
diffs = []
divc = collections.Counter()
for a, snap in e17_sites:
    w = window_C(snap)
    r1 = classify(w); r2 = cb_cls(w)
    if r1[0] != r2[0] or (r1[0] == 'exact_immediate' and int(r1[1], 16) != int(r2[1], 16)):
        divc[(r1[0], r2[0])] += 1
        if len(diffs) < 12:
            diffs.append((hex(a), r1, r2, [(hex(x[0]), x[2], x[3]) for x in w]))
P('DIVERGENT_SITES', sum(divc.values()), dict((str(k), v) for k, v in divc.items()))
for d in diffs:
    P('  DIV', d)
# ---------------- PE byte verification of all cited addresses ----------------
P('=== PE RAW BYTE VERIFICATION ===')
cited = []
for r in (fb, tail, stub, br, c46, b17, b25):
    cited += [a for a, b, m, o in r]
cited += [0x4015d2, 0x734e93]
cited += [a for a in (0x5d85b6, 0x5d8704, 0x5d8752)]
cited += [a for a, s in e17_sites]
cited = sorted(set(cited))
tsv_bytes = dict(SITEBYTES)
for a in cited:
    if a in rows:
        tsv_bytes[a] = rows[a][0]
mism = []
nsz = 0
for a, snap in e17_sites:
    pass
# word for e17 sites not in captured ranges: bytes recorded in site list
for a, s in e17_sites:
    tsv_bytes.setdefault(a, None)
for a in cited:
    b = tsv_bytes.get(a)
    if b is None:
        nsz += 1
        continue
    r_ = raw(a, len(b) // 2)
    if r_ is None or r_.hex() != b:
        mism.append((hex(a), b, None if r_ is None else r_.hex()))
P('CITED_ADDRESS_COUNT', len(cited), 'NO_TSV_BYTES', nsz)
import struct as _st
def e8_target(a, b_hex):
    r_ = raw(a, 5)
    if r_ is None or r_[0] != 0xe8 or r_.hex()[:len(b_hex)] != b_hex[:10]:
        return None
    return a + 5 + _st.unpack('<i', r_[1:5])[0]
for label, tgt, aset in (('0x7c8e17', 0x7c8e17, set(E8[0x7c8e17])),
                         ('0x7c93e8', 0x7c93e8, set(E8[0x7c93e8])),
                         ('0x7c8e25', 0x7c8e25, set(E8[0x7c8e25])),
                         ('0x7c9442', 0x7c9442, set(E8[0x7c9442])),
                         ('0x7cd9f5', 0x7cd9f5, set(E8[0x7cd9f5])),
                         ('0x7cda56', 0x7cda56, set(E8[0x7cda56]))):
    ok = 0; bad = []
    for a in aset:
        bt = SITEBYTES.get(a)
        t = e8_target(a, bt) if bt else None
        if t == tgt:
            ok += 1
        else:
            bad.append((hex(a), bt, None if t is None else hex(t)))
    P('PE_E8_TARGET_RECOMPUTE target=%s sites=%d ok=%d bad=%d %s'
      % (label, len(aset), ok, len(bad), bad[:5]))
P('PE_MISMATCH_COUNT', len(mism), mism[:10])
P('PE_VERIFIED_BYTE_COUNT', len(cited) - nsz)
# recheck all 2832 site addresses explicitly (bytes come from E8 list scan)
site_mism = 0
for a, s in e17_sites:
    r_ = raw(a, 5)
    if r_ is None or r_[0] != 0xe8:
        site_mism += 1
P('E17_SITE_PE_E8_CHECK count=%d mismatches=%d' % (len(e17_sites), site_mism))
for a, b, m, o in fb[:3]:
    P('PE_CHECK sample', hex(a), 'tsv', b, 'pe', raw(a, len(b) // 2).hex())

# ---------------- controls ----------------
P('=== CONTROLS ===')
P('POS 0x7c8b3d stub bytes ==', raw(0x7c8b3d, 11).hex(), 'PASS=', raw(0x7c8b3d, 11).hex() == 'ff742404e8a208000059c3')
P('POS stub instr 0x7c8b41 in 0x7c93e8 caller set:', 0x7c8b41 in set(E8[0x7c93e8]))
P('POS 0x7c8e17 E8 caller count ==', len(set(E8[0x7c8e17])))
P('NEG fake 0x7c93e9 callers ==', len(E8[0x7c93e9]))
P('NEG fake 0x7c8e18 callers ==', e18_count)
P('RAW5_0x7c93e8', raw(0x7c93e8, 5).hex(), '0x7c93e9', raw(0x7c93e9, 4).hex())
P('VERDICTS2', 'V5_insn_count_card14_measured%d' % len(br),
  '| V7_naive_hist_exact_repro', {k: hcbB[k] for k in CARD} == CARD,
  '| V7_strict_changes', sum(1 for a, s2 in e17_sites if cb_cls(window_strict(s2))[0] != cb_cls(window_raw(s2))[0]),
  '| V8_distinct_strict', len(sa))
P('VERDICTS',
  'V1', pe_sha == EXP_PE and tsv_sha == EXP_TSV,
  '| V2', len(fb) == 20 and fb[-1][0] == 0x7c9416 and raw(0x7c93e8, 5).hex() == '568b742408'
  and tail[-1][0] == 0x7c942f and len(ind_tail) == 1,
  '| V3', len(sr) == 1 and sr[0][2] == 4 and len(dcalls) == 4 and not ind_body,
  '| V4', len(c93) == 172 and 0x7c8b41 in c93 and len(E8[0x7c93e9]) == 0
  and raw(0x7c8b3d, 11).hex() == 'ff742404e8a208000059c3',
  '| V5', len(br) == 16, 'CARD_SAID_14',
  '| V6', len(c17) == 2832 and e18_count == 0
  and all(c17.count(s_) == 1 for s_ in (0x5d85b6, 0x5d8704, 0x5d8752)),
  '| V7', 'REFUTED card_hist_reproduced_only_under_naive_window',
  '| V8', 'REFUTED distinct_strict=%d naive=%d' % (len(sa), len(sb)),
  '| V9', len(viol) == 0 and len(push_cb) == 4 and len(call_cb) == 527 and len(e25) == 2)
P('SELFCHECK_DONE')

open(ROOT + '/_r298/audit/R298_AUD.txt', 'w').write('\n'.join(out) + '\n')
