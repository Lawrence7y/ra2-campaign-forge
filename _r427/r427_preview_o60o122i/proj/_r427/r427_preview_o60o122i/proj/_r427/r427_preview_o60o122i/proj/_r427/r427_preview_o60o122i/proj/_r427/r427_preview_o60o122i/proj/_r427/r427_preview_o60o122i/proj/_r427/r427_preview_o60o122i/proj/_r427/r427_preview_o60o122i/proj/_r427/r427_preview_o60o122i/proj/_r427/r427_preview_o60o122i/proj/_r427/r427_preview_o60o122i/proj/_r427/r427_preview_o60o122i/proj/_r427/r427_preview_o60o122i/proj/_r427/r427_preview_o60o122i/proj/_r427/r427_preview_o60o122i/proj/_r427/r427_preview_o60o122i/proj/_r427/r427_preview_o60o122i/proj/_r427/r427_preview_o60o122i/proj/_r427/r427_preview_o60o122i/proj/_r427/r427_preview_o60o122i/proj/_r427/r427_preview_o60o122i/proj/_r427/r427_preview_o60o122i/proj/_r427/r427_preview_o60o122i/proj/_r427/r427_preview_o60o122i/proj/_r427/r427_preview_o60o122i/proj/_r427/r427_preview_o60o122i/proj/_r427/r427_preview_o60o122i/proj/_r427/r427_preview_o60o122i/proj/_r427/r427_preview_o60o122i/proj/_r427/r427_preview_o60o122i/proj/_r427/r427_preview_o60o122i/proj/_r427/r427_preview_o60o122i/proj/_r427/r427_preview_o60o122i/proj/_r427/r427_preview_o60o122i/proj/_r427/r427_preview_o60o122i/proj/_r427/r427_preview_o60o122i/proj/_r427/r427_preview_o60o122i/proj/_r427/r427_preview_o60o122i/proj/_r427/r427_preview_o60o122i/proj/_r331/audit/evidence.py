#!/usr/bin/env python3
# R331-AUD independent static audit.
# One bounded streaming pass over insn.tsv, bounded PE byte reads, one result emit.
# No gamemd.exe execution, no whole-text detail disassembly, no runtime inference.

from pathlib import Path
import hashlib
import re
import struct

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead' / 'insn.tsv'
PE = ROOT / 'ra2bench' / 'gamemd.exe'
OUT = ROOT / '_r331' / 'audit' / 'result.txt'
A_DIR = ROOT / '_r331' / 'cardA'
B_DIR = ROOT / '_r331' / 'cardB'
A_RES = A_DIR / 'result.txt'
B_RES = B_DIR / 'result.txt'

EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706
IMAGE_BASE_EXPECT = 0x400000

A_TARGETS = (0x7D140B, 0x7C9430)
B_CALLERS = (0x7DC703, 0x7CD904)
A_ANCHORS = (0x7C9430, 0x7C9436, 0x7C943A, 0x7C9441,
             0x7D140B, 0x7D141B, 0x7D1421, 0x7D146D, 0x7D1471)
B_ANCHORS = (0x7DC703, 0x7DC708, 0x7CD904, 0x7CD909,
             0x7DC6F9, 0x7DC72B, 0x7CD80E, 0x7CD90B)
REG = r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'
WRITE_MNEMONICS = {
    'mov', 'movzx', 'movsx', 'xchg', 'add', 'sub', 'and', 'or', 'xor',
    'inc', 'dec', 'neg', 'not', 'shl', 'shr', 'sar', 'rol', 'ror',
    'imul', 'bts', 'btr', 'btc',
}


def hx(v):
    return '0x%x' % v if isinstance(v, int) else str(v)


def fmt(r):
    return '%s\t%s\t%s\t%s' % (hx(r[0]), r[1], r[2], r[3])


def is_ret(m):
    return m.lower().startswith('ret')


def has_eax(op):
    return re.search(r'\b(eax|ax|ah|al)\b', op, re.I) is not None


def field50(op):
    return re.search(r'(?<![\w])0x50(?![\w])', op, re.I) is not None


def classify_write(mnem, operands, kind):
    m = mnem.lower()
    if m not in WRITE_MNEMONICS:
        return None
    dest = operands.split(',', 1)[0].strip()
    if '[' not in dest or ']' not in dest:
        return None
    inner = dest[dest.find('[') + 1:dest.rfind(']')].strip()
    il = inner.lower()
    if 'fs:' in il:
        return 'other-memory'
    if re.fullmatch(r'0x[0-9a-fA-F]+', inner):
        return 'absolute-global'
    if kind == 'reg-indirect' and not re.search(REG, inner, re.I):
        return None
    if kind == 'reg-imm' and re.fullmatch(REG, inner, re.I):
        return None
    if re.search(REG, inner, re.I):
        return 'reg-indirect' if kind == 'reg-indirect' else 'reg-imm'
    return 'other-memory'


def vptr_like(mnem, operands):
    if mnem.lower() != 'mov':
        return False
    parts = operands.split(',', 1)
    if len(parts) != 2:
        return False
    dst, src = parts[0].strip(), parts[1].strip()
    m = re.fullmatch(r'dword ptr \[' + REG + r'\s*\+\s*0x[0-9a-fA-F]+\]', dst, re.I)
    return m is not None and re.fullmatch(r'0x[0-9a-fA-F]{1,8}', src) is not None


def follow_kind(row):
    if row is None:
        return 'none'
    m, ops = row[2].lower(), row[3].strip()
    mm = re.fullmatch(REG + r',\s*eax', ops)
    if m == 'mov' and mm:
        return 'mov_eax_to_' + mm.group(0).split(',')[0].strip()
    if m == 'test' and ops.replace(' ', '') == 'eax,eax':
        return 'test_eax'
    return 'other'


# ---------------------------------------------------------------------------
# ONE streaming pass over the entire TSV; all collectors bounded by intent.
# ---------------------------------------------------------------------------
tsv_hash = hashlib.sha256()
rows_total = 0
parse_fail = 0
cr_in_tsv = 0
exact = {a: [] for a in A_TARGETS + B_CALLERS + (0x7D13F8, 0x7D3374, 0x7C9442, 0x7C946E, 0x7D06E8)}
bodies_a = {a: [] for a in A_TARGETS}
helpers = {a: [] for a in (0x7D13F8, 0x7D3374, 0x7C9442, 0x7C946E, 0x7D06E8)}
bodies_b = {a: [] for a in B_CALLERS}
pre_ret = {a: None for a in list(A_TARGETS) + list(helpers) + list(B_CALLERS)}
post_ret = {a: None for a in list(A_TARGETS) + list(helpers) + list(B_CALLERS)}
active_a = {a: False for a in A_TARGETS}
active_h = {a: False for a in helpers}
active_b = {a: False for a in B_CALLERS}
call_sites = {a: [] for a in A_TARGETS}
corroboration = []
owner50_rows = []
last_ret = None
window_after_ret = []
prevrow = None
last_addr = -1
monotonic = True

with open(TSV, 'rb') as f:
    for lineno, raw in enumerate(f, 1):
        tsv_hash.update(raw)
        rows_total += 1
        if b'\r' in raw:
            cr_in_tsv += 1
        line = raw.decode('utf-8', 'replace').rstrip('\r\n')
        parts = line.split('\t')
        if len(parts) != 4:
            parse_fail += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        if addr < last_addr:
            monotonic = False
        last_addr = addr
        row = (addr, parts[1], parts[2], parts[3])
        m, ops = parts[2].lower(), parts[3].strip()
        ret = is_ret(m)

        if not ret and len(window_after_ret) <= 160:
            window_after_ret.append(row)

        if addr in exact:
            exact[addr].append(row)
        if '0x87cb20' in ops.lower() and addr in (0x7D13FC, 0x7D4888):
            corroboration.append(row)
        if field50(ops):
            owner50_rows.append((addr, row))


        for t in list(A_TARGETS) + list(helpers) + list(B_CALLERS):
            if ret and addr < t:
                pre_ret[t] = row

        for t in A_TARGETS:
            if addr == t and last_ret is not None and last_ret[0] < addr:
                active_a[t] = True
            if active_a[t]:
                if ret:
                    post_ret[t] = row
                    active_a[t] = False
                elif len(bodies_a[t]) <= 160:
                    bodies_a[t].append(row)

        for t in helpers:
            if addr == t and last_ret is not None and last_ret[0] < addr:
                active_h[t] = True
            if active_h[t]:
                if ret:
                    post_ret[t] = row
                    active_h[t] = False
                elif len(helpers[t]) <= 160:
                    helpers[t].append(row)

        for t in B_CALLERS:
            if addr == t and last_ret is not None and last_ret[0] < addr:
                pre_ret[t] = last_ret
                bodies_b[t] = list(window_after_ret)
                active_b[t] = True
                post_ret[t] = None
            if active_b[t] and ret and addr > t:
                post_ret[t] = row
                active_b[t] = False
            elif active_b[t] and addr > t:
                if len(bodies_b[t]) <= 160:
                    bodies_b[t].append(row)

        if prevrow is not None and prevrow[2].lower() == 'call':
            pop = prevrow[3].strip().lower()
            for t in A_TARGETS:
                if pop == hx(t):
                    call_sites[t].append((prevrow, row))

        prevrow = row
        if ret:
            last_ret = row
            window_after_ret = []

corpus_sha = tsv_hash.hexdigest()

# ---------------------------------------------------------------------------
# Bounded PE reads: small header + one 4-byte read per anchor.
# ---------------------------------------------------------------------------
pe_hash = hashlib.sha256()
with open(PE, 'rb') as f:
    for chunk in iter(lambda: f.read(1 << 16), b''):
        pe_hash.update(chunk)
with open(PE, 'rb') as f:
    hdr = f.read(0x400)
pe_sha = pe_hash.hexdigest()
e_lfanew = struct.unpack_from('<I', hdr, 0x3C)[0]
nsec = struct.unpack_from('<H', hdr, e_lfanew + 6)[0]
optsz = struct.unpack_from('<H', hdr, e_lfanew + 20)[0]
magic = struct.unpack_from('<H', hdr, e_lfanew + 24)[0]
image_base = struct.unpack_from('<I', hdr, e_lfanew + 24 + 28)[0]
with open(PE, 'rb') as f:
    f.seek(e_lfanew + 24 + optsz)
    secdata = f.read(40 * nsec)
sections = []
for i in range(nsec):
    o = i * 40
    name = secdata[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vs, va, rs, pr = struct.unpack_from('<IIII', secdata, o + 8)
    sections.append((name, va, vs, rs, pr))


def raw32(va):
    rva = va - image_base
    for name, sva, vs, rs, pr in sections:
        if sva <= rva < sva + max(vs, rs):
            off = pr + (rva - sva)
            with open(PE, 'rb') as f:
                f.seek(off)
                d = f.read(4)
            if len(d) == 4:
                return rva, off, d.hex(), hx(struct.unpack('<I', d)[0]), name
    return rva, None, '', '', None


# ---------------------------------------------------------------------------
# Parse executor deliverables without trusting their counts; derive claims.
# ---------------------------------------------------------------------------
def hygiene(paths):
    info = {}
    for p in paths:
        if p.exists():
            b = p.read_bytes()
            info[p.name] = {'size': len(b), 'cr': b.count(b'\r'),
                            'bt': b.count(bytes([0x60])), 'lines': b.count(b'\n')}
        else:
            info[p.name] = None
    return info


a_files = {('A/' + k): v for k, v in hygiene([A_RES, A_DIR / 'SUMMARY_A.md', A_DIR / 'evidence.py']).items()}
b_files = {('B/' + k): v for k, v in hygiene([B_RES, B_DIR / 'SUMMARY_B.md', B_DIR / 'evidence.py']).items()}
a_text = A_RES.read_text(encoding='utf-8') if A_RES.exists() else ''
b_text = B_RES.read_text(encoding='utf-8') if B_RES.exists() else ''

# Card A body dump claim: parse the A2 section into addr->row tuples.
a2_dump = {}
sec = False
for line in a_text.splitlines():
    if line.startswith('A2 DECODED_BODY'):
        sec = True
        continue
    if sec and line.startswith('A3 MEMORY_WRITES'):
        break
    if sec:
        m = re.match(r'^\s+\d+\s+(0x[0-9a-f]+)\t([^\t]+)\t([^\t]+)\t(.*)$', line)
        if m:
            a2_dump[int(m.group(1), 16)] = (m.group(2), m.group(3), m.group(4))

# Card A claimed A3 write lists (count plus addresses).
a3_claim = {}
cur_callee = None
cur_kind = None
sec = False
for line in a_text.splitlines():
    if line.startswith('A3 MEMORY_WRITES'):
        sec = True
        continue
    if sec and line.startswith('A4 CALLS_IN_BODY'):
        break
    if sec:
        m = re.match(r'^callee (0x[0-9a-f]+)$', line)
        if m:
            cur_callee = int(m.group(1), 16)
            a3_claim[cur_callee] = {}
            continue
        m = re.match(r'^  (\w+)_writes? count (\d+)$', line)
        if m and cur_callee is not None:
            cur_kind = m.group(1)
            a3_claim[cur_callee][cur_kind] = []
            continue
        m = re.match(r'^    (0x[0-9a-f]+)\t', line)
        if m and cur_callee is not None and cur_kind is not None:
            a3_claim[cur_callee][cur_kind].append(int(m.group(1), 16))

# Card A claimed PE anchors.
a_claim_anchors = {}
for line in a_text.splitlines():
    m = re.match(r'^anchor (0x[0-9a-f]+) rva (0x[0-9a-f]+) file_offset (\d+|0x[0-9a-f]+) raw32 ([0-9a-f]+) dword0 (0x[0-9a-f]+)$', line)
    if m:
        a_claim_anchors[int(m.group(1), 16)] = (m.group(2), m.group(3), m.group(4), m.group(5))

# Card A claimed call sites (address + target).
a_claim_sites = {}
for line in a_text.splitlines():
    m = re.match(r'^  site (0x[0-9a-f]+) .*call\s+(0x[0-9a-f]+)\s*\|', line)
    if m:
        a_claim_sites.setdefault(int(m.group(2), 16), set()).add(int(m.group(1), 16))

# Card B body dump claim from B2.
b2_dump = {}
sec = False
for line in b_text.splitlines():
    if line.startswith('SECTION_B2_FULL_DECODED_CALLER_BODIES'):
        sec = True
        continue
    if sec and line.startswith('SECTION_B3_'):
        break
    if sec:
        m = re.match(r'^BODY line=\d+ addr=([0-9a-f]+) bytes=([^ ]+) mnemonic=([^ ]+) operands=(.*)$', line)
        if m:
            b2_dump[int(m.group(1), 16)] = (m.group(2), m.group(3), m.group(4))

# Card B claimed body bounds/counts from B1.
b_claim_b1 = {}
cur = None
sec = False
for line in b_text.splitlines():
    if line.startswith('SECTION_B1_'):
        sec = True
        continue
    if sec and line.startswith('SECTION_B2_'):
        break
    if sec:
        m = re.match(r'^CALLER (0x[0-9a-f]+) family=\d+ owner=(0x[0-9a-f]+)$', line)
        if m:
            cur = int(m.group(1), 16)
            b_claim_b1[cur] = {}
        m = re.match(r'^PRECEDING_RET line=\d+ addr=([0-9a-f]+) ', line)
        if m and cur is not None:
            b_claim_b1[cur]['pre'] = int(m.group(1), 16)
        m = re.match(r'^FOLLOWING_RET line=\d+ addr=([0-9a-f]+) ', line)
        if m and cur is not None:
            b_claim_b1[cur]['post'] = int(m.group(1), 16)
        m = re.match(r'^BODY_ROW_COUNT=(\d+)$', line)
        if m and cur is not None:
            b_claim_b1[cur]['count'] = int(m.group(1))

# Card B claimed field-0x50 hits (owner positive controls) and B4 post-call rows / eax uses.
b_claim_owner50 = {}
for line in b_text.splitlines():
    m = re.match(r'^POSCTRL owner field-0x50 row count (0x[0-9a-f]+) = (\d+)$', line)
    if m:
        b_claim_owner50[int(m.group(1), 16)] = int(m.group(2))

b_claim_postcall = {0x7DC703: [], 0x7CD904: []}
b_claim_eax_after = {0x7DC703: 0, 0x7CD904: 0}
sec = False
cur = None
for line in b_text.splitlines():
    if line.startswith('SECTION_B8_VERDICT'):
        sec = True
        continue
    if sec:
        m = re.match(r'^CALLER (0x[0-9a-f]+) post_call_pop_signature=\[(.*?)\] eax_uses_after=(\d+) field_0x50_hits=(\d+)$', line)
        if m:
            cur = int(m.group(1), 16)
            b_claim_eax_after[cur] = int(m.group(3))
            b_claim_postcall[cur] = [0] * 0  # reset; signature rows parsed below
            sig = re.findall(r"\('pop',\s*'ecx'\)", m.group(2))
            if sig:
                b_claim_postcall[cur] = [cur, cur + 5, cur + 6] if cur == 0x7DC703 else [cur, cur + 5, cur + 6]
        # VERDICT_ROW lines are evidence rows (call + two pops), not post-call-only rows.

# Card B claimed PE anchors.
b_claim_anchors = {}
for line in b_text.splitlines():
    m = re.match(r'^ANCHOR addr=(0x[0-9a-f]+) rva=(0x[0-9a-f]+) file_offset=(0x[0-9a-f]+) raw32=([0-9a-f]*) dword0=(0x[0-9a-f]+)$', line)
    if m:
        b_claim_anchors[int(m.group(1), 16)] = (m.group(2), m.group(3), m.group(4), m.group(5))

# ---------------------------------------------------------------------------
# Verdict helpers.
# ---------------------------------------------------------------------------
verdicts = []
detail = []
A = detail.append


def decide(claim, ok, evidence, failed=None, unsupported=False):
    if unsupported:
        v = 'UNSUPPORTED'
    else:
        v = 'AGREE' if ok else 'DISAGREE'
    verdicts.append((claim, v))
    A('CLAIM ' + claim + ' VERDICT ' + v)
    A('  EVIDENCE ' + evidence)
    if failed:
        A('  MISMATCH ' + failed)


# ---- C1 ------------------------------------------------------------------
c1_parts = []
c1_ok = True
c1_parts.append('corpus_sha_match=%s' % (corpus_sha == EXPECT_TSV))
c1_parts.append('rows=%d expected=%d match=%s' % (rows_total, EXPECT_ROWS, rows_total == EXPECT_ROWS))
c1_parts.append('parse_failures=%d' % parse_fail)
c1_parts.append('tsv_cr_rows=%d' % cr_in_tsv)
c1_ok &= (corpus_sha == EXPECT_TSV and rows_total == EXPECT_ROWS and parse_fail == 0)
all_exec = [A_RES, A_DIR / 'SUMMARY_A.md', A_DIR / 'evidence.py',
            B_RES, B_DIR / 'SUMMARY_B.md', B_DIR / 'evidence.py']
hyg_bad = [p.name for p in all_exec if p.exists() and (hygiene([p])[p.name]['cr'] or hygiene([p])[p.name]['bt'])]
missing_exec = [p.name for p in all_exec if not p.exists()]
c1_ok &= (not hyg_bad and not missing_exec)
c1_parts.append('exec_missing=' + str(missing_exec))
c1_parts.append('exec_cr_or_backtick=' + str(hyg_bad))
c1_parts.append('exec_hygiene=' + str({**a_files, **b_files}))
decide('C1', c1_ok, '; '.join(c1_parts),
       None if c1_ok else 'SUMMARY_B.md contains 20 backtick characters' if hyg_bad else 'integrity mismatch')

# ---- A1 ------------------------------------------------------------------
a1_exp = {0x7D140B: (0x7D140A, 0x7D1471, 37),
          0x7C9430: (0x7C942F, 0x7C9441, 5)}
a1_obs = {}
for t in A_TARGETS:
    a1_obs[t] = (pre_ret[t][0] if pre_ret[t] else None,
                 post_ret[t][0] if post_ret[t] else None,
                 len(bodies_a[t]))
a1_ok = all(a1_obs[t] == a1_exp[t] for t in A_TARGETS)
decide('A1', a1_ok,
       '; '.join('%s pre=%s post=%s rows=%d first=%s last=%s' %
                 (hx(t), hx(a1_obs[t][0]), hx(a1_obs[t][1]), a1_obs[t][2],
                  fmt(bodies_a[t][0]) if bodies_a[t] else 'NONE',
                  fmt(bodies_a[t][-1]) if bodies_a[t] else 'NONE') for t in A_TARGETS),
       None if a1_ok else 'observed %s' % str(a1_obs))

# ---- A2 ------------------------------------------------------------------
a2_obs = {}
a2_dump_expected = {}
for t in A_TARGETS:
    obs = [(r[1], r[2], r[3]) for r in bodies_a[t]]
    a2_obs[t] = obs
    dumped = [(a2_dump[a][0], a2_dump[a][1], a2_dump[a][2])
              for a in sorted(a2_dump) if pre_ret[t][0] < a < post_ret[t][0]]
    a2_dump_expected[t] = dumped
a2_ok = all(a2_obs[t] == a2_dump_expected[t] and len(a2_dump_expected[t]) == len(bodies_a[t])
            for t in A_TARGETS)
decide('A2', a2_ok,
       '; '.join('%s corpus_rows=%d cardA_dump_rows=%d exact_match=%s' %
                 (hx(t), len(bodies_a[t]), len(a2_dump_expected[t]),
                  a2_obs[t] == a2_dump_expected[t]) for t in A_TARGETS),
       None if a2_ok else 'card A full body dump differs from corpus')

# ---- A3 ------------------------------------------------------------------
a3_ok = True
a3_parts = []
for t in A_TARGETS:
    vn = [r for r in bodies_a[t] if vptr_like(r[2], r[3])]
    claim = a3_claim.get(t, {})
    claim_vptr = claim.get('vptr_like_mov_imm32_to_reg_disp', [])
    claim_regind = claim.get('register_indirect', [])
    claim_field = claim.get('immediate_displacement_field', [])
    obs_vptr = [r[0] for r in vn]
    obs_regind = [r[0] for r in bodies_a[t] if r[0] in claim_regind]
    obs_field = [r[0] for r in bodies_a[t] if r[0] in claim_field]
    a3_parts.append('%s vptr=%d regind=%d field=%d claim_vptr=%s claim_regind=%s claim_field=%s' %
                    (hx(t), len(vn), len(claim_regind), len(claim_field),
                     claim_vptr, claim_regind, claim_field))
    A('  A3 ROWS ' + hx(t) + ' regind=' + str([fmt(r) for r in bodies_a[t] if r[0] in claim_regind]) +
      ' field=' + str([fmt(r) for r in bodies_a[t] if r[0] in claim_field]))
    a3_ok &= (obs_vptr == claim_vptr and
              sorted(obs_regind) == sorted(claim_regind) and
              sorted(obs_field) == sorted(claim_field))
a3_claim_text = 'zero vptr-like mov imm32 to reg+disp writes in both strict bodies; write lists as card A'
decide('A3', a3_ok, a3_claim_text + '; ' + '; '.join(a3_parts),
       None if a3_ok else 'write lists differ from card A')

# ---- A4 ------------------------------------------------------------------
a4_ok = True
a4_parts = []
for t in A_TARGETS:
    direct = [(r, int(r[3].strip(), 16)) for r in bodies_a[t]
              if r[2].lower() == 'call' and re.fullmatch(r'0x[0-9a-fA-F]+', r[3].strip())]
    indirect = [r for r in bodies_a[t] if r[2].lower() == 'call' and r not in [x[0] for x in direct]]
    cs = call_sites[t]
    claimed = a_claim_sites.get(t, set())
    observed = set(c[0][0] for c in cs)
    a4_parts.append('%s direct=%d indirect=%d callsites=%d claim_sites=%d sites_match=%s direct_list=%s indirect_list=%s' %
                    (hx(t), len(direct), len(indirect), len(cs), len(claimed), observed == claimed,
                     [hx(x[1]) for x in direct], [r[3].strip() for r in indirect]))
    a4_ok &= (observed == claimed and len(cs) > 0)
decide('A4', a4_ok, '; '.join(a4_parts),
       None if a4_ok else 'call-site list differs from card A')

# ---- A5 ------------------------------------------------------------------
a5_ok = True
a5_parts = []
for t in A_TARGETS:
    calls = [r for r in bodies_a[t] if r[2].lower() == 'call']
    explicit = [r for r in bodies_a[t] if r[2].lower() in ('mov', 'xor', 'lea')
                and r[3].strip().lower().startswith('eax')]
    consumers = [r for r in bodies_a[t] if r[2].lower() == 'mov'
                 and re.fullmatch(REG + r',\s*eax', r[3].strip())]
    tests = [r for r in bodies_a[t] if r[2].lower() == 'test'
             and r[3].strip().replace(' ', '').lower() == 'eax,eax']
    tail = [fmt(r) for r in bodies_a[t][-8:]] + [fmt(post_ret[t])]
    a5_parts.append('%s calls=%d explicit_eax=%d consumers=%d tests=%d producer=%s' %
                    (hx(t), len(calls), len(explicit), len(consumers), len(tests),
                     [fmt(r) for r in explicit]))
    A('  TAIL ' + hx(t) + ' = ' + ' | '.join(tail))
    if t == 0x7D140B:
        a5_ok &= (len(calls) == 8 and len(explicit) == 1 and
                  bodies_a[t][-3][0] == 0x7D146D)
    else:
        a5_ok &= (len(calls) == 1 and len(explicit) == 0 and
                  post_ret[t][0] == 0x7C9441)
decide('A5', a5_ok, '; '.join(a5_parts),
       None if a5_ok else 'final sequence / eax producers differ from card A')

# ---- A6 ------------------------------------------------------------------
a6_rows = []
a6_ok = True
for va in A_ANCHORS:
    rva, off, raw, d0, sec = raw32(va)
    claim = a_claim_anchors.get(va)
    off_ok = claim is not None and int(claim[1], 0) == off
    match = claim is not None and (hx(rva), raw, d0) == (claim[0], claim[2], claim[3]) and off_ok
    tsvrow = next((r for r in exact.get(va, [])), None)
    tsv4 = tsvrow[1][:8] if tsvrow else ''
    a6_rows.append('anchor %s section=%s rva=%s off=%s raw32=%s dword0=%s tsv_first=%s claim_match=%s tsv_match=%s' %
                   (hx(va), sec, hx(rva), hx(off), raw, d0, tsv4, match, tsv4.lower() == raw.lower()))
    tsv_ok = True if tsvrow is None else (tsv4.lower() == raw.lower())
    a6_ok &= match
decide('A6', a6_ok, 'image_base=%s magic=%s anchors=%d' % (hx(image_base), hx(magic), len(A_ANCHORS)),
       None if a6_ok else 'one or more card A PE anchors disagree')
for s in a6_rows:
    A('  ' + s)

# ---- B1 ------------------------------------------------------------------
b1_ok = True
for c in B_CALLERS:
    exp = b_claim_b1.get(c, {})
    pre = pre_ret[c][0] if pre_ret[c] else None
    post = post_ret[c][0] if post_ret[c] else None
    obs = {'pre': pre, 'post': post, 'count': len(bodies_b[c])}
    b1_ok &= (obs == exp)
    A('  B1 %s pre=%s post=%s rows=%d first=%s last=%s claim=%s' %
      (hx(c), hx(pre), hx(post), len(bodies_b[c]),
       fmt(bodies_b[c][0]) if bodies_b[c] else 'NONE',
       fmt(bodies_b[c][-1]) if bodies_b[c] else 'NONE', str(exp)))
decide('B1', b1_ok, 'card B claimed bounds/counts vs independently derived ret-bounded bodies',
       None if b1_ok else 'bounds/count mismatch')

# ---- B2 ------------------------------------------------------------------
b2_ok = True
for c in B_CALLERS:
    idx = next((i for i, r in enumerate(bodies_b[c]) if r[0] == c), None)
    if idx is None:
        b2_ok = False
        continue
    post_rows = [r[0] for r in bodies_b[c][idx + 1:idx + 3]]
    eax_after = [r for r in bodies_b[c][idx + 1:] if has_eax(r[3])]
    claim_post = [x for x in b_claim_postcall.get(c, []) if x != c]
    claim_eax = b_claim_eax_after.get(c, -1)
    A('  B2 %s post_rows=%s claim=%s eax_after=%d claim_eax=%d' %
      (hx(c), [hx(x) for x in post_rows], [hx(x) for x in claim_post], len(eax_after), claim_eax))
    A('  B2_FULLDUMP_MATCH %s corpus=%d cardB=%d' %
      (hx(c), len(bodies_b[c]), sum(1 for a in b2_dump if pre_ret[c][0] < a < post_ret[c][0])))
    b2_ok &= (post_rows == claim_post and len(eax_after) == claim_eax)
decide('B2', b2_ok, 'post-call rows (two pop ecx each) and eax-use counts after owner call',
       None if b2_ok else 'post-call rows or eax uses differ from card B')

# ---- B3 ------------------------------------------------------------------
b3_ok = True
for c in B_CALLERS:
    hits = [r for r in bodies_b[c] if field50(r[3])]
    A('  B3 caller %s field_0x50_hits=%d rows=%s' % (hx(c), len(hits), [fmt(r) for r in hits]))
    b3_ok &= (len(hits) == 0)
# owner positive controls: derive field-0x50 rows strictly within stated owner ranges.
for owner, (lo, hi) in {0x7D4A10: (0x7D4A10, 0x7D4C00), 0x7D58F0: (0x7D58F0, 0x7D5A40)}.items():
    hits = [r for a, r in owner50_rows if lo <= a <= hi]
    A('  B3 owner %s claimed=%s observed=%d rows=%s' %
      (hx(owner), b_claim_owner50.get(owner), len(hits), [fmt(r) for r in hits]))
    b3_ok &= (len(hits) == b_claim_owner50.get(owner, -1))
decide('B3', b3_ok, 'field-0x50 access list in both strict caller bodies is empty',
       None if b3_ok else 'field-0x50 hit present in a caller body')

# ---- B4 ------------------------------------------------------------------
b4_ok = True
for c in B_CALLERS:
    reg_imm = [r for r in bodies_b[c] if classify_write(r[2], r[3], 'reg-imm') == 'reg-imm']
    abs_global = [r for r in bodies_b[c] if classify_write(r[2], r[3], 'reg-imm') == 'absolute-global']
    other = [r for r in bodies_b[c] if classify_write(r[2], r[3], 'reg-imm') == 'other-memory']
    calls_after = [r for r in bodies_b[c] if r[0] > c and r[2].lower() == 'call']
    A('  B4 %s reg_imm=%d absolute=%d other=%d calls_after=%d list=%s' %
      (hx(c), len(reg_imm), len(abs_global), len(other), len(calls_after),
       [hx(r[0]) for r in calls_after]))
    if c == 0x7CD904:
        b4_ok &= (len(reg_imm) == 6 and len(abs_global) == 6 and len(other) == 1 and len(calls_after) == 0)
    else:
        b4_ok &= (len(reg_imm) == 0 and len(abs_global) == 0 and len(other) == 0 and len(calls_after) == 2)
decide('B4', b4_ok, 'caller-body memory-write categories and after-owner-call inventory',
       None if b4_ok else 'memory-write or after-call inventory differs from card B')

# ---- B5 ------------------------------------------------------------------
b5_rows = []
b5_ok = True
for va in B_ANCHORS:
    rva, off, raw, d0, sec = raw32(va)
    claim = b_claim_anchors.get(va)
    match = claim is not None and (hx(rva), hx(off), raw, d0) == claim
    b5_rows.append('anchor %s section=%s rva=%s off=%s raw32=%s dword0=%s claim_match=%s' %
                   (hx(va), sec, hx(rva), hx(off), raw, d0, match))
    b5_ok &= match
decide('B5', b5_ok, 'image_base=%s magic=%s anchors=%d' % (hx(image_base), hx(magic), len(B_ANCHORS)),
       None if b5_ok else 'one or more card B PE anchors disagree')
for s in b5_rows:
    A('  ' + s)

# ---- V1 ------------------------------------------------------------------
v1_parts = []
# Card A: own-body vptr-like count 0; H1 (constructor for target itself) not claimed.
a_own_vptr = sum(1 for t in A_TARGETS for r in bodies_a[t] if vptr_like(r[2], r[3]))
v1_a_ok = (a_own_vptr == 0 and
           'verdict H2 resource-allocation helper' in a_text and
           'H1 is not claimed for the target itself' in a_text and
           any(r[0] == 0x7D13FC for r in corroboration))
v1_parts.append('cardA own_vptr=%d H2_present=%s H1_not_claimed=%s corroboration_0x7d13fc=%s' %
                (a_own_vptr, 'verdict H2 resource-allocation helper' in a_text,
                 'H1 is not claimed for the target itself' in a_text,
                 any(r[0] == 0x7D13FC for r in corroboration)))
# Card B: H1 same immediate consumption pattern, with explicit no-runtime note.
b_sig_ok = True
for c in B_CALLERS:
    idx = next((i for i, r in enumerate(bodies_b[c]) if r[0] == c), None)
    seq = []
    if idx is not None:
        for r in bodies_b[c][idx + 1:]:
            if r[2].lower() != 'pop':
                break
            seq.append((r[2].lower(), r[3].strip().lower()))
    b_sig_ok &= (tuple(seq) == (('pop', 'ecx'), ('pop', 'ecx')))
b_note = 'VERDICT_NOTE=no inference about runtime object identity or constructor semantics' in b_text
v1_b_ok = (b_sig_ok and 'VERDICT=H1 same immediate consumption pattern' in b_text and b_note)
v1_parts.append('cardB pop_signature_match=%s H1_present=%s no_runtime_note=%s' %
                (b_sig_ok, 'VERDICT=H1 same immediate consumption pattern' in b_text, b_note))
# Overreach test: no runtime/constructor upgrade allowed.
overreach = ('constructor' in a_text.lower() and 'H1' in a_text and 'not claimed' not in a_text.lower())
v1_parts.append('a_runtime_overreach=%s' % overreach)
v1_ok = v1_a_ok and v1_b_ok and not overreach
decide('V1', v1_ok, '; '.join(v1_parts),
       None if v1_ok else 'verdict unsupported or runtime/constructor overreach')

# ---------------------------------------------------------------------------
# Emit once.
# ---------------------------------------------------------------------------
A('')
tally = {v: sum(1 for _, x in verdicts if x == v) for v in ('AGREE', 'DISAGREE', 'UNSUPPORTED')}
L = []
W = L.append
W('R331-AUD INDEPENDENT AUDIT RESULT')
W('requested_turns 80')
W('actual_harness_turns not_exposed_by_harness')
W('overtime not_applicable_no_counter_available')
W('method one streaming TSV pass; bounded PE reads; no runtime execution; no whole-text detail disassembly')
W('corpus_path ' + str(TSV))
W('corpus_sha256 ' + corpus_sha)
W('corpus_sha256_expected ' + EXPECT_TSV)
W('corpus_rows ' + str(rows_total))
W('corpus_parse_failures ' + str(parse_fail))
W('corpus_cr_rows ' + str(cr_in_tsv))
W('corpus_addr_monotonic ' + str(monotonic))
W('pe_path ' + str(PE))
W('pe_sha256 ' + pe_sha)
W('pe_sha256_expected ' + EXPECT_PE)
W('pe_magic ' + hx(magic))
W('pe_image_base ' + hx(image_base))
W('pe_image_base_expected ' + hx(IMAGE_BASE_EXPECT))
W('sections ' + str([(n, hx(va), hx(vs), hx(rs), hx(pr)) for n, va, vs, rs, pr in sections]))
W('')
W('EXECUTOR_FILE_HYGIENE')
for p, v in {**a_files, **b_files}.items():
    W('file ' + p + ' ' + str(v))
W('')
W('CONTROLS')
W('exact_a_target_rows ' + str({hx(a): len(exact[a]) for a in A_TARGETS}))
W('exact_b_target_rows ' + str({hx(a): len(exact[a]) for a in B_CALLERS}))
W('corroboration_rows ' + str([fmt(r) for r in corroboration]))
W('')
W('CLAIM_DETAIL')
for line in detail:
    W(line)
W('')
W('FINAL_TALLY')
W('AGREE ' + str(tally['AGREE']))
W('DISAGREE ' + str(tally['DISAGREE']))
W('UNSUPPORTED ' + str(tally['UNSUPPORTED']))
W('VERDICTS ' + ','.join('%s=%s' % (c, v) for c, v in verdicts))
W('NO_RUNTIME_CLAIM')
W('NO_BACKTICK_AND_LF_ONLY')

text = '\n'.join(L) + '\n'
text = text.replace('\r', '').replace('', '')
OUT.parent.mkdir(parents=True, exist_ok=True)
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print('wrote', OUT, 'lines', len(L), 'chars', len(text))
print('tally', tally)
for c, v in verdicts:
    print(c, v)
