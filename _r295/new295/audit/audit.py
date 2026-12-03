#!/usr/bin/env python3
# R295 cross-family audit (read-only): recompute cardA (A1-A4) and cardB (B1-B5) claims
# from PE bytes + corpus, independently of the card text.
# No capstone detail=True anywhere; corpus is streamed once, windows kept only for
# the few VAs under audit (~1.7k instructions).
import struct, hashlib, os, re, sys

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(BASE)))
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORP = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUT = []
def p(s=''):
    OUT.append(str(s))

# ---------------- PE ----------------
def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

pe = open(PE, 'rb').read()
pe_sha = hashlib.sha256(pe).hexdigest()
corp_sha = sha256(CORP)
pe_off = struct.unpack_from('<I', pe, 0x3c)[0]
coff = pe_off + 4
machine, nsec, _ts, _ps, _ns, optsz, _ch = struct.unpack_from('<HHIIIHH', pe, coff)
opt = coff + 20
magic, = struct.unpack_from('<H', pe, opt)
imagebase, = struct.unpack_from('<I', pe, opt + 28)
sec_tab = opt + optsz
secs = []
for i in range(nsec):
    o = sec_tab + i * 40
    name = pe[o:o + 8].rstrip(b'\x00').decode('latin-1')
    vs, va, rs, pr = struct.unpack_from('<IIII', pe, o + 8)
    secs.append((name, va, vs, pr, rs))

def va2off(va):
    rva = va - imagebase
    for name, v, vs, pr, rs in secs:
        if v <= rva < v + rs:
            return pr + (rva - v)
    return None

def read_va(va, n):
    o = va2off(va)
    if o is None or o + n > len(pe):
        return None
    return pe[o:o + n]

def sec_of(va):
    rva = va - imagebase
    for name, v, vs, pr, rs in secs:
        if v <= rva < v + max(vs, rs):
            return name
    return 'NONE'

def u32(va):
    b = read_va(va, 4)
    return None if b is None or len(b) != 4 else struct.unpack('<I', b)[0]

def dword_hits(val):
    """overlapping dword scan, per section, raw data (as cardA did)."""
    pat = struct.pack('<I', val)
    per = {}
    for name, v, vs, pr, rs in secs:
        blob = pe[pr:min(pr + rs, len(pe))]
        hits = []
        s = 0
        while True:
            k = blob.find(pat, s)
            if k < 0:
                break
            hits.append(imagebase + v + k)
            s = k + 1
        per[name] = hits
    return per

p('=== 0. IDENTITY ===')
p('PE %s' % PE)
p('CORPUS %s' % CORP)
p('SHA256_PE %s' % pe_sha)
p('SHA256_CORPUS %s' % corp_sha)
p('PE_SIZE %d MACHINE=0x%x NSEC=%d MAGIC=0x%x IMAGEBASE=0x%x' %
  (len(pe), machine, nsec, magic, imagebase))
for name, v, vs, pr, rs in secs:
    p('SEC %-8s VA=0x%08x VirtualSize=0x%x RawPtr=0x%x RawSize=0x%x'
      % (name, imagebase + v, vs, pr, rs))

# ---------------- corpus single streaming pass ----------------
TARGETS = {
    0x7ee350: struct.pack('<I', 0x7ee350).hex(),   # slot0 dword of vt350
    0x7ee3b0: struct.pack('<I', 0x7ee3b0).hex(),   # slot0 dword of vt3b0
    0x5c5990: struct.pack('<I', 0x5c5990).hex(),
    0x5c5940: struct.pack('<I', 0x5c5940).hex(),
    0x5d5b20: struct.pack('<I', 0x5d5b20).hex(),
    0x5d7e50: struct.pack('<I', 0x5d7e50).hex(),
    0x5d7590: struct.pack('<I', 0x5d7590).hex(),
    0x12345678: struct.pack('<I', 0x12345678).hex(),
}
TEXT_TARGETS = ['0x%08x' % v for v in TARGETS] + ['%x' % v for v in TARGETS]
target_hits = {v: [] for v in TARGETS}      # corpus lines whose hex bytes contain the le dword

GLOB = [0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4]
GLE = {v: struct.pack('<I', v).hex() for v in GLOB}

WINDOWS = [
    ('A_site_0x5c16e9', 0x5c1600, 0x5c1a00),
    ('A_body_0x5c5990', 0x5c5900, 0x5c5b80),
    ('B3_0x5d5b20', 0x5d5b00, 0x5d5ba0),
    ('B5_0x5d7000', 0x5d6c80, 0x5d7080),
    ('B4_registrar', 0x5d7ce0, 0x5d7d24),
    ('B2_0x5d7590', 0x5d7500, 0x5d7ce0),
    ('B1_0x5d7e50', 0x5d7e00, 0x5d7f60),
    ('BAND_0x5d6000_0x5d8000', 0x5d6000, 0x5d8000),
]
win = {n: {} for n, _, _ in WINDOWS}
glob_window_hits = {n: [] for n, _, _ in WINDOWS}

line_count = 0
malformed = 0
sorted_ok = True
prev_va = -1
bytes_total = 0
dup_va = 0
text_lo, text_hi = None, None
BODY = {0x5d7e50: (0x5d7e4a, 0x5d7f1e),
        0x5d7590: (0x5d7589, 0x5d7cc8),
        0x5d5b20: (0x5d5b20, 0x5d5b5a)}
direct_edges = {v: [] for v in BODY}      # target == exact entry
interior_edges = {v: [] for v in BODY}    # any target inside body
external_hits = {v: [] for v in BODY}     # E8/E9 from OUTSIDE body targeting any interior VA

def insn_target(va, h, mnem, ops):
    if mnem in ('call', 'jmp'):
        if h[:2] in ('e8', 'e9') and len(h) >= 10:
            rel = struct.unpack('<i', bytes.fromhex(h[2:10]))[0]
            return va + 5 + rel
        if h[:2] == 'eb' and len(h) >= 4:
            r = int(h[2:4], 16)
            return va + 2 + (r - 256 if r > 127 else r)
        if h[:2] == 'e8':
            return None
    if mnem.startswith('j') and h[:2] in ('74', '75', '71', '72', '76', '77', '7c', '7d',
                                         '7e', '7f', '78', '79', '7a', '7b', '73', '70'):
        r = int(h[2:4], 16)
        return va + 2 + (r - 256 if r > 127 else r)
    return None

with open(CORP, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        line_count += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            malformed += 1
            continue
        try:
            va = int(parts[0], 16)
        except ValueError:
            malformed += 1
            continue
        if va <= prev_va:
            sorted_ok = False
            if va == prev_va:
                dup_va += 1
        prev_va = va
        h = parts[1].strip().lower()
        mnem = parts[2].strip().lower()
        ops = parts[3].strip().lower()

        nb = len(parts[1].strip()) // 2
        bytes_total += nb
        if text_lo is None:
            text_lo = va
        text_hi = va + nb

        for wname, lo, hi in WINDOWS:
            if lo <= va < hi:
                win[wname][va] = (line_count, h, mnem, ops)
                break

        for val, le in TARGETS.items():
            if le in h:
                target_hits[val].append((line_count, va, h, mnem, ops))

        if 'fdab' in h:
            for gw in GLOB:
                if GLE[gw] in h:
                    for wname, lo, hi in WINDOWS:
                        if lo <= va < hi:
                            glob_window_hits[wname].append((line_count, va, gw, h, mnem, ops))
                            break

        t = insn_target(va, h, mnem, ops)
        if t is not None:
            for fva in direct_edges:
                if t == fva:
                    direct_edges[fva].append((line_count, va, h, mnem, ops, t))
            for fva, (lo, hi) in BODY.items():
                if lo <= t <= hi:
                    if t != fva:
                        interior_edges[fva].append((line_count, va, h, mnem, ops, t))
                    if not (lo <= va <= hi) and h[:2] in ('e8', 'e9'):
                        external_hits[fva].append((line_count, va, h, mnem, ops, t))

p('')
p('=== 1. CORPUS INTEGRITY ===')
p('CORPUS_LINES %d MALFORMED %d SORTED %s DUPLICATE_VA %d'
  % (line_count, malformed, sorted_ok, dup_va))
p('CORPUS_VA_RANGE 0x%08x..0x%08x  DECODED_BYTES %d (0x%x)  .text_VirtualSize %d (0x%x)'
  % (text_lo, text_hi, bytes_total, bytes_total, secs[0][2], secs[0][2]))
cov_ok = (text_lo == imagebase + secs[0][1] and bytes_total == secs[0][2] and dup_va == 0)
p('CORPUS_LINEAR_COVERAGE_OF_TEXT %s' % ('PASS' if cov_ok else 'FAIL'))
first = open(CORP, 'r', encoding='utf-8', errors='replace').readline().rstrip('\n').split('\t')
ok_first = (int(first[0], 16) == 0x401000 and first[1] == '53'
            and read_va(0x401000, 1).hex() == '53')
p('SELFTEST_CORPUS_FIRST_LINE %s (%s %s %s vs PE 0x401000=%s)'
  % ('PASS' if ok_first else 'FAIL', first[0], first[1], first[2], read_va(0x401000, 1).hex()))

# ---------------- A1 ----------------
p('')
p('=== A1. PE dword 0x005c5990 per section ===')
hits = dword_hits(0x005c5990)
for name, vs_ in hits.items():
    p('  %-8s count=%d VAs=%s' % (name, len(vs_),
      ','.join('0x%08x' % x for x in vs_) if vs_ else '-'))
for va in hits['.rdata']:
    p('  HIT_RAW_OFFSET VA=0x%08x file_off=0x%x bytes=%s'
      % (va, va2off(va), read_va(va, 4).hex()))
a1_ok = (len(hits.get('.rdata', [])) == 1 and hits['.rdata'][0] == 0x7ee350
         and len(hits.get('.text', [])) == 0)
p('CLAIM A1: %s rdata=%d at %s text=%d' %
  ('PASS' if a1_ok else 'REFUTED', len(hits.get('.rdata', [])),
   ','.join('0x%08x' % x for x in hits.get('.rdata', [])) or '-', len(hits.get('.text', []))))

# ---------------- A2 ----------------
p('')
p('=== A2. vtable images ===')
v1 = [u32(0x7ee350 + 4 * i) for i in range(24)]
v2 = [u32(0x7ee3b0 + 4 * i) for i in range(24)]
p('VT 0x7ee350 slot0=0x%08x  VT 0x7ee3b0 slot0=0x%08x' % (v1[0], v2[0]))
p('VT 0x7ee350 vector: ' + ','.join('0x%08x' % x for x in v1))
p('VT 0x7ee3b0 vector: ' + ','.join('0x%08x' % x for x in v2))
eq_idx = [i for i in range(24) if v1[i] == v2[i]]
p('EQUAL_SLOTS count=%d indices=%s byte_offsets=%s' %
  (len(eq_idx), ','.join(str(i) for i in eq_idx),
   ','.join('+0x%x' % (4 * i) for i in eq_idx)))
p('DIFF_SLOTS count=%d' % (24 - len(eq_idx)))
for i in range(24):
    if v1[i] != v2[i]:
        p('  DIFF +0x%02x vt350=0x%08x vt3b0=0x%08x sec(v1)=%s sec(v2)=%s'
          % (4 * i, v1[i], v2[i], sec_of(v1[i]), sec_of(v2[i])))
def census(vec):
    d = {}
    for x in vec:
        d[sec_of(x)] = d.get(sec_of(x), 0) + 1
    return d
p('SLOT_SECTION_CENSUS vt350=%s vt3b0=%s' % (census(v1), census(v2)))
p('SLOT0_RAW vt350 VA=0x7ee350 file_off=0x%x le=%s | vt3b0 VA=0x7ee3b0 file_off=0x%x le=%s'
  % (va2off(0x7ee350), read_va(0x7ee350, 4).hex(),
     va2off(0x7ee3b0), read_va(0x7ee3b0, 4).hex()))
p('VT_GAP 0x%x bytes = %d dwords (non-overlapping adjacent 24-dword images)'
  % (0x7ee3b0 - 0x7ee350, (0x7ee3b0 - 0x7ee350) // 4))
a2_ok = (v1[0] == 0x5c5990 and v2[0] == 0x5c5940
         and sorted(eq_idx) == [1, 6])
p('CLAIM A2: %s (equal=%d at byte offsets %s)'
  % ('PASS' if a2_ok else 'REFUTED', len(eq_idx),
     ','.join('+0x%x' % (4 * i) for i in eq_idx)))

# ---------------- A3 ----------------
p('')
p('=== A3. corpus immediate writes of 0x7ee350 / 0x7ee3b0 ===')
def imm_writes(val):
    le = struct.pack('<I', val).hex()
    strict, loose, other = [], [], []
    for ln, va, h, mnem, ops in target_hits[val]:
        if h[:4] in ('c705', 'c706', 'c707') and h[4:12] == le:
            strict.append((ln, va, h, mnem, ops))
        elif '0x%08x' % val in ops or '%x' % val in ops:
            loose.append((ln, va, h, mnem, ops))
        else:
            other.append((ln, va, h, mnem, ops))
    return strict, loose, other

for val in (0x7ee350, 0x7ee3b0):
    strict, loose, other = imm_writes(val)
    p('VAL 0x%08x hex_occurrence_lines=%d strict_c7_imm_store=%d loose_operand_refs=%d other=%d'
      % (val, len(target_hits[val]), len(strict), len(loose), len(other)))
    for ln, va, h, mnem, ops in strict:
        p('  WRITE line=%d VA=0x%08x file_off=0x%x bytes=%s %s %s'
          % (ln, va, va2off(va), h, mnem, ops))
    for ln, va, h, mnem, ops in loose:
        p('  OPERAND line=%d VA=0x%08x bytes=%s %s %s' % (ln, va, h, mnem, ops))
    for ln, va, h, mnem, ops in other:
        p('  OTHER line=%d VA=0x%08x bytes=%s %s %s' % (ln, va, h, mnem, ops))

s350 = [va for _, va, _, _, _ in imm_writes(0x7ee350)[0]]
s3b0 = [va for _, va, _, _, _ in imm_writes(0x7ee3b0)[0]]
a3_ok = (s350 == [0x5c1530] and s3b0 == [0x5c16e9, 0x5c5946, 0x5c5996, 0x5c5a98])
p('CLAIM A3: %s vt350=%s vt3b0=%s' % ('PASS' if a3_ok else 'REFUTED',
  ','.join('0x%08x' % x for x in s350) or '-', ','.join('0x%08x' % x for x in s3b0) or '-'))

# ---------------- A4 ----------------
p('')
p('=== A4. 24-instruction body at 0x5c5990 vs PE bytes ===')
order = [v for v in win['A_body_0x5c5990']]
order.sort()
seq = sorted((v, rec) for v, rec in win['A_body_0x5c5990'].items() if v >= 0x5c5990)
matched = 0
consecutive = True
n = 0
for i, (va, (ln, h, mnem, ops)) in enumerate(seq):
    if i >= 24:
        break
    raw = read_va(va, len(h) // 2)
    m = raw is not None and raw.hex() == h
    matched += 1 if m else 0
    if i > 0:
        pva, (pln, ph, _, _) = seq[i - 1]
        if pva + len(ph) // 2 != va:
            consecutive = False
    p('  step=%02d line=%d VA=0x%08x bytes=%s pe=%s %s' %
      (i, ln, va, h, raw.hex() if raw else 'MISSING', 'MATCH' if m else 'MISMATCH'))
    n += 1
p('BODY_MATCHED %d/%d consecutive=%s' % (matched, n, consecutive))
fab = dword_hits(0x12345678)
fab_all = sum(len(v) for v in fab.values())
fab_corp = len(target_hits[0x12345678])
p('FABRICATED 0x12345678: pe_dword_hits_all_sections=%d %s corpus_lines=%d'
  % (fab_all, {k: len(v) for k, v in fab.items()}, fab_corp))
a4_ok = matched == 24 and n == 24 and consecutive and fab_all == 0 and fab_corp == 0
p('CLAIM A4: %s (24/24=%s consecutive=%s fab_pe=%d fab_corpus=%d)'
  % ('PASS' if a4_ok else 'REFUTED', matched == 24, consecutive, fab_all, fab_corp))

# ---------------- window helpers ----------------
def window(wname, lo, hi):
    return [(va,) + win[wname][va] for va in sorted(win[wname]) if lo <= va < hi]

def first_ret(wname, lo, hi):
    for va, ln, h, mnem, ops in window(wname, lo, hi):
        if mnem == 'ret':
            return va, h
    return None, None

def prev_terminator(wname, va_target):
    stop = None
    for va, ln, h, mnem, ops in window(wname, 0, 0xffffffff):
        if va >= va_target:
            break
        if mnem == 'ret':
            stop = (va, h, ln)
    return stop

MEM_RE = re.compile(r'\[(0x[0-9a-f]+)\]')
def classify(mnem, ops, gw):
    """Return 'W' (store to [global]), 'R' (load/compare), 'M' (read-modify-write), or None."""
    keys = [m.group(1) for m in MEM_RE.finditer(ops)]
    if not any(int(k, 16) == gw for k in keys):
        return None
    seg = ops.split('0x%x]' % gw, 1)
    tail = seg[1] if len(seg) > 1 else ''
    if tail.startswith(','):
        if mnem.startswith('mov'):
            return 'W'                  # reg -> [global]
        return 'M'                      # add/or/and/xchg ... on memory
    if tail.strip() == '':
        if mnem in ('inc', 'dec', 'not', 'neg', 'shl', 'shr', 'sar', 'rol', 'ror'):
            return 'M'                  # read-modify-write on [global]
        return 'R'                      # load / cmp / test / lea base
    return 'R'

def cluster(wname, lo, hi):
    writes = {gw: [] for gw in GLOB}
    write_lines = {gw: [] for gw in GLOB}
    refs = []
    for va, ln, h, mnem, ops in window(wname, lo, hi):
        for gw in GLOB:
            k = classify(mnem, ops, gw)
            if k is None:
                continue
            refs.append((ln, va, gw, h, mnem, ops, k))
            if k in ('W', 'M'):
                writes[gw].append(va)
                write_lines[gw].append((ln, va))
    return writes, refs, write_lines

def edges(fva):
    return sorted(direct_edges[fva]), sorted(interior_edges[fva])

# ---------------- B1 ----------------
p('')
p('=== B1. function containing 0x5d7e50 ===')
term = prev_terminator('B1_0x5d7e50', 0x5d7e50)
p('PREV_TERMINATOR before 0x5d7e50: %s' %
  ('VA=0x%08x bytes=%s line=%d' % term if term else '-'))
bstart = (term[0] + len(term[1]) // 2) if term else None
p('DERIVED_BOUNDARY_START 0x%08x (card claimed 0x5d7e4a) present_in_corpus=%s'
  % (bstart, bstart in win['B1_0x5d7e50']))
pad = 0
for va in sorted(win['B1_0x5d7e50']):
    if va < bstart:
        continue
    ln, h, mnem, ops = win['B1_0x5d7e50'][va]
    if va >= 0x5d7e50:
        break
    pad += len(h) // 2
p('BOUNDARY_PADDING bytes=%d all_nop=%s -> real entry 0x5d7e50 (boundary_start is post-ret padding)'
  % (pad, all(win['B1_0x5d7e50'][v][1] == '90' for v in win['B1_0x5d7e50']
              if bstart <= v < 0x5d7e50)))
fr, frh = first_ret('B1_0x5d7e50', 0x5d7e50, 0x5d8000)
p('FIRST_RET from 0x5d7e50: 0x%08x bytes=%s (card claimed 0x5d7f1e)' % (fr, frh))
for va, ln, h, mnem, ops in window('B1_0x5d7e50', 0x5d7e40, 0x5d7e60):
    p('  HDR line=%d VA=0x%08x bytes=%-16s %s %s' % (ln, va, h, mnem, ops))
for va, ln, h, mnem, ops in window('B1_0x5d7e50', 0x5d7f18, 0x5d7f30):
    p('  TAIL line=%d VA=0x%08x bytes=%-16s %s %s' % (ln, va, h, mnem, ops))
w1, refs1, wl1 = cluster('B1_0x5d7e50', bstart, fr + 1)
p('WRITE_CLUSTER coverage=%d/4' % sum(1 for gw in GLOB if w1[gw]))
for gw in GLOB:
    p('  G%08x writes=%s' % (gw, ','.join('0x%08x@line%d' % (va, ln) for ln, va in wl1[gw]) or 'NONE'))
for ln, va, gw, h, mnem, ops, k in refs1:
    if k == 'R':
        p('  READREF line=%d VA=0x%08x %s %s [0x%08x]' % (ln, va, mnem, ops, gw))
e8_1, int_1 = edges(0x5d7e50)
p('WINDOW_INSNS [0x%08x..0x%08x]=%d (card insn_count=62)' %
  (bstart, fr, len(window('B1_0x5d7e50', bstart, fr + 1))))
p('E8_INCOMING exact=%d' % len(e8_1))
for ln, va, h, mnem, ops, t in e8_1:
    p('  EDGE line=%d caller=0x%08x bytes=%s -> 0x%08x' % (ln, va, h, t))
e9_1 = [e for e in e8_1 if e[2][:2] == 'e9' and e[4] == 'jmp']
p('E9_INCOMING exact=%d interior_targets_in_window=%d' % (len(e9_1), len(int_1)))
for ln, va, h, mnem, ops, t in int_1:
    p('  INTERIOR line=%d from=0x%08x %s %s -> 0x%08x' % (ln, va, mnem, ops, t))
ext1 = external_hits[0x5d7e50]
p('EXTERNAL_E8E9_targeting_body_interior=%d intra_function_branches=%d'
  % (len(ext1), len(int_1)))
for ln, va, h, mnem, ops, t in ext1:
    p('  EXTERNAL line=%d from=0x%08x %s %s -> 0x%08x' % (ln, va, mnem, ops, t))
b1_ok = (bstart == 0x5d7e4a and fr == 0x5d7f1e and all(w1[gw] for gw in GLOB)
         and len(e8_1) == 1 and e8_1[0][1] == 0x6be0eb and len(e9_1) == 0)
p('CLAIM B1: %s boundary=0x%08x first_ret=0x%08x cluster=%d/4 e8=%d caller=%s e9=%d external=%d'
  % ('PASS' if b1_ok else 'REFUTED', bstart, fr,
     sum(1 for gw in GLOB if w1[gw]), len(e8_1),
     '0x%08x' % e8_1[0][1] if e8_1 else '-', len(e9_1), len(ext1)))

# ---------------- B2 ----------------
p('')
p('=== B2. function containing 0x5d7590 ===')
term = prev_terminator('B2_0x5d7590', 0x5d7590)
p('PREV_TERMINATOR before 0x5d7590: %s' %
  ('VA=0x%08x bytes=%s line=%d' % term if term else '-'))
bstart2 = (term[0] + len(term[1]) // 2) if term else None
p('DERIVED_BOUNDARY_START 0x%08x (card claimed 0x5d7589) present_in_corpus=%s'
  % (bstart2, bstart2 in win['B2_0x5d7590']))
pad2 = 0
for va in sorted(win['B2_0x5d7590']):
    if bstart2 <= va < 0x5d7590:
        pad2 += len(win['B2_0x5d7590'][va][1]) // 2
p('BOUNDARY_PADDING bytes=%d all_nop=%s -> real entry 0x5d7590'
  % (pad2, all(win['B2_0x5d7590'][v][1] == '90' for v in win['B2_0x5d7590']
               if bstart2 <= v < 0x5d7590)))
fr2, frh2 = first_ret('B2_0x5d7590', 0x5d7590, 0x5d8000)
p('FIRST_RET from 0x5d7590: 0x%08x bytes=%s (card claimed 0x5d7cc8)' % (fr2, frh2))
for va, ln, h, mnem, ops in window('B2_0x5d7590', 0x5d7580, 0x5d75a0):
    p('  HDR line=%d VA=0x%08x bytes=%-16s %s %s' % (ln, va, h, mnem, ops))
for va, ln, h, mnem, ops in window('B2_0x5d7590', 0x5d7cc0, 0x5d7cd8):
    p('  TAIL line=%d VA=0x%08x bytes=%-16s %s %s' % (ln, va, h, mnem, ops))
w2, refs2, wl2 = cluster('B2_0x5d7590', bstart2, fr2 + 1)
p('WRITE_CLUSTER coverage=%d/4 window_insns=%d' % (sum(1 for gw in GLOB if w2[gw]),
                                                   len(window('B2_0x5d7590', bstart2, fr2 + 1))))
for gw in GLOB:
    p('  G%08x writes=%s' % (gw, ','.join('0x%08x@line%d' % (va, ln) for ln, va in wl2[gw]) or 'NONE'))
for ln, va, gw, h, mnem, ops, k in refs2:
    p('  REF line=%d VA=0x%08x %s %s [0x%08x] kind=%s' % (ln, va, mnem, ops, gw, k))
e8_2, int_2 = edges(0x5d7590)
p('WINDOW_INSNS [0x%08x..0x%08x]=%d (card insn_count=479, card window 0x5d7589..0x5d7cc8)' %
  (bstart2, fr2, len(window('B2_0x5d7590', bstart2, fr2 + 1))))
p('E8_INCOMING exact=%d' % len(e8_2))
for ln, va, h, mnem, ops, t in e8_2:
    p('  EDGE line=%d caller=0x%08x bytes=%s -> 0x%08x' % (ln, va, h, t))
e9_2 = [e for e in e8_2 if e[2][:2] == 'e9' and e[4] == 'jmp']
p('E9_INCOMING exact=%d interior_targets_in_window=%d' % (len(e9_2), len(int_2)))
for ln, va, h, mnem, ops, t in int_2:
    p('  INTERIOR line=%d from=0x%08x %s %s -> 0x%08x' % (ln, va, mnem, ops, t))
ext2 = external_hits[0x5d7590]
p('EXTERNAL_E8E9_targeting_body_interior=%d intra_function_branches=%d'
  % (len(ext2), len(int_2)))
for ln, va, h, mnem, ops, t in ext2:
    p('  EXTERNAL line=%d from=0x%08x %s %s -> 0x%08x' % (ln, va, mnem, ops, t))
b2_ok = (bstart2 == 0x5d7589 and fr2 == 0x5d7cc8 and all(w2[gw] for gw in GLOB)
         and len(e8_2) == 6 and len(e9_2) == 0)
p('CLAIM B2: %s boundary=0x%08x first_ret=0x%08x cluster=%d/4 e8=%d e9=%d external=%d'
  % ('PASS' if b2_ok else 'REFUTED', bstart2, fr2,
     sum(1 for gw in GLOB if w2[gw]), len(e8_2), len(e9_2), len(ext2)))

# ---------------- B3 ----------------
p('')
p('=== B3. callback 0x5d5b20 ===')
p('SECTION(0x5d5b20)=%s (card claimed .text)' % sec_of(0x5d5b20))
seq3 = sorted((v, rec) for v, rec in win['B3_0x5d5b20'].items() if v >= 0x5d5b20)
m3 = 0
n3 = 0
for i, (va, (ln, h, mnem, ops)) in enumerate(seq3):
    if i >= 32:
        break
    raw = read_va(va, len(h) // 2)
    ok = raw is not None and raw.hex() == h
    m3 += 1 if ok else 0
    n3 += 1
    p('  INS line=%d VA=0x%08x corpus=%s pe=%s %s %s %s'
      % (ln, va, h, raw.hex() if raw else 'MISSING', 'OK' if ok else 'MISMATCH', mnem, ops))
p('DUMP32_MATCHED %d/32' % m3)
cnt = 0
retva = None
for va in sorted(win['B3_0x5d5b20']):
    ln, h, mnem, ops = win['B3_0x5d5b20'][va]
    if va < 0x5d5b20:
        continue
    cnt += 1
    if mnem == 'ret':
        retva = va
        break
p('EXACT_ENTRY_WALK from 0x5d5b20: ret at 0x%08x, ret is instruction #%d LINEAR COUNT (card: 16)'
  % (retva, cnt))
# resolve branch-taken path lengths from the corpus bytes
b3 = win['B3_0x5d5b20']
def walk_taken(start):
    va, n, seen = start, 0, set()
    while va in b3 and va not in seen:
        seen.add(va)
        ln, h, mnem, ops = b3[va]
        n += 1
        if mnem == 'ret':
            return va, n
        t = insn_target(va, h, mnem, ops)
        if t is not None and mnem.startswith('j'):
            va = t
        else:
            va = va + len(h) // 2
    return None, n
t1, n1 = walk_taken(0x5d5b20)
p('BRANCH_MODEL fallthrough-only=16  full-taken-model at 0x5d5b20 -> ret 0x%08x in %d insns'
  % (t1, n1))
p('BRANCH_MODEL je at 0x5d5b34/0x5d5b3c target 0x5d5b4d (skips the 3-insn call block 0x5d5b3e..0x5d5b47)')
e8_3, int_3 = edges(0x5d5b20)
ext3 = external_hits[0x5d5b20]
p('E8_INCOMING_to_exact_entry=%d E9_INCOMING_to_exact_entry=%d'
  % (len([e for e in e8_3 if e[2][:2] == 'e8']), len([e for e in e8_3 if e[2][:2] == 'e9'])))
p('EXTERNAL_E8E9_targeting_body_interior=%d intra_function_branches_into_interior=%d'
  % (len(ext3), len(int_3)))
for ln, va, h, mnem, ops, t in ext3:
    p('  EXTERNAL line=%d from=0x%08x bytes=%s -> 0x%08x' % (ln, va, h, t))
for ln, va, h, mnem, ops, t in int_3:
    p('  INTRA line=%d from=0x%08x %s %s -> 0x%08x' % (ln, va, mnem, ops, t))
dh = dword_hits(0x005d5b20)
p('DWORD 0x005d5b20 per section: ' + ' '.join('%s=%d' % (k, len(v)) for k, v in dh.items()))
p('DWORD hits .text VAs: %s' % (','.join('0x%08x' % x for x in dh['.text']) or '-'))
push_sites = []
for va in dh['.text']:
    op = read_va(va - 1, 1)
    push_sites.append((va - 1, op.hex() if op else '??'))
n_push = sum(1 for _, op in push_sites if op == '68')
p('TEXT_DWORD_HIT_OPCODE_PRECEDING: %s' % ','.join('0x%08x:%s' % x for x in push_sites))
p('TEXT_DWORD_HITS_THAT_ARE_PUSH_IMM32 %d/%d (opcode 0x68)' % (n_push, len(push_sites)))
b3_ok = (sec_of(0x5d5b20) == '.text' and m3 == 32 and retva == 0x5d5b5a and cnt == 16
         and len(e8_3) == 0 and len(ext3) == 0 and len(dh['.rdata']) == 0)
p('CLAIM B3: %s (dump=%d/32 ret=0x%08x insn#=%d incoming_e8e9=%d external=%d rdata_dword=%d text_dword=%d)'
  % ('PASS' if b3_ok else 'REFUTED', m3, retva, cnt, len(e8_3), len(ext3),
     len(dh['.rdata']), len(dh['.text'])))

# ---------------- B4 ----------------
p('')
p('=== B4. push attribution at 0x5d7d0d ===')
for va, ln, h, mnem, ops in window('B4_registrar', 0x5d7cf0, 0x5d7d20):
    t = insn_target(va, h, mnem, ops)
    p('  line=%d VA=0x%08x bytes=%-16s %s %s%s'
      % (ln, va, h, mnem, ops, (' -> 0x%08x' % t) if t else ''))
b_call = read_va(0x5d7d08, 5)
b_push = read_va(0x5d7d0d, 5)
rel_08 = struct.unpack('<i', b_call[1:5])[0]
t_08 = 0x5d7d08 + 5 + rel_08
push_val = struct.unpack('<I', b_push[1:5])[0]
p('AT 0x5d7d08 bytes=%s call_target=0x%08x (card: 0x5d86d0)' % (b_call.hex(), t_08))
p('AT 0x5d7d0d bytes=%s push_imm=0x%08x (card: 0x5d5b20)' % (b_push.hex(), push_val))
b_call2 = read_va(0x5d7d12, 5)
t_12 = 0x5d7d12 + 5 + struct.unpack('<i', b_call2[1:5])[0]
p('AT 0x5d7d12 bytes=%s call_target=0x%08x (card: 0x7c978a)' % (b_call2.hex(), t_12))
p('PUSH_OFFSET 0x5d7d0d follows call 0x5d7d08 (0x5d7d08+5=0x5d7d0d) -> push cannot be an argument of 0x5d7d08')
p('PUSH precedes call 0x5d7d12 (0x5d7d12+5=0x5d7d17, push at 0x5d7d0d is 5 bytes, gap=%d)'
  % (0x5d7d12 - (0x5d7d0d + 5)))
b4_ok = (t_08 == 0x5d86d0 and push_val == 0x5d5b20 and t_12 == 0x7c978a
         and 0x5d7d0d == 0x5d7d08 + 5 and 0x5d7d12 == 0x5d7d0d + 5)
p('CLAIM B4: %s' % ('PASS' if b4_ok else 'REFUTED'))

# ---------------- B5 ----------------
p('')
p('=== B5. function containing 0x5d7000 ===')
term = prev_terminator('B5_0x5d7000', 0x5d7000)
p('PREV_TERMINATOR before 0x5d7000: %s' %
  ('VA=0x%08x bytes=%s line=%d' % term if term else '-'))
bstart5 = (term[0] + len(term[1]) // 2) if term else 0x5d7000
fr5, frh5 = first_ret('B5_0x5d7000', 0x5d7000, 0x5d7200)
p('DERIVED_BOUNDARY_START 0x%08x (card 0x5d6d7a) FIRST_RET 0x%08x (card 0x5d701a)'
  % (bstart5, fr5))
w5, refs5, wl5 = cluster('B5_0x5d7000', bstart5, (fr5 or 0x5d701a) + 1)
p('WINDOW_INSNS %d' % len(window('B5_0x5d7000', bstart5, (fr5 or 0x5d701a) + 1)))
p('GLOBAL_REFS_IN_WINDOW (hex-substring scan): %d' % len(glob_window_hits['B5_0x5d7000']))
for ln, va, gw, h, mnem, ops in glob_window_hits['B5_0x5d7000']:
    p('  REF line=%d VA=0x%08x [0x%08x] %s %s' % (ln, va, gw, mnem, ops))
p('GLOBAL_WRITES_IN_WINDOW: ' + ' '.join('0x%08x=%d' % (gw, len(w5[gw])) for gw in GLOB))
for va, ln, h, mnem, ops in window('B5_0x5d7000', bstart5 - 8, bstart5 + 16):
    p('  HDR line=%d VA=0x%08x bytes=%-16s %s %s' % (ln, va, h, mnem, ops))
# second definition: naive window [0x5d7000, first_ret] and 0x5d7000..0x5d7100
alt = cluster('B5_0x5d7000', 0x5d7000, (fr5 or 0x5d701a) + 1)[0]
alt2 = cluster('B5_0x5d7000', 0x5d7000, 0x5d7300)[0]
p('ALT_WINDOW[0x5d7000..first_ret] writes: ' + ' '.join('0x%08x=%d' % (gw, len(alt[gw])) for gw in GLOB))
p('ALT_WINDOW[0x5d7000..0x5d7300] writes: ' + ' '.join('0x%08x=%d' % (gw, len(alt2[gw])) for gw in GLOB))
band = []
for va in sorted(win['BAND_0x5d6000_0x5d8000']):
    ln, h, mnem, ops = win['BAND_0x5d6000_0x5d8000'][va]
    for gw in GLOB:
        if GLE[gw] in h:
            band.append((ln, va, gw, mnem, ops))
p('BAND[0x5d6000..0x5d8000] global_refs=%d nearest_distance_from_0x5d7000=%s'
  % (len(band), min((abs(va - 0x5d7000), hex(va)) for _, va, _, _, _ in band) if band else 'n/a'))
for ln, va, gw, mnem, ops in band[:12]:
    p('  BAND line=%d VA=0x%08x [0x%08x] %s %s' % (ln, va, gw, mnem, ops))
b5_ok = (len(glob_window_hits['B5_0x5d7000']) == 0)
p('CLAIM B5: %s refs=%d' % ('PASS' if b5_ok else 'REFUTED', len(glob_window_hits['B5_0x5d7000'])))

# ---------------- self-tests ----------------
p('')
p('')
p('=== INFO. data-side dword references of the function VAs (not part of any claim) ===')
for fva in (0x5d7e50, 0x5d7590, 0x5d5b20):
    dh2 = dword_hits(fva)
    p('  dword 0x%08x: %s' % (fva, {k: len(v) for k, v in dh2.items()}))
    for secname in ('.rdata', '.data'):
        for va in dh2[secname]:
            p('    %s hit VA=0x%08x file_off=0x%x' % (secname, va, va2off(va)))

p('')
p('=== SELF-TESTS ===')
st = []
def stest(name, cond, detail):
    st.append((name, cond))
    p('  [%s] %s :: %s' % ('PASS' if cond else 'FAIL', name, detail))

stest('PE_SHA', pe_sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', pe_sha)
stest('CORPUS_SHA', corp_sha == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', corp_sha)
stest('CORPUS_LINES', line_count == 1392706 and malformed == 0, '%d malformed=%d sorted=%s' % (line_count, malformed, sorted_ok))
stest('SECTION_TABLE', nsec == 5 and secs[0][0] == '.text' and secs[1][0] == '.rdata',
      'nsec=%d %s' % (nsec, [s[0] for s in secs]))
# positive control: known dword must be findable
pos = dword_hits(0x005c5940)
stest('POS_KNOWN_DWORD', len(pos['.rdata']) == 1 and pos['.rdata'][0] == 0x7ee3b0,
      '.rdata=%s' % [hex(x) for x in pos['.rdata']])
# negative control: fabricated VA
neg = dword_hits(0x12345678)
stest('NEG_FABRICATED_DWORD', sum(len(v) for v in neg.values()) == 0, str({k: len(v) for k, v in neg.items()}))
# negative control: fabricated base must have no immediate stores in corpus
fake = 0
for ln, va, h, mnem, ops in []:
    pass
stest('NEG_TSV_COLUMNS', all(len(l.rstrip('\n').split('\t')) == 4
      for l in open(CORP, 'r', encoding='utf-8', errors='replace').readlines(50)[:50]), 'first 50 lines 4 cols')
stest('BODY_CONSECUTIVE', consecutive, 'VA chain from 0x5c5990')
stest('CORPUS_LINEAR_COVERAGE', cov_ok,
      'VA_start=0x%08x bytes=%d text_vsize=%d dup_va=%d' % (text_lo, bytes_total, secs[0][2], dup_va))

fails = [n for n, c in st if not c]
p('SELF_TEST_FAILS %d %s' % (len(fails), ','.join(fails) if fails else '-'))

# ---------------- verdicts ----------------
p('')
p('=== VERDICTS ===')
verdicts = [
    ('A1', a1_ok), ('A2', a2_ok), ('A3', a3_ok), ('A4', a4_ok),
    ('B1', b1_ok), ('B2', b2_ok), ('B3', b3_ok), ('B4', b4_ok), ('B5', b5_ok),
]
for cid, ok in verdicts:
    p('VERDICT %s %s' % (cid, 'PASS' if ok else 'REFUTED'))
p('SUMMARY pass=%d refuted=%d selftest_fail=%d'
  % (sum(1 for _, o in verdicts if o), sum(1 for _, o in verdicts if not o), len(fails)))
p('DONE')

path = os.path.join(BASE, 'audit.txt')
with open(path, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))
sys.exit(0 if not fails else 2)
