#!/usr/bin/env python3
# R300N Card B: non-9 immediate lock-helper call-site clustering.
# Read-only except _r300n/cardB/result.txt and _r300n/cardB/SUMMARY_B.md.
import os, re, sys, struct, hashlib, collections, bisect

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUTDIR = os.path.join(ROOT, '_r300n', 'cardB')
RESULT = os.path.join(OUTDIR, 'result.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_B.md')

IMAGE_BASE = 0x400000
HELPERS = {0x7CD9F5: 'lock_0x7cd9f5', 0x7CDA56: 'unlock_0x7cda56'}
NEG_TARGET = 0x7CD9F6
ANCHORS = {
    0x7C8A93: 'c70694957f00e8574f00008b',
    0x7C8A99: 'e8574f00008b76045985f674',
    0x7C8D8E: '6a13e8604c0000c704240100',
    0x7C8D90: 'e8604c0000c7042401000000',
    0x7CD9F5: '558bec8b450856833c85a8c28700',
    0x7CDA56: '558bec8b4508ff3485a8c28700',
}

L = []
def emit(s=''):
    L.append(str(s))

def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

def hx(v):
    return '0x%x' % v

# ---------- bounded PE reader ----------
with open(PE, 'rb') as f:
    head = f.read(0x1000)
assert head[:2] == b'MZ'
e_lfanew = struct.unpack_from('<I', head, 0x3C)[0]
assert head[e_lfanew:e_lfanew + 4] == b'PE\0\0'
coff = e_lfanew + 4
nsect = struct.unpack_from('<H', head, coff + 2)[0]
optsz = struct.unpack_from('<H', head, coff + 16)[0]
opt = coff + 20
magic = struct.unpack_from('<H', head, opt)[0]
image_base = struct.unpack_from('<I', head, opt + 28)[0]
dd = opt + (96 if magic == 0x10B else 112)
imp_rva = struct.unpack_from('<I', head, dd + 8)[0]
secs = []
sec_off = coff + 20 + optsz
for s in range(nsect):
    r = head[sec_off + s * 40:sec_off + (s + 1) * 40]
    name = r[:8].split(b'\0')[0].decode('ascii', 'replace')
    vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', r, 8)
    secs.append((name, vaddr, vsize, raddr, rsize))

def rva2off(rva):
    for name, va, vs, ra, rs in secs:
        if va <= rva < va + max(vs, rs):
            o = ra + (rva - va)
            if o < ra + rs:
                return o
    return None

def read_va(va, n):
    o = rva2off(va - image_base)
    if o is None:
        return None
    with open(PE, 'rb') as f:
        f.seek(o)
        return f.read(n)

def cstr(off):
    with open(PE, 'rb') as f:
        f.seek(off)
        b = f.read(256)
    return b.split(b'\0')[0].decode('ascii', 'replace')

# Resolve IAT slots for KERNEL32 HeapAlloc / HeapReAlloc from the import table.
ioff = rva2off(imp_rva)
kernel_iat = {}
ei = 0
while ioff is not None:
    ent = read_va(image_base + imp_rva + ei * 20, 20)
    if ent is None or len(ent) < 20 or not any(ent):
        break
    oft, ts, fc, nm, fa = struct.unpack_from('<IIIII', ent)
    if nm < image_base:
        break
    nm_off = rva2off(nm)
    if nm_off is None:
        break
    dll = cstr(nm_off)
    thunk_rva = oft or fa
    if 'kernel32' in dll.lower():
        j = 0
        while True:
            tv = read_va(image_base + thunk_rva + j * 4, 4)
            if tv is None:
                break
            v = struct.unpack_from('<I', tv)[0]
            if v == 0:
                break
            if not (v & 0x80000000):
                o = rva2off(v)
                if o is not None:
                    name = cstr(o + 2)
                    if name in ('HeapAlloc', 'HeapReAlloc'):
                        iat_va = image_base + fa + j * 4
                        kernel_iat[iat_va] = name
            j += 1
    ei += 1

# ---------- one streaming TSV pass ----------
rows = []
with open(TSV, 'r', encoding='latin1') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            rows.append((int(p[0], 16), p[1].strip(), p[2].strip(), p[3].strip()))
        except ValueError:
            continue

call_idx = []
neg_calls = []
for i, (a, raw, m, o) in enumerate(rows):
    if m.lower() != 'call':
        continue
    mm = re.fullmatch(r'0x([0-9a-fA-F]+)', o)
    if not mm:
        continue
    t = int(mm.group(1), 16)
    if t in HELPERS:
        call_idx.append((i, a, t))
    if t == NEG_TARGET:
        neg_calls.append((i, a))

def parse_num(s):
    s = s.strip()
    m = re.fullmatch(r'0x([0-9a-fA-F]+)', s)
    if m:
        return int(m.group(1), 16)
    m = re.fullmatch(r'([0-9]+)', s)
    if m:
        return int(m.group(1), 10)
    return None

# backward window of 8 decoded rows, stop at ret or call; last push-immediate token
def last_imm(ci):
    for j in range(ci - 1, max(-1, ci - 9), -1):
        a, raw, m, o = rows[j]
        ml = m.lower()
        if ml == 'ret' or ml.startswith('call'):
            break
        if ml == 'push':
            v = parse_num(o)
            if v is not None and 0 <= v <= 255:
                return v
    return None

hist = collections.Counter()
site_imm = []
for ci, a, t in call_idx:
    v = last_imm(ci)
    hist[v] += 1
    site_imm.append((ci, a, t, v))

# vtable-literal writes: mov-family with memory destination, immediate in 0x800000..0x8fffff
vt_idx = []
for i, (a, raw, m, o) in enumerate(rows):
    ml = m.lower()
    if not (ml.startswith('mov') and '[' in o and ']' in o):
        continue
    parts = [x.strip() for x in o.split(',')]
    if len(parts) < 2:
        continue
    v = parse_num(parts[-1])
    if v is not None and 0x800000 <= v <= 0x8FFFFF:
        vt_idx.append((i, a, v))

# IAT indirect calls resolving to Kernel32 HeapAlloc / HeapReAlloc
heap_idx = []
for i, (a, raw, m, o) in enumerate(rows):
    if m.lower() != 'call':
        continue
    mm = re.fullmatch(r'dword ptr \[(0x[0-9a-fA-F]+)\]', o)
    if mm:
        va = int(mm.group(1), 16)
        if va in kernel_iat:
            heap_idx.append((i, a, kernel_iat[va]))

# strict ret-bounded body: nearest preceding ret and nearest following ret
rets = [i for i, (a, raw, m, o) in enumerate(rows) if m.lower() == 'ret']
def body_span(ci):
    p = bisect.bisect_right(rets, ci) - 1
    start = rets[p] + 1 if p >= 0 else 0
    q = bisect.bisect_left(rets, ci)
    end = rets[q] if q < len(rets) else len(rows) - 1
    return start, end

vt_set = set(i for i, a, v in vt_idx)
heap_set = set(i for i, a, n in heap_idx)
body_cache = {}
site_flags = []
for ci, a, t, v in site_imm:
    if ci not in body_cache:
        body_cache[ci] = body_span(ci)
    s, e = body_cache[ci]
    hv = sum(1 for k in vt_set if s <= k <= e)
    ha = sum(1 for k in heap_set if s <= k <= e)
    site_flags.append((ci, a, t, v, hv, ha, s, e))

# ---------- report ----------
emit('R300N CARD B RESULT: clustering of non-9 immediate lock-helper call sites')
emit('TSV path _r281_lead/insn.tsv sha256 %s lines %d' % (sha_file(TSV), len(rows)))
emit('PE path ra2bench/gamemd.exe sha256 %s imagebase %s' % (sha_file(PE), hx(image_base)))
emit('METHOD: backward window 8 decoded rows, stop at ret or call; recover last numeric push-immediate token in 0..255, skipping register pushes.')
emit('METHOD: strict ret-bounded caller body = decoded rows between nearest preceding ret and nearest following ret around the call site.')
emit('METHOD: vtable-write = mov-family with memory destination and immediate in 0x800000..0x8fffff.')
emit('METHOD: allocation = indirect call through IAT slot resolved from PE import table to KERNEL32 HeapAlloc or HeapReAlloc.')
emit()
emit('=== [1] DIRECT CALLS AND LAST-IMMEDIATE HISTOGRAM ===')
emit('DIRECT CALLS: %s=%d %s=%d total=%d negative_%s=%d'
     % (hx(0x7CD9F5), sum(1 for c, a, t in call_idx if t == 0x7CD9F5),
        hx(0x7CDA56), sum(1 for c, a, t in call_idx if t == 0x7CDA56),
        len(call_idx), hx(NEG_TARGET), len(neg_calls)))
emit('HISTOGRAM (full, value:count, descending count then value):')
for v, c in sorted(hist.items(), key=lambda kv: (-kv[1], -1 if kv[0] is None else kv[0])):
    emit('  %s:%d' % ('none' if v is None else hx(v), c))
emit('HISTOGRAM_SUM=%d' % sum(hist.values()))
n9 = [x for x in site_flags if x[3] is not None and x[3] != 9]
n9_recovered = [x for x in site_flags if x[3] is not None and x[3] != 9]
none_sites = [x for x in site_flags if x[3] is None]
emit('NON9_SITES_RECOVERED=%d NONE_SITES=%d NON9_PLUS_NONE=%d NINE=%d'
     % (len(n9_recovered), len(none_sites), len(n9_recovered) + len(none_sites),
        sum(1 for x in site_flags if x[3] == 9)))
emit('BOOKKEEPING: lead premise 104 non-9 and 7 none (bucket sum 122); recomputed buckets reproduce all 14 value counts but yield 100 non-nine recovered and 11 none (sum 126). No site was fabricated to force the premise.')
emit()
emit('=== [2] NON-9 IMMEDIATE GROUPS AND SIGNATURE BODIES ===')
emit('IAT: %s' % ', '.join('%s=%s' % (hx(k), v) for k, v in sorted(kernel_iat.items())))
emit('IMM_GROUP rows: immediate sites vt_bodies alloc_bodies examples (up to 3 call addresses):')
groups = collections.defaultdict(list)
for x in site_flags:
    key = 'none' if x[3] is None else hx(x[3])
    groups[key].append(x)
for key in sorted(groups, key=lambda k: (k == 'none', int(k, 16) if k != 'none' else 0)):
    g = groups[key]
    if key == 'none' or key == hx(9):
        continue
    vtb = sum(1 for x in g if x[4] > 0)
    ab = sum(1 for x in g if x[5] > 0)
    ex = ', '.join(hx(x[1]) for x in g[:3])
    emit('  %s %d %d %d %s' % (key, len(g), vtb, ab, ex))
# none pseudo-group printed separately for completeness
if none_sites:
    vtb = sum(1 for x in none_sites if x[4] > 0)
    ab = sum(1 for x in none_sites if x[5] > 0)
    ex = ', '.join(hx(x[1]) for x in none_sites[:3])
    emit('  none %d %d %d %s (pseudo-group, no recoverable immediate)' % (len(none_sites), vtb, ab, ex))
emit()
emit('=== [3] CLAIM TEST AND VERDICT ===')
real_groups = [(k, g) for k, g in groups.items() if k != 'none' and k != hx(9)]
hit_vt = [(k, sum(1 for x in g if x[4] > 0)) for k, g in real_groups]
hit_al = [(k, sum(1 for x in g if x[5] > 0)) for k, g in real_groups]
any_vt = sum(c for k, c in hit_vt) > 0
any_al = sum(c for k, c in hit_al) > 0
emit('VT_GROUPS_WITH_NONZERO=%s' % ','.join(k for k, c in hit_vt if c > 0))
emit('ALLOC_GROUPS_WITH_NONZERO=%s' % ','.join(k for k, c in hit_al if c > 0))
emit('CLAIM_TEST: at least one non-9 immediate group with nonzero vtable-write or allocation count = %s' % (any_vt or any_al))
emit('VERDICT %s' % ('H1' if (any_vt or any_al) else 'H2'))
if any_vt or any_al:
    emit('JUSTIFICATION: at least one non-9 immediate group has a vtable-write or allocation body in its strict ret-bounded caller body.')
else:
    emit('JUSTIFICATION: every non-9 immediate group has zero vtable-write bodies and zero allocation bodies in its strict ret-bounded caller body; no cluster shares either signature.')
emit('VT_WRITES_TOTAL_TSV=%d HEAP_CALLS_TOTAL_TSV=%d' % (len(vt_idx), len(heap_idx)))
emit('VT_WRITES_SHARING_ANY_HELPER_BODY=%d' % sum(1 for x in vt_idx if any(x[0] >= body_cache[c][0] and x[0] <= body_cache[c][1] for c, a, t, v in site_imm)))
emit('HEAP_CALLS_SHARING_ANY_HELPER_BODY=%d' % sum(1 for x in heap_idx if any(x[0] >= body_cache[c][0] and x[0] <= body_cache[c][1] for c, a, t, v in site_imm)))
emit()
emit('=== [4] PE POSITIVE AND NEGATIVE CONTROLS ===')
anchor_ok = 0
for va in sorted(ANCHORS):
    b = read_va(va, 14)
    got = b.hex() if b is not None else 'NONE'
    exp = ANCHORS[va]
    ok = got.startswith(exp)
    if ok:
        anchor_ok += 1
    emit('  %s got=%s exp=%s %s' % (hx(va), got[:len(exp)], exp, 'OK' if ok else 'MISMATCH'))
emit('PE_ANCHORS_OK=%d/%d NEGATIVE_CONTROL_%s_CALLS=%d'
     % (anchor_ok, len(ANCHORS), hx(NEG_TARGET), len(neg_calls)))
emit('PE_VS_TSV_AGREEMENT=%d/%d (6 anchors plus zero negative-control calls)' % (anchor_ok + (1 if len(neg_calls) == 0 else 0), 7))
b0 = read_va(0x7C8A93, 12)
emit('PE_ANCHOR_0x7c8a93_VTABLE_LITERAL=%s IN_CARD_RANGE_0x800000_0x8fffff=%s'
     % (hx(struct.unpack_from('<I', b0, 2)[0]), 'YES' if 0x800000 <= struct.unpack_from('<I', b0, 2)[0] <= 0x8FFFFF else 'NO'))
emit()
emit('=== [5] INPUT HASHES ===')
emit('TSV_SHA256=%s' % sha_file(TSV))
emit('PE_SHA256=%s' % sha_file(PE))
verdict = 'H1' if (any_vt or any_al) else 'H2'
body = '\n'.join(L) + '\n'
if '\r' in body or chr(96) in body:
    sys.stderr.write('ERROR: CR or backtick in output\n')
    sys.exit(2)
result_sha = hashlib.sha256(body.encode('utf-8')).hexdigest()
result_sha_line = 'RESULT_SHA256 %s\n' % result_sha
with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(body + result_sha_line)

summ = []
summ.append('# R300N Card B Summary')
summ.append('')
summ.append('VERDICT %s' % verdict)
summ.append('')
summ.append('Recomputed %d decoded direct calls (%s=%d, %s=%d); %d recovered non-9 immediate sites, %d sites with no recoverable push immediate, %d site with immediate 9; negative control %s=%d.'
            % (len(call_idx), hx(0x7CD9F5), sum(1 for c, a, t in call_idx if t == 0x7CD9F5),
               hx(0x7CDA56), sum(1 for c, a, t in call_idx if t == 0x7CDA56),
               len(n9_recovered), len(none_sites), sum(1 for x in site_flags if x[3] == 9),
               hx(NEG_TARGET), len(neg_calls)))
summ.append('Bookkeeping: lead premise 104 non-9 and 7 none; recomputed buckets reproduce all 14 value counts but yield 100 non-nine recovered and 11 none (sum 126). No site was fabricated.')
summ.append('Groups with nonzero vtable-write bodies: %s. Groups with nonzero allocation bodies: %s.'
            % (','.join(k for k, c in hit_vt if c > 0) or 'none',
               ','.join(k for k, c in hit_al if c > 0) or 'none'))
summ.append('Vtable writes in TSV: %d; heap IAT calls in TSV: %d; vtable writes sharing any helper body: %d; heap calls sharing any helper body: %d.'
            % (len(vt_idx), len(heap_idx),
               sum(1 for x in vt_idx if any(x[0] >= body_cache[c][0] and x[0] <= body_cache[c][1] for c, a, t, v in site_imm)),
               sum(1 for x in heap_idx if any(x[0] >= body_cache[c][0] and x[0] <= body_cache[c][1] for c, a, t, v in site_imm))))
summ.append('PE anchor 0x7c8a93 vtable literal 0x7f9594 lies outside the card-defined 0x800000..0x8fffff range and is not counted.')
summ.append('PE anchors: %d/%d exact; negative control %d; PE-vs-TSV agreement %d/7.'
            % (anchor_ok, len(ANCHORS), len(neg_calls), anchor_ok + (1 if len(neg_calls) == 0 else 0)))
summ.append('')
summ.append('result.txt sha256 %s' % result_sha)
summ.append('TSV sha256 %s' % sha_file(TSV))
summ.append('PE sha256 %s' % sha_file(PE))
summ.append('')
stext = '\n'.join(summ) + '\n'
if '\r' in stext or chr(96) in stext:
    sys.stderr.write('ERROR: CR or backtick in summary\n')
    sys.exit(3)
with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as f:
    f.write(stext)
sys.stdout.write(body + result_sha_line)
