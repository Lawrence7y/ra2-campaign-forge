#!/usr/bin/env python3
# R323X Card A evidence collector: one streaming TSV pass, one result emission.
import os
import re
import json
import hashlib
import bisect
import pefile

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = BASE + '/_r281_lead/insn.tsv'
PEF = BASE + '/ra2bench/gamemd.exe'
SYM = BASE + '/out/reverse/symbols.json'
OUTDIR = BASE + '/_r323/cardX_A'
RESULT = OUTDIR + '/result.txt'

BODY_LO, BODY_HI = 0x665647, 0x667a26
WIN_LO, WIN_HI = 0x665600, 0x667c00
KEY_SITES = [0x665fe8, 0x66607d, 0x66713a, 0x66715d]
CTOR_BE0, CTOR_DB0 = 0x477be0, 0x477db0
IMM = '7e4dd8'
EXPECT = {
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'symbols': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

lines = []
def emit(s=''):
    lines.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

def parse_mem(op):
    out = []
    for m in re.finditer(r'\[\s*([a-z0-9]+)\s*(?:\+\s*(0x[0-9a-f]+|[0-9]+)\s*)?\]', op.lower()):
        out.append((m.group(1), m.group(2) or '0'))
    return out

def reg_write(reg, mn, op):
    target = reg.lower()
    full = (str(mn).strip() + ' ' + str(op).strip()).lower()
    return re.match(r'^\s*(?:mov|lea|pop|xchg|add|sub|and|or|xor|inc|dec)\s+' + target + r'\b', full) is not None

def fmt_insn(addr, rec):
    raw, mn, op = rec
    mem = parse_mem(op)
    ann = ''
    if mem:
        ann = ' MEM=' + ','.join('%s:%s' % (b, d) for b, d in mem)
    return '%08x  %-16s %-8s %-46s%s' % (addr, raw, mn, op, ann)

# ---- one streaming pass over the TSV ----
insns = {}
row_count = 0
fake_hits = {}
fake_addrs = {0x665fe9, 0x66607e, 0x66713b}
imm_body_rows = []
with open(TSV, 'r', errors='replace', newline='') as fh:
    for raw in fh:
        row_count += 1
        p = raw.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        rec = (p[1], p[2].lower(), p[3].strip())
        if WIN_LO <= a <= WIN_HI:
            insns[a] = rec
        if a in fake_addrs:
            fake_hits[a] = rec
        if BODY_LO <= a <= BODY_HI and re.search(r'(?<![0-9a-f])' + IMM + r'(?![0-9a-f])', rec[2].lower()):
            imm_body_rows.append((a, rec))

addrs = sorted(insns)
ctor_calls = [(a, insns[a]) for a in addrs
              if insns[a][1] == 'call' and re.search(r'0x(?:477be0|477db0)\b', insns[a][2].lower())]
ctor_call_addrs = [x[0] for x in ctor_calls]

def preceding_ctor(a):
    i = bisect.bisect_left(ctor_call_addrs, a) - 1
    while i >= 0:
        ca = ctor_call_addrs[i]
        if ca < BODY_LO:
            break
        op = insns[ca][2].lower()
        if '0x477db0' in op:
            return ca, '0x477db0'
        if '0x477be0' in op:
            return ca, '0x477be0'
        i -= 1
    return None, 'NONE'

def function_start(a):
    i = bisect.bisect_left(addrs, a) - 1
    while i >= 0:
        mn = insns[addrs[i]][1]
        if mn.startswith('ret') or mn.startswith('int3'):
            j = i + 1
            while j < len(addrs) and insns[addrs[j]][1] in ('nop', 'int3'):
                j += 1
            return addrs[j] if j < len(addrs) else WIN_LO
        i -= 1
    return WIN_LO

def writes_since(start, site, reg):
    return [(a, insns[a][1], insns[a][2]) for a in addrs
            if start <= a <= site and reg_write(reg, insns[a][1], insns[a][2])]

# Slot stride clustering for the 0x7e4dd8 stores with an ESI base.
esi_disps = sorted(int(m.group(1), 16) for _, rec in imm_body_rows
                   for m in [re.search(r'\[esi\s*\+\s*(0x[0-9a-f]+)\]', rec[2].lower())] if m)
stride_counts = {}
for x, y in zip(esi_disps, esi_disps[1:]):
    if y - x <= 0x100:
        stride_counts[y - x] = stride_counts.get(y - x, 0) + 1

# ---- output ----
emit('R323X_CARD_A_EVIDENCE')
emit('body=%08x..%08x window=%08x..%08x' % (BODY_LO, BODY_HI, WIN_LO, WIN_HI))
emit()
emit('SECTION 1 KEY SITE CONTEXT')
for site in KEY_SITES:
    emit('--- site %08x ---' % site)
    if site not in insns:
        emit('SITE_ABSENT')
        continue
    i = bisect.bisect_left(addrs, site)
    for a in addrs[max(0, i - 24):min(len(addrs), i + 9)]:
        emit('%s %s' % ('>>' if a == site else '  ', fmt_insn(a, insns[a])))
    fstart = function_start(site)
    body_first = addrs[bisect.bisect_left(addrs, BODY_LO)]
    for label, start in [('func_start', fstart), ('body_start', body_first)]:
        wr = writes_since(start, site, 'esi')
        emit('ESI_WRITES from %s=%08x to site: %d' % (label, start, len(wr)))
        for a, mn, op in wr:
            emit('   %08x %-8s %s' % (a, mn, op))
    mem = parse_mem(insns[site][2])
    emit('SITE_MEM_BASES=' + (','.join(b for b, d in mem) if mem else 'NONE'))
    j = bisect.bisect_left(addrs, site) - 1
    lea = None
    while j >= 0 and addrs[j] >= site - 32:
        if insns[addrs[j]][1] == 'lea' and re.match(r'^\s*ecx\s*,', insns[addrs[j]][2].lower()):
            lea = (addrs[j], insns[addrs[j]][2])
            break
        j -= 1
    emit('PRECEDING_LEA_ECX=' + (('%08x %s' % lea) if lea else 'NONE'))
emit()

emit('SECTION 2 ALL 0x%s STORES IN BODY' % IMM)
emit('body_store_count=%d' % len(imm_body_rows))
groups = {}
for a, rec in imm_body_rows:
    ca, target = preceding_ctor(a)
    mem = parse_mem(rec[2])
    base = mem[0][0] if mem else 'NONE'
    disp = mem[0][1] if mem else 'NONE'
    emit('%08x %-8s %-44s BASE=%s DISP=%s PREV_CALL=%s CTOR=%s' %
         (a, rec[1], rec[2], base, disp, ('%08x' % ca) if ca is not None else 'NONE', target))
    groups.setdefault(target, []).append((a, disp, base))
for target in sorted(groups):
    g = groups[target]
    disps = sorted(int(d, 0) for _, d, _ in g)
    bases = sorted(set(b for _, _, b in g))
    emit('GROUP %s count=%d min=%08x max=%08x bases=%s' %
         (target, len(g), min(x[0] for x in g), max(x[0] for x in g), ','.join(bases)))
    emit('DISPS_SORTED ' + ' '.join('%x' % d for d in disps))
emit('ESI_BASE_STRIDE_COUNTS ' + ' '.join('%x:%d' % (k, v) for k, v in sorted(stride_counts.items())))
emit('PEER_STRIDE 0x6cc->0x734=0x68 DB0_STRIDE 0x13c8->0x13f0=0x28')
emit()

emit('SECTION 3 PE ANCHORS')
pe = pefile.PE(PEF, fast_load=True)
secs = [(s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData) for s in pe.sections]
def va_to_off(va):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    for v, sz, off in secs:
        if v <= rva < v + sz:
            return off + (rva - v)
    return None
with open(PEF, 'rb') as _pf:
    def anchor(va, tag):
        off = va_to_off(va)
        emit('ANCHOR %s va=%08x fileoff=%s' % (tag, va, ('%08x' % off) if off is not None else 'NONE'))
        if off is None:
            return
        _pf.seek(off)
        buf = _pf.read(64)
        emit('BYTES64 ' + ''.join('%02x' % c for c in buf))
        for i in range(0, 64, 16):
            dws = [int.from_bytes(buf[i + j:i + j + 4], 'little') for j in (0, 4, 8, 12)]
            emit('DWORD %08x %08x %08x %08x' % tuple(dws))
    for call in KEY_SITES:
        anchor(call, 'CALL_%08x' % call)
        i = bisect.bisect_right(addrs, call)
        store = None
        for a in addrs[i:i + 16]:
            if a > call + 64:
                break
            if re.search(r'(?<![0-9a-f])' + IMM + r'(?![0-9a-f])', insns[a][2].lower()):
                store = a
                break
        if store is None:
            emit('STORE_FOR_CALL_%08x NONE' % call)
        else:
            emit('STORE_FOR_CALL_%08x %08x' % (call, store))
            anchor(store, 'STORE_%08x' % store)
emit()

emit('SECTION 4 SYMBOLS')
sym = json.load(open(SYM, 'r'))
classes = sym.get('classes', {})
emit('symbols_top_keys=' + ','.join(sorted(sym.keys())))
emit('classes_type=' + type(classes).__name__ + ' count=' + str(len(classes)))
emit('symbols_image_base=' + str(sym.get('image_base')))
TARGETS = ['7e4dd8', '6cc', '734', '13c8', '13f0']
def symbol_match(s, t):
    low = s.lower().replace('0x', '')
    if re.search(r'(?<![0-9a-f])' + t + r'(?![0-9a-f])', low):
        return True
    for m in re.finditer(r'(?<![0-9a-f])[0-9a-f]+(?![0-9a-f])', low):
        tok = m.group(0)
        if len(tok) == 8 and tok.endswith(t):
            return True
    return False
def scan(v, path, found):
    if isinstance(v, dict):
        for k, x in v.items():
            scan(x, path + [str(k)], found)
    elif isinstance(v, list):
        for idx, x in enumerate(v):
            scan(x, path + ['[%d]' % idx], found)
    elif isinstance(v, str):
        s = v.lower().replace('0x', '')
        for t in TARGETS:
            if symbol_match(s, t):
                found.append((t, '/'.join(path)))
    elif isinstance(v, int):
        for t in TARGETS:
            if hex(v).lower().endswith(t):
                found.append((t, '/'.join(path)))
matched = 0
if isinstance(classes, dict):
    for name, obj in classes.items():
        found = []
        scan(obj, [], found)
        if found:
            matched += 1
            vc = obj.get('vfunc_count', 'NONE') if isinstance(obj, dict) else 'NONE'
            emit('CLASS %s vfunc_count=%s matches=%s' %
                 (name, vc, ','.join('%s@%s' % (t, p) for t, p in found[:6])))
emit('matched_classes=%d' % matched)
emit()

emit('SECTION 5 CONTROLS')
for tag, path in [('tsv', TSV), ('pe', PEF), ('symbols', SYM)]:
    h = sha256(path)
    emit('HASH %s %s expected_match=%s' % (tag, h, h == EXPECT[tag]))
emit('ROW_COUNT %d expected_match=%s' % (row_count, row_count == 1392706))
for fa in sorted(fake_addrs):
    emit('FAKE_SITE %08x present=%s' % (fa, fa in fake_hits))
fake_imm = [(a, insns[a][2]) for a in addrs
            if BODY_LO <= a <= BODY_HI and re.search(r'(?<![0-9a-f])7e4dd9(?![0-9a-f])', insns[a][2].lower())]
emit('FAKE_IMMEDIATE 7e4dd9 body_stores=%d' % len(fake_imm))
for a, op in fake_imm[:10]:
    emit('   %08x %s' % (a, op))

os.makedirs(OUTDIR, exist_ok=True)
all_lines = lines + [
    'SELF_REPORT',
    'RESULT_LINES PLACEHOLDER RESULT_BYTES PLACEHOLDER CR_RESULT PLACEHOLDER BT_RESULT PLACEHOLDER',
    'SCRIPT_BYTES PLACEHOLDER CR_SCRIPT PLACEHOLDER BT_SCRIPT PLACEHOLDER',
]
eb = open(__file__, 'rb').read()
BT = bytes([96])
def render(ls):
    return '\n'.join(ls) + '\n'
all_lines[-1] = 'SCRIPT_BYTES %d CR_SCRIPT %d BT_SCRIPT %d' % (
    len(eb), eb.count(bytes([13])), eb.count(BT))
prev = None
cur = render(all_lines)
while cur != prev:
    prev = cur
    n_lines = len(all_lines)
    n_bytes = len(prev.encode('utf-8'))
    all_lines[-2] = 'RESULT_LINES %d RESULT_BYTES %d CR_RESULT %d BT_RESULT %d' % (
        n_lines, n_bytes, prev.count('\r'), prev.count(chr(96)))
    cur = render(all_lines)
payload = cur.encode('utf-8')
with open(RESULT, 'wb') as f:
    f.write(payload)
print('\n'.join(all_lines[-3:]))
print('WROTE', RESULT)
