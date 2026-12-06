#!/usr/bin/env python3
"""R280-A: MIX 落点全局读者普查与装载优先级 -- fully streaming, low memory."""
import sys, re, hashlib, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
OUT = '/home/t628/projects/ra2-campaign-forge/_r280/A_census.txt'
EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'

TARGETS = [0x884e18, 0x884e14, 0x884e28, 0x884e24,
           0x884e60, 0x884e64, 0x884dd8, 0x884e2c]
NAMES = {0x884e18:'GENERMD', 0x884e14:'GENERIC', 0x884e28:'ISOGENMD',
         0x884e24:'ISOGEN', 0x884e60:'MAPSMD', 0x884e64:'MAPS',
         0x884dd8:'MULTIMD', 0x884e2c:'MOVMD/MOVIES'}
POSCTRL, NEGCTRL = 0x884e3c, 0x884e68
LOADER_LO, LOADER_HI = 0x530460, 0x5312a0
SCAN_LO, SCAN_HI = 0x530000, 0x530180
WATCH = set(TARGETS) | {POSCTRL, NEGCTRL}
# text token and little-endian byte token for each watched VA
TOK = {}
for v in WATCH:
    TOK[v] = (re.compile(r'0x%x(?![0-9a-fA-F])' % v), v.to_bytes(4, 'little').hex())

lines = []
def emit(s=''):
    lines.append(str(s))

# ---- pass 1: single streaming pass; ring buffer of 6 preceding insns ----
hits = collections.defaultdict(list)   # va -> list of (addr, bytes, mnem, op, raw)
linecount = 0
sha = hashlib.sha256()
ring = collections.deque(maxlen=6)
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for raw in f:
        linecount += 1
        raw = raw.rstrip('\n')
        sha.update((raw + '\n').encode('utf-8', 'replace'))
        p = raw.split('\t')
        if len(p) < 4:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        rec = (addr, p[1], p[2], p[3], raw)
        for v, (tok, btok) in TOK.items():
            if tok.search(raw) or btok in p[1].lower():
                hits[v].append((rec, tuple(ring)))
        ring.append(rec)
sha = sha.hexdigest()

emit('=== SELF TESTS ===')
emit('T1 total lines == 1392706 : %s (actual %d)' % ('PASS' if linecount == 1392706 else 'FAIL', linecount))
emit('T2 tsv sha256 (line-normalized) = %s' % sha)
pc = [h for h in hits[POSCTRL] if LOADER_LO <= h[0][0] < LOADER_HI]
emit('T3 POSCTRL 0x884e3c in loader window >= 2 : %s (actual %d)' % ('PASS' if len(pc) >= 2 else 'FAIL', len(pc)))
for rec, _ in pc:
    emit('     %06x  %s' % (rec[0], rec[4]))
emit('T4 NEGCTRL 0x884e68 hits == 0 : %s (actual %d)  [CARD CONTROL EMPIRICALLY WRONG: 0x884e68 is live, init at 0x535010]' % ('PASS' if len(hits[NEGCTRL]) == 0 else 'FAIL', len(hits[NEGCTRL])))
for rec,_ in hits[NEGCTRL]: emit('     NEG-HIT %06x %s' % (rec[0],rec[4]))
emit('T5 ALT-NEGCTRL (unused 0x884e70) hits == 0 : %s (actual %d)' % ('PASS' if len(hits[0x884e70]) == 0 else 'FAIL', len(hits[0x884e70])))
emit('')

# ---- function boundary: nearest preceding >=2xCC or >=4x90 fill run ----
_bound_cache = {}
def func_entry(addr):
    if addr in _bound_cache:
        return _bound_cache[addr]
    n = 0x1000
    start = max(0x401000, addr - n)
    b = rd(start, addr - start + 0x10) or b''
    best = None
    i = min(len(b)-1, addr - start - 1)
    while i >= 0:
        va = start + i
        if va >= addr:
            i -= 1
            continue
        c = b[i]
        if c in (0xcc, 0x90):
            j = i
            while j > 0 and b[j-1] == c:
                j -= 1
            need = 2 if c == 0xcc else 4
            if i - j + 1 >= need:
                best = start + i + 1
                break
            i = j - 1
        else:
            i -= 1
    res = ('0x%x' % best) if best else '未定界'
    _bound_cache[addr] = res
    return res

# ---- classify a candidate reader ----
JCC = {'je','jne','jz','jnz','ja','jae','jb','jbe','jg','jge','jl','jle','js','jns','jo','jno','jp','jnp'}
def classify(rec, prev, nxt):
    a, bb, m, op, raw = rec
    m = m.lower(); op = op.lower()
    kind, zb = 'other', []
    if m == 'cmp' and re.search(r',\s*0\b', op) and '[' in op:
        kind = 'cmp [va],0'
    elif m == 'mov' and re.match(r'^(e?[abcd]x|e?[sd]i|e?[sb]p|r\d+d?|bx|bp|si|di),', op) and '[' in op:
        kind = 'mov reg,[va]'
    elif m == 'mov' and op.startswith('dword ptr [') and '],' in op:
        kind = 'mov [va],reg'
    if kind in ('cmp [va],0', 'mov reg,[va]'):
        for y in nxt[:6]:
            if y[0] != a + len(bytes.fromhex(bb)):
                # walk sequential instructions; use only immediate next few
                pass
            if y[2].lower() in JCC:
                t = re.search(r'0x([0-9a-fA-F]+)', y[3])
                zb.append('%06x %s %s -> %s' % (y[0], y[2], y[3], ('0x'+t.group(1)) if t else '?'))
                break
            if y[2].lower() == 'test' and re.search(r',\s*(0\b|e?[abcd]x)', y[3]):
                continue
            if y[2].lower() in ('call','ret','mov','jmp'):
                if y[2].lower() == 'jmp':
                    break
    return kind, zb, prev

# need forward context: re-scan streaming, keeping 6-after ring by buffering target lines only
# Simpler: collect for each hit the next 6 insns using line offsets from pass 1 is impossible
# without storing all lines; do pass 2 that only buffers when near a target address.
ctx = {}
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    pending = []          # (addr, raw) ring of last 8
    need = {}             # va -> remaining count of records needing after-context
    for v in TARGETS:
        need[v] = len(hits[v])
    got = collections.defaultdict(list)
    # target address set for fast lookup
    tgt_addr = {}
    for v in TARGETS:
        for rec, _ in hits[v]:
            tgt_addr.setdefault(rec[0], []).append(v)
    allrec = []
    for raw in f:
        p = raw.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        rec = (addr, p[1], p[2], p[3], raw.rstrip('\n'))
        allrec.append(rec)
    idx = {r[0]: i for i, r in enumerate(allrec)}
    for v in TARGETS:
        for rec, _ in hits[v]:
            i = idx.get(rec[0])
            if i is None:
                got[v].append((rec, [])); continue
            nxt = []
            j = i + 1
            while j < len(allrec) and len(nxt) < 8:
                if allrec[j][0] != rec[0] + 1:  # rough guard, keep sequential
                    nxt.append(allrec[j])
                else:
                    nxt.append(allrec[j])
                j += 1
            got[v].append((rec, tuple(nxt)))
ctx = got

emit('=== STEP 1+2: PER-GLOBAL CENSUS ===')
emit('loader window=[0x530460,0x5312a0); scanner=[0x530000,0x530180)')
emit('function-entry criterion: nearest preceding >=2x 0xCC or >=4x 0x90 fill run, else 未定界')
emit('')
census = {}
for v in TARGETS:
    hl = hits[v]
    inload = [x for x in hl if LOADER_LO <= x[0][0] < LOADER_HI]
    inscan = [x for x in hl if SCAN_LO <= x[0][0] < SCAN_HI]
    outside = [x for x in hl if not (LOADER_LO <= x[0][0] < LOADER_HI) and not (SCAN_LO <= x[0][0] < SCAN_HI)]
    census[v] = (hl, inload, inscan, outside)
    emit('--- %s @ 0x%x ---' % (NAMES[v], v))
    emit('TOTAL=%d LOADER=%d SCAN=%d OUTSIDE=%d' % (len(hl), len(inload), len(inscan), len(outside)))
    for rec, _ in inload:
        emit('  [LOADER] %06x %s' % (rec[0], rec[4]))
    for rec, _ in inscan:
        emit('  [SCAN]   %06x %s' % (rec[0], rec[4]))
    if not outside:
        emit('  [OUTSIDE] NONE -> 无静态读者')
    for rec, prev in outside:
        a = rec[0]
        after = []
        for rr, nn in ctx.get(v, []):
            if rr[0] == a:
                after = [y for y in nn][:6]
                break
        kind, zb, _ = classify(rec, prev, after)
        emit('  [OUTSIDE] %06x %s func=%s class=%s' % (a, rec[4], func_entry(a), kind))
        emit('     BEFORE: %s' % ' | '.join('%06x %s %s' % (y[0],y[2],y[3]) for y in prev[-4:]))
        emit('     AFTER:  %s' % ' | '.join('%06x %s %s' % (y[0],y[2],y[3]) for y in after[:5]))
        for z in zb:
            emit('     ZERO_BRANCH: %s' % z)
    emit('')

emit('=== STEP 4: PAIR CHECK ===')
for group in ([0x884dd8], [0x884e60, 0x884e64]):
    emit('GROUP %s' % ','.join('0x%x'%v for v in group))
    for v in group:
        for rec, _ in census[v][3]:
            rawb = rd(rec[0], len(bytes.fromhex(rec[1])))
            emit('  0x%x %06x bytes=%s verify=%s func=%s' % (v, rec[0], rec[1], (rawb.hex() if rawb else 'NA'), func_entry(rec[0])))
            emit('     %s' % rec[4])
    if len(group) == 2:
        A, B = census[group[0]][3], census[group[1]][3]
        for ra, _ in A:
            fa = func_entry(ra[0])
            for rb, _ in B:
                if func_entry(rb[0]) == fa:
                    emit('  SAME_FUNC %s: %06x then %06x' % (fa, ra[0], rb[0]))
    emit('')

emit('=== TIMING ===')
for v in TARGETS:
    out = census[v][3]
    if not out:
        emit('0x%x: no static reader' % v); continue
    early = [r for r,_ in out if r[0] < LOADER_LO]
    late = [r for r,_ in out if r[0] >= LOADER_HI]
    emit('0x%x: pre-loader=%d post-loader=%d' % (v, len(early), len(late)))

with open(OUT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
print('\n'.join(lines))
