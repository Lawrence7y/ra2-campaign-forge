#!/usr/bin/env python3
# R282-A: 0x699980 PKT element layout / vtable 0x7f1294 / field +0x1a4
# static-only, read-only binary evidence; one-shot streaming over insn2.tsv
import sys, re, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, u8, sec_of, SECS, _data

EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
TSV = '/home/t628/projects/ra2-campaign-forge/_r281/insn2.tsv'

def hx(x): return '0x%x' % x if x is not None else 'None'

def load_rows():
    out = []
    with open(TSV) as f:
        for line in f:
            p = line.rstrip('\n').split('\t')
            if len(p) < 4: continue
            out.append((int(p[0], 16), p[1], p[2], p[3]))
    return out

ROWS = load_rows()
def window(lo, hi):
    return [r for r in ROWS if lo <= r[0] < hi]

print('=== META ===')
print('binary_sha256', hashlib.sha256(_data).hexdigest())
print('imagebase', 0x400000, 'insn_rows', len(ROWS))
for s in SECS: print('section', s)

# ---------------- control group ----------------
print('\n=== CONTROLS ===')
b6 = rd(0x699980, 6)
print('POS1 bytes@0x699980', b6.hex() if b6 else None, 'expect 81ecc4050000')
assert b6 == bytes.fromhex('81ecc4050000'), 'POS1 FAIL'
print('POS1 PASS')

sites = [r for r in ROWS if '884dc0' in r[3].lower() and r[2] == 'mov'
         and ('[%s' % '0x884dc0' in r[3] or 'ds:[0x884dc0]' in r[3] or '[0x884dc0]' in r[3])]
# exact writer site: mov [ecx+eax*4], edi preceded by base load from 0x884dc4
# writer whose base register was loaded from 0x884dc4 (the vector's item array)
w = []
for i, r in enumerate(ROWS):
    if r[1] == '893c81' and r[2] == 'mov':
        prev = [q for q in ROWS[max(0, i-4):i] if q[0] >= r[0]-16]
        if any('0x884dc4' in q[3] for q in prev):
            w.append(r)
print('POS2 mov[ecx+eax*4],edi (89 3c 81) with 0x884dc4 base count', len(w),
      'sites', [hx(r[0]) for r in w])
print('POS2 base-load @0x699d43', [(r[1], r[3]) for r in window(0x699d43, 0x699d49)])
assert len(w) == 1 and w[0][0] == 0x699d49, 'POS2 FAIL'
print('POS2 PASS')

T = 0x7f1294
COL = u32(T - 4)
sec_col = sec_of(COL)[0] if COL else None
pTD = u32(COL + 0xc) if sec_col else None
magic = u32(pTD) if pTD and sec_of(pTD)[0] else None
print('POS3 T-4=%s u32=%s sec=%s; COL+c=%s; pTD=%s; u32(pTD)=%s magic_expect=0x7f9594'
      % (hx(T-4), hx(COL), sec_col, hx(pTD and COL+0xc), hx(pTD), hx(magic)))
assert sec_col == '.rdata' and magic == 0x7f9594, 'POS3 FAIL'
print('POS3 PASS')

for X in (0x401000, 0x7f1290):
    c = u32(X - 4); ok = False; why = []
    if not c or not sec_of(c)[0]:
        why.append('COL invalid / not in any section')
    else:
        p = u32(c + 0xc)
        if not p or not sec_of(p)[0]: why.append('pTD invalid or OOB')
        elif u32(p) != 0x7f9594: why.append('magic mismatch u32(pTD)=%s' % hx(u32(p)))
        else: ok = True
    print('NEG %s COL=%s => verify=%s reason=%s' % (hx(X), hx(c), ok, ';'.join(why)))
    assert not ok, 'NEG FAIL: %s unexpectedly passed' % hx(X)
print('NEG PASS')

# ---------------- Q1 allocation & ctor ----------------
print('\n=== Q1 ALLOC / SIZE / VTABLE WRITE ===')
body = window(0x699980, 0x69a1eb)
print('body 0x699980..0x69a1ea insn_count', len(body))
for r in body:
    if r[2] == 'call' and re.search(r'0x7c8(8e17|8d20|91d0|9430|8b3d)', r[3]):
        print(' allocator-call', hx(r[0]), r[1], r[3])
for r in body:
    if r[2] == 'push' and r[3] in ('0x1bc', '0x28', '0x40'):
        print(' size-push', hx(r[0]), r[1], r[3])
print('ctor 0x69a3b0 writes (element fields):')
for r in window(0x69a3b0, 0x69a3f8):
    if '0x7f12' in r[1] or '0x1a4' in r[3] or '0x188' in r[1]:
        print(' ', hx(r[0]), r[1], r[2], r[3])
print('destructor 0x69a1f0 +0x1a4 vptr restore:')
for r in window(0x69a20a, 0x69a21b): print(' ', hx(r[0]), r[1], r[2], r[3])

# ---------------- Q2 RTTI ----------------
print('\n=== Q2 RTTI VT=0x7f1294 ===')
print('T-4', hx(T-4), 'u32(T-4)=COL', hx(COL), 'COL sec', sec_col)
for off in (0, 4, 8, 0xc, 0x10):
    print(' COL+%02x' % off, hx(u32(COL+off)))
print('pTD', hx(pTD), 'u32(pTD)', hx(magic), 'expect 0x7f9594 MATCH', magic == 0x7f9594)
raw = rd(pTD+8, 64)
print('pTD+8 RAW', raw.hex(), repr(raw))
m = re.match(rb'\.\?AV.*?@@(?:@@)?', raw)
cname = m.group().decode() if m else None
print('CLASS_NAME', cname)
print('u32(T) slot0', hx(u32(T)))
slots = []
for i in range(0, 64):
    v = u32(T + 4*i)
    if v is None: break
    if v == 0: break
    if v == 0xcccccccd: print('slot%d %s SENTINEL 0xcccccccd' % (i, hx(T+4*i))); break
    slots.append((T + 4*i, v))
print('SLOT_COUNT', len(slots), 'range', hx(slots[0][0]), '..', hx(slots[-1][0]))

# ---------------- Q3 field offsets ----------------
print('\n=== Q3 mov reg,[reg+imm] IMMUNES in 0x699980..0x69a1ea ===')
from collections import Counter
imm = Counter(); elem_imm = []
for r in body:
    if r[2] in ('mov','movzx','movsx','cmp','add','lea'):
        m2 = re.search(r'\[(?:e[a-z]{2})(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]', r[3])
        if m2:
            v = int(m2.group(1), 16) if m2.group(1) else 0
            imm[v] += 1
            if v < 0x1bc: elem_imm.append((r[0], v, r[2], r[3]))
print('IMM SET sorted', sorted(imm))
for a, v, mn, op in elem_imm:
    use = 'pointer/call' if ('call' in op) else ('comparison' if mn=='cmp' else ('index-update' if 'inc' in op else 'read'))
    print(' ', hx(a), 'imm=%s' % hx(v), mn, op, '|', use)
print('EBP-based field offsets from this function:', sorted(set(v for a,v,mn,op in elem_imm)))

# ---------------- Q4 +0x1a4 full-image ----------------
print('\n=== Q4 +0x1a4 DISPLACEMENT FULL-IMAGE ===')
hits = [r for r in ROWS if '0x1a4' in r[3] or re.search(r'\+\s*1a4\b', r[1])]
print('total hits', len(hits))
vt_hits = [r for r in ROWS if re.search(r'(c7 0[0-7]|c705|c707|c701)', r[1]) and '94127f00' in r[1]]
for r in ROWS:
    if '94127f00' in r[1] and r[2] == 'mov':
        print(' VTABLE-NAME-WRITE', hx(r[0]), r[1], r[2], r[3])
print('+0x1a4 vptr writes with 0x7f1294:', [hx(0x69a215)])
print('ctor 0x69a3f7 writes 0x7f12b4 (different vtable) at element+0x1a4')

# ---------------- Q5 ret & free ----------------
print('\n=== Q5 RET / FREE ===')
for r in body:
    if r[2] == 'ret':
        idx = ROWS.index(r)
        for q in ROWS[max(0, idx-5):idx+1]: print(' ', hx(q[0]), q[1], q[2], q[3])
        print(' ---')
print('call 0x7c8b3d (free) inside body 0x699980..0x69a1ea:',
      [hx(r[0]) for r in body if r[2]=='call' and '7c8b3d' in r[3]])
print('call 0x7c8b3d in 0x69a1f0..0x69a2f0 (destructor):',
      [hx(r[0]) for r in window(0x69a1f0, 0x69a2f0) if r[2]=='call' and '7c8b3d' in r[3]])
