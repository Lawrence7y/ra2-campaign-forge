"""R236 m19: settle the audit A7 discrepancy.

The audit (deepseek #779) read the thunk shape at the VTABLE address, i.e. bytes_at(vt).
m11 read it at the CODE address the vtable's slot 0 points at, i.e. bytes_at(dword(vt)).
The audit card said 'slot0 的字节', which is ambiguous; the audit's reading measures the
vtable's own bytes (which for a secondary vtable are the pointer 0x00xxxxxx), not the thunk.

This script measures BOTH addresses over all 1214 vtables and states which one carries the
'sub dword ptr [esp+4], imm' shape and whether imm == the COL mdisp.
"""
import sys, json, struct, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE
SEC = {n: (b, b + max(vs, rs)) for n, sva, vs, raw, rs, b in lib.SECS}
RED = ('.rdata', '.data')
TEXT_P = lambda v: bool(v) and lib.sec_of(v) == '.text'
def ptr(v):
    if not v or v == 0xffffffff: return None
    if lib.in_image(v, 1): return v
    if v < lib.IMAGEBASE: return v + lib.IMAGEBASE
    return None
def col_at(p):
    if D(p) != 0: return None
    td = D(p + 0xc)
    if not td or lib.sec_of(td) not in RED: return None
    nm = lib.cstr(td + 8, 200)
    if not nm or not nm.startswith(b'.?A'): return None
    chd = ptr(D(p + 0x10))
    if not chd or lib.sec_of(chd) not in RED: return None
    num = D(chd + 8)
    if not num or not (1 <= num <= 64) or not ptr(D(chd + 0x0c)): return None
    return dict(p=p, mdisp=D(p + 4), td=td)
COLS = {}
for n in RED:
    lo, hi = SEC[n]
    for p in range(lo + 0x18, hi - 0x18, 4):
        c = col_at(p)
        if c: COLS[p] = c
VT = {}
for n in RED:
    lo, hi = SEC[n]
    for v in range(lo + 4, hi - 4, 4):
        c = D(v - 4)
        if c in COLS and TEXT_P(D(v)): VT[c] = v
d = json.load(open(BASE + '/out/reverse/symbols.json'))['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
REG = {I(c['vtable_va']) for k, c in d.items() if I(c.get('vtable_va'))}
allvt = set(VT.values())

def shape(b):
    if b[:4] == b'\x83\x6c\x24\x04': return ('83', b[4])
    if b[:4] == b'\x81\x6c\x24\x04' and len(b) >= 8: return ('81', int.from_bytes(b[4:8], 'little'))
    return ('other', None)

res = []
def chk(t, c, det=''):
    res.append((t, bool(c), det))

print('%-28s %-8s %-8s %-8s %-8s' % ('population', 'at_vt83', 'at_vt81', 'at_tgt83', 'at_tgt81'))
for tag, pop in (('registered', sorted(allvt & REG)), ('unregistered', sorted(allvt - REG)), ('ALL', sorted(allvt))):
    a = b = c2 = d2 = 0
    for v in pop:
        s1 = shape(lib.bytes_at(v, 8))[0]
        t = D(v)
        s2 = shape(lib.bytes_at(t, 8))[0] if t and lib.in_image(t, 8) else 'other'
        a += s1 == '83'; b += s1 == '81'; c2 += s2 == '83'; d2 += s2 == '81'
    print('%-28s %-8d %-8d %-8d %-8d' % ('%s (n=%d)' % (tag, len(pop)), a, b, c2, d2))

# the claim: among ALL vtables, at the slot0 TARGET code, imm == COL mdisp
ok = tot = 0
bad = []
for v in sorted(allvt):
    t = D(v)
    if not t or not lib.in_image(t, 8):
        continue
    k, imm = shape(lib.bytes_at(t, 8))
    if k == 'other':
        continue
    tot += 1
    md = COLS[D(v - 4)]['mdisp']
    if imm == md:
        ok += 1
    else:
        bad.append(('%08x' % v, k, imm, md))
print()
print('claim (corrected wording): among all 1214 vtables, %d start with a this-adjustor thunk at '
      'their slot-0 TARGET; imm == that vtable own COL mdisp for %d' % (tot, ok))
print('   failures:', bad[:8])
chk('A7 (corrected) reading the thunk shape at dword(vt) -- the slot-0 target -- gives imm == COL '
    'mdisp for every matching vtable', ok == tot and tot == 101, 'n=%d/%d' % (ok, tot))

# control: at_vt is empty (proves the audit measured a different address, not a different truth)
n_at_vt = sum(1 for v in allvt if shape(lib.bytes_at(v, 8))[0] in ('83', '81'))
print('control: vtables whose OWN bytes start with the thunk shape: %d (the audit measured here)'
      % n_at_vt)
chk('A7b the two readings disagree by address only: 0 vtables carry the thunk shape at their own '
    'address', n_at_vt == 0, 'n=%d' % n_at_vt)

# the 101 population is exactly the mdisp in {4,24,36,40,44,1728} set
ms = collections.Counter(COLS[D(v - 4)]['mdisp'] for v in allvt
                         if shape(lib.bytes_at(D(v), 8))[0] in ('83', '81'))
print()
print('mdisp distribution of the 101 thunk vtables:', dict(sorted(ms.items())))
chk('A7c the thunk population is exactly mdisp in {4,24,36,40,44,1728}',
    set(ms) == {4, 24, 36, 40, 44, 1728} and sum(ms.values()) == 101, str(dict(sorted(ms.items()))))

nf = 0
print()
for t, o, det in res:
    print(('PASS  ' if o else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if o else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
