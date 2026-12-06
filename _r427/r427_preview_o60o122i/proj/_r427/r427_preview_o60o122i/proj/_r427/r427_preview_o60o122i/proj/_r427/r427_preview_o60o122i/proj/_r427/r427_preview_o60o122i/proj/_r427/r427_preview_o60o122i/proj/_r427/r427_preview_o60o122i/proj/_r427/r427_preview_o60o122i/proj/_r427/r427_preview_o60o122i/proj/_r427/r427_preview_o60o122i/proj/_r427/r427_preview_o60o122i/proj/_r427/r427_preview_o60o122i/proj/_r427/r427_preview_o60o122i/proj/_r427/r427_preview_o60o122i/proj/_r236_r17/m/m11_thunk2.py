"""R236 m11: byte-level characterisation of the 260 secondary vftables (mdisp != 0).

Observation from m10: slot0 of a secondary vftable is
    sub dword ptr [esp + 4], <imm>     and <imm> == the COL mdisp of THAT vtable
i.e. a this-adjustor thunk that adjusts the stack copy of 'this' instead of a register.
That is the byte-level proof that mdisp is a genuine object offset.

Tests
  T1 for every secondary vftable whose slot0 is 'sub dword ptr [esp+4], imm', imm == its own mdisp
  T2 every secondary vftable with mdisp in {4,24,36,40,44,1728} starts with such a thunk
  T3 the three mdisp-21784 tables and the mdisp-8/-12 tables are NOT of this form; dump them
     in full so their real nature is on record
  T4 control: primary (mdisp == 0) vftables never start with 'sub dword ptr [esp+4], imm'
  T5 control: no secondary vftable's thunk immediate equals a SIBLING COL mdisp instead
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE
TEXT_P = lambda v: bool(v) and lib.sec_of(v) == '.text'
d = json.load(open(BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
SEC = {n: (b, b + max(vs, rs)) for n, sva, vs, raw, rs, b in lib.SECS}

def col_at(p):
    if D(p) != 0: return None
    td = D(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'): return None
    nm = lib.cstr(td + 8, 200)
    if not nm or not nm.startswith(b'.?A'): return None
    chd = D(p + 0x10)
    if not chd or lib.sec_of(chd) not in ('.rdata', '.data'): return None
    num = D(chd + 8)
    if not num or not (1 <= num <= 64) or not D(chd + 0x0c): return None
    return dict(p=p, mdisp=D(p + 4), td=td, chd=chd, num=num, name=nm.decode('latin1'))

COLS = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for p in range(lo + 0x18, hi - 0x18, 4):
        c = col_at(p)
        if c: COLS[p] = c
BYTD = collections.defaultdict(list)
for p, c in COLS.items(): BYTD[c['td']].append(p)
for v in BYTD.values(): v.sort()
VT_OF = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for v in range(lo + 4, hi - 4, 4):
        c = D(v - 4)
        if c in COLS and TEXT_P(D(v)): VT_OF[c] = v
def runlen(v):
    n = 0
    while TEXT_P(D(v + 4 * n)): n += 1
    return n

res = []
def chk(t, c, det=''):
    res.append((t, bool(c), det))

def head(vt):
    """return (kind, imm) for slot0"""
    b = lib.bytes_at(D(vt), 8)
    # 83 6c 24 04 xx   sub dword ptr [esp + 4], imm8
    if b[0] == 0x83 and b[1] == 0x6c and b[2] == 0x24 and b[3] == 0x04:
        return ('sub_esp4', b[4])
    if b[0] == 0x81 and b[1] == 0x6c and b[2] == 0x24 and b[3] == 0x04:
        return ('sub_esp4_32', int.from_bytes(b[4:8], 'little'))
    return ('other', None)

scnd = [c for c in COLS.values() if c['mdisp'] != 0 and c['p'] in VT_OF]
prim = [c for c in COLS.values() if c['mdisp'] == 0 and c['p'] in VT_OF]
print('secondary=%d primary=%d' % (len(scnd), len(prim)))

kinds = collections.Counter()
t1n = t1ok = 0
t2n = t2ok = 0
for c in scnd:
    vt = VT_OF[c['p']]
    k, imm = head(vt)
    kinds[(c['mdisp'], k)] += 1
    if k in ('sub_esp4', 'sub_esp4_32'):
        t1n += 1
        if imm == c['mdisp']:
            t1ok += 1
    if c['mdisp'] in (4, 24, 36, 40, 44, 1728):
        t2n += 1
        if k in ('sub_esp4', 'sub_esp4_32') and imm == c['mdisp']:
            t2ok += 1
print()
print('(mdisp, slot0 kind) -> count:')
for k in sorted(kinds): print('   ', k, kinds[k])
print()
print('T1 %d of the %d secondary vftables start with sub [esp+4],imm ; immediate == own mdisp: %d'
      % (t1n, len(scnd), t1ok))
chk('T1 whenever a secondary vftable starts with a this-adjustor thunk, its immediate is exactly '
    'that vtable COL mdisp', t1ok == t1n, 'n=%d/%d' % (t1ok, t1n))
print('T2 mdisp in {4,24,36,40,44,1728}: %d vftables ; all start with the matching thunk: %d' % (t2n, t2ok))
chk('T2 all secondary vftables with mdisp in {4,24,36,40,44,1728} start with the matching '
    'this-adjustor thunk', t2ok == t2n, 'n=%d/%d' % (t2ok, t2n))

# T4 control
p4 = 0
for c in prim:
    k, imm = head(VT_OF[c['p']])
    if k in ('sub_esp4', 'sub_esp4_32'):
        p4 += 1
print('T4 control: primary vftables starting with sub [esp+4],imm : %d / %d' % (p4, len(prim)))
chk('T4 no primary vftable starts with a this-adjustor thunk', p4 == 0, 'n=%d' % p4)

# T5 control: immediate vs sibling COL mdisps
t5bad = []
for c in scnd:
    k, imm = head(VT_OF[c['p']])
    if k not in ('sub_esp4', 'sub_esp4_32'):
        continue
    sib = {COLS[p]['mdisp'] for p in BYTD[c['td']] if p != c['p'] and COLS[p]['mdisp'] != c['mdisp']}
    if imm in sib:
        t5bad.append((c['td'], c['mdisp'], imm, sorted(sib)))
print('T5 control: immediate coincides with a SIBLING COL mdisp: %d %s' % (len(t5bad), t5bad[:4]))
chk('T5 no sibling COL mdisp can be mistaken for the thunk immediate', len(t5bad) == 0, 'n=%d' % len(t5bad))

# T3 dumps
print()
print('=== T3 full dumps of the non-thunk secondary vftables ===')
groups = collections.defaultdict(list)
for c in scnd:
    k, imm = head(VT_OF[c['p']])
    if k not in ('sub_esp4', 'sub_esp4_32'):
        groups[c['mdisp']].append(c)
for m in sorted(groups):
    cs = groups[m]
    print()
    print('--- mdisp=%d : %d vftables ---' % (m, len(cs)))
    for c in cs[:4]:
        vt = VT_OF[c['p']]
        n = runlen(vt)
        print('  vt=%08x col=%08x %-28s runlen=%d' % (vt, c['p'], c['name'][:28], n))
        for i in range(min(n, 4)):
            t = D(vt + 4 * i)
            a = t
            for _ in range(5):
                ii = lib.insn_at(a)
                if not ii: break
                print('      [%d] %08x  %-18s %s %s' % (i, ii[0], lib.bytes_at(ii[0], ii[1]).hex(), ii[2], ii[3]))
                if ii[2].startswith('ret') or ii[2] == 'jmp': break
                a = ii[0] + ii[1]

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
