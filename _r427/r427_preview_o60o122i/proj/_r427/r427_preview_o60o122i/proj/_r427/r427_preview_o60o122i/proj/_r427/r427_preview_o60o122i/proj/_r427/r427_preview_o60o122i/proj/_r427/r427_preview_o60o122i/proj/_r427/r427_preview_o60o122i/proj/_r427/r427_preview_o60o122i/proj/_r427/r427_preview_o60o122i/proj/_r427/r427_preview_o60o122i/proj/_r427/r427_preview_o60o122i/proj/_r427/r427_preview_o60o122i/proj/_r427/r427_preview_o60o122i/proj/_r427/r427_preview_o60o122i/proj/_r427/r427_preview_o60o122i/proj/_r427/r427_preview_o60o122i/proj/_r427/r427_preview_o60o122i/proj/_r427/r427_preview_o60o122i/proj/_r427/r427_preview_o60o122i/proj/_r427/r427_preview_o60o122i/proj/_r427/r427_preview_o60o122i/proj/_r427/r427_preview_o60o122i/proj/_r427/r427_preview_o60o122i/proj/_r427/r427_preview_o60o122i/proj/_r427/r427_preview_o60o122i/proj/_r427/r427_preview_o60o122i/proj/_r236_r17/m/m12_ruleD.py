"""R236 m12: RULE-D recomputation of the e1 (hy4) card claims + fix of the m9 F2 arithmetic.

e1 claims to verify:
  E1 0x4d82b0 has exactly 3 direct E8 xrefs (0x417782, 0x51cbb1, 0x738983)
  E2 the dword table at 0x4d8244 has exactly 11 valid entries and none points at 0x4d82b0
  E3 0x4155f0 has 0 direct E8 xrefs and exactly 1 dword occurrence (its own slot)
  E4 "4 consecutive 90" baseline: 102129 slide windows / 14925 maximal runs / 873 exactly-4
  E5 .text has exactly one jmp dword ptr [ecx*4+0x4d8244]
m9 F2 fix: among the 94 multi-COL TDs, how many have the registered vtable at the lowest COL?
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE
TEXT_P = lambda v: bool(v) and lib.sec_of(v) == '.text'
TEXTBLOB = lib.bytes_at(lib.TEXT_VA0, lib.TEXT_VA1 - lib.TEXT_VA0)
print('.text = [%08x, %08x) bytes=%d' % (lib.TEXT_VA0, lib.TEXT_VA1, len(TEXTBLOB)))

res = []
def chk(t, c, det=''):
    res.append((t, bool(c), det))

# ---- E1 / E3: direct E8 xrefs ----
def e8_refs(tgt):
    out = []
    for site, t in lib.e8_sites(lib.TEXT_VA0, lib.TEXT_VA1):
        if t == tgt:
            out.append(site)
    return out
r1 = e8_refs(0x4d82b0)
r2 = e8_refs(0x4155f0)
print()
print('E1 E8 xrefs to 0x4d82b0 : %d %s' % (len(r1), ['%08x' % x for x in r1]))
print('E3 E8 xrefs to 0x4155f0 : %d %s' % (len(r2), ['%08x' % x for x in r2]))
chk('E1 0x4d82b0 has 3 direct E8 callers', len(r1) == 3, 'n=%d' % len(r1))
chk('E1b those callers are 0x417782/0x51cbb1/0x738983', [hex(x) for x in r1] == ['0x417782', '0x51cbb1', '0x738983'], str([hex(x) for x in r1]))
chk('E3 0x4155f0 has no direct E8 caller', len(r2) == 0, 'n=%d' % len(r2))
# control: proximity check, e8_sites must also find a known caller
ctl = e8_refs(0x4d7d50)
print('control: E8 xrefs to the function that owns the jmp table (0x4d7d50) = %d' % len(ctl))
chk('C1 the E8 scanner is live (a nearby function does have callers)', len(ctl) >= 1, 'n=%d' % len(ctl))

# ---- E2: dword table at 0x4d8244 ----
tab = []
i = 0
while True:
    v = D(0x4d8244 + 4 * i)
    if v is None or lib.sec_of(v) != '.text':
        break
    tab.append(v)
    i += 1
print()
print('E2 dword table 0x4d8244 leading .text entries: %d' % len(tab))
print('   values:', ['%08x' % x for x in tab])
print('   0x4d82b0 in table: %s' % (0x4d82b0 in tab))
chk('E2 the table has 11 leading .text entries', len(tab) == 11, 'n=%d' % len(tab))
chk('E2b no table entry points at 0x4d82b0', 0x4d82b0 not in tab, '')
# where is the next entry after the table?
print('   next dword after the table (0x%08x) = %s' % (0x4d8244 + 4 * len(tab), hex(D(0x4d8244 + 4 * len(tab)) or 0)))

# ---- E5: the jmp ----
pat = (0x4d8244).to_bytes(4, 'little')
hits = []
j = 0
while True:
    k = TEXTBLOB.find(pat, j)
    if k < 0: break
    hits.append(lib.TEXT_VA0 + k)
    j = k + 1
print()
print('E5 occurrences of dword 0x004d8244 in .text: %d %s' % (len(hits), ['%08x' % x for x in hits]))
jb = lib.bytes_at(0x4d7de0, 7)
print('   bytes at 0x4d7de0: %s' % jb.hex())
chk('E5 exactly one occurrence of the table address inside .text', len(hits) == 1, 'n=%d' % len(hits))
chk('E5b the instruction at 0x4d7de0 is ff 24 8d 44 82 4d 00 (jmp [ecx*4+0x4d8244])',
    jb == bytes.fromhex('ff248d44824d00'), jb.hex())

# ---- E3b: dword occurrence of 0x4155f0 in the whole image ----
img = lib.DATA
p2 = (0x4155f0).to_bytes(4, 'little')
occ = []
k = 0
while True:
    k = img.find(p2, k)
    if k < 0: break
    occ.append(k)
    k += 1
print()
print('E3b occurrences of dword 0x004155f0 in the whole file: %d' % len(occ))
for o in occ:
    # map file offset -> va
    va = None
    for n, sva, vs, raw, rs, b in lib.SECS:
        if raw <= o < raw + rs:
            va = b + (o - raw)
    print('   fileoff=%08x va=%s' % (o, ('%08x' % va) if va else '?'))
chk('E3b 0x4155f0 appears exactly once as a dword in the image (its own vtable slot region)',
    len(occ) == 1, 'n=%d' % len(occ))

# ---- E4: nop run baseline ----
nops = bytearray(TEXTBLOB)
runs = []
i = 0
n = len(nops)
while i < n:
    if nops[i] == 0x90:
        j = i
        while j < n and nops[j] == 0x90:
            j += 1
        runs.append((lib.TEXT_VA0 + i, j - i))
        i = j
    else:
        i += 1
exact4 = sum(1 for _, L in runs if L == 4)
slide = sum(L - 3 for _, L in runs if L >= 4)
print()
print('E4 maximal 90-runs: %d ; exactly-4 runs: %d ; sliding windows of 4: %d' % (len(runs), exact4, slide))
chk('E4 90-run baseline reproduces (14925 maximal runs / 873 exactly-4 / 102129 windows)',
    len(runs) == 14925 and exact4 == 873 and slide == 102129,
    'runs=%d exact4=%d slide=%d' % (len(runs), exact4, slide))
pre = 0
for va, L in runs:
    if L != 4:
        continue
    b = lib.bytes_at(va - 1, 1)
    if not b:
        continue
    prev = lib.insn_at(va - 8)  # rough
    # proper: is the byte before the run the tail of a ret/jmp?
    for back in range(1, 8):
        ii = lib.insn_at(va - back)
        if ii and ii[0] + ii[1] == va and (ii[2].startswith('ret') or ii[2].startswith('jmp')):
            pre += 1
            break
print('   exactly-4 runs whose predecessor instruction is ret/jmp: %d / %d' % (pre, exact4))

# ---- m9 F2 fix ----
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
    return dict(p=p, mdisp=D(p + 4), td=td)
COLS = {}
for nm_ in ('.rdata', '.data'):
    lo, hi = SEC[nm_]
    for p in range(lo + 0x18, hi - 0x18, 4):
        c = col_at(p)
        if c: COLS[p] = c
BYTD = collections.defaultdict(list)
for p, c in COLS.items(): BYTD[c['td']].append(p)
for v in BYTD.values(): v.sort()
VT_OF = {}
for nm_ in ('.rdata', '.data'):
    lo, hi = SEC[nm_]
    for v in range(lo + 4, hi - 4, 4):
        c = D(v - 4)
        if c in COLS and TEXT_P(D(v)): VT_OF[c] = v

d = json.load(open(BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
multi = [td for td, lst in BYTD.items() if len(lst) > 1]
lowreg = 0
for k, c in CL.items():
    v = I(c.get('vtable_va'))
    if not v or D(v - 4) not in COLS:
        continue
    td = COLS[D(v - 4)]['td']
    if len(BYTD[td]) > 1 and D(v - 4) == BYTD[td][0]:
        lowreg += 1
mism = sum(1 for k, c in CL.items()
           if I(c.get('vtable_va')) and c.get('col_va') and D(I(c['vtable_va']) - 4) != I(c['col_va']))
print()
print('F2 fix: multi-COL TDs=%d ; of them with the registered vtable at the lowest COL=%d ; '
      'difference=%d ; observed mismatches=%d' % (len(multi), lowreg, len(multi) - lowreg, mism))
chk('F2 (fixed) mismatches == multi-COL TDs minus those whose registered vtable sits at the '
    'lowest COL', len(multi) - lowreg == mism, 'multi=%d low=%d mism=%d' % (len(multi), lowreg, mism))

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
