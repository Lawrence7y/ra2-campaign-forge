"""R242 m8 (fixed): VTS maps COL -> [vtable addresses] where dword(vt-4)==col.
Search for shared sinks (_purecall-like) in vtables and correlate with CHD attributes."""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
VTS = g['VTS']; lib = g['lib']; runlen = g['runlen']
print('Q0 VTS: COLs with >=1 vtable = %d ; total vtables = %d' % (len(VTS), sum(len(v) for v in VTS.values())))
COLofTD = collections.defaultdict(list)
for p, c in COLS.items(): COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    vals = [rd32(bca + 4 * i) for i in range(num)]
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), attr=rd32(chd + 4),
                 name=COLS[v0]['name'], vals=vals,
                 ptd=[rd32(v) if v else None for v in vals],
                 md=[rd32(v + 8) if v else None for v in vals])

def slots(vt, cap=2000):
    n = runlen(vt)
    return [rd32(vt + 4 * i) for i in range(n)]

ct = collections.Counter(); total_sl = 0; nvt = 0
per_col_slots = {}
for col, vts in VTS.items():
    for vt in vts:
        s = slots(vt); nvt += 1; total_sl += len(s)
        per_col_slots.setdefault(col, []).append(s)
        for x in s:
            if x and sec_of(x) == '.text': ct[x] += 1
print('Q1 vtables=%d slots=%d distinct .text targets=%d' % (nvt, total_sl, len(ct)))
print('Q1b top 15 by vtable count:')
top = ct.most_common(15)
for v, n in top: print('   0x%06x  in %3d vtables' % (v, n))

lib_TEXT = lib.TEXT
traw, tsz = lib_TEXT[3], lib_TEXT[4]
def e8_count(tgt):
    pat = tgt.to_bytes(4, 'little'); n = 0; st = traw; end = min(traw + tsz, len(lib.DATA))
    while True:
        j = lib.DATA.find(pat, st, end)
        if j < 0: break
        if j - 4 >= traw and lib.DATA[j - 4] == 0xE8: n += 1
        st = j + 1
    return n
print('\nQ2 top targets with E8 caller counts:')
for v, n in top[:12]: print('   0x%06x vtables=%3d E8=%d' % (v, n, e8_count(v)))

print('\nQ3 candidate shared sinks (>=15 vtables, 0 E8 callers):')
cand = sorted([(v, n) for v, n in ct.items() if n >= 15 and e8_count(v) == 0], key=lambda x: -x[1])
for v, n in cand[:10]: print('   0x%06x vtables=%d' % (v, n))
print('Q3b amount = %d' % len(cand))

# Q4: presence of each candidate in the PRIMARY vtable vs attributes
print('\nQ4 presence in primary vtable x attributes:')
for tgt, cnt in cand[:4]:
    rows = collections.Counter()
    for td, d in P.items():
        pr = d['cols'][0]
        has = any(tgt in s for s in per_col_slots.get(pr, []))
        rows[(d['attr'], has)] += 1
    print('   target 0x%06x : %s' % (tgt, dict(sorted(rows.items()))))

# Q5: null slots and repeated identical addresses inside one vtable vs attributes
print('\nQ5 pattern stats of primary vtables by attribute:')
st = collections.defaultdict(collections.Counter)
for td, d in P.items():
    pr = d['cols'][0]
    for s in per_col_slots.get(pr, [])[:1]:
        st[d['attr']]['n'] += 1
        st[d['attr']]['null'] += sum(1 for x in s if not x)
        st[d['attr']]['len'] += len(s)
        st[d['attr']]['maxlen'] = max(st[d['attr']]['maxlen'], len(s))
for a in sorted(st):
    c = st[a]
    print('   attr=%d n=%d avg_slots=%.1f max=%d nulls=%d' % (a, c['n'], c['len'] / c['n'], c['maxlen'], c['null']))
