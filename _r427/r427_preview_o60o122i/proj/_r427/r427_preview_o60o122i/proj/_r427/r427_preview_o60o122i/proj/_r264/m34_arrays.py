import json, re, struct, collections, bisect, pefile

EXE = 'ra2bench/gamemd.exe'
pe = pefile.PE(EXE, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
secs = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def rd(va, n):
    for nm, rva, vs, pr, rs in secs:
        if rva <= va < rva + vs:
            off = pr + (va - rva)
            return data[off:off + n]
    return b''
TX = secs[0]; TBASE, TVS, TPR, TRS = TX[1], TX[2], TX[3], TX[4]
raw = data[TPR:TPR + TRS]; N = len(raw)
pat = re.compile(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s+\t(.*)$')
ins = []
for ln in open('/tmp/text_r264_a.txt', errors='replace'):
    m = pat.match(ln)
    if m: ins.append((int(m.group(1), 16), m.group(3).strip()))
ins.sort(); A = [a for a, _ in ins]
def mnem(t): return t.split()[0] if t else ''
fstarts = set()
for i in range(len(ins) - 1):
    if mnem(ins[i][1]) in ('ret', 'int3'):
        j = i + 1
        while j < len(ins) and mnem(ins[j][1]) in ('nop', 'int3'): j += 1
        if j < len(ins): fstarts.add(ins[j][0])
fsl = sorted(fstarts)
def func_of(a):
    k = bisect.bisect_right(fsl, a) - 1
    return fsl[k] if k >= 0 else None
def body(f):
    k = bisect.bisect_left(fsl, f)
    end = fsl[k + 1] if k + 1 < len(fsl) else TBASE + N
    i0, i1 = bisect.bisect_left(A, f), bisect.bisect_left(A, end)
    return [ins[j][1] for j in range(i0, i1)]

d = json.load(open('_r264/m32.json'))
tan = d['tan_ents']; atn = d['atan_ents']
shp = collections.Counter(e['shape'] for e in tan)
main = [e for e in tan if e['shape'] == shp.most_common(1)[0][0]]
recs = []
for e in main:
    g = [int(x, 16) for x in e['globals']]
    recs.append({'f': int(str(e['f']), 16), 'A': g[0], 'B': g[1], 'C': g[2], 'W': int(str(e['intw'][0]), 16)})
recs.sort(key=lambda r: r['W'])
print('records', len(recs))
tgt = set()
for r in recs:
    tgt |= {r['A'], r['B'], r['C'], r['W']}
print('target slot count', len(tgt))

# ---- 1. full destination/source classification for these slots (whole .text) ----
dst = collections.defaultdict(list); src = collections.defaultdict(list); addrimm = collections.defaultdict(list)
store_re = re.compile(r'^(mov|fst|fstp|movsd|movss|movlps|movhps|and|or|xor|add|sub)\s+(?:BYTE PTR |WORD PTR |DWORD PTR |QWORD PTR )?ds:0x([0-9a-f]+)\s*,(.+)$')
for a, t in ins:
    mn = mnem(t)
    m = store_re.match(t)
    if m:
        g = int(m.group(2), 16)
        if g in tgt: dst[g].append((a, t)); continue
    for mm in re.finditer(r'ds:0x([0-9a-f]{6,8})', t):
        g = int(mm.group(1), 16)
        if g in tgt: src[g].append((a, t))
    # register-load form: mov reg,0xADDR / lea reg,[0xADDR] / push 0xADDR
    for mm in re.finditer(r'(?<!ds:)(?<![0-9a-fx])\b0x([0-9a-f]{6,8})\b', t):
        g = int(mm.group(1), 16)
        if g in tgt and 'ds:0x%x' % g not in t:
            addrimm[g].append((a, t))
nw = sum(1 for g in tgt if dst.get(g)); nr = sum(1 for g in tgt if src.get(g))
print('slots with >=1 store: %d / %d ; with >=1 load: %d ; with address-immediate: %d'
      % (nw, len(tgt), nr, len(addrimm)))
print('  addr-immediate total sites', sum(len(v) for v in addrimm.values()))
for g, v in list(addrimm.items())[:8]:
    print('   %08x n=%d %s' % (g, len(v), [('%08x' % a, t[:60]) for a, t in v[:3]]))
# store counts for A/B/C/W separately
for lab in ('A', 'B', 'C', 'W'):
    st_n = sum(1 for r in recs if dst.get(r[lab]))
    ld_n = sum(1 for r in recs if src.get(r[lab]))
    ai_n = sum(1 for r in recs if addrimm.get(r[lab]))
    print('%s: slots=%d with_store=%d with_load=%d with_addrimm=%d' % (lab, len(recs), st_n, ld_n, ai_n))
# who stores A/B/C (sample)
for lab in ('A', 'B'):
    r = recs[0]
    print('producers of %s slot %08x:' % (lab, r[lab]))
    for a, t in dst.get(r[lab], [])[:6]:
        print('   %08x %s  (func %08x)' % (a, t, func_of(a)))

# ---- 2. startup order ----
t1 = struct.unpack('<%dI' % ((0x815da0 - 0x812004) // 4), rd(0x812004, 0x815da0 - 0x812004))
t2 = struct.unpack('<4I', rd(0x815dac, 16))
order = {}
for i, v in enumerate(list(t1) + list(t2)):
    order.setdefault(v, i)
print('startup entries %d ordmap %d' % (len(t1) + len(t2), len(order)))
bad = []
for r in recs:
    ta = order.get(r['f'])
    readers = [e for e in atn if int(str(e['globals'][0]), 16) == r['W']]
    ids = [order.get(int(str(e['f']), 16)) for e in readers]
    if ta is None or any(i is None for i in ids) or any(i < ta for i in ids):
        bad.append((r['f'], ta, ids))
print('records where an atan reader precedes the tan writer in startup order:', len(bad))
if bad: print('   sample', [('%08x' % f, a, b) for f, a, b in bad[:5]])

# ---- 3. atan outputs ----
shapes = collections.Counter(e['shape'] for e in atn)
o1 = [e for e in atn if e['shape'] == shapes.most_common(2)[0][0]]
o2 = [e for e in atn if e['shape'] == shapes.most_common(2)[1][0]]
for lab, grp in (('S1', o1), ('S2', o2)):
    outs = [int(str(e['dblw'][0]), 16) for e in grp if e['dblw']]
    print('%s n=%d outs=%d uniq=%d span %08x..%08x' % (lab, len(grp), len(outs), len(set(outs)),
          min(outs) if outs else 0, max(outs) if outs else 0))
# per W slot, the two readers: one S1, one S2?
pair = collections.defaultdict(list)
for e in atn:
    g = int(str(e['globals'][0]), 16)
    pair[g].append(e['shape'])
mix = collections.Counter(tuple(sorted('S1' if s == shapes.most_common(2)[0][0] else 'S2' for s in v)) for v in pair.values())
print('per-slot reader shape mix', mix.most_common(4))

# ---- 4. stride equality A/B/C/W ----
for lab in ('A', 'B', 'C', 'W'):
    v = [r[lab] for r in recs]
    dv = [v[i + 1] - v[i] for i in range(len(v) - 1)]
    print('%s strides equal to W strides: %s' % (lab, dv == [recs[i + 1]['W'] - recs[i]['W'] for i in range(len(recs) - 1)]))

# ---- 5. is any record slot inside the 252-block region bounds ----
print('region W: %08x..%08x' % (recs[0]['W'], recs[-1]['W']))
lo = min(min(r['A'], r['B'], r['C'], r['W']) for r in recs)
hi = max(max(r['A'], r['B'], r['C'], r['W']) for r in recs)
print('whole region %08x..%08x (%d bytes)' % (lo, hi, hi - lo))
json.dump({'recs': [{k: '%08x' % v for k, v in r.items()} for r in recs],
           'dst_counts': {('%08x' % g): len(v) for g, v in dst.items()},
           'addrimm': {('%08x' % g): [('%08x' % a, t) for a, t in v] for g, v in addrimm.items()},
           'startup_bad': bad}, open('_r264/m34.json', 'w'), indent=1)
