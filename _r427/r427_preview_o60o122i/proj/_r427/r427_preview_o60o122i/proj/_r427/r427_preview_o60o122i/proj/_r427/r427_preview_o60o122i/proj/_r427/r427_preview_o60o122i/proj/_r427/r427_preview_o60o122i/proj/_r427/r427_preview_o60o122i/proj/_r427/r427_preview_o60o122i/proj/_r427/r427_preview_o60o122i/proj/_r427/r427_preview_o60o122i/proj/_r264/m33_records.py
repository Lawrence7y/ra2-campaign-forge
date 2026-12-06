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
ins.sort(); A = [a for a, _ in ins]; M = dict(ins)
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
# group tan by shape, pick main shape (252)
shp = collections.Counter(e['shape'] for e in tan)
main_shape = shp.most_common(1)[0][0]
main = [e for e in tan if e['shape'] == main_shape]
print('tan main-shape entries', len(main))
rows = []
for e in main:
    g = [int(x, 16) for x in e['globals']]
    w = int(e['intw'][0], 16)
    rows.append((e['f'], g, w))
rows.sort(key=lambda r: r[2])
print('--- first 6 records (func, A,B,C, intslot, offsets)')
for f, g, w in rows[:6]:
    print('  %08x  A=%08x B=%08x C=%08x  int=%08x  offs=%s' % (f, g[0], g[1], g[2], w,
          [w - x for x in g]))
print('--- last 3 records')
for f, g, w in rows[-3:]:
    print('  %08x  A=%08x B=%08x C=%08x  int=%08x  offs=%s' % (f, g[0], g[1], g[2], w, [w - x for x in g]))
ints = [r[2] for r in rows]
print('int slots sorted monotonic:', ints == sorted(ints), 'uniq', len(set(ints)))
dl = [ints[i + 1] - ints[i] for i in range(len(ints) - 1)]
print('int slot strides hist', collections.Counter(dl).most_common(8))
print('int slot span %08x..%08x = %d bytes' % (min(ints), max(ints), max(ints) - min(ints)))
# A/B/C strides
for k, lab in ((0, 'A'), (1, 'B'), (2, 'C')):
    v = [r[1][k] for r in rows]
    dv = [v[i + 1] - v[i] for i in range(len(v) - 1)]
    print('%s strides hist %s  uniq=%d  span %08x..%08x' % (lab, collections.Counter(dv).most_common(5), len(set(v)), min(v), max(v)))
# offsets of A,B,C relative to int slot
offs = collections.Counter(tuple(r[2] - x for x in r[1]) for r in rows)
print('offset triple hist', offs.most_common(5))
# ---- atan main shapes: two x252 ----
shpA = collections.Counter(e['shape'] for e in atn)
for k, c in shpA.most_common(4):
    print('atan shape x%d: %s' % (c, k[:110]))
# map atan entries to int slots
amap = collections.defaultdict(list)
for e in atn:
    g = [int(x, 16) for x in e['globals']]
    amap[g[0]].append(e)
ints_set = set(ints)
print('atan entries whose first read is a tan int slot: %d / %d'
      % (sum(1 for e in atn if int(e['globals'][0], 16) in ints_set), len(atn)))
missing = [('%08x' % x) for x in ints if x not in amap]
print('tan int slots with NO atan reader:', len(missing), missing[:5])
extra = [e for e in atn if int(e['globals'][0], 16) not in ints_set]
print('atan entries with non-tan first read:', len(extra))
for e in extra:
    print('   %08x globals=%s shape=%s' % (e['f'], e['globals'], e['shape'][:80]))
# per int slot: how many atan readers
cnt = collections.Counter(len(amap[x]) for x in ints)
print('atan readers per int slot hist', cnt.most_common(5))
# ---- the divisor const used by each of the two atan shapes; C const used by tan
print('--- constant operand per entry (tan shape)')
cc = collections.Counter()
for e in main:
    b = body(e['f'])
    vals = [re.search(r'ds:0x([0-9a-f]+)', t).group(1) for t in b if 'ds:0x7e1' in t or 'ds:0x7e8' in t]
    cc[tuple(vals)] += 1
print('tan entry constant-use patterns', cc.most_common(4))
cc2 = collections.Counter()
for e in atn:
    b = body(e['f'])
    vals = [re.search(r'ds:0x([0-9a-f]+)', t).group(1) for t in b if 'ds:0x7e1' in t or 'ds:0x7e8' in t or 'ds:0x8650' in t]
    cc2[tuple(vals)] += 1
print('atan entry constant-use patterns', cc2.most_common(5))
