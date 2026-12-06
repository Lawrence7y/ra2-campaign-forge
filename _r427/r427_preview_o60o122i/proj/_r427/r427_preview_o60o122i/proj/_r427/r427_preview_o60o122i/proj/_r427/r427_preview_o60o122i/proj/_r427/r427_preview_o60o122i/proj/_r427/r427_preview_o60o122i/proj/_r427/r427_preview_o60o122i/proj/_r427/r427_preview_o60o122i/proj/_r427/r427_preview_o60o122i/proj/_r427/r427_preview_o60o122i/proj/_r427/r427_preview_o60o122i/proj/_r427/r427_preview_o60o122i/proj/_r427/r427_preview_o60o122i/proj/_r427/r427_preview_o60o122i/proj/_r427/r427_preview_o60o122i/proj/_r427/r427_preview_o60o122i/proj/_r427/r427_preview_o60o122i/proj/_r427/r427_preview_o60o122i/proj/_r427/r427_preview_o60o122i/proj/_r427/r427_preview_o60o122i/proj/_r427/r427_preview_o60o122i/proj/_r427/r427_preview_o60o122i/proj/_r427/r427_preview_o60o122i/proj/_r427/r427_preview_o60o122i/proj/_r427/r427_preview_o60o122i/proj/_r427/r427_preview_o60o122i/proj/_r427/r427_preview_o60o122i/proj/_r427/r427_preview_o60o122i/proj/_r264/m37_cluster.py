import json, re, struct, collections, bisect, pefile

EXE = 'ra2bench/gamemd.exe'
pe = pefile.PE(EXE, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
secs = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def rd(va, n):
    for nm, rva, vs, pr, rs in secs:
        if rva <= va < rva + vs:
            o = pr + (va - rva)
            return data[o:o + n]
    return b''
def DBL(va): return struct.unpack('<d', rd(va, 8))[0]
def F32(va): return struct.unpack('<f', rd(va, 4))[0]
def I(x): return x if isinstance(x, int) else int(str(x), 16)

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
fidx = {f: i for i, f in enumerate(fsl)}
def func_of(a):
    k = bisect.bisect_right(fsl, a) - 1
    return fsl[k] if k >= 0 else None
def body(f):
    k = fidx[f]
    end = fsl[k + 1] if k + 1 < len(fsl) else TBASE + N
    i0, i1 = bisect.bisect_left(A, f), bisect.bisect_left(A, end)
    return [ins[j][1] for j in range(i0, i1)]
GLOB = re.compile(r'ds:0x([0-9a-f]{6,8})')
fg = {f: sorted({int(x, 16) for t in body(f) for x in GLOB.findall(t)}) for f in fsl}
print('functions', len(fsl), 'with globals', sum(1 for v in fg.values() if v))

t1 = struct.unpack('<%dI' % ((0x815da0 - 0x812004) // 4), rd(0x812004, 0x815da0 - 0x812004))
t2 = struct.unpack('<4I', rd(0x815dac, 16))
seq = list(t1) + list(t2)
idx = {}
for i, v in enumerate(seq): idx.setdefault(v, i)
ST = set(seq)
print('startup entries %d uniq %d' % (len(seq), len(ST)))

d = json.load(open('_r264/m35.json'))
recs = [{'f': I(r['f']), 'A': I(r['A']), 'B': I(r['B']), 'C': I(r['C']), 'W': I(r['W'])} for r in d['recs']]
recs.sort(key=lambda r: r['W'])

# --- cluster every startup function by which record's slot-range it touches ---
lo = min(r['A'] for r in recs); hi = max(r['W'] for r in recs) + 0x100
# record boundaries: midpoints between consecutive A values
Av = [r['A'] for r in recs]
bounds = [0] + [(Av[i] + Av[i + 1]) // 2 for i in range(len(Av) - 1)] + [hi + 0x400]
def which(addr):
    if addr < Av[0] or addr >= hi: return None
    for i in range(len(recs)):
        if bounds[i] <= addr < bounds[i + 1]: return i
    return None
assign = collections.defaultdict(set)
multi = []
for f in fsl:
    ws = set(filter(lambda g: which(g) is not None, fg[f]))
    ids = {which(g) for g in ws}
    if len(ids) == 1: assign[ids.pop()].add(f)
    elif len(ids) > 1: multi.append((f, sorted(ids)))
print('record clusters:', len(assign), 'functions per cluster hist',
      collections.Counter(len(v) for v in assign.values()).most_common(6))
print('functions touching >1 record:', len(multi), [('%08x' % f, i) for f, i in multi[:5]])
# per cluster: union slot span, and check disjointness
spans = []
for i in range(len(recs)):
    fs = assign.get(i, set())
    gl = sorted({g for f in fs for g in fg[f]})
    spans.append((i, min(gl) if gl else 0, max(gl) if gl else 0, len(fs), gl))
d1 = sum(1 for i in range(len(spans) - 1) if spans[i][2] >= spans[i + 1][1])
print('adjacent clusters overlapping in address space:', d1)
i, mn, mx, nf, gl = spans[0]
print('record 0: funcs=%d slots %08x..%08x (%d slots)' % (nf, mn, mx, len(gl)))
print('  cluster funcs (startup idx):', [( '%08x' % f, idx.get(f)) for f in sorted(assign[0])])
print('  slots:', ['%08x' % g for g in gl])
# sizes across records
sizes = [(s[2] - s[1], len(s[4]), s[3]) for s in spans if s[4]]
print('cluster span-bytes hist', collections.Counter(x[0] for x in sizes).most_common(6))
print('cluster nfunc hist', collections.Counter(x[2] for x in sizes).most_common(6))
print('cluster nslot hist', collections.Counter(x[1] for x in sizes).most_common(6))
# startup index contiguity per cluster
contig = 0
for i in range(len(recs)):
    ii = sorted(idx.get(f, -1) for f in assign.get(i, set()))
    if ii and ii[-1] - ii[0] + 1 == len(ii): contig += 1
print('clusters whose startup indices are fully contiguous:', contig, '/', len(assign))
# constant values used in the family
print('--- constants')
for va in (0x7e16f8, 0x7e1700, 0x7e1718, 0x7e1720, 0x7e1728, 0x7e1730, 0x7e1738, 0x7e1740):
    print('  %08x dbl=%r f32=%r' % (va, DBL(va), F32(va)))
# record 0 chain verification with real numbers
print('--- record 0 arithmetic chain (constants only)')
pi180 = DBL(0x7e1700)
print('  0x7e1700=%r  0x7e1720=%r  0x7e1730=%r  0x7e1728=%r  0x7e16f8=%r  0x7e1718=%r'
      % (DBL(0x7e1700), DBL(0x7e1720), DBL(0x7e1730), DBL(0x7e1728), DBL(0x7e16f8), DBL(0x7e1718)))
json.dump({'spans': [('%08x' % s[1], '%08x' % s[2], len(s[4]), s[3]) for s in spans],
           'cluster_funcs': {str(i): ['%08x' % f for f in sorted(v)] for i, v in assign.items()},
           'multi': [('%08x' % f, i) for f, i in multi]}, open('_r264/m37.json', 'w'), indent=1)
