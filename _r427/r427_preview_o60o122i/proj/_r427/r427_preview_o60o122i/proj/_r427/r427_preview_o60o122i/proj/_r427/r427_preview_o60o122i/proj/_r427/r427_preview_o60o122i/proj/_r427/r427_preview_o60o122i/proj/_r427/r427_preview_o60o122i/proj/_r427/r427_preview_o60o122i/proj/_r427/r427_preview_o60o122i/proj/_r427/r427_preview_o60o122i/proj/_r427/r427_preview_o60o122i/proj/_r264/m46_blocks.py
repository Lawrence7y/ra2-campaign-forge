import json, re, struct, collections, bisect, pefile

EXE = 'ra2bench/gamemd.exe'
pe = pefile.PE(EXE, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
secs = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def rd(va, n):
    for nm, rva, vs, pr, rs in secs:
        if rva <= va < rva + vs:
            o = pr + (va - rva); return data[o:o + n]
    return b''
def D(va): return struct.unpack('<d', rd(va, 8))[0]
def F(va): return struct.unpack('<f', rd(va, 4))[0]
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
fsl = sorted(fstarts); fidx = {f: i for i, f in enumerate(fsl)}
def body(f):
    k = fidx[f]; end = fsl[k + 1] if k + 1 < len(fsl) else TBASE + N
    return [ins[j][1] for j in range(bisect.bisect_left(A, f), bisect.bisect_left(A, end))]
def globs(f):
    return sorted({int(x, 16) for t in body(f) for x in re.findall(r'ds:0x([0-9a-f]{6,8})', t)})

d = json.load(open('_r264/m35.json'))
recs = [{'f': I(r['f']), 'A': I(r['A']), 'B': I(r['B']), 'C': I(r['C']), 'W': I(r['W'])} for r in d['recs']]
recs.sort(key=lambda r: r['W'])
print('records', len(recs))

# block = functions whose ALL .data globals lie in [A_i, A_{i+1}) ; A values sorted
Av = [r['A'] for r in recs]
hi_last = max(r['W'] for r in recs) + 0x1000
bounds = Av + [hi_last]
lo0 = Av[0]
def blk(addr):
    for i in range(len(Av)):
        if Av[i] <= addr < bounds[i + 1]: return i
    return None
assign = collections.defaultdict(list)
for f in fsl:
    gs = [g for g in globs(f) if lo0 <= g < hi_last]
    if not gs: continue
    bs = {blk(g) for g in gs}
    if len(bs) == 1:
        assign[bs.pop()].append(f)
print('blocks with >=1 function:', len(assign))
sizes = collections.Counter(len(v) for v in assign.values())
print('functions per block hist:', sizes.most_common(8))
print('blocks with exactly 10 functions:', sum(1 for v in assign.values() if len(v) == 10), '/', len(assign))
# sample block 0 full
b0 = sorted(assign[0])
print('--- block 0 (%d funcs)' % len(b0))
sl = set()
for f in b0:
    g = globs(f)
    sl |= {x for x in g if lo0 <= x < hi_last}
    print('  %08x ninsn=%2d globals=%s' % (f, len([t for t in body(f) if t not in ('nop', 'int3')]),
                                           ['%08x' % x for x in g]))
print('  block-0 slot set (%d):' % len(sl), ['%08x' % x for x in sorted(sl)])
# slot count distribution
cnt = collections.Counter()
for i, v in assign.items():
    s = set()
    for f in v: s |= {x for x in globs(f) if lo0 <= x < hi_last}
    cnt[len(s)] += 1
print('slots per block hist:', cnt.most_common(8))
# block-0 arithmetic walk-through with real constant values
print('--- block 0 semantics (measured values)')
for f in b0:
    print('   %08x: %s' % (f, ' ; '.join(t for t in body(f) if t not in ('nop', 'int3'))))
print('   consts: 0x7e1700=%.17g 0x7e1708=%r 0x7e1710=%r 0x7e1718=%r 0x7e1720=%r 0x7e1728=%r 0x7e1730=%r 0x7e1738=%r 0x7e16f8=%r'
      % (D(0x7e1700), D(0x7e1708), D(0x7e1710), D(0x7e1718), D(0x7e1720), D(0x7e1728), D(0x7e1730), D(0x7e1738), D(0x7e16f8)))
json.dump({'blocks': len(assign), 'fns_per_block': dict(sizes),
           'block0': ['%08x' % f for f in b0],
           'block0_slots': ['%08x' % x for x in sorted(sl)]}, open('_r264/m46_blocks.json', 'w'), indent=1)
