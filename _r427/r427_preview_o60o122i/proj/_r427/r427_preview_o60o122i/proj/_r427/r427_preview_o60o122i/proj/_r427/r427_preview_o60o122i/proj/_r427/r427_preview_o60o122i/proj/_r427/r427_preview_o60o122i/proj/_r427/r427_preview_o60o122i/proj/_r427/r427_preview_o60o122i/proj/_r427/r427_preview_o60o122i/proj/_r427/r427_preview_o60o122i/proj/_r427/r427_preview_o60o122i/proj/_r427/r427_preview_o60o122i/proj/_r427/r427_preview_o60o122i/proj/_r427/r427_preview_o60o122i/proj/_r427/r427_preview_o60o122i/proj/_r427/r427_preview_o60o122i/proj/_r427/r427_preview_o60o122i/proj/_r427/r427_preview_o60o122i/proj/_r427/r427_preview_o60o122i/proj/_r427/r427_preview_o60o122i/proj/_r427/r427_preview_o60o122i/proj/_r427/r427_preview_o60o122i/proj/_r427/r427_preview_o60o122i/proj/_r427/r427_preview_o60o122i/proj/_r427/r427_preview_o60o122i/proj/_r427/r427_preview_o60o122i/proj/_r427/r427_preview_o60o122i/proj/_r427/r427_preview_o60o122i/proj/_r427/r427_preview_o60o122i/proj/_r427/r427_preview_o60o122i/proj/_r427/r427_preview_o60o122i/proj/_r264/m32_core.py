import re, json, struct, collections, pefile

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
def DBL(va):
    return struct.unpack('<d', rd(va, 8))[0]
def D32(va):
    return struct.unpack('<I', rd(va, 4))[0]
def F32(va):
    return struct.unpack('<f', rd(va, 4))[0]

TX = secs[0]; TBASE, TVS, TPR, TRS = TX[1], TX[2], TX[3], TX[4]
raw = data[TPR:TPR + TRS]; N = len(raw)

pat = re.compile(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s+\t(.*)$')
ins = []
for ln in open('/tmp/text_r264_a.txt', errors='replace'):
    m = pat.match(ln)
    if m:
        ins.append((int(m.group(1), 16), m.group(3).strip()))
ins.sort()
A = [a for a, _ in ins]
M = dict(ins)
print('parsed insns', len(ins), 'first %08x last %08x' % (A[0], A[-1]))

import bisect
def idx(a):
    return bisect.bisect_left(A, a)
def mnem(t):
    return t.split()[0] if t else ''
fstarts = set()
for i in range(len(ins) - 1):
    if mnem(ins[i][1]) in ('ret', 'int3'):
        j = i + 1
        while j < len(ins) and mnem(ins[j][1]) in ('nop', 'int3'):
            j += 1
        if j < len(ins):
            fstarts.add(ins[j][0])
fsl = sorted(fstarts)
def func_of(a):
    k = bisect.bisect_right(fsl, a) - 1
    return fsl[k] if k >= 0 else None
def body(f):
    k = bisect.bisect_left(fsl, f)
    end = fsl[k + 1] if k + 1 < len(fsl) else TBASE + N
    i0, i1 = idx(f), idx(end)
    return [ins[j][1] for j in range(i0, i1)]

# ---- V1 site census, byte-scan (independent of objdump) ----
def sites(t):
    r = []
    for i in range(N - 4):
        if raw[i] == 0xe8 and TBASE + i + 5 + struct.unpack_from('<i', raw, i + 1)[0] == t:
            r.append(TBASE + i)
    return r
TAN, ATAN = 0x4cad50, 0x4cade0
st, sa = sites(TAN), sites(ATAN)
ot = [a for a, t in ins if t.startswith('call   0x4cad50')]
oa = [a for a, t in ins if t.startswith('call   0x4cade0')]
print('V1 tan byte=%d objdump=%d same=%s | atan byte=%d objdump=%d same=%s'
      % (len(st), len(ot), set(st) == set(ot), len(sa), len(oa), set(sa) == set(oa)))
print('V1 negative control: 0x4cad51 ->', len(sites(0x4cad51)), ', 0x4cade1 ->', len(sites(0x4cade1)))

# ---- V2 startup table ----
t1 = struct.unpack('<%dI' % ((0x815da0 - 0x812004) // 4), rd(0x812004, 0x815da0 - 0x812004))
t2 = struct.unpack('<4I', rd(0x815dac, 16))
ST = set(t1) | set(t2)
print('V2 startup entries', len(ST))
nm = lambda t: re.sub(r'0x[0-9a-f]+', '#', t)
def normbody(f):
    return ' ; '.join(nm(x) for x in body(f) if x not in ('nop', 'int3'))

# ---- V3 shape census + slot extraction ----
res = {}
for name, S in (('tan', st), ('atan', sa)):
    shapes = collections.Counter()
    ent = []
    for s in S:
        f = func_of(s)
        b = body(f)
        key = ' ; '.join(nm(x) for x in b if x not in ('nop', 'int3'))
        shapes[key] += 1
        gl, wr, dblw = [], [], []
        for t in b:
            for m in re.finditer(r'ds:0x([0-9a-f]{6,8})', t):
                g = int(m.group(1), 16)
                if g not in gl:
                    gl.append(g)
            m = re.match(r'mov\s+ds:0x([0-9a-f]+),e', t)
            if m:
                wr.append(int(m.group(1), 16))
            m = re.match(r'fstp\s+QWORD PTR ds:0x([0-9a-f]+)', t)
            if m:
                dblw.append(int(m.group(1), 16))
        ent.append({'f': f, 'site': s, 'inST': f in ST, 'globals': gl, 'intw': wr, 'dblw': dblw,
                    'ninstr': len([x for x in b if x not in ('nop', 'int3')]), 'shape': key})
    res[name] = ent
    print('V3 %s sites=%d funcs=%d inST=%d shapes=%d nsites_per_func=%s'
          % (name, len(S), len(set(e['f'] for e in ent)), sum(1 for e in ent if e['inST']),
             len(shapes), collections.Counter(collections.Counter(e['f'] for e in ent).values())))
    for k, c in shapes.most_common(4):
        print('    shape x%d : %s' % (c, k[:130]))

# ---- V4 pairing: tan int-write slots vs atan read slots ----
tslots = set(w for e in res['tan'] for w in e['intw'])
aslots = set(e['globals'][0] for e in res['atan'] if e['globals'])
print('V4 tan int-write slots=%d atan first-read slots=%d intersection=%d'
      % (len(tslots), len(aslots), len(tslots & aslots)))
print('V4 tan slots not read by any atan entry:', len(tslots - aslots))
extra = [x for x in (aslots - tslots)]
print('V4 atan-read slots not produced by tan entry:', len(extra), ['%08x' % x for x in extra[:6]])

# ---- V5 ftol control word ----
CW = 0x822d80
cw = D32(CW)
rc = (cw >> 10) & 3
print('V5 0x822d80 dword=%08x  RC bits=%d (%s)  raw=%s' % (cw, rc,
      {0: 'nearest', 1: 'down(-inf)', 2: 'up(+inf)', 3: 'truncate'}[rc], rd(CW, 4).hex()))
print('V5 consts: 0x7e1738 dbl=%r 0x7e1740 dbl=%r 0x7e1728 dbl=%r 0x7e8970 dbl=%r 0x8650b8 dbl=%r'
      % (DBL(0x7e1738), DBL(0x7e1740), DBL(0x7e1728), DBL(0x7e8970), DBL(0x8650b8)))
print('V5 0x8650b8 f32=%r' % F32(0x8650b8))

# ---- V6 who writes the 3 read doubles of a representative group ----
grp = {}
for e in res['tan']:
    if e['shape'] == max(collections.Counter(x['shape'] for x in res['tan']).items(), key=lambda x: x[1])[0]:
        grp[e['f']] = e['globals']
rep = [e for e in res['tan'] if e['f'] == 0x403db0][0]
reads = [g for g in rep['globals'] if g not in rep['intw']]
print('V6 representative tan func 00403db0 reads', ['%08x' % g for g in reads], 'writes', ['%08x' % w for w in rep['intw']])
producers = {}
for g in reads:
    hits = []
    for a, t in ins:
        if 'ds:0x%x,' % g in t and mnem(t) in ('mov', 'fst', 'fstp', 'movsd'):
            tail = t.split(',')[-1].strip()
            if tail.startswith('ds:0x%x' % g) or tail == 'ds:0x%x' % g:
                hits.append((a, t))
    producers[g] = hits
for g, h in producers.items():
    print('   producer of %08x : n=%d %s' % (g, len(h), [('%08x' % a, t[:60]) for a, t in h[:3]]))

json.dump({'counts': {'tan': len(st), 'atan': len(sa)},
           'startup': len(ST),
           'tan_ents': [{k: (['%08x' % x for x in v] if isinstance(v, list) else v) for k, v in e.items()} for e in res['tan']],
           'atan_ents': [{k: (['%08x' % x for x in v] if isinstance(v, list) else v) for k, v in e.items()} for e in res['atan']],
           'tslots': ['%08x' % x for x in sorted(tslots)],
           'cw': '%08x' % cw, 'producers': {('%08x' % g): [('%08x' % a, t) for a, t in h] for g, h in producers.items()}},
          open('_r264/m32.json', 'w'), indent=1)
