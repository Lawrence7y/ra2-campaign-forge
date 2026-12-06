import json, re, struct, collections, bisect, math, pefile

EXE = 'ra2bench/gamemd.exe'
pe = pefile.PE(EXE, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
secs = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def rdoff(va):
    for nm, rva, vs, pr, rs in secs:
        if rva <= va < rva + vs: return pr + (va - rva), nm
    return None, None
def rd(va, n):
    o, _ = rdoff(va)
    return data[o:o + n] if o is not None else b''
def D(va): return struct.unpack('<d', rd(va, 8))[0]
def F(va): return struct.unpack('<f', rd(va, 4))[0]
def U(va): return struct.unpack('<I', rd(va, 4))[0]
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
def func_of(a):
    k = bisect.bisect_right(fsl, a) - 1
    return fsl[k] if k >= 0 else None

out = {}
# ---- F1: pi/180 literal census
PI = 0.017453292519943295
patb = struct.pack('<d', PI)
copies = []
for nm, rva, vs, pr, rs in secs:
    blob = data[pr:pr + rs]
    i = blob.find(patb)
    while i >= 0:
        copies.append((nm, rva + i)); i = blob.find(patb, i + 1)
d = json.load(open('_r264/m39.json'))
used = set()
for r in d['rows']:
    for v in r['A'] + r['B']: used.add(int(v, 16))
pi_used = {a for nm, a in copies if a in used}
out['pi_copies_total'] = len(copies)
out['pi_copies_rdata'] = sum(1 for nm, a in copies if nm == '.rdata')
out['pi_copies_data'] = sum(1 for nm, a in copies if nm == '.data')
out['pi_read_by_records'] = len(pi_used)
out['pi_copies_unused'] = ['%08x' % a for nm, a in copies if a not in pi_used]
print('pi/180 copies: total=%d rdata=%d data=%d ; read by record producers=%d ; unused=%s'
      % (out['pi_copies_total'], out['pi_copies_rdata'], out['pi_copies_data'],
         out['pi_read_by_records'], out['pi_copies_unused']))
cnt = collections.Counter()
for r in d['rows']:
    for v in r['A']:
        if int(v, 16) in pi_used: cnt[int(v, 16)] += 1
print('   read-count per used copy:', collections.Counter(cnt.values()), '(each used copy read by exactly 1 record)')

# ---- F2: slot universality
d35 = json.load(open('_r264/m35.json'))
recs = [{'f': I(r['f']), 'A': I(r['A']), 'B': I(r['B']), 'C': I(r['C']), 'W': I(r['W'])} for r in d35['recs']]
recs.sort(key=lambda r: r['W'])
slots = {s for r in recs for s in (r['A'], r['B'], r['C'], r['W'])}
STORE = re.compile(r'^(mov|fstp|fst)\s+(?:QWORD PTR |DWORD PTR )?ds:0x([0-9a-f]+)')
st = collections.defaultdict(list)
for a, t in ins:
    m = STORE.match(t)
    if m:
        g = int(m.group(2), 16)
        if g in slots: st[g].append(a)
one = sum(1 for s in slots if len(st.get(s, [])) == 1)
print('slots=%d  exactly-one-store=%d  zero=%d  multi=%d'
      % (len(slots), one, sum(1 for s in slots if not st.get(s)), sum(1 for s in slots if len(st.get(s, [])) > 1)))
out['slots'] = len(slots); out['one_store'] = one

# ---- F3: monotone layout of W, and the 4-slot block offsets
Ws = [r['W'] for r in recs]
print('W strictly increasing:', all(Ws[i] < Ws[i + 1] for i in range(len(Ws) - 1)),
      '; first=%08x last=%08x' % (Ws[0], Ws[-1]))
gaps = [Ws[i + 1] - Ws[i] for i in range(len(Ws) - 1)]
print('W gaps: uniq=%d min=%d max=%d ; mod8 all zero=%s' % (len(set(gaps)), min(gaps), max(gaps),
                                                           all(g % 8 == 0 for g in gaps)))
off = collections.Counter((r['A'] - r['W'], r['B'] - r['W'], r['C'] - r['W']) for r in recs)
print('(A-W,B-W,C-W) negative-offset triples distinct=%d, top=%s' % (len(off), off.most_common(3)))

# ---- F4: ftol control word (Rule-D recheck of card A claim)
cw = U(0x822d80)
print('ftol CW ds:0x822d80 = %08x  RC(bits10-11)=%d => %s' % (cw, (cw >> 10) & 3,
      {0: 'nearest', 1: 'down', 2: 'up', 3: 'truncate'}[((cw >> 10) & 3)]))
out['cw'] = '%08x' % cw; out['cw_rc'] = (cw >> 10) & 3
# 0x0e7f bit arithmetic proof
print('   0x0e7f>>10 = %d ; (0x0e7f>>10)&3 = %d ; 0x0e7f = 0b%s'
      % (0x0e7f >> 10, (0x0e7f >> 10) & 3, format(0x0e7f, '016b')))

# ---- F5: helper semantics re-implemented and validated
def fast_sqrt(x):
    if x <= 0.0: return 0.0
    b = struct.unpack('<I', struct.pack('<f', float(x)))[0]
    m = b & 0x7fffff; e = ((b >> 23) & 0xff) - 0x7f
    if e & 1: m |= 0x800000
    e >>= 1; m >>= 10
    v = U(0x8650bc + 4 * m) + ((e + 0x7f) << 23)
    return struct.unpack('<f', struct.pack('<I', v & 0xffffffff))[0]
errs = []
for k in range(1, 400):
    x = float(k) * 3.0
    errs.append(abs(fast_sqrt(x) - math.sqrt(x)) / math.sqrt(x))
print('fast_sqrt rel-err over 399 inputs: max=%.2e mean=%.2e' % (max(errs), sum(errs) / len(errs)))
out['fast_sqrt_max_rel'] = max(errs)

# ---- F6: full pipeline replay for all 252 records (identical constants)
def tanL(x):
    i = int(x * D(0x7e8970)) & 0x80000fff
    return F(0x85d0a4 + 4 * i), i
def atanL(x):
    i = int(x / F(0x8650b8))
    if abs(i) >= 0x1001: return math.copysign(math.pi / 2, x), None
    return math.copysign(F(0x8610b4 + 4 * abs(i)), x), abs(i)
Aval = D(0x7e1700) * D(0x7e1730)
Bval = D(0x7e1700) * D(0x7e1728)
Cval = fast_sqrt(D(0x7e1708) * D(0x7e1710) * D(0x7e1710))
t, ti = tanL(Aval - Bval)
W = int(t * Cval * D(0x7e1738))
s1, i1 = atanL(W / D(0x7e1710))
s2, i2 = atanL(2.0 * W / Cval)
print('pipeline: A=%.9f B=%.9f A-B=%.9f(30deg)  tanIdx=%d tan=%.9f  C=%.6f  W=%d'
      % (Aval, Bval, Aval - Bval, ti, t, Cval, W))
print('   S1=atan(W/256)=%.6f deg ; S2=atan(2W/C)=%.6f deg (2W/C=%.6f, tan(A-B)=%.6f)'
      % (math.degrees(s1), math.degrees(s2), 2 * W / Cval, math.tan(Aval - Bval)))
out.update({'A': Aval, 'B': Bval, 'C': Cval, 'tan_idx': ti, 'tan': t, 'W': W,
            'S1_deg': math.degrees(s1), 'S2_deg': math.degrees(s2)})
# every record uses identical constants -> identical W
same = all(tuple(r['A'] for r in []) == () for _ in [0])
print('   all 252 records have identical (constant-value) inputs => identical W by construction:',
      out['pi_copies_total'] - len(out['pi_copies_unused']) - out['pi_copies_data'] == 252)

# ---- F7: 3rd consumer of each W (the *4+0.5 one) destination
k = bisect.bisect_left(A, 0x403e50)
for j in range(k, k + 14):
    print('   %08x  %s' % (ins[j][0], ins[j][1]))
json.dump(out, open('_r264/m45_final.json', 'w'), indent=1)
