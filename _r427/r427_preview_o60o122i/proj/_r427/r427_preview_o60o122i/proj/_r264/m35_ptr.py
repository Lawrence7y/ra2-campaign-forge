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
def I(x): return x if isinstance(x, int) else int(str(x), 16)

d = json.load(open('_r264/m32.json'))
tan = d['tan_ents']
shp = collections.Counter(e['shape'] for e in tan)
main = [e for e in tan if e['shape'] == shp.most_common(1)[0][0]]
recs = []
for e in main:
    g = [I(x) for x in e['globals']]
    recs.append({'f': I(e['f']), 'site': I(e['site']), 'A': g[0], 'B': g[1], 'C': g[2], 'K': g[3], 'W': I(e['intw'][0])})
recs.sort(key=lambda r: r['W'])
print('records', len(recs))
print('K constant used:', set('%08x' % r['K'] for r in recs))
tgt = {}
for r in recs:
    for lab in ('A', 'B', 'C', 'W'):
        tgt[r[lab]] = (r['W'], lab)

# --- pointer-table search: slot address as dword anywhere in file sections ---
blobs = [(nm, rva, data[pr:pr + rs], vs) for nm, rva, vs, pr, rs in secs]
def dword_hits(val):
    b = struct.pack('<I', val); out = []
    for nm, rva, blob, vs in blobs:
        i = blob.find(b)
        while i >= 0:
            out.append((nm, rva + i)); i = blob.find(b, i + 1)
    return out
hit = {}
for s, (w, lab) in tgt.items():
    h = dword_hits(s)
    if h: hit[s] = h
print('slot addresses appearing as a dword in ANY section: %d / %d' % (len(hit), len(tgt)))
for s, h in list(hit.items())[:10]:
    print('   %08x (%s of %08x) -> %s' % (s, tgt[s][1], tgt[s][0], [(n, '%08x' % a) for n, a in h[:3]]))

# --- the tan block for each record: A..? contiguous span and gap to next A ---
As = [r['A'] for r in recs]
Bs = [r['B'] for r in recs]
Cs = [r['C'] for r in recs]
Ws = [r['W'] for r in recs]
for lab, v in (('A', As), ('B', Bs), ('C', Cs), ('W', Ws)):
    dv = [v[i + 1] - v[i] for i in range(len(v) - 1)]
    print('%s: uniq=%d min_stride=%d max_stride=%d stride_mod8=%s' % (lab, len(set(v)), min(dv), max(dv), sorted(set(x % 8 for x in dv))))
print('A,B,C relative offsets within record block (A-relative):')
print('  B-A hist', collections.Counter(r['B'] - r['A'] for r in recs).most_common(5))
print('  C-A hist', collections.Counter(r['C'] - r['A'] for r in recs).most_common(5))
print('  W-A hist', collections.Counter(r['W'] - r['A'] for r in recs).most_common(5))
# --- startup order check with correct func addrs ---
t1 = struct.unpack('<%dI' % ((0x815da0 - 0x812004) // 4), rd(0x812004, 0x815da0 - 0x812004))
t2 = struct.unpack('<4I', rd(0x815dac, 16))
order = {}
for i, v in enumerate(list(t1) + list(t2)):
    order.setdefault(v, i)
atn = d['atan_ents']
aent = []
for e in atn:
    g = [I(x) for x in e['globals']]
    aent.append({'f': I(e['f']), 'r0': g[0], 'shape': e['shape'],
                 'out': I(e['dblw'][0]) if e['dblw'] else None,
                 'K': [I(x) for x in g[1:] if I(x) >= 0x7e1000 and I(x) < 0x812000]})
byw = collections.defaultdict(list)
for e in aent: byw[e['r0']].append(e)
bad = []
for r in recs:
    o = order.get(r['f'])
    for e in byw.get(r['W'], []):
        oe = order.get(e['f'])
        if o is None or oe is None or oe < o: bad.append((r['f'], o, e['f'], oe))
print('tan-writer/atan-reader pairs violating startup order: %d' % len(bad), [('%08x' % a, b, '%08x' % c, dd) for a, b, c, dd in bad[:4]])
print('startup index of tan funcs: min=%d max=%d ; atan funcs: min=%d max=%d'
      % (min(order[r['f']] for r in recs if r['f'] in order), max(order[r['f']] for r in recs if r['f'] in order),
         min(order[e['f']] for e in aent if e['f'] in order), max(order[e['f']] for e in aent if e['f'] in order)))
print('tan funcs missing from startup table:', [('%08x' % r['f']) for r in recs if r['f'] not in order])
print('atan funcs missing from startup table:', [('%08x' % e['f']) for e in aent if e['f'] not in order])

# --- atan K constants per shape ---
shapes = collections.Counter(e['shape'] for e in aent)
for sh, c in shapes.most_common(3):
    ks = collections.Counter(tuple('%08x' % k for k in e['K']) for e in aent if e['shape'] == sh)
    print('atan shape x%d K patterns %s' % (c, ks.most_common(3)))
json.dump({'recs': [{k: '%08x' % v if k != 'site' else '%08x' % v for k, v in r.items()} for r in recs],
           'ptr_hits': {('%08x' % s): [(n, '%08x' % a) for n, a in h] for s, h in hit.items()},
           'order_bad': len(bad)}, open('_r264/m35.json', 'w'), indent=1)
