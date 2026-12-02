#!/usr/bin/env python3
# R291O main-session independent recalculation. Static only, one shot.
import hashlib, json, os, re, struct

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
results = []
def ck(name, cond, detail):
    results.append((name, bool(cond), detail))
    print('TEST %s %s %s' % (name, 'PASS' if cond else 'FAIL', detail))

data = open(PE, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
ck('pe_sha', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
e = struct.unpack_from('<I', data, 0x3c)[0]
assert data[e:e+4] == b'PE\x00\x00'
machine, nsec = struct.unpack_from('<HH', data, e + 4)
optsize = struct.unpack_from('<H', data, e + 20)[0]
opt = e + 24
image_base = struct.unpack_from('<I', data, opt + 28)[0]
secs = []
so = opt + optsize
for i in range(nsec):
    o = so + i * 40
    name = data[o:o+8].rstrip(b'\x00').decode('ascii', 'replace')
    vs, va, rs, ro = struct.unpack_from('<IIII', data, o + 8)
    secs.append((name, va, vs, ro, rs))
def va2off(va):
    rva = va - image_base
    for name, sva, vs, ro, rs in secs:
        if sva <= rva < sva + max(vs, rs): return ro + rva - sva
    raise ValueError(hex(va))
def rd32(va):
    o = va2off(va)
    return struct.unpack('<I', data[o:o+4])[0]
rows = []
with open(TSV, errors='replace') as f:
    for ln in f:
        p = ln.rstrip('\n').split('\t')
        if len(p) >= 4: rows.append((int(p[0], 16), p[1], p[2], p[3]))
addrs = [r[0] for r in rows]
idx = {a: i for i, a in enumerate(addrs)}
ck('insn_rows', len(rows) == 1392706, 'rows=%d' % len(rows))
ck('insn_asc', all(addrs[i] < addrs[i+1] for i in range(len(addrs)-1)), 'ascending')
ck('sections', len(secs) == 5, [s[0] for s in secs])
sym = json.load(open(SYM))
v2c = {}
for n, c in sym['classes'].items():
    v = c.get('vtable_va')
    if isinstance(v, str):
        try: vv = int(v, 16)
        except ValueError: continue
        v2c.setdefault(vv, []).append(n)
ck('vt_7eed60_one_class', v2c.get(0x7eed60) == ['MultiplayerGameMode'], str(v2c.get(0x7eed60)))
ck('vt_7eee54_one_class', v2c.get(0x7eee54) == ['?$VectorClass@PAVMultiplayerTeam@@'], str(v2c.get(0x7eee54)))
mg = sym['classes']['MultiplayerGameMode']
vt = sym['classes']['?$VectorClass@PAVMultiplayerTeam@@']
ck('mg_vfunc_count', mg['vfunc_count'] == 52, 'count=%d' % mg['vfunc_count'])
ck('vec_vfunc_count', vt['vfunc_count'] == 7, 'count=%d' % vt['vfunc_count'])
ck('mg_slot0', mg['vfuncs'][0].upper() == '005D7F20', mg['vfuncs'][0])
ck('mg_slot3', mg['vfuncs'][3].upper() == '005C0E50', mg['vfuncs'][3])
ck('pe_slot0', rd32(0x7eed60) == 0x5d7f20, hex(rd32(0x7eed60)))
ck('pe_slot3', rd32(0x7eed60 + 12) == 0x5c0e50, hex(rd32(0x7eed60 + 12)))
ck('rtti_mg', rd32(0x7eed60 - 4) == 0x806f88, hex(rd32(0x7eed60 - 4)))
ck('rtti_vec', rd32(0x7eee54 - 4) == 0x807020, hex(rd32(0x7eee54 - 4)))
def installs(v):
    pat = re.compile(r'^dword ptr \[[^\]]+\],\s*0x%x$' % v, re.I)
    return [(a, o) for a, _, m, o in rows if m == 'mov' and pat.match(o.strip())]
ins_mg = installs(0x7eed60)
ck('install_mg_3', [a for a, _ in ins_mg] == [0x5d5be1, 0x5d5d29, 0x5d7f26], [hex(a) for a, _ in ins_mg])
ck('install_vec_4', len(installs(0x7eee54)) == 4, len(installs(0x7eee54)))
ck('neg_7eed61', len(installs(0x7eed61)) == 0, len(installs(0x7eed61)))
ck('neg_7eee55', len(installs(0x7eee55)) == 0, len(installs(0x7eee55)))
ck('neg_7edf60_exact', len(installs(0x7edf60)) == 0, len(installs(0x7edf60)))
loose = [(a, o) for a, _, m, o in rows if m == 'mov' and re.search(r'0x7eed60\b', o, re.I)]
ck('cardb_wrong_negative_explained', len(loose) == 3, [hex(a) for a, _ in loose])
refs = [(a, m, o) for a, _, m, o in rows if m in ('call', 'jmp') and o.strip().lower() == '0x5d5d20']
ck('dtor_refs_13', len(refs) == 13, len(refs))
ck('dtor_calls_7', sum(1 for _, m, _ in refs if m == 'call') == 7, sum(1 for _, m, _ in refs if m == 'call'))
ck('dtor_jmps_6', sum(1 for _, m, _ in refs if m == 'jmp') == 6, sum(1 for _, m, _ in refs if m == 'jmp'))
def bounds(addr):
    i = idx[addr]; lo = i
    while lo > 0 and rows[lo-1][2] != 'ret': lo -= 1
    hi = i
    while hi < len(rows)-1 and rows[hi][2] != 'ret': hi += 1
    return rows[lo][0], rows[hi][0], hi-lo+1
starts = [bounds(a)[0] for a in (0x5d5be1, 0x5d5d29, 0x5d7f26)]
ck('three_distinct_starts', starts == [0x5d5b5b, 0x5d5d20, 0x5d7f1f], [hex(x) for x in starts])
sigs = []
for a in (0x5d5be1, 0x5d5d29, 0x5d7f26):
    lo, hi, _n = bounds(a)
    sig = []
    for x, raw, m, o in rows[idx[lo]:idx[a]+20]:
        if idx[x] > idx[hi]: break
        sig.append((m, o))
    sigs.append(tuple(sig))
ck('post_install_signatures_distinct', len(set(sigs)) == 3, [len(s) for s in sigs])
anchors = [(0x5d5d29, 'c70660ed7e00'), (0x5d5d2f, '8b4618'), (0x5d5d36, '8b460c'), (0x5d5d39, '8b0cb8'), (0x5d5d4e, '8b4608'), (0x5d5d56, 'ff500c'), (0x5d5d59, '8b4e38'), (0x5d5d89, 'c70754ee7e00')]
for va, exp in anchors:
    o = va2off(va); raw = data[o:o+len(exp)//2].hex()
    ck('byte_%x' % va, raw == exp, 'raw=%s exp=%s' % (raw, exp))
ck('audit_ccini_json', sym['classes'].get('CCINIClass', {}).get('vfuncs', [''])[0].upper() == '0040E4A0', str(sym['classes'].get('CCINIClass', {}).get('vfuncs', [])[:1]))
ck('audit_ccini_pe_slot0', rd32(0x7e1af4) == 0x40e4a0, hex(rd32(0x7e1af4)))
ck('audit_ccini_install_pair', all((a, m, o.strip()) in rows for a, m, o in [])) if False else None
for va in (0x5d5c23, 0x5d6826):
    hit = [(a, raw, m, o) for a, raw, m, o in rows if a == va and m == 'mov' and o.strip().lower() == 'dword ptr [edi], 0x7e1af4' or (a == va and m == 'mov' and o.strip().lower() == 'dword ptr [esi], 0x7e1af4')]
    ck('audit_ccini_install_%x' % va, len(hit) == 1, str(hit))
ck('audit_decimal_plus8_dominant', sum(1 for _, _, _, o in rows if '+ 8]' in o) == 21416 and sum(1 for _, _, _, o in rows if '+ 0x8]' in o) == 0, 'decimal=21416 hex=0')
for p in ['_r291/r291o/cardA/cardA.py','_r291/r291o/cardA/cardA.txt','_r291/r291o/cardB/cardB.py','_r291/r291o/cardB/cardB.txt']:
    b = open(os.path.join(ROOT, p), 'rb').read()
    ck('clean_%s' % os.path.basename(p), b.count(b'`') == 0 and b.count(b'\r') == 0, 'backticks=%d CR=%d' % (b.count(b'`'), b.count(b'\r')))
p = sum(1 for _, ok, _ in results if ok)
print('RECALC_TOTAL=%d PASS=%d FAIL=%d' % (len(results), p, len(results)-p))
