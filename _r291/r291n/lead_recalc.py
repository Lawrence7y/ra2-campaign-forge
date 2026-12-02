#!/usr/bin/env python3
# R291N main-session independent recalculation. Static only, one shot.
import hashlib, json, os, re, struct, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
DTOR = 0x5d5d20
KNOWN7 = [0x5c0fe9, 0x5c5e49, 0x5c61a9, 0x5c9449, 0x5cabd9, 0x5cb549, 0x5c179a]
VT7 = [0x7ee184, 0x7ee424, 0x7ee50c, 0x7ee5f4, 0x7ee6fc, 0x7ee814, 0x7ee390]
WRONG = [0x5c0fea, 0x5c5e4a, 0x5c61aa, 0x5c944a, 0x5cabda, 0x5cb54a, 0x5c1799, 0x5c179b]

results = []
def ck(name, cond, detail):
    results.append((name, bool(cond), detail))
    print('TEST %s %s %s' % (name, 'PASS' if cond else 'FAIL', detail))

# PE
h = hashlib.sha256()
with open(PE, 'rb') as f:
    for chunk in iter(lambda: f.read(1 << 20), b''):
        h.update(chunk)
sha = h.hexdigest()
ck('pe_sha', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)

# TSV
rows = []
with open(TSV, errors='replace') as f:
    for ln in f:
        p = ln.rstrip('\n').split('\t')
        if len(p) >= 4:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
addrs = [r[0] for r in rows]
ck('insn_rows', len(rows) == 1392706, 'rows=%d' % len(rows))
ck('insn_ascending', all(addrs[i] < addrs[i+1] for i in range(len(addrs)-1)), 'ascending')
idx = {a: i for i, a in enumerate(addrs)}

def call_targets(addr):
    i = idx.get(addr)
    if i is None:
        return []
    a, raw, mnem, op = rows[i]
    return [op] if mnem in ('call', 'jmp') else []

# direct call sites to 0x5d5d20
dtor_refs = [(a, m, o) for (a, raw, m, o) in rows if m in ('call', 'jmp') and o.strip().lower() == '0x5d5d20']
direct = [a for (a, m, o) in dtor_refs if m == 'call']
jmps = [a for (a, m, o) in dtor_refs if m == 'jmp']
ck('dtor_all_refs', len(dtor_refs) == 13, 'refs=%d direct=%d jmp=%d' % (len(dtor_refs), len(direct), len(jmps)))
ck('dtor_known7_direct', all(a in direct for a in KNOWN7), 'direct=%s' % [hex(a) for a in direct])
ck('dtor_direct_count', len(direct) == 7, 'count=%d' % len(direct))
ck('dtor_wrong_zero', all(not call_targets(a) or '0x5d5d20' not in call_targets(a)[0].lower() for a in WRONG), 'checked %d' % len(WRONG))

# function boundaries and vtable installs
movimm = re.compile(r'^dword ptr \[esi\],\s*0x([0-9a-fA-F]+)$', re.I)
def func_bounds(addr):
    i = idx[addr]
    lo = i
    while lo > 0 and rows[lo-1][2] != 'ret':
        lo -= 1
    hi = i
    while hi < len(rows)-1 and rows[hi][2] != 'ret':
        hi += 1
    return rows[lo][0], rows[hi][0]

def first_vinstall(lo, hi):
    for a, raw, m, o in rows:
        if lo <= a <= hi and m == 'mov':
            mm = movimm.match(o.strip())
            if mm:
                return a, int(mm.group(1), 16)
    return None, None

site_info = []
for a in KNOWN7:
    lo, hi = func_bounds(a)
    ia, iv = first_vinstall(lo, hi)
    site_info.append((a, lo, hi, ia, iv))
    print('SITE %s func=%s..%s install=%s vt=%s' % (hex(a), hex(lo), hex(hi), hex(ia) if ia else 'NONE', hex(iv) if iv else 'NONE'))

# symbols
sym = json.load(open(SYM))
cs = sym['classes']
v2c = {}
for n, c in cs.items():
    va = c.get('vtable_va')
    if va:
        v2c.setdefault(va.upper().zfill(8), []).append(n)
total_vf = sum(len(c.get('vfuncs', [])) for c in cs.values())
ck('sym_classes', len(cs) == 988, 'classes=%d' % len(cs))
ck('sym_vfuncs', total_vf == 13204, 'vfuncs=%d' % total_vf)

# 005D5D20 as vfunc
vf_hits = []
for n, c in cs.items():
    if '005D5D20' in c.get('vfuncs', []):
        vf_hits.append(n)
ck('no_hidden_slot', len(vf_hits) == 0, 'hits=%d' % len(vf_hits))
sens = v2c.get('007EE5F4', [])
ck('sens_megawealth', any('Megawealth' in n for n in sens), 'classes=%s' % sens)

# vtable class mapping per site
classes = []
for a, lo, hi, ia, iv in site_info:
    key = ('%08X' % iv) if iv else ''
    names = v2c.get(key, [])
    classes.append(names[0] if names else None)
    print('CLASS %s -> %s' % (hex(a), names))
distinct_vt = len(set(iv for (a, lo, hi, ia, iv) in site_info if iv))
distinct_cls = len(set(c for c in classes if c))
ck('distinct_vt', distinct_vt >= 6, 'distinct=%d' % distinct_vt)
ck('distinct_cls', distinct_cls >= 6, 'distinct=%d' % distinct_cls)

# base-chain 005D5D20 check
def chain(n, depth=3):
    out = []
    seen = set()
    cur = [n]
    for _ in range(depth):
        nxt = []
        for c in cur:
            if c in seen or c not in cs:
                continue
            seen.add(c)
            out.append(c)
            nxt.extend(cs[c].get('bases', []))
        cur = nxt
    return out

chain_hits = []
for va in VT7:
    names = v2c.get('%08X' % va, [])
    if not names:
        continue
    for anc in chain(names[0]):
        if '005D5D20' in cs.get(anc, {}).get('vfuncs', []):
            chain_hits.append((va, anc))
ck('no_chain_slot', len(chain_hits) == 0, 'hits=%s' % chain_hits)

# PE section mapping and vtable slots
with open(PE, 'rb') as f:
    data = f.read()
pe_off = struct.unpack_from('<I', data, 0x3c)[0]
nsec = struct.unpack_from('<H', data, pe_off + 6)[0]
opt_size = struct.unpack_from('<H', data, pe_off + 20)[0]
secs = []
for i in range(nsec):
    o = pe_off + 24 + opt_size + 40 * i
    name = data[o:o+8].rstrip(b'\0').decode('ascii', 'replace')
    vsize, vaddr, rsize, roff = struct.unpack_from('<IIII', data, o + 8)
    secs.append((name, vaddr, vsize, roff, rsize))

def va2off(va):
    for name, vaddr, vsize, roff, rsize in secs:
        if vaddr <= va < vaddr + max(vsize, rsize):
            return roff + (va - vaddr)
    return None

slot_hits = []
for va in VT7:
    names = v2c.get('%08X' % va, [])
    if not names:
        continue
    cnt = cs[names[0]].get('vfunc_count', 0)
    off = va2off(va)
    if off is None:
        continue
    slots = [struct.unpack_from('<I', data, off + 4*i)[0] for i in range(cnt)]
    print('VT %s class=%s slots=%s' % (hex(va), names[0], [hex(s) for s in slots]))
    if DTOR in slots:
        slot_hits.append(va)
ck('no_pe_slot', len(slot_hits) == 0, 'hits=%s' % [hex(x) for x in slot_hits])

# 0x5d5d20 function body
i = idx[DTOR]
body = []
for a, raw, m, o in rows[i:]:
    body.append((a, raw, m, o))
    if m == 'ret':
        break
print('DTOR_BODY instructions=%d' % len(body))
for a, raw, m, o in body:
    print('  %s %s %s %s' % (hex(a), raw, m, o))
indirect = sum(1 for (a, raw, m, o) in body if m in ('call', 'jmp') and not o.lower().startswith('0x'))
ck('dtor_has_ret', body[-1][2] == 'ret', 'last=%s' % body[-1][2])
ck('dtor_indirect', indirect >= 1, 'indirect=%d' % indirect)

# controls for 7eed60
p7 = v2c.get('007EED60', [])
ck('p7eed60_exists', len(p7) > 0, 'classes=%s' % p7[:3])

# card file hygiene
for f in ['cardA.py', 'cardA.txt', 'cardB.py', 'cardB.txt']:
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), f)
    if os.path.exists(p):
        b = open(p, 'rb').read()
        ck('hygiene_' + f, b.count(b'\r') == 0 and b.count(bytes([96])) == 0, 'cr=%d bt=%d' % (b.count(b'\r'), b.count(bytes([96]))))

p = sum(1 for _, ok, _ in results if ok)
n = len(results) - p
print('SUMMARY PASS=%d FAIL=%d' % (p, n))
sys.exit(1 if n else 0)
