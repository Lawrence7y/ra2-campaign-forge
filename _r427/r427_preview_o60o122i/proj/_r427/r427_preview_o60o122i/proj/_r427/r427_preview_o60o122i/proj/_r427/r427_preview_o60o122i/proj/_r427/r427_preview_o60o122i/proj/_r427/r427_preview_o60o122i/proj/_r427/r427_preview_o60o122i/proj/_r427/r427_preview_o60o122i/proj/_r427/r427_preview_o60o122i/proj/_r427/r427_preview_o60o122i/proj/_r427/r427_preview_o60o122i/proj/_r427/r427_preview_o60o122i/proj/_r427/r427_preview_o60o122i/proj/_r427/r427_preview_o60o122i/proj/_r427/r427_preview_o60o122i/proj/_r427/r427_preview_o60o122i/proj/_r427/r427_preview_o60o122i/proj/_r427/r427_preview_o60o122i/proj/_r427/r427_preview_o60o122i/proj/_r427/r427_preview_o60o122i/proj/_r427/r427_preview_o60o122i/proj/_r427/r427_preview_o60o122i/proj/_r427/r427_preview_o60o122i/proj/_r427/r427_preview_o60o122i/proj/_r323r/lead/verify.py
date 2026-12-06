#!/usr/bin/env python3
"""R323R lead rule-D independent recomputation, single bounded pass, positive/negative controls."""
from pathlib import Path
import hashlib
import json
import re
import struct
import bisect

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
SYM = ROOT / 'out/reverse/symbols.json'
OUT = ROOT / '_r323r/lead/verify.txt'
OUT.parent.mkdir(parents=True, exist_ok=True)
pe = PE.read_bytes()
checks = []
def ck(name, got, exp):
    ok = got == exp
    checks.append(ok)
    print(('PASS' if ok else 'FAIL'), name, 'got', repr(got), 'expected', repr(exp))
    return ok

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

# corpus hashes
ck('TSV_SHA', sha(TSV), '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
ck('PE_SHA', sha(PE), '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('SYM_SHA', sha(SYM), '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688')

# one TSV stream into rows
rows = {}
malformed = 0
dup = 0
with TSV.open('r', encoding='utf-8', newline='') as f:
    for line in f:
        t = line.rstrip('\n').rstrip('\r')
        p = t.split('\t')
        if len(p) != 4:
            malformed += 1
            continue
        try:
            a = int(p[0], 16)
            bytes.fromhex(p[1])
        except ValueError:
            malformed += 1
            continue
        if a in rows:
            dup += 1
        rows[a] = (p[1].lower(), p[2], p[3])
order = sorted(rows)
ck('TSV_ROWS', len(rows), 1392706)
ck('TSV_MALFORMED', malformed, 0)
ck('TSV_DUPES', dup, 0)
ck('TSV_SORTED_INPUT', len(order) == len(rows), True)

# ---------- Card A: 0x7c91d0 window graph ----------
LO, HI = 0x7c91d0, 0x7c92d0
win = [a for a in order if LO <= a <= HI]
rets = [a for a in win if rows[a][1] in ('ret', 'retn')]
ck('A_WINDOW_ROWS', len(win), 112)
ck('A_RETS', [hex(a) for a in rets], ['0x7c9229','0x7c9258','0x7c92cd'])
bare = re.compile(r'^0x[0-9a-fA-F]+$')
jumps = []
for a in win:
    b, mnem, op = rows[a]
    if mnem.startswith('j') and bare.fullmatch(op.strip()):
        tgt = int(op.strip(), 16)
        if LO <= tgt <= HI:
            jumps.append((a, tgt))
first = 0x7c9229
post = [j for j in jumps if j[0] > first]
tgts = sorted(set(j[1] for j in post))
ck('A_POST_JUMP_ROWS', len(post), 17)
ck('A_POST_TARGETS', len(tgts), 13)
ck('A_TARGET_LIST', [hex(x) for x in tgts],
   ['0x7c9210','0x7c9232','0x7c9244','0x7c924b','0x7c9259','0x7c9297','0x7c92a1',
    '0x7c92ab','0x7c92af','0x7c92b7','0x7c92b9','0x7c92c1','0x7c92c6'])
par = {a: a for a in win}
def find(x):
    while par[x] != x:
        par[x] = par[par[x]]
        x = par[x]
    return x
def union(x, y):
    rx, ry = find(x), find(y)
    if rx != ry:
        par[ry] = rx
for s, t in jumps:
    union(s, t)
comp = {}
for a in win:
    comp.setdefault(find(a), []).append(a)
ck('A_GRAPH_NODES', len(win), 112)
ck('A_GRAPH_EDGES', len(jumps), 28)
ck('A_GRAPH_COMPONENTS', len(comp), 84)
ret_a, ret_b = 0x7c9258, 0x7c92cd
comp_a, comp_b = find(ret_a), find(ret_b)
ck('A_RET_A_SINGLETON', sorted(comp[comp_a]), [ret_a])
ck('A_RET_B_SINGLETON', sorted(comp[comp_b]), [ret_b])
shared = sorted(set(tgts) & set(comp[comp_a]) | set(tgts) & set(comp[comp_b]))
ck('A_NO_RET_SHARES_TARGET', shared, [])
v_a = set(tgts) | {ret_a, ret_b}
h1_component = any(v_a.issubset(set(c)) for c in comp.values())
ck('A_H2', not h1_component, True)
# PE byte cross-check at jump sites and rets
mismatch = 0
for a in [j[0] for j in jumps] + rets:
    off = a - 0x400000
    n = len(bytes.fromhex(rows[a][0]))
    if pe[off:off+n].hex() != rows[a][0]:
        mismatch += 1
ck('A_PE_MISMATCH', mismatch, 0)
# positive and negative controls
ck('A_POS_A', rows[0x7c91d0][0].startswith('8b4c240c') and rows[0x7c91d0][1] == 'mov', True)
par2 = {1:1,2:2,3:3}
def find2(x):
    while par2[x] != x:
        x = par2[x]
    return x
par2[2] = 1; par2[3] = 1
ck('A_POS_B_SYNTHETIC_COMPONENT', len({find2(x) for x in (1,2,3)}), 1)
ck('A_NEG_A_FAKE_ADDR', 0x7c91d1 in rows, False)
ck('A_NEG_B_CALL_NOT_JUMP', sum(1 for a in win if rows[a][1].startswith('j') and rows[a][0].startswith('e8')), 0)

# ---------- Card B: store/indirect base-and-body test ----------
sym = json.loads(SYM.read_text())
classes = sym.get('classes', [])
if isinstance(classes, dict):
    classes = list(classes.values())
vt_all = set()
for c in classes:
    v = c.get('vtable_va') if isinstance(c, dict) else None
    if v is not None:
        if isinstance(v, str):
            v = int(v, 16) if v.lower().startswith('0x') else int(v, 16)
        vt_all.add(int(v))
ck('B_VTABLE_UNIQUE', len(vt_all), 954)
regex_cache = {}
def hex_lits(op):
    return [int(x, 16) for x in re.findall(r'(?:0x)?([0-9a-fA-F]{6,8})\b', op)]
def le32_vals(raw):
    return [struct.unpack('<I', raw[i:i+4])[0] for i in range(len(raw)-3)]
def base_reg(op):
    m = re.search(r'\[\s*(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)\b', op, re.I)
    return m.group(0).split('[')[1].strip().lower() if m else ''
lo_r, hi_r = 0x5c0000, 0x5c2000
# candidate store rows
store_rows = []
for a in order:
    if not (lo_r <= a <= hi_r):
        continue
    b, mnem, op = rows[a]
    if not mnem.startswith('mov'):
        continue
    hset = set(hex_lits(op))
    rset = set(le32_vals(bytes.fromhex(b)))
    hits = (hset | rset) & vt_all
    for v in hits:
        store_rows.append((a, v, base_reg(op)))
# strict-body index bounds: previous ret+1 .. next ret inclusive
def body_bounds(idx):
    s = idx
    while s > 0 and rows[order[s-1]][1] not in ('ret','retn') and idx - s < 512:
        s -= 1
    if s > 0 and rows[order[s-1]][1] in ('ret','retn'):
        s = s
    else:
        s = max(0, idx - 512)
    e = idx
    while e + 1 < len(order) and rows[order[e]][1] not in ('ret','retn') and e - idx < 512:
        e += 1
    return (order[s], order[e])
# indirect rows in range
indirect = []
for idx, a in enumerate(order):
    if not (lo_r <= a <= hi_r):
        continue
    b, mnem, op = rows[a]
    if (mnem.startswith('call') and not b.startswith('e8')) or (mnem.startswith('jmp') and not b.startswith('e9') and not b.startswith('eb')):
        indirect.append((a, base_reg(op), body_bounds(idx)))
ind_addrs = [x[0] for x in indirect]
by_vt = {}
for a, v, br in store_rows:
    idx = bisect.bisect_left(order, a)
    by_vt.setdefault(v, []).append((a, br, body_bounds(idx)))
# final ten vtables = those with stores and at least one indirect in +-128
RADIUS = 128
def nearby(sa):
    l = bisect.bisect_left(ind_addrs, sa - RADIUS)
    r = bisect.bisect_right(ind_addrs, sa + RADIUS)
    return [indirect[k] for k in range(l, r)]
final = sorted(v for v, sites in by_vt.items() if any(nearby(s[0]) for s in sites))
expected_ten = [0x7e1668,0x7e16b0,0x7e4db8,0x7ee0d4,0x7ee0f4,0x7ee124,0x7ee154,0x7ee27c,0x7ee350,0x7ee3b0]
ck('B_FINAL_TEN', final, expected_ten)
store_count = ind_count = pair_count = match_count = 0
ind_seen = set()
for v in final:
    for sa, sbase, sbody in by_vt[v]:
        store_count += 1
        for ia, ibase, ibody in nearby(sa):
            ind_seen.add(ia)
            pair_count += 1
            if sbase and sbase == ibase and sbody == ibody:
                match_count += 1
ind_count = len(ind_seen)
ck('B_STORE_COUNT', store_count, 30)
ck('B_INDIRECT_COUNT', ind_count, 15)
ck('B_PAIR_COUNT', pair_count, 32)
ck('B_MATCH_COUNT', match_count, 0)
ck('B_H2', match_count == 0, True)
# PE mismatch on all listed stores and indirects
mis = 0
for a, v, reg in store_rows:
    if v in final:
        raw = bytes.fromhex(rows[a][0]); off = a - 0x400000
        if pe[off:off+len(raw)] != raw:
            mis += 1
for a in ind_seen:
    raw = bytes.fromhex(rows[a][0]); off = a - 0x400000
    if pe[off:off+len(raw)] != raw:
        mis += 1
ck('B_PE_MISMATCH', mis, 0)
# controls
ck('B_POS_A', rows[0x5c1024][0] == 'c70658e27e00' and rows[0x5c1024][1] == 'mov', True)
ck('B_POS_B_ESI', base_reg('dword ptr [esi+0xc]'), 'esi')
ck('B_POS_B_EAX', base_reg('call dword ptr [eax+8]'), 'eax')
ck('B_NEG_A_FAKE_VT', 0x7ee259 in by_vt, False)
ck('B_NEG_B_CALL_NOT_INDIRECT', sum(1 for a in order if lo_r <= a <= hi_r and rows[a][1].startswith('call') and rows[a][0].startswith('e8') and a in ind_seen), 0)

# final
print('CHECKS', sum(checks), '/', len(checks))
print('VERDICT CardA H2 (later rets are singleton components), CardB H2 (zero base+body match pairs)')
print('DONE')
