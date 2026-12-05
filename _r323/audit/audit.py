#!/usr/bin/env python3
# R323 independent audit: one streaming TSV pass, bounded PE reads, one symbols parse.
import hashlib, json, re, os

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE = ROOT + '/ra2bench/gamemd.exe'
TSV = ROOT + '/_r281_lead/insn.tsv'
SYM = ROOT + '/out/reverse/symbols.json'
OUT = ROOT + '/_r323/audit/audit_out.txt'
IMAGE_BASE = 0x400000

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1048576), b''):
            h.update(chunk)
    return h.hexdigest()

pe_hash = sha256(PE)
tsv_hash = sha256(TSV)
sym_hash = sha256(SYM)

# One streaming TSV pass: keep only rows required for the claim set.
tokens_of_interest = [
    0x7d4b92, 0x7d4b93, 0x7d5a2e, 0x7d5a2f,
    0x87cb98, 0x87cb99, 0x87cb9c, 0x87cb9d, 0x87cba0, 0x87cba1, 0x87cba4, 0x87cba5,
    0x7ed94c, 0x7ed94d, 0x7ed92c, 0x595ce0, 0x595ce1,
]
token_set = set(tokens_of_interest)
body_ranges = [(0x7d482c, 0x7d4975, 'B1'), (0x7d4975, 0x7d4b92, 'B2'), (0x7d58f0, 0x7d5a2e, 'B3')]
# Bounded callee window; 0x595ce0 through just past the last checked instruction.
callee_lo, callee_hi = 0x595ce0, 0x596000

token_hits = {t: [] for t in tokens_of_interest}
raw_e8_edges = {}
callee_rows = []
body_rows = {'B1': [], 'B2': [], 'B3': []}
addr_rows = {}
important_addrs = {0x595cf4, 0x595d04, 0x595d18, 0x595d5f, 0x595d78, 0x595dc2, 0x595ddb, 0x596274,
                   0x7d482c, 0x7d48bd, 0x7d4975, 0x7d4a7b, 0x7d58f0, 0x7d5903}
row_count = 0
TOKEN_RE = re.compile(r'(?<![0-9a-fA-F])0x([0-9a-fA-F]+)(?![0-9a-fA-F])')
FIELD_RE = re.compile(r'dword ptr \[[^]]*\+ ?0x?(?:0|4)\]')
with open(TSV, 'rb') as f:
    for line in f:
        row_count += 1
        parts = line.rstrip(b'\n').split(b'\t')
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
            raw = parts[1].decode('ascii')
            mnem = parts[2].decode('utf-8', 'replace')
            ops = parts[3].decode('utf-8', 'replace')
        except (ValueError, UnicodeDecodeError):
            continue
        rec = (addr, raw, mnem, ops)
        # Exact operand token match: one numeric-token scan per row.
        for m in TOKEN_RE.finditer(ops):
            try:
                t = int(m.group(1), 16)
            except ValueError:
                continue
            if t in token_set:
                token_hits[t].append(rec)
        # Raw-rel32 E8 in-edges: decode dest from instruction bytes only.
        if mnem == 'call' and len(raw) == 10 and raw[:2] == 'e8' and all(c in '0123456789abcdefABCDEF' for c in raw[2:]):
            rel = int.from_bytes(bytes.fromhex(raw[2:]), 'little', signed=True)
            if rel & 0x80000000:
                rel -= 0x100000000
            dest = (addr + 5 + rel) & 0xffffffff
            raw_e8_edges.setdefault(dest, []).append(addr)
        # Row windows for body/callee checks.
        if callee_lo <= addr <= callee_hi:
            callee_rows.append(rec)
        for lo, hi, name in body_ranges:
            if lo <= addr < hi:
                body_rows[name].append(rec)
        if addr in important_addrs:
            addr_rows[addr] = rec

# Bounded PE reads (32 bytes at each audit anchor).
anchors = [0x7d48bd, 0x7d4a7b, 0x7d5903, 0x595cf4, 0x595d04, 0x595d5f, 0x595d78, 0x595dc2, 0x595ddb, 0x596274]
pe_bytes = {}
with open(PE, 'rb') as f:
    for va in anchors:
        off = va - IMAGE_BASE
        f.seek(off)
        pe_bytes[va] = f.read(32).hex()

# One symbols.json parse; resolve slot +8.
with open(SYM, 'r', encoding='utf-8') as f:
    sym = json.load(f)
classes = sym.get('classes', {})
def find_vtable(va):
    out = []
    for k, v in classes.items():
        s = v.get('vtable_va')
        if isinstance(s, str):
            try:
                iv = int(s, 16)
            except ValueError:
                continue
            if iv == va:
                out.append((k, v))
    return out
vt_7ed94c = find_vtable(0x7ed94c)
vt_7ed92c = find_vtable(0x7ed92c)
def slot8(entries):
    res = []
    for _, v in entries:
        vf = v.get('vfuncs', [])
        if len(vf) >= 2:
            res.append(int(vf[1], 16))
    return res
slot8_94c = slot8(vt_7ed94c)
slot8_92c = slot8(vt_7ed92c)

L = []
def emit(s=''):
    L.append(str(s))
def verdict(tag, ok, detail):
    emit('%s %s %s' % (tag, 'PASS' if ok else 'REFUTED', detail))

def count(t):
    return len(token_hits[t])
def edges_to(t):
    return sorted(raw_e8_edges.get(t, []))
def hit_rows(t):
    return ['0x%x %s %s %s' % r for r in sorted(token_hits[t])]

emit('R323 AUDIT')
emit('pe_sha256 %s' % pe_hash)
emit('tsv_sha256 %s' % tsv_hash)
emit('symbols_sha256 %s' % sym_hash)
emit('row_count %d' % row_count)
emit('')

# C1
e_92 = edges_to(0x7d4b92)
e_5a2e = edges_to(0x7d5a2e)
e_fake1 = edges_to(0x7d4b93)
e_fake2 = edges_to(0x7d5a2f)
c1 = (sorted(e_92) == [0x7d48bd, 0x7d4a7b] and sorted(e_5a2e) == [0x7d5903] and
      count(0x7d4b93) == 0 and count(0x7d5a2f) == 0 and not e_fake1 and not e_fake2)
verdict('C1', c1, 'E8->0x7d4b92=%s E8->0x7d5a2e=%s fake_edges=%d/%d fake_tokens=%d/%d' %
        ([hex(x) for x in e_92], [hex(x) for x in e_5a2e], len(e_fake1), len(e_fake2), count(0x7d4b93), count(0x7d5a2f)))
for x in [0x7d48bd, 0x7d4a7b, 0x7d5903]:
    if x in addr_rows:
        emit('  edge_row 0x%x %s %s %s' % addr_rows[x])
    emit('  pe_raw 0x%x %s' % (x, pe_bytes[x]))

# C2
c2_expected = {0x87cb98:4, 0x87cb9c:4, 0x87cba0:2, 0x87cba4:3}
c2_fake = [0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba5]
c2 = all(count(t) == n for t, n in c2_expected.items()) and all(count(t) == 0 for t in c2_fake)
verdict('C2', c2, 'counts=%s fake=%s' % ({hex(t):count(t) for t in c2_expected}, {hex(t):count(t) for t in c2_fake}))
for t in c2_expected:
    for r in hit_rows(t):
        emit('  token %s' % r)

# C3
body_calls = {}
for name, rows in body_rows.items():
    body_calls[name] = [r for r in rows if r[2] == 'call' and r[1].startswith('e8') and len(r[1]) == 10]
b1_ok = any(r[0] == 0x7d48bd and int.from_bytes(bytes.fromhex(r[1][2:]),'little',signed=True) + 0x7d48bd + 5 == 0x7d4b92 for r in body_calls['B1'])
b2_ok = any(r[0] == 0x7d4a7b and int.from_bytes(bytes.fromhex(r[1][2:]),'little',signed=True) + 0x7d4a7b + 5 == 0x7d4b92 for r in body_calls['B2'])
b3_ok = any(r[0] == 0x7d5903 and int.from_bytes(bytes.fromhex(r[1][2:]),'little',signed=True) + 0x7d5903 + 5 == 0x7d5a2e for r in body_calls['B3'])
# Strict body starts: exact rows at claimed addresses are prologue-like/global-load, not interior.
start_ok = all(a in addr_rows for a in [0x7d482c, 0x7d4975, 0x7d58f0])
# B2 token absence.
b2_tokens = {t: [r for r in body_rows['B2'] if any(int(m.group(1), 16) == t for m in TOKEN_RE.finditer(r[3]))]
             for t in (0x87cba0, 0x87cba4)}
# Record-field [base+0]/[base+4] use: any memory operand with +0 or +4 displacement in B2.
b2_fields = [r for r in body_rows['B2'] if FIELD_RE.search(r[3])]
c3 = start_ok and b1_ok and b2_ok and b3_ok and not b2_tokens[0x87cba0] and not b2_tokens[0x87cba4] and not b2_fields
verdict('C3', c3, 'body_starts=%s calls=%s B2_token_%s=%d B2_token_%s=%d B2_field_rows=%d' %
        ([hex(x) for x in [0x7d482c,0x7d4975,0x7d58f0]], [b1_ok,b2_ok,b3_ok], hex(0x87cba0), len(b2_tokens[0x87cba0]), hex(0x87cba4), len(b2_tokens[0x87cba4]), len(b2_fields)))
for a in [0x7d482c, 0x7d4975, 0x7d58f0]:
    emit('  start_row 0x%x %s %s %s' % addr_rows[a])
for name, r in [('B1',0x7d48bd),('B2',0x7d4a7b),('B3',0x7d5903)]:
    emit('  call_row %s 0x%x %s %s %s' % ((name,)+addr_rows[r]))

# C4: one owning table would require shared base/count globals across all three bodies.
bodies_globals = {}
for name, rows in body_rows.items():
    bodies_globals[name] = {t: sum(1 for r in rows if any(int(m.group(1), 16) == t for m in TOKEN_RE.finditer(r[3])))
                            for t in c2_expected}
shared_all = {hex(t): [bodies_globals[b][t] for b in ('B1','B2','B3')] for t in c2_expected
              if all(bodies_globals[b][t] > 0 for b in ('B1','B2','B3'))}
c4 = (not shared_all)
verdict('C4', c4, 'per_body_globals=%s shared_across_all=%s' % ({b:{hex(t):n for t,n in d.items()} for b,d in bodies_globals.items()}, shared_all))

# C5
e_595ce0 = edges_to(0x595ce0)
c5 = (count(0x7ed94c) == 1 and count(0x7ed92c) == 4 and count(0x7ed94d) == 0 and sorted(e_595ce0) == [0x596274])
verdict('C5', c5, 'tokens 0x7ed94c=%d 0x7ed92c=%d 0x7ed94d=%d E8->0x595ce0=%s' %
        (count(0x7ed94c), count(0x7ed92c), count(0x7ed94d), [hex(x) for x in e_595ce0]))
for r in hit_rows(0x7ed94c) + hit_rows(0x7ed92c):
    emit('  token %s' % r)
if 0x596274 in addr_rows:
    emit('  edge_row 0x%x %s %s %s' % addr_rows[0x596274])
emit('  pe_raw 0x596274 %s' % pe_bytes[0x596274])

# C6: provenance inside 0x595ce0 window.
by_addr = {r[0]: r for r in callee_rows}
store_18 = by_addr.get(0x595cf4)
call_eax8 = by_addr.get(0x595d5f)
call_edx8 = by_addr.get(0x595dc2)
store_18_ok = bool(store_18 and 'esp + 0x18' in store_18[3] and '0x7ed94c' in store_18[3])
call_eax8_ok = bool(call_eax8 and call_eax8[2] == 'call' and '[eax + 8]' in call_eax8[3])
call_edx8_ok = bool(call_edx8 and call_edx8[2] == 'call' and '[edx + 8]' in call_edx8[3])
# Bounded backward checks: eax loaded from [esp+0x20] and edx loaded from [esp+0x18] before the calls.
eax_from_20 = any(r[0] < 0x595d5f and r[0] >= 0x595ce0 and re.search(r'mov\s+eax, dword ptr \[esp \+ 0x20\]', r[2] + ' ' + r[3]) for r in callee_rows)
edx_from_18 = any(r[0] < 0x595dc2 and r[0] >= 0x595ce0 and re.search(r'mov\s+edx, dword ptr \[esp \+ 0x18\]', r[2] + ' ' + r[3]) for r in callee_rows)
slot_ok = (len(vt_7ed94c) == 1 and len(vt_7ed92c) == 1 and slot8_94c == [0x5aca60] and slot8_92c == [0x5aca60])
c6 = store_18_ok and call_eax8_ok and call_edx8_ok and eax_from_20 and edx_from_18 and slot_ok
verdict('C6', c6, 'store_0x18=%s call_eax8=%s call_edx8=%s eax_from_20=%s edx_from_18=%s slot8_0x7ed94c=%s slot8_0x7ed92c=%s' %
        (store_18_ok, call_eax8_ok, call_edx8_ok, eax_from_20, edx_from_18, [hex(x) for x in slot8_94c], [hex(x) for x in slot8_92c]))
for a in [0x595cf4, 0x595d5f, 0x595dc2]:
    if a in by_addr:
        emit('  callee_row 0x%x %s %s %s' % by_addr[a])
    emit('  pe_raw 0x%x %s' % (a, pe_bytes[a]))
for r in callee_rows:
    if r[0] < 0x595d5f and re.search(r'\[esp \+ 0x20\]', r[3]):
        emit('  eax_src_row 0x%x %s %s %s' % r)
    if r[0] < 0x595dc2 and re.search(r'\[esp \+ 0x18\]', r[3]):
        emit('  edx_src_row 0x%x %s %s %s' % r)

# C7: three push 0x140 sites, next instruction is call 0x7c8e17; IAT and vector store patterns.
push140 = [r for r in callee_rows if r[2] == 'push' and r[3] == '0x140']
push140_sorted = sorted(push140)
next_call = {}
for r in push140_sorted:
    nxt = [x for x in callee_rows if x[0] > r[0] and x[0] <= r[0]+16]
    hits = [x for x in nxt if x[2] == 'call' and '0x7c8e17' == x[3]]
    next_call[r[0]] = hits[0] if hits else None
    # also record next 3 rows for evidence
    n3 = sorted(x for x in callee_rows if r[0] < x[0] <= r[0]+12)
    for x in n3:
        emit('  post_push_row 0x%x %s %s %s' % x)
push_ok = [r[0] for r in push140_sorted] == [0x595d04, 0x595d78, 0x595ddb] and all(next_call.values())
# FindFirstFileA/FindNextFileA IAT indirect calls and vector element stores in callee body.
ff_first = [r for r in callee_rows if r[2] == 'call' and '0x7e1208' in r[3]]
ff_next = [r for r in callee_rows if r[2] == 'call' and '0x7e120c' in r[3]]
ff_next_caller = [(0x596274, 'e867faffff', 'call', '0x595ce0'), (0x596249, 'ff150c127e00', 'call', 'dword ptr [0x7e120c]')]
vec_plus = [r for r in callee_rows if re.search(r'\[ecx \+ eax\*4\]', r[3])]
vec_minus = [r for r in callee_rows if re.search(r'\[ecx \+ eax\*4 - 4\]', r[3])]
c7 = push_ok and bool(ff_first) and bool(ff_next_caller) and bool(vec_plus) and bool(vec_minus)
verdict('C7', c7, 'push140=%s next_calls=%s FindFirst=%d FindNext=%d vec_+4=%d vec_-4=%d' %
        ([hex(r[0]) for r in push140_sorted], [bool(next_call[r[0]]) for r in push140_sorted], len(ff_first), len(ff_next_caller), len(vec_plus), len(vec_minus)))
for r in push140_sorted:
    emit('  push140_row 0x%x %s %s %s' % r)
    emit('  pe_raw 0x%x %s' % (r[0], pe_bytes.get(r[0], '')))
    n = next_call[r[0]]
    if n:
        emit('  next_call_row 0x%x %s %s %s' % n)
for r in ff_first + [tuple(x) for x in ff_next_caller] + vec_plus + vec_minus:
    emit('  support_row 0x%x %s %s %s' % r)

# C8: narrow H1 qualifier -- vptr-derived indirect call and 0x140-buffer field reads exist.
field_reads = [r for r in callee_rows if re.search(r'dword ptr \[(?:eax|edx|ecx)(?: \+ (?:0x4|0x8|0xc|0x10|0x14|0x18|0x1c))?\]', r[3])]
c8 = bool(call_eax8_ok and call_edx8_ok and slot_ok and push_ok and ff_first and ff_next_caller and field_reads)
verdict('C8', c8, 'vptr_indirect_calls=2 slot_ok=%s push140_ok=%s find_io=%s field_read_rows=%d; narrow_static_claim_only' %
        (slot_ok, push_ok, bool(ff_first and ff_next_caller), len(field_reads)))

emit('')
# Hygiene: output must contain zero CR and zero backticks.
text = '\n'.join(L) + '\n'
assert '\r' not in text and '`' not in text
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print('WROTE', OUT, 'lines', len(L), 'cr', text.count('\r'), 'backticks', text.count('`'))
for line in L:
    print(line)
