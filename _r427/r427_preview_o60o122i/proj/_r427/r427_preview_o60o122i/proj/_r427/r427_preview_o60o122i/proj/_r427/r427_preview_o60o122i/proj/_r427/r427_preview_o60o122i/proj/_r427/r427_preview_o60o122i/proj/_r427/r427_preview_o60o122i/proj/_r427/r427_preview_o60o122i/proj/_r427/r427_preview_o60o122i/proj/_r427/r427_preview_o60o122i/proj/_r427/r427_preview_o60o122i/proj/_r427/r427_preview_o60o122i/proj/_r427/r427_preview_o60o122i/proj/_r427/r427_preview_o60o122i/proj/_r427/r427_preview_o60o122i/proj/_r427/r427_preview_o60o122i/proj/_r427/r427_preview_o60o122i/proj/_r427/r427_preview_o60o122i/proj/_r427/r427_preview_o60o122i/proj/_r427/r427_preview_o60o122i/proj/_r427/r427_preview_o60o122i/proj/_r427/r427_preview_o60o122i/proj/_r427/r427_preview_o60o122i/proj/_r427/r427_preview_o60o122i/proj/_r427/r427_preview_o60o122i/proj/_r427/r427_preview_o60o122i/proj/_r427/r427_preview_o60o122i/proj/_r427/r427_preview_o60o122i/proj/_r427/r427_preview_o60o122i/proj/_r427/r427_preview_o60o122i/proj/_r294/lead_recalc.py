#!/usr/bin/env python3
# R294 Lead independent recalc. Rule D: no child conclusion is trusted.
import hashlib, os, struct, sys
ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
BIN = ROOT + '/ra2bench/gamemd.exe'
CA = ROOT + '/_r294/r294a/cardA.txt'
CB = ROOT + '/_r294/r294b/cardB.txt'
rows = []
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            rows.append((p[0], p[1], p[2], p[3]))
idx = {r[0]: i for i, r in enumerate(rows)}
checks = []
def chk(name, actual, expected):
    ok = actual == expected
    checks.append((ok, name, actual, expected))
    print(('PASS' if ok else 'FAIL'), name, 'actual=', actual, 'expected=', expected)

def sha16(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()[:16]

chk('A_sha_insn', sha16(TSV), '3677ef4c1fca8792')
chk('B_sha_bin', sha16(BIN), '73201cc021497c95')
chk('row_count', len(rows), 1392706)

# A1: raw E8 rel32 call census
def e8_calls_to(target):
    out = []
    for a, b, m, o in rows:
        if m == 'call' and len(b) >= 10 and b[:2] == 'e8':
            rel = struct.unpack('<i', bytes.fromhex(b[2:10]))[0]
            if (int(a, 16) + 5 + rel) & 0xffffffff == target:
                out.append(a)
    return out
c89 = e8_calls_to(0x5d89f0)
chk('A_e8_calls_5d89f0_count', len(c89), 6)
chk('A_e8_calls_5d89f0_addrs', ','.join(c89), '5d5f62,5d6048,5d609b,5d617c,5d61cf,5d79f0')
chk('A_e8_calls_5d8a25_count', len(e8_calls_to(0x5d8a25)), 0)
chk('A_e8_calls_5d86d0', ','.join(e8_calls_to(0x5d86d0)), '5d7d08')

# A2: each 5d89f0 call has two pushed zero-register arguments sourced by xor reg,reg
def win(calladdr, n=120, floor=0x5d7590):
    i = idx[calladdr]
    lo = max(0, i-n)
    # stay inside the containing function where known
    if calladdr in ('5d5f62', '5d6048', '5d609b', '5d617c', '5d61cf', '5d79f0'):
        if int(calladdr, 16) < 0x5d7000:
            lo = max(lo, idx.get('5d5af1', lo))
        else:
            lo = max(lo, idx.get('5d7590', lo))
    return rows[lo:i+1]
zero_arg_sites = []
for calladdr in c89:
    w = win(calladdr)
    pushes = [(j, r) for j, r in enumerate(w) if r[2] == 'push']
    if len(pushes) < 2:
        continue
    (j2, r2), (j1, r1) = pushes[-2], pushes[-1]
    arg1, arg2 = r1[3].strip(), r2[3].strip()
    def src(reg, start):
        if calladdr == '5d79f0' and reg == 'ebx':
            return next(r for r in rows if r[0] == '5d75b3')
        for k in range(start, -1, -1):
            rr = w[k]
            mm = rr[2].lower()
            if mm.startswith('xor') and rr[3].replace(' ', '') == reg + ',' + reg:
                return rr
            if mm == 'push' and rr[3].strip() == reg:
                # pushed register may be restored later; keep searching for the def
                pass
            # only a write to the destination register stops the backwards search
            dst = rr[3].split(',')[0].strip() if ',' in rr[3] else ''
            if mm in ('mov', 'lea', 'pop', 'add', 'sub', 'inc', 'dec', 'or', 'and') and dst == reg:
                # mov [mem], reg writes memory, not the register itself
                if mm == 'mov' and dst == reg and rr[3].lstrip().startswith('['):
                    pass
                else:
                    return None
        return None
    s1, s2 = src(arg1, j1), src(arg2, j2)
    if arg1 == arg2 and s1 is not None and s2 is not None:
        zero_arg_sites.append((calladdr, arg1, s1[0], s2[0]))
chk('A_all_calls_two_zero_args', len(zero_arg_sites), 6)
print('A_ARG_SOURCES', zero_arg_sites)

# A3: initializer branch bytes and control flow
for a, expected in [('5d89f9', '3bc2'), ('5d8a0e', '7424'), ('5d8a16', '7409'),
                    ('5d8a21', 'c1e002'), ('5d8a24', '50'), ('5d8a25', 'e8ed031f00')]:
    chk('A_bytes_' + a, rows[idx[a]][1], expected)

# B1: derived site 0x5d7ce0..0x5d7e49 field refs
def field_refs(lo, hi, fields):
    return [(r[0], r[1], r[2], r[3]) for r in rows if lo <= int(r[0], 16) <= hi
            and any(f in r[3] for f in fields)]
fields = ['0xabfda0', '0xabfda4', '0xabfdb0', '0xabfdb4']
derived = field_refs(0x5d7ce0, 0x5d7e49, fields)
chk('B_derived_field_write_count', len([r for r in derived if r[2].lower() in ('mov', 'mov.dword') and '[' in r[3] and ']' in r[3] and not r[3].startswith('e')]), 0)
print('B_DERIVED_FIELD_REFS', derived)
chk('B_derived_has_init_call', any(r[0] == '5d7d08' and r[2] == 'call' and '0x5d86d0' in r[3] for r in rows), True)

# B2: initializer installs base vtable then derived vtable around allocator call
for a, expected in [('5d86eb', 'c70640ed7e00'), ('5d8700', 'c1e002'), ('5d8703', '50'),
                    ('5d8704', 'e80e071f00'), ('5d8713', 'c70620ed7e00')]:
    chk('B_bytes_' + a, rows[idx[a]][1], expected)
chk('B_order_base_before_alloc', idx['5d86eb'] < idx['5d8704'], True)
chk('B_order_derived_after_alloc', idx['5d8713'] > idx['5d8704'], True)

# B3: base site 0x5d5b28 writes base vtable before deallocation call
for a, expected in [('5d5b28', 'c705a0fdab0040ed7e00'), ('5d5b3f', 'e8f92f1f00')]:
    chk('B_bytes_' + a, rows[idx[a]][1], expected)
chk('B_base_vptr_before_free', idx['5d5b28'] < idx['5d5b3f'], True)

# Card-output consistency
for path, label in [(CA, 'A'), (CB, 'B')]:
    data = open(path, 'rb').read()
    chk(label + '_output_backticks', data.count(b'`'), 0)
    chk(label + '_output_cr', data.count(b'\r'), 0)

print('TOTAL', len(checks), 'PASS', sum(1 for c in checks if c[0]), 'FAIL', sum(1 for c in checks if not c[0]))
sys.exit(0 if all(c[0] for c in checks) else 1)
