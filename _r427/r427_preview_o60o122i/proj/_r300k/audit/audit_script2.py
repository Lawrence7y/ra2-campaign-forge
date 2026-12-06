#!/usr/bin/env python3
"""Independent R300K auditor (family=hy4). One TSV stream, bounded PE reads."""
import os, hashlib, re, pefile

TSV = '_r281_lead/insn.tsv'
PEF = 'ra2bench/gamemd.exe'
OUT = '_r300k/audit/audit_out.txt'

pos = {
    '0x7c8e17': 0x7c8e17, '0x7c8e19': 0x7c8e19, '0x7c8e1d': 0x7c8e1d,
    '0x7c8e22': 0x7c8e22, '0x7c8e23': 0x7c8e23, '0x7c8e24': 0x7c8e24,
    '0x7c9461': 0x7c9461, '0x7d1063': 0x7d1063, '0x7d33df': 0x7d33df,
}
ctrl_pairs = [(hex(v + 1), v + 1) for v in pos.values()]
addr_set = set(pos) | {k for k, _ in ctrl_pairs} | {
    '0x7cda32', '0x7cda4d', '0x7cda63', '0x7d06ca', '0x7d06d2',
    '0x7d06e2', '0x7d06e8', '0x7d06be', '0x7cd9f5', '0x7cda56',
}

tsha, psha = hashlib.sha256(), hashlib.sha256()
nrows = 0
rows, body = {}, []
tok = {k: [] for k in ('b782c8', 'b782c9', '87c2a8', '87c2a9')}
edges = {}
fake = {k: [] for k in ('7d06bf', '7cd9f6', '7cda57', '7d06e9', '7c9443', '7c8e18')}
callers = {k: [] for k in ('7d06e8', '7c9442', '7c8e17')}
site_rows = {}
thunk_rows = []
e8pat = re.compile(r'^e8([0-9a-f]{8})$')

# Stream TSV exactly once.
with open(TSV, 'rb') as f:
    for raw in f:
        tsha.update(raw)
        nrows += 1
        c = raw.rstrip(b'\n').decode('ascii').split('\t')
        if len(c) < 4:
            continue
        ahex, abyt, mnem, ops = "0x" + c[0], c[1], c[2], c[3]
        av = int(ahex, 16)
        if ahex in addr_set:
            rows[ahex] = (abyt, mnem, ops)
        for key in tok:
            if re.search(r'(?<![0-9a-f])' + key + r'(?![0-9a-f])', ops, re.I):
                tok[key].append((ahex, mnem, ops))
        if 0x7d06be <= av <= 0x7d06e1:
            body.append((ahex, abyt, mnem, ops))
        if 0x7c8e17 <= av <= 0x7c8e24:
            thunk_rows.append((ahex, abyt, mnem, ops))
        if av in (0x7c945d, 0x7d1062, 0x7d33de):
            site_rows[hex(av + 1)] = (mnem, ops)
        e8 = e8pat.match(abyt)
        if e8:
            rel = int(e8.group(1), 16)
            if rel >= 0x80000000:
                rel -= 0x100000000
            tgt = '%x' % ((av + 5 + rel) & 0xffffffff)
            edges[tgt] = edges.get(tgt, 0) + 1
            if tgt in fake:
                fake[tgt].append(ahex)
            if tgt in callers:
                callers[tgt].append(ahex)

# Bounded PE reads only.
with open(PEF, 'rb') as f:
    for chunk in iter(lambda: f.read(1 << 20), b''):
        psha.update(chunk)
pe = pefile.PE(PEF, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
ib = pe.OPTIONAL_HEADER.ImageBase
imports = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for e in d.imports:
        imports[e.address] = (d.dll.decode('ascii', 'replace'), (e.name or b'').decode('ascii', 'replace'))

def pebytes(va, n):
    off = pe.get_offset_from_rva(va - ib)
    with open(PEF, 'rb') as f:
        f.seek(off)
        return f.read(n).hex()

body_expected_tail = [
    ('0x7d06c1', 'e82fd3ffff', 'call', '0x7cd9f5'),
    ('0x7d06c6', '8b44240c', 'mov', 'eax, dword ptr [esp + 0xc]'),
    ('0x7d06ca', '8b35c882b700', 'mov', 'esi, dword ptr [0xb782c8]'),
    ('0x7d06d0', '6a09', 'push', '9'),
    ('0x7d06d2', 'a3c882b700', 'mov', 'dword ptr [0xb782c8], eax'),
    ('0x7d06d7', 'e87ad3ffff', 'call', '0x7cda56'),
    ('0x7d06dc', '59', 'pop', 'ecx'),
    ('0x7d06dd', '8bc6', 'mov', 'eax, esi'),
    ('0x7d06df', '59', 'pop', 'ecx'),
    ('0x7d06e0', '5e', 'pop', 'esi'),
    ('0x7d06e1', 'c3', 'ret', ''),
]
body_seq = [
    ('0x7d06be', '56', 'push', 'esi'),
    ('0x7d06bf', '6a09', 'push', '9'),
] + body_expected_tail
body_ok = len(body) == 13 and body == body_seq

thunk_expected = [
    ('0x7c8e17', '6a01', 'push', '1'),
    ('0x7c8e19', 'ff742408', 'push', 'dword ptr [esp + 8]'),
    ('0x7c8e1d', 'e820060000', 'call', '0x7c9442'),
    ('0x7c8e22', '59', 'pop', 'ecx'),
    ('0x7c8e23', '59', 'pop', 'ecx'),
    ('0x7c8e24', 'c3', 'ret', ''),
]
thunk_bytes = sum(len(bytes.fromhex(x[1])) for x in thunk_rows)
thunk_ok = (thunk_rows == thunk_expected and thunk_bytes == 14
            and not any('eax' in x[3] or x[2] in ('mov', 'movsx', 'movzx') for x in thunk_rows[3:]))

c8 = sorted(x[0] for x in tok['b782c8'])
w8 = sorted(x[0] for x in tok['b782c8'] if x[2].startswith('mov dword ptr [') and '[esp' not in x[2])
a87 = sorted(x[0] for x in tok['87c2a8'])
A1_ok = (c8 == ['0x7d06ca', '0x7d06d2', '0x7d06e2', '0x7d06e8']
         and w8 == ['0x7d06d2'] and not tok['b782c9']
         and a87 == ['0x7cd991', '0x7cd9fc', '0x7cda04', '0x7cda5c']
         and not tok['87c2a9'])

import_ok = all(imports.get(a) == ('KERNEL32.dll', n) for a, n in [
    (0x7e11f4, 'InitializeCriticalSection'),
    (0x7e11e8, 'EnterCriticalSection'),
    (0x7e11ec, 'LeaveCriticalSection'),
])
csbytes = [pebytes(a, 6) for a in (0x7cda32, 0x7cda4d, 0x7cda63)]
A2_ok = import_ok and csbytes == ['ff15f4117e00', 'ff15e8117e00', 'ff15ec117e00']

A4_ok = (edges.get('7d06be', 0) == 0 and edges.get('7cd9f5', 0) == 55
         and edges.get('7cda56', 0) == 71
         and all(len(fake[f]) == 0 for f in ('7d06bf', '7cd9f6', '7cda57')))

B1_ok = (sorted('0x' + x for x in callers['7d06e8']) == ['0x7c9461', '0x7d1063', '0x7d33df']
         and sorted('0x' + x for x in callers['7c9442']) == ['0x7c8e1d', '0x7c943a']
         and len(callers['7c8e17']) == 2832
         and all(len(fake[f]) == 0 for f in ('7d06e9', '7c9443', '7c8e18')))

pairs = {k: '%s %s' % site_rows.get(k, ('MISSING', '')) for k in ('0x7c9461', '0x7d1063', '0x7d33df')}
B2_ok = (all(pairs[k] != 'MISSING ' for k in pairs)
         and pairs['0x7c9461'] != pairs['0x7d1063']
         and pairs['0x7c9461'] != pairs['0x7d33df'])

match = {}
for k, v in pos.items():
    tsvb = rows.get(k, ('', '', ''))[0]
    match[k] = bool(tsvb) and pebytes(v, len(bytes.fromhex(tsvb))) == tsvb
diff = {}
for k, v in ctrl_pairs:
    tsvb = rows.get(k, ('', '', ''))[0]
    diff[k] = bool(tsvb) and pebytes(v, 1) != tsvb[0:2]
B4_ok = all(match.values()) and all(diff.values())

B0_ok = (tsha.hexdigest() == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
         and nrows == 1392706
         and psha.hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
         and ib == 0x400000)

checks = [
    ('B0', B0_ok, 'tsv_sha=%s rows=%d pe_sha=%s imagebase=0x%x ACTUAL_TURNS=%s' % (
        tsha.hexdigest(), nrows, psha.hexdigest(), ib, os.environ.get('ACTUAL_TURNS', 'UNSET'))),
    ('A1', A1_ok, 'b782c8=%s write=%s b782c9=%d 87c2a8=%s 87c2a9=%d' % (
        c8, w8, len(tok['b782c9']), a87, len(tok['87c2a9']))),
    ('A2', A2_ok, 'imports=%s critical_bytes=%s' % (
        [(hex(a), imports.get(a)) for a in (0x7e11f4, 0x7e11e8, 0x7e11ec)], csbytes)),
    ('A3', body_ok, 'end=%s rows=%d body=%s' % (
        body[-1][0] if body else 'NONE', len(body), ' '.join('%s:%s %s %s' % x for x in body))),
    ('A4', A4_ok, 'edges=%s fake_counts=%s' % (
        {k: edges.get(k, 0) for k in ('7d06be', '7cd9f5', '7cda56')},
        {k: len(fake[k]) for k in fake})),
    ('B1', B1_ok, '06e8=%s 9442=%s 8e17=%d fakes=%s' % (
        sorted('0x' + x for x in callers['7d06e8']), sorted('0x' + x for x in callers['7c9442']), len(callers['7c8e17']),
        {k: len(fake[k]) for k in ('7d06e9', '7c9443', '7c8e18')})),
    ('B2', B2_ok, 'pairs=%s' % pairs),
    ('B3', thunk_ok, 'rows=%d bytes=%d ops=%s' % (
        len(thunk_rows), thunk_bytes, ' '.join('%s:%s %s %s' % x for x in thunk_rows))),
    ('B4', B4_ok, 'match=%s ctrl_diff=%s' % (match, diff)),
]

lines = ['R300K INDEPENDENT AUDIT family=hy4',
         'ACTUAL_TURNS=%s' % os.environ.get('ACTUAL_TURNS', 'UNSET')]
lines += ['%s %s %s' % (tag, 'PASS' if ok else 'FAIL', ev) for tag, ok, ev in checks]
text = '\n'.join(lines) + '\n'
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'wb') as f:
    f.write(text.encode('ascii'))
print(text, end='')
