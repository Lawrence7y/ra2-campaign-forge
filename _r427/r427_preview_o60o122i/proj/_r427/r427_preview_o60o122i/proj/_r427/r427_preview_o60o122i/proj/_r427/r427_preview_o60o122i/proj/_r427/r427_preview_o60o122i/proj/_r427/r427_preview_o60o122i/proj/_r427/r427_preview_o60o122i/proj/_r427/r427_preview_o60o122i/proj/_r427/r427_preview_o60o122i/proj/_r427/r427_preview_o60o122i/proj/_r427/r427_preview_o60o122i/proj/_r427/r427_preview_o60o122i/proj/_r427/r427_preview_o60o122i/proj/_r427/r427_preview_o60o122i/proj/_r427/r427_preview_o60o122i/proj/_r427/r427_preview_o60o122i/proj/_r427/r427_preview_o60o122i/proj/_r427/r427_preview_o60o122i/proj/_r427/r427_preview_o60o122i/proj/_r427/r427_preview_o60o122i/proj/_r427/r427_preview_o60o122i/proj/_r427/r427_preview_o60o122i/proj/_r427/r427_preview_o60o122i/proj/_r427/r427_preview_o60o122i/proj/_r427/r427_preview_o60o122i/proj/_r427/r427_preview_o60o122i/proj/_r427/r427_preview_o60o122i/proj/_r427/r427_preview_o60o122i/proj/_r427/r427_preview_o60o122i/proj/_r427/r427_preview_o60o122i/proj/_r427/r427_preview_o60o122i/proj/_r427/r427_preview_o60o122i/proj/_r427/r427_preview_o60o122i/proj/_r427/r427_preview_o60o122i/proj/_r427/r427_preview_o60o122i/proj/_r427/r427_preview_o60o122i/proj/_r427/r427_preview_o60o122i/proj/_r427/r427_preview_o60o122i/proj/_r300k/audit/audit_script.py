#!/usr/bin/env python3
import os, hashlib, re, pefile

TSV = '_r281_lead/insn.tsv'
PEF = 'ra2bench/gamemd.exe'
OUT = '_r300k/audit/audit_out.txt'

pos = {
    '0x7c8e17': 0x7c8e17, '0x7c8e19': 0x7c8e19, '0x7c8e1d': 0x7c8e1d,
    '0x7c8e22': 0x7c8e22, '0x7c8e23': 0x7c8e23, '0x7c8e24': 0x7c8e24,
    '0x7c9461': 0x7c9461, '0x7d1063': 0x7d1063, '0x7d33df': 0x7d33df,
}
ctrl = {hex(v + 1) for v in pos.values()}
addr_set = {hex(v) for v in pos.values()} | ctrl | {
    '0x7cda32', '0x7cda4d', '0x7cda63',
    '0x7d06ca', '0x7d06d2', '0x7d06e2', '0x7d06e8',
    '0x87c2a8', '0x87c2a9', '0x7d06be', '0x7cd9f5', '0x7cda56',
    '0x7d06bf', '0x7cd9f6', '0x7cda57', '0x7c9442',
}

tsha = hashlib.sha256()
psha = hashlib.sha256()
nrows = 0
rows = {}
tok = {k: [] for k in ('b782c8', 'b782c9', '87c2a8', '87c2a9')}
body = []
edges = {}
fake = {k: [] for k in ('0x7d06bf', '0x7cd9f6', '0x7cda57', '0x7d06e9', '0x7c9443', '0x7c8e18')}
callers_06e8, callers_9442, callers_8e17 = [], [], []
site_pushes = {0x7c9461: [], 0x7d1063: [], 0x7d33df: []}
e8pat = re.compile(r'^e8([0-9a-f]{8})$')
regpush = re.compile(r'^push\s+(eax|ebx|ecx|edx|esi|edi|ebp|esp)$')

with open(TSV, 'rb') as f:
    for raw in f:
        tsha.update(raw)
        nrows += 1
        cols = raw.rstrip(b'\n').decode('ascii').split('\t')
        if len(cols) < 4:
            continue
        aaddr, abyt, mnem, ops = cols[0], cols[1], cols[2], cols[3]
        ahex = '0x' + aaddr
        av = int(aaddr, 16)
        small = av <= 0x1000000
        if ahex in addr_set:
            rows[ahex] = (abyt, mnem, ops)
        for key in tok:
            if re.search(r'(?<![0-9a-f])' + key + r'(?![0-9a-f])', ops, re.I):
                tok[key].append((ahex, mnem, ops))
        if 0x7d06be <= av <= 0x7d06e1:
            body.append((ahex, abyt, mnem, ops))
        e8 = e8pat.match(abyt)
        if e8:
            rel = int(e8.group(1), 16)
            if rel >= 0x80000000:
                rel -= 0x100000000
            tgt = '0x%x' % ((av + 5 + rel) & 0xffffffff)
            edges[tgt] = edges.get(tgt, 0) + 1
            if tgt in fake:
                fake[tgt].append(ahex)
            if tgt == '0x7d06e8':
                callers_06e8.append(ahex)
            elif tgt == '0x7c9442':
                callers_9442.append(ahex)
            elif tgt == '0x7c8e17':
                callers_8e17.append(ahex)
        for site in site_pushes:
            if av <= site and (site - av) <= 0x20:
                if regpush.match(mnem + '\t' + ops) or mnem == 'push' and regpush.match('push ' + ops):
                    site_pushes[site].append((ahex, ops))
        if av == 0x7c8e17:
            for line in rows.get('0x7c8e17', []):
                pass

with open(PEF, 'rb') as f:
    for chunk in iter(lambda: f.read(1 << 20), b''):
        psha.update(chunk)
pe = pefile.PE(PEF, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
ib = pe.OPTIONAL_HEADER.ImageBase
imports = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for e in d.imports:
        imports[e.address] = (d.dll.decode('ascii', 'replace'), e.name.decode('ascii', 'replace'))

def pebytes(va, n):
    off = pe.get_offset_from_rva(va - ib)
    with open(PEF, 'rb') as f:
        f.seek(off)
        return f.read(n).hex()

body_expected = [
    ('0x7d06be', '56', 'push', 'esi'),
    ('0x7d06bf', '6a09', 'push', '9'),
    ('0x7d06c1', 'e82fd3ffff', 'call', '0x7cd9f5'),
    ('0x7d06c6', '8b44240c', 'mov', 'eax, dword ptr [esp + 0xc]'),
]
body_ok = (
    len(body) == 11 and body[0] == body_expected[0] and body[1] == body_expected[1]
    and body[2] == body_expected[2] and body[3] == body_expected[3]
    and body[4][2] == 'mov' and body[4][3] == 'esi, dword ptr [0xb782c8]'
    and body[5] == ('0x7d06d0', '6a09', 'push', '9')
    and body[6] == ('0x7d06d2', 'a3c882b700', 'mov', 'dword ptr [0xb782c8], eax')
    and body[7] == ('0x7d06d7', 'e87ad3ffff', 'call', '0x7cda56')
    and body[8][2] == 'pop' and body[9][2] == 'pop'
    and body[10] == ('0x7d06e1', 'c3', 'ret', '')
)
thunk_expected = [
    ('0x7c8e17', '6a01', 'push', '1'),
    ('0x7c8e19', 'ff742408', 'push', 'dword ptr [esp + 8]'),
    ('0x7c8e1d', 'e820060000', 'call', '0x7c9442'),
    ('0x7c8e22', '59', 'pop', 'ecx'),
    ('0x7c8e23', '59', 'pop', 'ecx'),
    ('0x7c8e24', 'c3', 'ret', ''),
]
thunk_rows = []
with open(TSV) as f:
    for raw in f:
        c = raw.rstrip('\n').split('\t')
        if len(c) >= 4 and 0x7c8e17 <= int(c[0], 16) <= 0x7c8e24:
            thunk_rows.append(tuple(c[:4]))
thunk_ok = (
    thunk_rows == thunk_expected
    and sum(int(x[1], 16).__len__() for x in thunk_rows) * 0 == 0
    and sum(len(bytes.fromhex(x[1])) for x in thunk_rows) == 14
    and not any(('eax' in x[3] or x[2] in ('mov', 'store')) for x in thunk_rows[3:])
)

pairs = {}
for site, lst in site_pushes.items():


site_pushes = {}
with open(TSV) as f:
    for raw in f:
        c = raw.rstrip('\n').split('\t')
        if len(c) < 4:
            continue
        av = int(c[0], 16)
        if av in (0x7c9461, 0x7d1063, 0x7d33df):
            site_pushes[av] = c[3]

import_ok = all(imports.get(x) == ('KERNEL32.dll', n) for x, n in [
    (0x7e11f4, 'InitializeCriticalSection'),
    (0x7e11e8, 'EnterCriticalSection'),
    (0x7e11ec, 'LeaveCriticalSection'),
])
cs_ok = (
    pebytes(0x7cda32, 6) == 'ff15f4117e00'
    and pebytes(0x7cda4d, 6) == 'ff15e8117e00'
    and pebytes(0x7cda63, 6) == 'ff15ec117e00'
)

checks = {}
checks['B0'] = (
    tsha.hexdigest() == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
    and nrows == 1392706 and psha.hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
    and ib == 0x400000,
    'tsv_sha=%s rows=%d pe_sha=%s imagebase=0x%x ACTUAL_TURNS=%s'
    % (tsha.hexdigest(), nrows, psha.hexdigest(), ib, os.environ.get('ACTUAL_TURNS', 'UNSET')),
)
c8 = [x[0] for x in tok['b782c8']]
checks['A1'] = (
    sorted(c8) == ['0x7d06ca', '0x7d06d2', '0x7d06e2', '0x7d06e8']
    and [x[0] for x in tok['b782c8'] if 'dword ptr [' in x[2] and x[2].startswith('mov dword ptr [')] == ['0x7d06d2']
    and len(tok['b782c9']) == 0 and sorted(x[0] for x in tok['87c2a8']) == ['0x7cd9fc', '0x7cda04', '0x7cda5c', '0x7cda6f']
    and len(tok['87c2a9']) == 0,
    'b782c8=%s write=%s b782c9=%d 87c2a8=%s 87c2a9=%d'
    % (sorted(c8), [x[0] for x in tok['b782c8'] if x[2].startswith('mov dword ptr [')],
       len(tok['b782c9']), sorted(x[0] for x in tok['87c2a8']), len(tok['87c2a9'])),
)
checks['A2'] = (
    import_ok and cs_ok,
    'imports=%s critical_bytes=%s'
    % ([(hex(a), imports.get(a)) for a in (0x7e11f4, 0x7e11e8, 0x7e11ec)],
       [pebytes(a, 6) for a in (0x7cda32, 0x7cda4d, 0x7cda63)]),
)
checks['A3'] = (
    body_ok,
    'body_last=0x7d06e1 rows=%d anchors=%s'
    % (len(body), ' '.join('%s:%s %s %s' % x for x in body)),
)
checks['A4'] = (
    edges.get('0x7d06be', 0) == 0 and edges.get('0x7cd9f5', 0) == 55 and edges.get('0x7cda56', 0) == 71
    and all(edges.get(f, 0) == 0 for f in ('0x7d06bf', '0x7cd9f6', '0x7cda57')),
    'edges=%s fakes=%s'
    % ({k: edges.get(k, 0) for k in ('0x7d06be', '0x7cd9f5', '0x7cda56')},
       {k: len(fake[k]) for k in fake}),
)
checks['B1'] = (
    sorted(callers_06e8) == ['0x7c9461', '0x7d1063', '0x7d33df']
    and sorted(callers_9442) == ['0x7c8e1d', '0x7c943a'] and len(callers_8e17) == 2832
    and all(len(fake[f]) == 0 for f in ('0x7d06e9', '0x7c9443', '0x7c8e18')),
    '06e8=%s 9442=%s 8e17_count=%d fakes=%s'
    % (sorted(callers_06e8), sorted(callers_9442), len(callers_8e17),
       {k: len(fake[k]) for k in ('0x7d06e9', '0x7c9443', '0x7c8e18')}),
)
pair61 = site_pushes.get(0x7c9461, '')
pair63 = site_pushes.get(0x7d1063, '')
pairdf = site_pushes.get(0x7d33df, '')
checks['B2'] = (
    bool(pair61 and pair63 and pairdf) and pair61 != pair63 and pair61 != pairdf,
    '0x7c9461=%s 0x7d1063=%s 0x7d33df=%s'
    % (pair61, pair63, pairdf),
)
checks['B3'] = (
    thunk_ok,
    'rows=%d bytes=%d ops=%s'
    % (len(thunk_rows), sum(len(bytes.fromhex(x[1])) for x in thunk_rows),
       ' '.join('%s:%s%s%s' % x for x in thunk_rows)),
)
match = {k: (rows.get(k, ('', '', ''))[0] == pebytes(v, len(bytes.fromhex(rows.get(k, ('', '', ''))[0])) or 1)) for k, v in pos.items()}
diff = {k: (rows.get(k, ('', '', ''))[0] != pebytes(v, 1)) for k, v in ((hex(int(k, 16) + 1), int(k, 16) + 1) for k in list(pos)[:4])}
checks['B4'] = (
    all(match.values()) and all(diff.values()),
    'match=%s ctrl_diff=%s'
    % (match, diff),
)

lines = []
lines.append('R300K INDEPENDENT AUDIT family=hy4')
lines.append('ACTUAL_TURNS=%s' % os.environ.get('ACTUAL_TURNS', 'UNSET'))
for tag in ('B0', 'A1', 'A2', 'A3', 'A4', 'B1', 'B2', 'B3', 'B4'):
    ok, ev = checks[tag]
    lines.append('%s %s %s' % (tag, 'PASS' if ok else 'FAIL', ev))
text = '\n'.join(lines) + '\n'
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'wb') as f:
    f.write(text.encode('ascii'))
print(text, end='')
