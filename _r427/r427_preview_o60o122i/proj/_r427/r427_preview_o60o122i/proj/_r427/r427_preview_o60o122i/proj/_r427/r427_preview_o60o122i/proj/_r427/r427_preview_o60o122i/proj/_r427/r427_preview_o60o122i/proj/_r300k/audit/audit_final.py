#!/usr/bin/env python3
"""R300K independent audit: one TSV stream, bounded PE reads, no gamemd.exe."""
import os, hashlib, re, pefile

TSV = '_r281_lead/insn.tsv'
PEF = 'ra2bench/gamemd.exe'
OUT = '_r300k/audit/audit_out.txt'

POS = {
    '0x7c8e17': 0x7c8e17, '0x7c8e19': 0x7c8e19, '0x7c8e1d': 0x7c8e1d,
    '0x7c8e22': 0x7c8e22, '0x7c8e23': 0x7c8e23, '0x7c8e24': 0x7c8e24,
    '0x7c9461': 0x7c9461, '0x7d1063': 0x7d1063, '0x7d33df': 0x7d33df,
}
CTRL = [(hex(v + 1), v + 1) for v in POS.values()]
CTRL_KEYS = {'0x7c8e18', '0x7c8e1a', '0x7c8e1e', '0x7c9462', '0x7d1064', '0x7d33e0'}
WANT = set(POS) | {k for k, _ in CTRL} | {
    '0x7cda32', '0x7cda4d', '0x7cda63', '0x7d06ca', '0x7d06d2', '0x7d06e2', '0x7d06e8',
}
CALL_TARGETS = {hex(x) for x in (0x7d06be, 0x7cd9f5, 0x7cda56, 0x7d06e8, 0x7c9442, 0x7c8e17)}
FAKE_TARGETS = {hex(x) for x in (0x7d06bf, 0x7cd9f6, 0x7cda57, 0x7d06e9, 0x7c9443, 0x7c8e18)}
SITES = {0x7c9461: '0x7c9461', 0x7d1063: '0x7d1063', 0x7d33df: '0x7d33df'}

tsha, psha = hashlib.sha256(), hashlib.sha256()
nrows = 0
rows, body, thunk_rows = {}, [], []
tok = {k: [] for k in ('b782c8', 'b782c9', '87c2a8', '87c2a9')}
edges = {t: 0 for t in CALL_TARGETS | FAKE_TARGETS}
fakes = {t: [] for t in FAKE_TARGETS}
callers = {t: [] for t in CALL_TARGETS}
site_push = {}
e8pat = re.compile(r'^(?:0x)?(?:ff)?e8(?:([0-9a-fA-F]{8})|.*0x([0-9a-fA-F]+))$', re.I)

with open(TSV, 'rb') as f:
    for raw in f:
        tsha.update(raw)
        nrows += 1
        c = raw.rstrip(b'\n').decode('ascii').split('\t', 3)
        if len(c) < 4:
            continue
        ahex, abyt, mnem, ops = '0x' + c[0], c[1], c[2], c[3]
        av = int(ahex, 16)
        if ahex in WANT:
            rows[ahex] = (abyt, mnem, ops)
        for key in tok:
            if re.search(r'(?<![0-9a-f])' + key + r'(?![0-9a-f])', ops, re.I):
                tok[key].append((ahex, mnem, ops))
        if 0x7d06be <= av <= 0x7d06e1:
            body.append((ahex, abyt, mnem, ops))
        if 0x7c8e17 <= av <= 0x7c8e24:
            thunk_rows.append((ahex, abyt, mnem, ops))
        if mnem == 'push' and re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp|esp)$', ops):
            if av < 0x7c9461 and 0x7c9461 - av <= 0x100:
                site_push['0x7c9461'] = (ahex, ops)
            if av < 0x7d1063 and 0x7d1063 - av <= 0x40:
                site_push['0x7d1063'] = (ahex, ops)
            if av < 0x7d33df and 0x7d33df - av <= 0x40:
                site_push['0x7d33df'] = (ahex, ops)
        e8 = e8pat.match(abyt)
        if e8:
            rawrel = e8.group(1) or e8.group(2)
            rel = int(rawrel, 16)
            if mnem == 'call' and abyt.startswith('e8'):
                ebytes = 5
            else:
                hx = abyt[2:] if abyt.startswith('0x') else abyt
                ebytes = len(bytes.fromhex(hx))
            if rel >= 0x80000000:
                rel -= 0x100000000
            tt = hex((av + ebytes + rel) & 0xffffffff)
            if tt in edges:
                edges[tt] += 1
            if tt in fakes:
                fakes[tt].append(ahex)
            if tt in callers:
                callers[tt].append(ahex)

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
    with open(PEF, 'rb') as f:
        f.seek(pe.get_offset_from_rva(va - ib))
        return f.read(n).hex()

body_seq = [
    ('0x7d06be', '56', 'push', 'esi'), ('0x7d06bf', '6a09', 'push', '9'),
    ('0x7d06c1', 'e82fd3ffff', 'call', '0x7cd9f5'),
    ('0x7d06c6', '8b44240c', 'mov', 'eax, dword ptr [esp + 0xc]'),
    ('0x7d06ca', '8b35c882b700', 'mov', 'esi, dword ptr [0xb782c8]'),
    ('0x7d06d0', '6a09', 'push', '9'),
    ('0x7d06d2', 'a3c882b700', 'mov', 'dword ptr [0xb782c8], eax'),
    ('0x7d06d7', 'e87ad3ffff', 'call', '0x7cda56'),
    ('0x7d06dc', '59', 'pop', 'ecx'), ('0x7d06dd', '8bc6', 'mov', 'eax, esi'),
    ('0x7d06df', '59', 'pop', 'ecx'), ('0x7d06e0', '5e', 'pop', 'esi'),
    ('0x7d06e1', 'c3', 'ret', ''),
]
thunk_seq = [
    ('0x7c8e17', '6a01', 'push', '1'),
    ('0x7c8e19', 'ff742408', 'push', 'dword ptr [esp + 8]'),
    ('0x7c8e1d', 'e820060000', 'call', '0x7c9442'),
    ('0x7c8e22', '59', 'pop', 'ecx'), ('0x7c8e23', '59', 'pop', 'ecx'),
    ('0x7c8e24', 'c3', 'ret', ''),
]

c8 = sorted(x[0] for x in tok['b782c8'])
w8 = sorted(x[0] for x in tok['b782c8'] if '0xb782c8],' in x[2])
a87 = sorted(x[0] for x in tok['87c2a8'])
csbytes = [pebytes(a, 6) for a in (0x7cda32, 0x7cda4d, 0x7cda63)]
match = {k: bool(rows.get(k, ('', '', ''))[0])
         and pebytes(v, len(bytes.fromhex(rows[k][0]))) == rows[k][0] for k, v in POS.items()}
ctrl_diff = {k: (k not in rows) for k in CTRL_KEYS}
pairs = {k: '%s %s' % site_push[k] if k in site_push else 'MISSING' for k in ('0x7c9461', '0x7d1063', '0x7d33df')}

checks = [
    ('B0', tsha.hexdigest() == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
     and nrows == 1392706 and psha.hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
     and ib == 0x400000,
     'tsv_sha=%s rows=%d pe_sha=%s imagebase=0x%x ACTUAL_TURNS=%s' % (
         tsha.hexdigest(), nrows, psha.hexdigest(), ib, os.environ.get('ACTUAL_TURNS', 'UNSET'))),
    ('A1', c8 == ['0x7d06ca', '0x7d06d2', '0x7d06e2', '0x7d06e8'] and w8 == ['0x7d06d2']
     and len(tok['b782c9']) == 0 and a87 == ['0x7cd991', '0x7cd9fc', '0x7cda04', '0x7cda5c']
     and len(tok['87c2a9']) == 0,
     'b782c8=%s write=%s b782c9=%d 87c2a8=%s 87c2a9=%d' % (
         c8, w8, len(tok['b782c9']), a87, len(tok['87c2a9']))),
    ('A2', all(imports.get(a) == ('KERNEL32.dll', n) for a, n in [
        (0x7e11f4, 'InitializeCriticalSection'), (0x7e11e8, 'EnterCriticalSection'),
        (0x7e11ec, 'LeaveCriticalSection')])
     and csbytes == ['ff15f4117e00', 'ff15e8117e00', 'ff15ec117e00'],
     'imports=%s critical_bytes=%s' % (
         [(hex(a), imports.get(a)) for a in (0x7e11f4, 0x7e11e8, 0x7e11ec)], csbytes)),
    ('A3', body == body_seq,
     'end=%s rows=%d body=%s' % (body[-1][0] if body else 'NONE', len(body),
                                 ' '.join('%s:%s %s %s' % x for x in body))),
    ('A4', edges['0x7d06be'] == 0 and edges['0x7cd9f5'] == 55 and edges['0x7cda56'] == 71
     and len(fakes['0x7d06bf']) == 0 and len(fakes['0x7cd9f6']) == 0 and len(fakes['0x7cda57']) == 0,
     'edges=%s fakes=%s' % (
         {k: edges[k] for k in ('0x7d06be', '0x7cd9f5', '0x7cda56')},
         {k: len(fakes[k]) for k in ('0x7d06bf', '0x7cd9f6', '0x7cda57')})),
    ('B1', sorted(callers['0x7d06e8']) == ['0x7c9461', '0x7d1063', '0x7d33df']
     and sorted(callers['0x7c9442']) == ['0x7c8e1d', '0x7c943a']
     and edges['0x7c8e17'] == 2832
     and all(len(fakes[f]) == 0 for f in ('0x7d06e9', '0x7c9443', '0x7c8e18')),
     '06e8=%s 9442=%s 8e17=%d fakes=%s' % (
         sorted(callers['0x7d06e8']),
         sorted(callers['0x7c9442']), edges['0x7c8e17'],
         {k: len(fakes[k]) for k in ('0x7d06e9', '0x7c9443', '0x7c8e18')})),
    ('B2', pairs['0x7c9461'] != 'MISSING' and pairs['0x7d1063'] != 'MISSING'
     and pairs['0x7d33df'] != 'MISSING' and pairs['0x7c9461'] != pairs['0x7d1063']
     and pairs['0x7c9461'] != pairs['0x7d33df'],
     'pairs=%s' % pairs),
    ('B3', thunk_rows == thunk_seq and sum(len(bytes.fromhex(x[1])) for x in thunk_rows) == 14
     and not any('eax' in x[3] or x[2] in ('mov', 'movsx', 'movzx') for x in thunk_rows[3:]),
     'rows=%d bytes=%d ops=%s' % (
         len(thunk_rows), sum(len(bytes.fromhex(x[1])) for x in thunk_rows),
         ' '.join('%s:%s %s %s' % x for x in thunk_rows))),
    ('B4', all(match.values()) and all(ctrl_diff.values()),
     'match=%s ctrl_diff=%s' % (match, ctrl_diff)),
]

out = ['R300K INDEPENDENT AUDIT family=hy4',
       'ACTUAL_TURNS=%s' % os.environ.get('ACTUAL_TURNS', 'UNSET')]
out += ['%s %s %s' % (t, 'PASS' if ok else 'FAIL', ev) for t, ok, ev in checks]
text = '\n'.join(out) + '\n'
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'wb') as f:
    f.write(text.encode('ascii'))
print(text, end='')
