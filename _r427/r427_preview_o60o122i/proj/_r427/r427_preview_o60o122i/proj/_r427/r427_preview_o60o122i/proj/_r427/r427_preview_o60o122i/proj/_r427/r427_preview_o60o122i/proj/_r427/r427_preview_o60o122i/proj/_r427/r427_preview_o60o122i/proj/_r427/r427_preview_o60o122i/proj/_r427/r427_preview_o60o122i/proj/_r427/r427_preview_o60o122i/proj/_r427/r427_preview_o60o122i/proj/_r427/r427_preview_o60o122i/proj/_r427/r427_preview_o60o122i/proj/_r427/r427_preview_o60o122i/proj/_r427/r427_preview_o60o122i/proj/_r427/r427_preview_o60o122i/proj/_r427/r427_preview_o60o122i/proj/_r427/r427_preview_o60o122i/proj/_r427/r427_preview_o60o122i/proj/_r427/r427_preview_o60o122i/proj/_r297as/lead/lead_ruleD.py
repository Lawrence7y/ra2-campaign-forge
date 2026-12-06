#!/usr/bin/env python3
# Lead rule D independent recomputation for R297AS. Reads raw PE, TSV, report.
import hashlib
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TSV = ROOT / '_r281_lead' / 'insn.tsv'
PE = ROOT / 'ra2bench' / 'gamemd.exe'
REPORT = ROOT / '_r297as' / 'EVIDENCE_R297AS.md'
OUT = ROOT / '_r297as' / 'lead' / 'lead_ruleD.out'
PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
TSV_ROWS = 1392706
A = 0x7c970c
PREV = 0x7c978a
READS = (0x429331, 0x6933a4)
WRITE = 0x40d1b2
CALLERS = (0x72ad20, 0x533fd0, 0x4a8960, 0x4c6320, 0x5349c0, 0x675210, 0x67f9c0)
VT = (0x7e195c, 0x7edfac, 0x7f108c, 0x7e1964)

res = []
def ck(name, got, expect):
    ok = got == expect
    res.append((name, got, expect, ok))
    print(('PASS' if ok else 'FAIL'), name, 'got=', got, 'expect=', expect)

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

pe = PE.read_bytes()
ck('PE sha256', hashlib.sha256(pe).hexdigest(), PE_SHA)
ck('TSV sha256', sha(TSV), TSV_SHA)
text_lines = TSV.read_text(encoding='utf-8').splitlines()
ck('TSV rows', len(text_lines), TSV_ROWS)

# PE section va_to_raw
e = struct.unpack_from('<I', pe, 0x3c)[0]
nsec = struct.unpack_from('<H', pe, e + 6)[0]
optsz = struct.unpack_from('<H', pe, e + 20)[0]
sec_off = e + 24 + optsz
secs = []
for i in range(nsec):
    o = sec_off + i * 40
    vs, va, rs, rp = struct.unpack_from('<IIII', pe, o + 8)
    secs.append((0x400000 + va, vs, rs, rp))

def raw(va, n):
    for sva, vsize, rsize, rptr in secs:
        if sva <= va < sva + max(vsize, rsize) and va - sva < rsize:
            return pe[rptr + (va - sva):rptr + (va - sva) + n]
    return None

# parse full TSV rows into dict of addr -> list of (mnem, ops), plus call edge scan
rows = {}
a_in = []
fake_in = []
movecx = 0
movfake = 0
for line in text_lines:
    p = line.split('\t')
    if len(p) < 4:
        continue
    try:
        a = int(p[0], 16)
    except ValueError:
        continue
    rows.setdefault(a, []).append((p[2], p[3]))
    if p[2] == 'call' and p[3].startswith('0x'):
        try:
            d = int(p[3], 16)
        except ValueError:
            d = None
        if d == A:
            a_in.append(a)
        if d == 0x7c970d:
            fake_in.append(a)
    if p[2] == 'mov' and p[3] == 'ecx, 0x87f7e8':
        movecx += 1
    if p[2] == 'mov' and p[3] == 'ecx, 0x87f7e9':
        movfake += 1

# strict body = decoded rows in address order starting at A until first ret
sorted_addrs = sorted(rows)
si = sorted_addrs.index(A)
body = []
for a in sorted_addrs[si:]:
    for m, o in rows[a]:
        body.append((m, o))
        if m == 'ret':
            break
    if body and body[-1][0] == 'ret':
        break
ck('A target has decoded rows', len(body) > 0, True)
ck('A strict body length', len(body), 37)
out_edges = []
vt_store = 0
off5518 = 0
sub_esp = 0
for m, o in body:
    if m == 'call' and o.startswith('0x'):
        try:
            out_edges.append(int(o, 16))
        except ValueError:
            pass
    for v in VT:
        if ('0x%x' % v) in o.lower() and m == 'mov':
            vt_store += 1
    if '0x5518' in o.lower():
        off5518 += 1
    if m == 'sub' and o.startswith('esp'):
        sub_esp += 1
ck('A direct outgoing edge count', len(out_edges), 5)
ck('A outgoing edges', sorted(out_edges), [0x7cbec1, 0x7cbeca, 0x7d0f45, 0x7d107d, 0x7d107d])
ck('A vtable literal stores', vt_store, 0)
ck('A offset 0x5518 writes', off5518, 0)
ck('A sub esp patterns', sub_esp, 0)
ck('A E8 in-edges', len(a_in), 1)
ck('A E8 in-edge source', a_in, [PREV + 4])
ck('A fake in-edges', len(fake_in), 0)
ck('A PE bytes prefix', raw(A, 8).hex(), '56e8af270000ff35')
ck('prev PE bytes prefix', raw(PREV, 8).hex(), 'ff742404e879ffff')

ck('B mov ecx 0x87f7e8', movecx, 3691)
ck('B fake mov ecx', movfake, 0)
ck('B write site exists', (WRITE in rows), True)
ck('B write ops', rows.get(WRITE, [None])[0], ('mov', 'dword ptr [0x87f7e8], 0x7e1964'))
for s in READS:
    ck('B read site %x exists' % s, s in rows, True)
    ck('B read site %x is dword load' % s, rows.get(s, [None])[0], ('mov', 'edx, dword ptr [0x87f7e8]'))
    ck('B read site %x PE prefix' % s, raw(s, 6).hex(), '8b15e8f78700')
for s in CALLERS:
    ck('B caller %x exists' % s, s in rows, True)
    body = rows.get(s, [])
    vt = 0
    off = 0
    for m, o in body:
        for v in VT:
            if ('0x%x' % v) in o.lower() and m == 'mov':
                vt += 1
        if '0x5518' in o.lower():
            off += 1
        if m == 'ret':
            break
    ck('B caller %x vtable stores' % s, vt, 0)
    ck('B caller %x 0x5518 writes' % s, off, 0)

r = REPORT.read_text(encoding='utf-8')
ck('report LF only', '\r' in r, False)
ck('report no backticks', '`' in r, False)
ck('report sha recorded', 'ac26d17cf9112c86fc0575f8082aaa21489357ce7de1e0a2fad90794b70da491' == hashlib.sha256(r.encode()).hexdigest(), True)

p = len([x for x in res if x[3]])
f = len([x for x in res if not x[3]])
print('SUMMARY PASS=%d FAIL=%d' % (p, f))
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text('\n'.join('%s %s got=%s expect=%s' % ('PASS' if ok else 'FAIL', n, g, e) for n, g, e, ok in res) + '\nSUMMARY PASS=%d FAIL=%d\n' % (p, f), encoding='utf-8')
