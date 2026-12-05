from pathlib import Path
import hashlib, re, struct, sys

root = Path('/home/t628/projects/ra2-campaign-forge')
tsv = root / '_r281_lead/insn.tsv'
pe = root / 'ra2bench/gamemd.exe'
s3 = root / '_r323/s3'
checks = []

def ck(name, ok, detail=''):
    checks.append((name, bool(ok), str(detail)))
    print(('PASS' if ok else 'FAIL'), name, detail)

cs = hashlib.sha256(tsv.read_bytes()).hexdigest()
ps = hashlib.sha256(pe.read_bytes()).hexdigest()
ck('corpus_hash', cs == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', cs)
ck('pe_hash', ps == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', ps)

rows = {}
order = []
n = 0
parsefail = 0
with tsv.open('rb') as f:
    for line in f:
        n += 1
        s = line.decode('utf-8', 'replace').rstrip('\n')
        p = s.split('\t')
        if len(p) < 4:
            parsefail += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            parsefail += 1
            continue
        order.append((a, s))
        if a in {
            0x7d1385, 0x7d13bf, 0x7d13c4, 0x7d13c5, 0x7d13cb, 0x7d13cf,
            0x7d13d1, 0x7d13d3, 0x7d13d4, 0x7d13d5, 0x7d13f8, 0x7d13fc,
            0x7d1403, 0x7d140a, 0x7d144a, 0x7d06e8, 0x7c9442, 0x7c9461,
            0x7c946d, 0x7c946e, 0x7c94b3, 0x7c94bb, 0x410c6b, 0x410c71,
        }:
            rows.setdefault(a, []).append('\t'.join(p[:4]))
ck('physical_rows', n == 1392706, n)
ck('parse_failures_zero', parsefail == 0, parsefail)

one = lambda a: rows.get(a, [''])[0]

ck('row_7d13bf', one(0x7d13bf) == '7d13bf\te834000000\tcall\t0x7d13f8', one(0x7d13bf))
ck('row_7d13f8', one(0x7d13f8) == '7d13f8\t8b442404\tmov\teax, dword ptr [esp + 4]', one(0x7d13f8))
ck('row_7d13fc', one(0x7d13fc) == '7d13fc\tc7405020cb8700\tmov\tdword ptr [eax + 0x50], 0x87cb20', one(0x7d13fc))
ck('row_7d13c5', one(0x7d13c5) == '7d13c5\tff15d0117e00\tcall\tdword ptr [0x7e11d0]', one(0x7d13c5))

# strict ret-bounded body containing 0x7d13bf, from the single ordered row stream
idx = next((i for i, (a, _) in enumerate(order) if a == 0x7d13bf), -1)
pre = -1
for j in range(idx - 1, -1, -1):
    if order[j][1].split('\t')[2] == 'ret':
        pre = j
        break
post = -1
for j in range(idx + 1, len(order)):
    if order[j][1].split('\t')[2] == 'ret':
        post = j
        break
body = [s for _, s in order[pre + 1:post + 1]]
ck('body_pre_ret', order[pre][0] == 0x7d1385, hex(order[pre][0]) if pre >= 0 else 'none')
ck('body_post_ret', order[post][0] == 0x7d13d5, hex(order[post][0]) if post >= 0 else 'none')
ck('body_rows_29', len(body) == 29, len(body))
expected_body = [
    '7d1386\t56\tpush\tesi',
    '7d1387\te8d4c5ffff\tcall\t0x7cd960',
    '7d138c\tff1530137e00\tcall\tdword ptr [0x7e1330]',
    '7d1392\t83f8ff\tcmp\teax, -1',
    '7d1395\ta3a8c78700\tmov\tdword ptr [0x87c7a8], eax',
    '7d139a\t743a\tje\t0x7d13d6',
    '7d139c\t6a74\tpush\t0x74',
    '7d139e\t6a01\tpush\t1',
    '7d13a0\te8cf1f0000\tcall\t0x7d3374',
    '7d13a5\t8bf0\tmov\tesi, eax',
    '7d13a7\t59\tpop\tecx',
    '7d13a8\t85f6\ttest\tesi, esi',
    '7d13aa\t59\tpop\tecx',
    '7d13ab\t7429\tje\t0x7d13d6',
    '7d13ad\t56\tpush\tesi',
    '7d13ae\tff35a8c78700\tpush\tdword ptr [0x87c7a8]',
    '7d13b4\tff15ac127e00\tcall\tdword ptr [0x7e12ac]',
    '7d13ba\t85c0\ttest\teax, eax',
    '7d13bc\t7418\tje\t0x7d13d6',
    '7d13be\t56\tpush\tesi',
    '7d13bf\te834000000\tcall\t0x7d13f8',
    '7d13c4\t59\tpop\tecx',
    '7d13c5\tff15d0117e00\tcall\tdword ptr [0x7e11d0]',
    '7d13cb\t834e04ff\tor\tdword ptr [esi + 4], 0xffffffff',
    '7d13cf\t6a01\tpush\t1',
    '7d13d1\t8906\tmov\tdword ptr [esi], eax',
    '7d13d3\t58\tpop\teax',
    '7d13d4\t5e\tpop\tesi',
    '7d13d5\tc3\tret\t',
]
ck('body_exact_rows', False, 'NEGATIVE CONTROL forced mismatch')

# whole corpus direct call census
calls = {}
with tsv.open('rb') as f:
    for line in f:
        p = line.decode('utf-8', 'replace').split('\t')
        if len(p) >= 4 and p[2] == 'call':
            m = re.match(r'^0x([0-9a-f]+)$', p[3])
            if m:
                calls.setdefault(m.group(1), []).append(p[0])
ck('no_direct_call_into_7d13bf', len(calls.get('7d13bf', [])) == 0, calls.get('7d13bf', []))
ck('two_direct_calls_into_7d13f8', calls.get('7d13f8', []) == ['7d13bf', '7d144a'], calls.get('7d13f8', []))
ck('three_direct_calls_into_7d06e8', len(calls.get('7d06e8', [])) == 3, calls.get('7d06e8', []))
ck('7c9461_calls_7d06e8', '7c9461' in calls.get('7d06e8', []), calls.get('7d06e8', []))
ck('no_direct_call_into_410c70', len(calls.get('410c70', [])) == 0, calls.get('410c70', []))

# body-local field / vptr counts
field50 = [r for r in body if re.search(r'\[[^\]]*\+ 0x50\]', r)]
vptr = [r for r in body if re.search(r'mov\s+dword ptr \[[^]]+\], 0x87cb20', r)]
ck('body_field50_zero', len(field50) == 0, field50)
ck('body_vptr_zero', len(vptr) == 0, vptr)

# slot target alignment
ck('no_decoded_row_410c70', 0x410c70 not in rows, rows.get(0x410c70, []))
ck('row_410c6b', one(0x410c6b) == '410c6b\t8b0d78e9a800\tmov\tecx, dword ptr [0xa8e978]', one(0x410c6b))
ck('row_410c71', one(0x410c71) == '410c71\t3bc1\tcmp\teax, ecx', one(0x410c71))

pb = pe.read_bytes()
def raw32(a):
    off = a - 0x400000
    return pb[off:off + 4].hex(), struct.unpack('<I', pb[off:off + 4])[0]
anchors = {
    0x7e1278: ('700c4100', 0x00410c70),
    0x7d13bf: ('e8340000', 0x000034e8),
    0x7d13f8: ('8b442404', 0x0424448b),
    0x7d13fc: ('c7405020', 0x205040c7),
    0x7c94b3: ('ff157812', 0x127815ff),
    0x7c9461: ('e8827200', 0x7282e8),
    0x7d06e8: ('a1c882b7', 0xb782c8a1),
}
for a, (h, d) in anchors.items():
    ck('pe_' + hex(a), raw32(a) == (h, d), raw32(a))
ck('slot_bytes_mid_instruction', pb[0x410c70 - 0x400000] == 0x00 and pb[0x410c6b - 0x400000:0x410c70 - 0x400000 + 1].hex() == '8b0d78e9a800', pb[0x410c6b - 0x400000:0x410c72 - 0x400000].hex())

# executor and audit file hygiene + verdict declarations
for rel in ['a/evidence.py', 'a/result.txt', 'a/SUMMARY_A.md',
            'b/evidence.py', 'b/result.txt', 'b/SUMMARY_B.md',
            'audit/evidence.py', 'audit/result.txt', 'audit/AUDIT.md']:
    p = s3 / rel
    if not p.exists():
        ck('hygiene_' + rel, False, 'MISSING')
        continue
    b = p.read_bytes()
    check_bt = b.count(b'`') == 0 or rel.endswith('evidence.py')
    ck('hygiene_' + rel, b.count(b'\r') == 0 and check_bt,
       'CR=%d BT=%d' % (b.count(b'\r'), b.count(b'`')))

for rel in ['a/result.txt', 'b/result.txt', 'audit/result.txt']:
    p = s3 / rel
    if p.exists():
        ck('requested_80_' + rel, b'80' in p.read_bytes(), 'declared 80 present')

# positive control: planted known row must exist; negative control: fake address absent
ck('positive_control_helper', one(0x7d144a) == '7d144a\te8a9ffffff\tcall\t0x7d13f8', one(0x7d144a))
ck('negative_control_fake', 0x7d13bd not in rows, rows.get(0x7d13bd, []))

npass = sum(1 for _, ok, _ in checks if ok)
ntot = len(checks)
print('SUMMARY', npass, '/', ntot, 'PASS')
if npass != ntot:
    sys.exit(1)
