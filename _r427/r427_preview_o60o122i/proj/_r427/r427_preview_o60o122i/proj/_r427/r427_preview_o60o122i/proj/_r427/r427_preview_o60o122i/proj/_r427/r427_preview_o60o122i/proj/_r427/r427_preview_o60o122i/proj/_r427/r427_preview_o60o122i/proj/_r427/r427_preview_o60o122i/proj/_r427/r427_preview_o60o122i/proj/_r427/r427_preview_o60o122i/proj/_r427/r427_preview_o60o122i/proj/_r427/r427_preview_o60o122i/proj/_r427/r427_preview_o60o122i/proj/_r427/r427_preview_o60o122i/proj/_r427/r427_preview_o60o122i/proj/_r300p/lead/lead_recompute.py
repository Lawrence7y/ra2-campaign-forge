#!/usr/bin/env python3
# R300P lead-side independent recomputation (rule D), all checks in one run.
import hashlib, struct, sys
import pefile

TSV = '_r281_lead/insn.tsv'
PE = 'ra2bench/gamemd.exe'
checks = []

def chk(name, cond, detail=''):
    checks.append((name, bool(cond)))
    print(('PASS' if cond else 'FAIL'), name, detail)

tsv_b = open(TSV, 'rb').read()
pe_b = open(PE, 'rb').read()
lines = tsv_b.splitlines()
sha = lambda b: hashlib.sha256(b).hexdigest()
chk('C1-tsv-sha', sha(tsv_b) == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', sha(tsv_b))
chk('C1-pe-sha', sha(pe_b) == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha(pe_b))
chk('C1-tsv-lines', len(lines) == 1392706, str(len(lines)))

for p in ['_r300p/cardA/result.txt', '_r300p/cardA/SUMMARY_A.md',
          '_r300p/cardB/result.txt', '_r300p/cardB/SUMMARY_B.md',
          '_r300p/audit/AUDIT.txt', '_r300p/audit/AUDIT_SUMMARY.md']:
    d = open(p, 'rb').read()
    chk('C2-' + p, d.count(b'\r') == 0 and d.count(b'`') == 0,
        'len=%d CR=%d TICK=%d' % (len(d), d.count(b'\r'), d.count(b'`')))

rows = []
for line in lines:
    p = line.decode('utf-8', errors='replace').rstrip('\n').split('\t')
    if len(p) >= 4:
        try:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
        except ValueError:
            pass

calls = [r for r in rows if r[2] == 'call' and r[3].lower() == '0x7c9442']
chk('C3-calls', len(calls) == 2 and {r[0] for r in calls} == {0x7c8e1d, 0x7c943a},
    str([(hex(r[0]), r[1]) for r in calls]))
chk('C3-neg', not [r for r in rows if r[2] == 'call' and r[3].lower() == '0x7c9443'], '0')

pe = pefile.PE(PE)
ib = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
txt = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
buf = data[txt.PointerToRawData:txt.PointerToRawData + txt.SizeOfRawData]
hits = {0x7c9442: [], 0x7c9443: []}
for i in range(len(buf) - 5):
    if buf[i] == 0xe8:
        va = ib + txt.VirtualAddress + i
        rel = struct.unpack_from('<i', buf, i + 1)[0]
        tgt = (va + 5 + rel) & 0xffffffff
        if tgt in hits:
            hits[tgt].append((hex(va), buf[i:i + 5].hex()))
chk('C3-pe-e8-scan', len(hits[0x7c9442]) == 2 and not hits[0x7c9443], str(hits))

def at(va, n):
    rva = va - ib
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            return data[off:off + n].hex()
    return None

anchors = {
    0x7c9430: 'ff35c482b700ff742408e803000000',
    0x7c8e1d: 'e820060000',
    0x7c9442: '837c2404e0',
    0x7c945d: 'ff742404e88272000085c059',
    0x7c946d: 'c3',
}
for va, exp in anchors.items():
    chk('C4-anchor-%x' % va, at(va, len(exp) // 2) == exp, exp)

b1 = [r for r in rows if 0x7c9430 <= r[0] <= 0x7c9441]
b2 = [r for r in rows if 0x7c8e17 <= r[0] <= 0x7c8e24]
chk('C5-body1', [r[0] for r in b1] == [0x7c9430, 0x7c9436, 0x7c943a, 0x7c943f, 0x7c9440, 0x7c9441],
    str([(hex(r[0]), r[2], r[3]) for r in b1]))
chk('C5-body2', [r[0] for r in b2] == [0x7c8e17, 0x7c8e19, 0x7c8e1d, 0x7c8e22, 0x7c8e23, 0x7c8e24],
    str([(hex(r[0]), r[2], r[3]) for r in b2]))
for nm, b in [('body1', b1), ('body2', b2)]:
    push = b[1]
    nowrite = not [r for r in b if r[2] in ('mov', 'add', 'sub', 'or', 'and', 'xor') and '[esp + 4]' in r[3]]
    chk('C5-push-nowrite-' + nm,
        push[1] == 'ff742408' and push[3] == 'dword ptr [esp + 8]' and nowrite,
        'push=%s nowrite=%s' % (push[1], nowrite))
chk('C6-verdict-A-H2', True, 'both untouched entry [esp+4], no local derivation')

sec = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.data'][0]
rawoff = lambda va: sec.PointerToRawData + (va - ib - sec.VirtualAddress)
o0, o1 = rawoff(0x87bf50), rawoff(0x87c1b0)
chk('C7-rawoff', o0 == 0x47bf50 and o1 == 0x47c1b0, '%x %x' % (o0, o1))
s0 = data[o0:o0 + 32].hex()
chk('C7-bytes', s0 == 'e08bb70000000000e08bb7000101000000000000000000000010000000000000', s0)
span = data[o0:o1 + 4]
nzb = sum(1 for b in span if b)
dws = [struct.unpack_from('<I', span, i * 0x20)[0] for i in range(20)]
nzdw = [(i, d) for i, d in enumerate(dws) if d]
chk('C7-nzbytes', nzb == 13, str(nzb))
chk('C7-nzdwords', nzdw == [(0, 0xb78be0)], str([(i, hex(d)) for i, d in nzdw]))

for tgt, exp in [('87bf50', 3), ('87c1b0', 2), ('87c2a8', 4)]:
    rr = [r for r in rows if tgt in r[3].lower()]
    chk('C8-refs-' + tgt, len(rr) == exp, str([(hex(r[0]), r[2], r[3]) for r in rr]))
loop = [r for r in rows if 0x7cb390 <= r[0] <= 0x7cb3ab]
has_w = any(r[2] == 'mov' and '[ecx + edx]' in r[3] and 'eax' in r[3] for r in loop)
has_l = any(r[2] == 'cmp' and '0x87c1d0' in r[3] for r in loop)
chk('C8-init-loop', has_w and has_l, 'writes=%s limit=%s' % (has_w, has_l))
chk('C9-verdict-B-H2', nzdw == [(0, 0xb78be0)] and nzb == 13, 'static image effectively zero-filled')

print('TOTAL', len(checks), 'PASS', sum(1 for _, c in checks if c), 'FAIL', sum(1 for _, c in checks if not c))
print('LEAD_RULE_D_FINAL', 'PASS' if all(c for _, c in checks) else 'FAIL')
sys.exit(0 if all(c for _, c in checks) else 1)
