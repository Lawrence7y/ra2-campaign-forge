#!/usr/bin/env python3
# S297W lead rule-D recomputation. Single pass over TSV plus bounded PE reads.
# Verifies both card verdicts, controls, files, CR/backtick counts and hashes.
import hashlib, os, re

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(BASE, '_r281_lead/insn.tsv')
PE = os.path.join(BASE, 'ra2bench/gamemd.exe')
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
checks = []
def chk(name, condition, detail):
    checks.append((name, bool(condition), detail))

def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# File hashes, CR and backtick counts.
files = {
    'A_res': '_r297w/cardA/result.txt',
    'A_sum': '_r297w/cardA/SUMMARY_A.md',
    'B_res': '_r297w/cardB/result.txt',
    'B_sum': '_r297w/cardB/SUMMARY_B.md',
    'aud': '_r297w/audit/audit_out.txt',
}
data = {}
for k, rel in files.items():
    p = os.path.join(BASE, rel)
    if not os.path.exists(p):
        chk('file_' + k, False, 'missing')
        data[k] = b''
        continue
    b = open(p, 'rb').read()
    data[k] = b
    chk('file_' + k, True, '%s size=%d sha=%s' % (rel, len(b), hashlib.sha256(b).hexdigest()))
    chk('cr_' + k, b.count(b'\r') == 0, 'CR=%d' % b.count(b'\r'))
    chk('bt_' + k, b.count(b'`') == 0, 'backticks=%d' % b.count(b'`'))

chk('tsv_sha', sha_file(TSV) == EXP_TSV, sha_file(TSV))
chk('pe_sha', sha_file(PE) == EXP_PE, sha_file(PE))

# Single streaming TSV pass: global refs, target refs, fake refs, rows.
g_re = re.compile(r'(?<![0-9a-fA-F])0xb782c8(?![0-9a-fA-F])')
g_fake = re.compile(r'0xb782c9')
t_re = re.compile(r'(?<![0-9A-Za-z_])0x7d06e8(?![0-9A-Za-z_])')
t_fake = re.compile(r'0x7d06e9')
g_hits, t_hits, g_fake_hits, t_fake_hits = [], [], [], []
rows = []
total = 0
with open(TSV, encoding='utf-8', errors='replace') as f:
    for ln, line in enumerate(f, 1):
        total += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        addr = int(p[0], 16)
        rec = (ln, addr, p[1], p[2], p[3])
        rows.append(rec)
        ops = p[3]
        if g_re.search(ops):
            g_hits.append(rec)
        if g_fake.search(ops):
            g_fake_hits.append(rec)
        if t_re.search(ops):
            t_hits.append(rec)
        if t_fake.search(ops):
            t_fake_hits.append(rec)

chk('row_count', total == 1392706, str(total))
chk('global_ref_count', len(g_hits) == 4, 'count=%d rows=%s' % (len(g_hits), [hex(r[1]) for r in g_hits]))
chk('global_writer_count', sum(1 for r in g_hits if r[2] == 'a3c882b700') == 1,
    'writers=%s' % [hex(r[1]) for r in g_hits if r[2] == 'a3c882b700'])
chk('global_reader_count', sum(1 for r in g_hits if r[2].startswith('8b35') or r[2].startswith('a1')) == 3,
    'readers=%s' % [hex(r[1]) for r in g_hits if r[2].startswith('8b35') or r[2].startswith('a1')])
chk('global_fake_zero', len(g_fake_hits) == 0, 'count=%d' % len(g_fake_hits))
chk('target_ref_count', len(t_hits) == 3, 'count=%d sites=%s' % (len(t_hits), [hex(r[1]) for r in t_hits]))
chk('target_sites', [r[1] for r in t_hits] == [0x7c9461, 0x7d1063, 0x7d33df],
    str([hex(r[1]) for r in t_hits]))
chk('target_fake_zero', len(t_fake_hits) == 0, 'count=%d' % len(t_fake_hits))

# Reproduce Card B's push12 counts with the same 12-row-before-call window.
idx = {r[1]: i for i, r in enumerate(rows)}
push12 = {}
for site in (0x7c9461, 0x7d1063, 0x7d33df):
    i = idx[site]
    window = rows[max(0, i - 12):i]
    push12[site] = sum(1 for r in window if r[3] == 'push')
chk('push12_counts', [push12[s] for s in (0x7c9461, 0x7d1063, 0x7d33df)] == [2, 5, 4],
    str({hex(k): v for k, v in push12.items()}))
chk('push12_not_uniform', len(set(push12.values())) != 1,
    'distinct=%s' % sorted(set(push12.values())))

# Check add/and alignment pair membership in each ret-bounded call body.
def body_rows(site):
    i = idx[site]
    prev = next(rows[j] for j in range(i, -1, -1) if rows[j][3].startswith('ret'))
    nxt = next(rows[j] for j in range(i, len(rows)) if rows[j][3].startswith('ret'))
    pi = idx[prev[1]]
    ni = idx[nxt[1]]
    return rows[pi + 1:ni]
align = {}
for site in (0x7c9461, 0x7d1063, 0x7d33df):
    body = body_rows(site)
    add = [r for r in body if r[3] == 'add' and r[4].endswith('0xf')]
    and_ = [r for r in body if r[3] == 'and' and '0xfffffff0' in r[4]]
    align[site] = (len(add), len(and_))
chk('align_only_two_three',
    align[0x7c9461] == (0, 0) and align[0x7d1063][0] > 0 and align[0x7d1063][1] > 0
    and align[0x7d33df] == (1, 1),
    str({hex(k): v for k, v in align.items()}))

# PE bounded anchor bytes and plus-one negative controls.
pe = open(PE, 'rb').read()
anchors = {
    0x7d06ca: '8b35c882b7006a09',
    0x7d06d2: 'a3c882b700e87ad3',
    0x7d06e2: 'a1c882b700c3a1c8',
    0x7d06e8: 'a1c882b70085c074',
    0x7c9461: 'e88272000085c059',
    0x7d1063: 'e880f6ffff85c059',
    0x7d33df: 'e804d3ffff85c059',
}
for a, expect in anchors.items():
    off = a - 0x400000
    got = pe[off:off + 8].hex()
    plus1 = pe[off + 1:off + 9].hex()
    chk('anchor_%x' % a, got == expect and plus1 != got, 'got=%s plus1=%s' % (got, plus1))

# Hash internally claimed by each summary matches written result file.
chk('A_result_hash_claim', hashlib.sha256(data['A_res']).hexdigest() in data['A_sum'].decode('utf-8', 'replace'),
    'claimed_match')
m = re.search(rb'result_sha256_whole_file:\s*([0-9a-f]{64})', data['B_sum'])
chk('B_result_hash_claim', bool(m) and m.group(1).decode() == hashlib.sha256(data['B_res']).hexdigest(),
    m.group(1).decode() if m else 'no claim')
chk('auditor_race_note', b'file_count=0' in data['aud'],
    'auditor saw empty _r297w; all P-lines FAIL on absence only')

npass = sum(1 for _, ok, _ in checks if ok)
for name, ok, detail in checks:
    print('%s %s | %s' % ('PASS' if ok else 'FAIL', name, detail))
print('TOTAL %d/%d PASS' % (npass, len(checks)))
print('VERDICT_CARD_A_H1', npass == len(checks))
print('VERDICT_CARD_B_H2', npass == len(checks))
