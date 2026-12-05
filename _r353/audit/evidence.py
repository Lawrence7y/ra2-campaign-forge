#!/usr/bin/env python3
import hashlib
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
CARD_A = ROOT / '_r353/cardA/result.txt'
CARD_B = ROOT / '_r353/cardB/result.txt'
CORPUS = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r353/audit/result.txt'

TSV_SHA_EXP = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
PE_SHA_EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
ROWS_EXP = 1392706

def sha256_file(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def canon(addr):
    if isinstance(addr, str):
        addr = int(addr, 16)
    return '0x%08x' % addr

def parse_tsv_row(line):
    p = line.rstrip('\n').split('\t')
    if len(p) != 4:
        return None
    return p[0].lower(), p[1], p[2], p[3]

# ---------- single pass ----------
a_bytes = CARD_A.read_bytes()
b_bytes = CARD_B.read_bytes()
a_text = a_bytes.decode('utf-8', 'replace')
b_text = b_bytes.decode('utf-8', 'replace')
a_lines = a_text.splitlines()
b_lines = b_text.splitlines()
a_exact = {int(l.split()[0], 16): l.strip() for l in a_lines if l and l[0].isdigit() and l.split()[0].startswith('0x')}
b_exact = {}
for l in b_lines:
    if l.startswith('ROW\t'):
        p = l.split('\t')
        b_exact[int(p[2], 16)] = '\t'.join(p[2:6])

# claim 1
c1_files = CARD_A.is_file() and CARD_B.is_file()
c1_clean = all(b'\r' not in x and bytes([96]) not in x for x in (a_bytes, b_bytes))
c1 = c1_files and c1_clean

# claim 2 (hash pass over corpus and PE)
tsv_sha = sha256_file(CORPUS)
pe_sha = sha256_file(PE)

# corpus single streaming pass: collect needed addresses, call targets, row count
watchA = {0x7c93e8, 0x7c9416, 0x7c9428, 0x7c942f, 0x7c93f1, 0x7c940b, 0x7c9417}
watchB = {0x7ca090, 0x7ca1d8, 0x7ca1ee}
corpus_rows = {}
call_counts = {'0x7c93e8': 0, '0x7c93e9': 0, '0x7ca090': 0, '0x7ca091': 0}
ret_addrs = set()
physical_rows = 0
with CORPUS.open('r', encoding='utf-8', newline='') as f:
    for line in f:
        physical_rows += 1
        row = parse_tsv_row(line)
        if row is None:
            continue
        addr_s, byts, mnem, ops = row
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        if addr in watchA or addr in watchB:
            corpus_rows[addr] = (byts, mnem, ops)
        if mnem == 'ret':
            ret_addrs.add(addr)
        if mnem == 'call' and ops in call_counts and byts.startswith('e8'):
            call_counts[ops] += 1

c2 = (tsv_sha == TSV_SHA_EXP and pe_sha == PE_SHA_EXP and physical_rows == ROWS_EXP)

# claim 3: exact byte rows claimed by card A match corpus
a_expect = {
    0x7c93e8: ('56', 'push', 'esi'),
    0x7c9416: ('c3', 'ret', ''),
    0x7c9428: ('ff157c127e00', 'call', 'dword ptr [0x7e127c]'),
    0x7c942f: ('c3', 'ret', ''),
}
c3 = all(corpus_rows.get(a) == e for a, e in a_expect.items())
c3 = c3 and all(
    (canon(a) + ' ' + e[0] + ' ' + e[1] + (' ' + e[2] if e[2] else '')) in a_exact.get(a, '')
    for a, e in a_expect.items()
)

# claim 4
c4 = call_counts['0x7c93e8'] == 172 and call_counts['0x7c93e9'] == 0
c4 = c4 and any(l.strip() == 'REAL_CALL_COUNT 172' for l in a_lines)
c4 = c4 and any(l.strip().startswith('FAKE_TARGET_CALL_COUNT 0') for l in a_lines)

# claim 5
push_expect = {
    0x7c93f1: ('6a09', 'push', '9'),
    0x7c940b: ('6a09', 'push', '9'),
    0x7c9417: ('6a09', 'push', '9'),
}
c5 = all(corpus_rows.get(a) == e for a, e in push_expect.items())
c5 = c5 and all('BODY_PUSH ' + canon(a) + ' 6a09 push 9' in a_text for a in push_expect)
c5 = c5 and corpus_rows.get(0x7c9428) == a_expect[0x7c9428]
c5 = c5 and 'iat=0x007e127c' in a_text and 'func=HeapFree' in a_text

# claim 6
b_expect = {
    0x7ca090: ('55', 'push', 'ebp'),
    0x7ca1d8: ('e8a17c00f0', 'call', '0xf07d1e7e'),
    0x7ca1ee: ('c3', 'ret', ''),
}
c6 = all(corpus_rows.get(a) == e for a, e in b_expect.items())
c6 = c6 and all(b_exact.get(a) == ('0x%x' % a) + '\t' + byts + '\t' + mnem + '\t' + ops for a, (byts, mnem, ops) in b_expect.items())

# claim 7
c7 = all(any(l.strip() == k for l in b_lines) for k in [
    'BODY_IAT_SLOTS\t0',
    'IAT_RELEASE_CALLS_IN_BODY\t0',
    'DIRECT_CALL_TO_RELEASE_FAMILY_IN_BODY\t0',
    'FAMILY_EDGE_PRESENT\t0x7cf7e8\tFalse',
    'FAMILY_EDGE_PRESENT\t0x7c93e8\tFalse',
    'BODY_FIRST_RET\t0x7ca1ee',
    'BODY_ROW_COUNT\t113',
])
# independently recompute the 113-row first-ret boundary from the ROW table
body_rows = [int(l.split('\t')[2], 16) for l in b_lines if l.startswith('ROW\t')]
first_ret_idx = next((i for i, a in enumerate(body_rows) if a in ret_addrs), None)
c7 = c7 and len(body_rows) == 113 and first_ret_idx == 112 and body_rows[-1] == 0x7ca1ee

# claim 8
c8 = call_counts['0x7ca090'] == 188 and call_counts['0x7ca091'] == 0
c8 = c8 and any(l.strip() == 'CALL_SITE_COUNT\t188' for l in b_lines)

results = [c1, c2, c3, c4, c5, c6, c7, c8]
out = []
out.append('=== R353 AUDIT EVIDENCE ===')
for i, ok in enumerate(results, 1):
    out.append('CLAIM%d %s' % (i, 'PASS' if ok else 'FAIL'))
out += [
    'TSV_SHA256 ' + tsv_sha,
    'TSV_SHA256_EXPECTED ' + TSV_SHA_EXP,
    'PE_SHA256 ' + pe_sha,
    'PE_SHA256_EXPECTED ' + PE_SHA_EXP,
    'TSV_PHYSICAL_ROWS %d' % physical_rows,
    'TSV_EXPECTED_ROWS %d' % ROWS_EXP,
    'CARD_A_BYTES %d' % len(a_bytes),
    'CARD_B_BYTES %d' % len(b_bytes),
    'CARD_A_CR %d' % a_bytes.count(b'\r'),
    'CARD_B_CR %d' % b_bytes.count(b'\r'),
    'CARD_A_BACKTICKS %d' % a_bytes.count(bytes([96])),
    'CARD_B_BACKTICKS %d' % b_bytes.count(bytes([96])),
    'CORPUS_CALLS_0x7c93e8 %d' % call_counts['0x7c93e8'],
    'CORPUS_CALLS_0x7c93e9 %d' % call_counts['0x7c93e9'],
    'CORPUS_CALLS_0x7ca090 %d' % call_counts['0x7ca090'],
    'CORPUS_CALLS_0x7ca091 %d' % call_counts['0x7ca091'],
    'BODY_B_ROWS %d' % len(body_rows),
    'BODY_B_FIRST_RET_INDEX %s' % str(first_ret_idx),
    'VERDICT ' + ('CONFIRM' if all(results) else 'REJECT'),
]
OUT.write_bytes(('\n'.join(out) + '\n').encode('ascii'))
print('\n'.join(out))
