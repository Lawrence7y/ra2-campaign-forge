#!/usr/bin/env python3
"""R303 rule-D lead recompute of every audit conclusion (14 checks) plus card claims.
One TSV streaming pass. All numbers measured from disk; no card claim is trusted."""
import os, re, sys, hashlib, pefile

B = '/home/t628/projects/ra2-campaign-forge/'
TSV = B + '_r281_lead/insn.tsv'
EXE = B + 'ra2bench/gamemd.exe'
A_REP = B + '_r303/cardA/result.txt'
A_SUM = B + '_r303/cardA/SUMMARY_A.md'
B_REP = B + '_r303/cardB/result.txt'
B_SUM = B + '_r303/cardB/SUMMARY_B.md'
A_SRC = B + '_r303/cardA/evidence.py'
B_SRC = B + '_r303/cardB/evidence.py'
AUD = B + '_r303/audit/AUDIT.md'

pe = pefile.PE(EXE)
RAW = pe.__data__
BASE = pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData) for s in pe.sections]

def rb(va, n):
    r = va - BASE
    for v, sz, ptr in SECS:
        if v <= r < v + sz:
            o = ptr + r - v
            if 0 <= o < len(RAW):
                return RAW[o:o + n]
    return None

def sha(b):
    return hashlib.sha256(b).hexdigest()

def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

CHK = []
def ck(name, ok, detail=''):
    CHK.append((name, bool(ok)))
    print(('PASS' if ok else 'FAIL'), name, detail)

def rd(p):
    with open(p, 'rb') as f:
        return f.read()

a_rep_b, a_sum_b = rd(A_REP), rd(A_SUM)
b_rep_b, b_sum_b = rd(B_REP), rd(B_SUM)
a_src_b, b_src_b = rd(A_SRC), rd(B_SRC)
a_rep = a_rep_b.decode('utf-8', 'replace')
a_sum = a_sum_b.decode('utf-8', 'replace')
b_rep = b_rep_b.decode('utf-8', 'replace')
b_sum = b_sum_b.decode('utf-8', 'replace')

# A1: PE anchors
for name, va, hx in [('A1_cmp_7cf76c', 0x7cf76c, '3df8030000'), ('A1_cmp_7d0f9a', 0x7d0f9a, '3b3584c58700')]:
    g = rb(va, len(hx) // 2)
    ck(name, g is not None and g.hex() == hx, g.hex() if g else 'UNMAPPED')

# A2: direct call census, both card range and narrowed real range
HEX = re.compile(r'0[xX]([0-9a-fA-F]+)')
n = 0
fake585 = 0
fake1d_calls = 0
calls_card = []
calls_real = []
refs94 = 0
refs98 = 0
tsv_bytes_prefix = []
with open(TSV, 'rb') as f:
    for raw in f:
        n += 1
        p = raw.rstrip(b'\r\n').decode('utf-8', 'replace').split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        m, ops = p[2], p[3]
        hs = {int(h, 16) for h in HEX.findall(ops)}
        if 0x87c585 in hs:
            fake585 += 1
        if 0xb78b94 in hs:
            refs94 += 1
        if 0xb78b98 in hs:
            refs98 += 1
        if m == 'call' and ops.startswith('0x'):
            try:
                t = int(ops, 16)
                if t == 0x7cfe1d:
                    fake1d_calls += 1
                if (0x7cf768 <= t < 0x7cf84f) or (0x7d0f45 <= t < 0x7d107c):
                    calls_card.append((a, t))
                if (0x7cf768 <= t <= 0x7cf775) or (0x7d0f45 <= t <= 0x7d107c):
                    calls_real.append((a, t))
            except ValueError:
                pass
ck('A2_card_range_calls_10', len(calls_card) == 10, str(len(calls_card)))
ck('A2_real_range_calls_3', len(calls_real) == 3, str([hex(x) for x, _ in calls_real]))
ck('A2_real_sets_match_cardA', set(a for a, _ in calls_real) == {0x7c9745, 0x7daaba, 0x7daae2}, str(sorted(hex(a) for a, _ in calls_real)))

# A3: negative controls
ck('A3_fake_87c585_zero', fake585 == 0, str(fake585))
ck('B3_fake_7cfe1d_zero', fake1d_calls == 0, str(fake1d_calls))
ck('A3_raw_pattern_zero', bytes.fromhex('85c58700') not in RAW, 'raw 85c58700 absent' if bytes.fromhex('85c58700') not in RAW else 'present')

# A4: body-only and full-file hashes
a_full = sha_file(A_REP)
# card A declares body-only = all lines except the final line (see result.txt line 1)
a_lines = a_rep_b.split(b'\n')
while a_lines and a_lines[-1] == b'':
    a_lines.pop()
a_body = sha(b'\n'.join(a_lines[:-1]) + b'\n')
sum_hash = re.search(r'(?:sha256[ _]result|sha256_result)\s+([0-9a-f]{64})', a_sum)
aud_hash = re.search(r'A_rep\s+_r303/cardA/result\.txt\s+bytes=\s*\d+\s+sha256=([0-9a-f]{64})', rd(AUD).decode('utf-8', 'replace'))
ck('A4_summary_body_hash_matches', bool(sum_hash) and sum_hash.group(1) == a_body, (sum_hash.group(1) if sum_hash else 'NONE') + ' vs body ' + a_body)
ck('A4_audit_full_hash_matches', bool(aud_hash) and aud_hash.group(1) == a_full, (aud_hash.group(1) if aud_hash else 'NONE') + ' vs full ' + a_full)
b_full = sha_file(B_REP)
b_sum_hash = re.search(r'sha256 result\.txt ([0-9a-f]{64})', b_sum)
ck('B4_result_hash_matches_summary', bool(b_sum_hash) and b_sum_hash.group(1) == b_full, (b_sum_hash.group(1) if b_sum_hash else 'NONE') + ' vs ' + b_full)

# A5/B5: verdicts and key labels
ck('A5_verdict_H2', 'H2' in a_sum and 'H2' in a_rep and 'H1' not in a_sum.split('verdict')[1].split('\n')[0], a_sum.splitlines()[2] if len(a_sum.splitlines()) > 2 else '')
ck('A5_counts_0_2_0', all(x in a_sum for x in ['setter_callers\t0', 'comparator_callers\t2', 'shared\t0']), 'summary counts')
ck('B5_verdict_H2', bool(re.search(r'^verdict:\s*H2', b_sum, re.M)), 'summary verdict H2')
for key, val in [('call_into_window_count', '1'), ('global 0xb78b94 total_count', '16'), ('global 0xb78b98 total_count', '13')]:
    ck('B5_' + key, key in b_sum and val in b_sum, key + '=' + val)

# B1/B2: builder bytes and post-write field reads
for name, va, hx in [('B1_count_load', 0x7cfe1c, 'a1948bb700'), ('B1_field_10_store', 0x7cfe80, '894610'), ('B1_count_inc', 0x7cfebc, 'ff05948bb700')]:
    g = rb(va, len(hx) // 2)
    ck(name, g is not None and g.hex() == hx, g.hex() if g else 'UNMAPPED')
writes = {0: 0x7cfeb7, 4: 0x7cfeb9, 0xc: 0x7cfe9a}
post_reads = []
for raw in open(TSV, 'rb'):
    p = raw.rstrip(b'\r\n').decode('utf-8', 'replace').split('\t')
    if len(p) < 4:
        continue
    try:
        a = int(p[0], 16)
    except ValueError:
        continue
    if not (0x7cfe1c <= a <= 0x7cfecc):
        continue
    m, ops = p[2], p[3]
    if m in ('mov', 'cmp', 'or', 'and', 'add', 'sub', 'test') and 'esi' in ops:
        for off in writes:
            if re.search(r'\[esi\s*\+\s*0x%x\]' % off, ops) and a > writes[off]:
                post_reads.append((a, m, ops))
ck('B2_zero_post_write_field_reads', not post_reads, str(post_reads[:5]))
ck('B2_window_53_rows', 'window_instruction_count=53' in b_rep or 'window_instruction_count 53' in b_rep or 'window_instruction_count\t53' in b_rep, '53 window rows')

# C1/C2: hygiene
for nm, bb in [('A_rep', a_rep_b), ('A_sum', a_sum_b), ('B_rep', b_rep_b), ('B_sum', b_sum_b)]:
    ck('C1_' + nm + '_clean', bb.count(b'\r') == 0 and bb.count(b'`') == 0, 'cr=%d tick=%d' % (bb.count(b'\r'), bb.count(b'`')))
for nm, bb in [('A_src', a_src_b), ('B_src', b_src_b)]:
    txt = bb.decode('utf-8', 'replace').lower()
    bad = [x for x in ('md.detail', 'md.disasm', 'import capstone', 'from capstone', 'subprocess', 'os.system', 'popen', 'execv', 'createprocess') if x in txt]
    # a bare 'capstone' inside a negation comment such as 'No capstone detail' is not usage
    ck('C2_' + nm + '_no_detail_no_launch', not bad, str(bad))

# auditor-added A2-range: the ret at 0x7cf775 is jumped over by jbe 0x7cf776;
# the true function continues through the store at 0x7cf778 and ret at 0x7cf77e.
for name, va, hx in [('A2range_jbe_7cf771', 0x7cf771, '760333c0c36a01'),
                     ('A2range_store_7cf778', 0x7cf778, 'a384c58700'),
                     ('A2range_true_end_7cf77e', 0x7cf77e, 'c368400100')]:
    g = rb(va, len(hx) // 2)
    ck(name, g is not None and g.hex() == hx, g.hex() if g else 'UNMAPPED')
real_setter_end = 0x7cf77e
calls_true = [a for a, t in calls_card if 0x7cf768 <= t <= real_setter_end or 0x7d0f45 <= t <= 0x7d107c]
ck('A2range_zero_calls_to_true_setter', not any(0x7cf768 <= t <= real_setter_end for _, t in calls_card),
   'true setter range 0x7cf768-0x7cf77e')
ck('A2range_comparator_callers_unchanged', set(calls_true) == {0x7c9745, 0x7daaba, 0x7daae2},
   str(sorted(hex(a) for a in calls_true)))
ck('A2range_audit_final_partial_matches', 'AUDIT_FINAL PARTIAL' in rd(AUD).decode('utf-8', 'replace')
   and 'failed_checks=A2-range' in rd(AUD).decode('utf-8', 'replace'), 'audit final PARTIAL with A2-range FAIL')

print('TSV_ROWS', n, 'CALLS_CARD', len(calls_card), 'CALLS_REAL', len(calls_real), 'REFS_94', refs94, 'REFS_98', refs98)
print('CHECKS', len(CHK), 'PASS', sum(x[1] for x in CHK), 'FAIL', sum(not x[1] for x in CHK))
sys.exit(0 if all(x[1] for x in CHK) else 1)
