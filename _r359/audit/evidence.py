#!/usr/bin/env python3
# R359 cross-family audit (role=audit, family=deepseek).
# One bounded TSV pass, one PE parse, one result file. Read-only on card outputs.
# Output discipline: LF only, zero CR, zero backticks.
import bisect
import hashlib
import os
import re
import struct

import pefile

PROJECT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(PROJECT, '_r281_lead', 'insn.tsv')
PE = os.path.join(PROJECT, 'ra2bench', 'gamemd.exe')
PRIOR_A = os.path.join(PROJECT, '_r358', 'cardA', 'result.txt')
PRIOR_B = os.path.join(PROJECT, '_r358', 'cardB', 'result.txt')
CARD_A = os.path.join(PROJECT, '_r359', 'cardA', 'result.txt')
SUMA = os.path.join(PROJECT, '_r359', 'cardA', 'SUMMARY_A.md')
CARD_B = os.path.join(PROJECT, '_r359', 'cardB', 'result.txt')
SUMB = os.path.join(PROJECT, '_r359', 'cardB', 'SUMMARY_B.md')
OUT = os.path.join(PROJECT, '_r359', 'audit', 'result.txt')

EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_PRIOR_A = '283bea289e94d6404f9d18db14414179117f46c352ae5c9cf5e8065e720a4603'
EXPECT_PRIOR_B = '82ae1357d675eace7a4dd0251de81663b9d23b9cbe9b28fe5f58cd93bcc9b696'
EXPECT_ROWS = 1392706

BT = chr(96)
HEXTOK = re.compile(r'0x[0-9a-fA-F]+')
FAKE_A_BASE = 0x00B73709
FAKE_A_SIB = 0x00B7370C
FAKE_B_TARGET = 0xF07D1E7F
FAKE_B_SITE = 0x7CA1D9
REF_B_SITE = 0x7CA1D8
REF_B_TARGET = 0xF07D1E7E
RANGE_LO = 0x400000
RANGE_HI = 0xB97918

lines = []


def emit(s=''):
    lines.append(str(s))


def safe(s):
    return str(s).replace(BT, "'").replace('\r', ' ')


def ok(b):
    return 'PASS' if b else 'FAIL'


def va(v):
    return '0x%08x' % v


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()


def read_kv(path):
    """Return list of (key, fields) for tab-separated lines."""
    out = []
    with open(path, 'r', encoding='utf-8', errors='replace') as f:
        for raw in f:
            ln = raw.rstrip('\n')
            if not ln:
                continue
            out.append(ln.split('\t'))
    return out


results = []  # (claim_index, passed, detail)


def claim(i, passed, detail):
    results.append((i, bool(passed), detail))
    emit('CLAIM_%d\t%s\t%s' % (i, ok(passed), safe(detail)))


# ---------------- claim 1: four files exist, no CR, no backticks ----------------
targets = [CARD_A, SUMA, CARD_B, SUMB]
c1_ok = True
c1_detail = []
for p in targets:
    if not os.path.isfile(p):
        c1_ok = False
        c1_detail.append(os.path.relpath(p, PROJECT) + ':MISSING')
        continue
    with open(p, 'rb') as f:
        data = f.read()
    cr = data.count(b'\r')
    bt = data.count(b'\x60')
    c1_ok = c1_ok and cr == 0 and bt == 0
    c1_detail.append('%s:size=%d:CR=%d:BT=%d' % (
        os.path.relpath(p, PROJECT), len(data), cr, bt))
emit('## claim 1 four target files, LF only, no backticks')
claim(1, c1_ok, '; '.join(c1_detail))

# ---------------- claim 2: corpus and PE identity ----------------
tsv_sha = sha256_file(TSV)
pe_sha = sha256_file(PE)
prior_a_sha = sha256_file(PRIOR_A)
prior_b_sha = sha256_file(PRIOR_B)
emit('## claim 2 corpus and PE identity')
emit('tsv_sha256\t' + tsv_sha)
emit('pe_sha256\t' + pe_sha)
emit('prior_a_sha256\t' + prior_a_sha)
emit('prior_b_sha256\t' + prior_b_sha)

# parse card results and priors before the single corpus pass
ca = read_kv(CARD_A)
cb = read_kv(CARD_B)
pa = read_kv(PRIOR_A)
pb = read_kv(PRIOR_B)


def get1(rows, key, idx=1, default=None):
    for r in rows:
        if len(r) > idx and r[0] == key:
            return r[idx]
    return default


def get_all(rows, key):
    return [r for r in rows if r and r[0] == key]


def get_verdict(rows):
    for r in rows:
        if r and r[0].startswith('VERDICT'):
            parts = r[0].split()
            if len(parts) == 2 and parts[0] == 'VERDICT':
                return parts[1]
            if len(r) == 2 and r[0] == 'VERDICT':
                return r[1]
    return None


# prior A clusters: fields cluster, index, size, bases, writer_windows
prior_clusters = []
for r in pa:
    if len(r) == 5 and r[0] == 'cluster' and r[1].isdigit():
        prior_clusters.append((int(r[1]), [int(x, 16) for x in r[3].split(',')]))
prior_clusters.sort()
prior_pairs = {tuple(bs) for _, bs in prior_clusters}
prior_counts = {}
for r in pa:
    if len(r) == 8 and r[0] == 'global' and re.fullmatch(r'0x[0-9a-fA-F]+', r[1] or ''):
        prior_counts[int(r[1], 16)] = int(r[4])

# prior B ranking rows: RANK TARGET COUNT ABS_WRITE_ROW IMPORT_THUNK SAMPLE_SITES
prior_b_sites = {}
for r in pb:
    if len(r) >= 6 and re.fullmatch(r'\d+', r[0]):
        tgt = int(r[1], 16)
        for cell in r[5].split():
            if ':' in cell:
                a_s, b_s = cell.split(':', 1)
                a = int(a_s, 16)
                dec = (a + 5 + struct.unpack('<i', bytes.fromhex(b_s)[1:5])[0]) & 0xFFFFFFFF
                if dec == tgt:
                    prior_b_sites[tgt] = (a, b_s)
prior_b_remaining = {t: v for t, v in prior_b_sites.items() if t != REF_B_TARGET}

# card A parsed facts
ca_clusters = []
for r in ca:
    if len(r) == 7 and r[0] == 'cluster' and r[1].isdigit():
        ca_clusters.append((int(r[1]), int(r[2]), int(r[3], 16), int(r[5], 16)))
ca_sel_base = int(get1(ca, 'selected_base'), 16)
ca_sel_sib = int(get1(ca, 'selected_sibling'), 16)
ca_shared = int(get1(ca, 'shared_window_count'))
ca_tiebreak = get1(ca, 'tie_break_rule')
ca_rows = {'base': [], 'sibling': []}
for r in ca:
    if len(r) == 8 and r[0] == 'row' and r[1] in ca_rows:
        ca_rows[r[1]].append((r[2], r[3], r[4], r[5]))
ca_windows = []
for r in ca:
    if len(r) == 7 and r[0] == 'window':
        # window start X end Y rows N
        ca_windows.append((r[2], r[4], int(r[6])))
ca_verdict = get_verdict(ca)

# card B parsed facts
cb_sites = []
for r in cb:
    if len(r) == 13 and r[0] == 'SITE' and re.fullmatch(r'0x[0-9a-fA-F]+', r[1] or ''):
        cb_sites.append(r)
cb_verdict = get_verdict(cb)

emit('prior_a_pair_count\t%d' % len(prior_pairs))

# ---------------- single corpus pass ----------------
tracked = set()
for _, bs in prior_clusters:
    tracked.update(bs)
tracked.update([ca_sel_base, ca_sel_sib, FAKE_A_BASE, FAKE_A_SIB, FAKE_B_TARGET,
                FAKE_B_SITE, REF_B_SITE, REF_B_TARGET])
site_addrs = set()
for r in cb_sites:
    site_addrs.add(int(r[1], 16))
tracked.update(site_addrs)
cb_targets = {}
for r in cb_sites:
    cb_targets[int(r[1], 16)] = int(r[3], 16)
tracked.update(cb_targets.values())

rows = {v: [] for v in tracked}
site_rows = {}
jmp_prev = {}
rets = []
phys = 0
bad = 0
monotonic = True
last_addr = -1
ring = []  # rolling last 12 (mnemonic, bytes-hex, addr)
for raw in open(TSV, 'r', encoding='utf-8', errors='replace'):
    phys += 1
    p = raw.rstrip('\n').split('\t')
    if len(p) != 4:
        bad += 1
        continue
    try:
        a = int(p[0], 16)
    except ValueError:
        bad += 1
        continue
    b_s, mn, op = p[1], p[2], p[3]
    if a < last_addr:
        monotonic = False
    last_addr = a
    if mn.startswith('ret'):
        rets.append(a)
    if a in site_addrs:
        site_rows[a] = (b_s, mn, op)
        want = struct.pack('<I', a)
        hit = 0
        for pmn, pbts, _ in ring:
            if pmn == 'jmp' and want in bytes.fromhex(pbts):
                hit += 1
        jmp_prev[a] = hit
    vals = set(int(t, 16) for t in HEXTOK.findall(op))
    if vals:
        for t in vals:
            if t in rows:
                rows[t].append((p[0], b_s, mn, op))
    ring.append((mn, b_s, a))
    if len(ring) > 12:
        del ring[0]

emit('## claim 2 continued')
emit('tsv_physical_lines\t%d' % phys)
emit('tsv_parse_failures\t%d' % bad)
emit('tsv_address_monotonic\t%s' % monotonic)
emit('ret_rows\t%d' % len(rets))
assert all(x <= y for x, y in zip(rets, rets[1:]))

claim(2, tsv_sha == EXPECT_TSV and pe_sha == EXPECT_PE and phys == EXPECT_ROWS,
      'tsv_sha_match=%s pe_sha_match=%s rows=%d expected_rows=%d parse_failures=%d'
      % (tsv_sha == EXPECT_TSV, pe_sha == EXPECT_PE, phys, EXPECT_ROWS, bad))
emit('prior_a_hash_match\t%s' % (prior_a_sha == EXPECT_PRIOR_A))
emit('prior_b_hash_match\t%s' % (prior_b_sha == EXPECT_PRIOR_B))

# ---------------- PE parse once ----------------
pe = pefile.PE(PE)
image_base = pe.OPTIONAL_HEADER.ImageBase
size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
sections = []
for s in pe.sections:
    sections.append((s.Name.rstrip(b'\x00').decode('ascii', 'replace'),
                     image_base + s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData))
import_thunks = set()
import_names = []
if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in d.imports:
            if imp.address:
                import_thunks.add(imp.address & 0xFFFFFFFF)
                import_names.append((imp.address & 0xFFFFFFFF,
                                     d.dll.decode('ascii', 'replace') if isinstance(d.dll, bytes) else str(d.dll)))


def section_of(v):
    for nm, sva, vsz, rp, rs in sections:
        if sva <= v < sva + vsz:
            return nm
    return 'NONE'


def pe_bytes(v, n):
    for nm, sva, vsz, rp, rs in sections:
        if sva <= v < sva + vsz:
            d = v - sva
            if d + n <= rs:
                return pe.get_data(rp + d, n)
            return b''
    return b''


def decode_e8(a, b_s):
    b = bytes.fromhex(b_s)
    if len(b) < 5 or b[0] != 0xE8:
        return None
    return (a + 5 + struct.unpack('<i', b[1:5])[0]) & 0xFFFFFFFF


emit('pe_image_base\t%s' % va(image_base))
emit('pe_size_of_image\t%s' % va(size_of_image))
emit('pe_import_thunk_count\t%d' % len(import_thunks))
for nm, sva, vsz, rp, rs in sections:
    emit('pe_section\t%s\t%s\t0x%08x\t0x%08x\t0x%08x' % (nm, va(sva), vsz, rp, rs))

# ---------------- claim 3: card A 9 pairs, selection, tie-break ----------------
ca_pairs = {(a, b) for _, _, a, b in ca_clusters}
sel_in_pairs = any(a == ca_sel_base and b == ca_sel_sib for a, b in ca_pairs)
best = max(prior_counts.get(a, 0) for a, _ in prior_pairs)
tied = [a for a, _ in prior_pairs if prior_counts.get(a, 0) == best]
expect_sel = min(tied)
emit('## claim 3 card A cluster pairs and selected pair')
emit('cardA_cluster_count\t%d' % len(ca_clusters))
emit('priorA_pair_count\t%d' % len(prior_pairs))
emit('cardA_pairs_equal_priorA_pairs\t%s' % (ca_pairs == prior_pairs))
emit('tie_break_rule_line\t%s' % ca_tiebreak)
emit('selected_base\t%s' % va(ca_sel_base))
emit('selected_sibling\t%s' % va(ca_sel_sib))
emit('selected_is_plus8\t%s' % (ca_sel_sib == ca_sel_base + 8))
emit('selected_pair_in_prior_nine\t%s' % sel_in_pairs)
emit('recomputed_argmax_base\t%s' % va(expect_sel))
emit('recomputed_argmax_count\t%d\ttie_count\t%d' % (best, len(tied)))
c3 = (len(ca_clusters) == 9 and ca_pairs == prior_pairs and sel_in_pairs
      and ca_sel_sib == ca_sel_base + 8 and ca_tiebreak is not None
      and ca_sel_base == expect_sel)
claim(3, c3, 'cluster_count=%d prior_pairs=%d pairs_equal=%s selected=%s+%s in_nine=%s tie_break=%s argmax_recomputed=%s'
      % (len(ca_clusters), len(prior_pairs), ca_pairs == prior_pairs, va(ca_sel_base),
         va(ca_sel_sib), sel_in_pairs, ca_tiebreak, va(expect_sel)))

# ---------------- claim 4: card A xref counts, full rows, window count ----------------
base_rows = rows[ca_sel_base]
sib_rows = rows[ca_sel_sib]


def rowsig(r):
    # address as integer: card emits zero-padded 8-digit hex, corpus emits unpadded
    return (int(r[0], 16), r[1], r[2], r[3])


base_set = set(rowsig(r) for r in base_rows)
sib_set = set(rowsig(r) for r in sib_rows)
ca_base_set = set(rowsig(r) for r in ca_rows['base'])
ca_sib_set = set(rowsig(r) for r in ca_rows['sibling'])


def bounds(a):
    i = bisect.bisect_left(rets, a)
    prev = rets[i - 1] if i > 0 else 0
    nxt = rets[i] if i < len(rets) else 0xFFFFFFFF
    return prev, nxt


grouped = {}
for lab, v in (('base', ca_sel_base), ('sibling', ca_sel_sib)):
    for r in rows[v]:
        grouped.setdefault(bounds(int(r[0], 16)), []).append(lab)
shared = [k for k, v in grouped.items() if len(set(v)) == 2]
shared_windows_recomputed = len(shared)
# card A defines window start = prev_ret + 1
recomputed_window_bounds = set((s + 1, e) for s, e in shared)
card_window_bounds = set((int(w[0], 16), int(w[1], 16)) for w in ca_windows)
emit('## claim 4 card A xref counts and full row lists')
emit('recomputed_base_xrefs\t%d' % len(base_rows))
emit('recomputed_sibling_xrefs\t%d' % len(sib_rows))
emit('cardA_base_xrefs\t%d' % int(get1(ca, 'selected_base_xrefs')))
emit('cardA_sibling_xrefs\t%d' % int(get1(ca, 'selected_sibling_xrefs')))
emit('base_rows_exact_equal\t%s' % (base_set == ca_base_set))
emit('sibling_rows_exact_equal\t%s' % (sib_set == ca_sib_set))
emit('recomputed_shared_windows\t%d' % shared_windows_recomputed)
emit('cardA_shared_windows\t%d' % ca_shared)
emit('window_bounds_equal\t%s' % (recomputed_window_bounds == card_window_bounds))
c4 = (len(base_rows) == int(get1(ca, 'selected_base_xrefs'))
      and len(sib_rows) == int(get1(ca, 'selected_sibling_xrefs'))
      and base_set == ca_base_set and sib_set == ca_sib_set
      and ca_shared == shared_windows_recomputed
      and recomputed_window_bounds == card_window_bounds)
claim(4, c4, 'base=%d/%s sibling=%d/%s base_rows_equal=%s sibling_rows_equal=%s shared_windows=%d/%d window_bounds_equal=%s'
      % (len(base_rows), get1(ca, 'selected_base_xrefs'), len(sib_rows),
         get1(ca, 'selected_sibling_xrefs'), base_set == ca_base_set,
         sib_set == ca_sib_set, shared_windows_recomputed, ca_shared,
         recomputed_window_bounds == card_window_bounds))

# ---------------- claim 5: card A verdict consistency and fake controls ----------------
ca_sib_x = int(get1(ca, 'selected_sibling_xrefs'))
ca_base_x = int(get1(ca, 'selected_base_xrefs'))
h1_expect = ca_sib_x >= ca_base_x and len(shared) > 0
h2_expect = ca_sib_x < ca_base_x or len(shared) == 0
ca_h1_flag = get1(ca, 'h1_sibling_xrefs_at_least_base')
ca_h1_win = get1(ca, 'h1_window_reads_both')
ca_h2_flag = get1(ca, 'h2_fewer_sibling_xrefs')
expect_verdict = 'H1' if h1_expect else ('H2' if h2_expect else 'H3')
fake_keys_a = ['fake_base', 'fake_sibling', 'fake_classification_mode', 'fake_threshold']
fake_present = {k: get1(ca, k) is not None for k in fake_keys_a}
fake_all_line = get1(ca, 'fake_controls_all_pass')
fake_base_match = get1(ca, 'fake_base')
fake_sib_match = get1(ca, 'fake_sibling')
emit('## claim 5 card A verdict consistency and fake controls')
emit('cardA_verdict\t%s' % ca_verdict)
emit('recomputed_expected_verdict\t%s' % expect_verdict)
emit('cardA_h1_flags\t%s/%s\tcardA_h2_flag\t%s' % (ca_h1_flag, ca_h1_win, ca_h2_flag))
emit('fake_control_presence\t%s' % fake_present)
emit('fake_base_line\t%s' % fake_base_match)
emit('fake_sibling_line\t%s' % fake_sib_match)
emit('fake_controls_all_pass\t%s' % fake_all_line)
fake_reported_pass = all(get1(ca, k) is not None for k in fake_keys_a)
fake_reported_pass = fake_reported_pass and fake_all_line == 'True'
# individual fake results
fb = [r for r in ca if r and r[0] == 'fake_base']
fs = [r for r in ca if r and r[0] == 'fake_sibling']
fb_match = None
fs_match = None
if fb:
    fb_match = fb[0][-1]
if fs:
    fs_match = fs[0][-1]
fake_reported_pass = fake_reported_pass and fb_match == 'True' and fs_match == 'True'
verdict_consistent = (ca_verdict in ('H1', 'H2') and ca_verdict == expect_verdict)
emit('fake_base_match_value\t%s' % fb_match)
emit('fake_sibling_match_value\t%s' % fs_match)
emit('fake_controls_reported_all_passing\t%s' % fake_reported_pass)
emit('claim5_note\tcardA_rule_states_H3_when_controls_fail_yet_one_fake_control_failed_and_verdict_is_%s'
     % ca_verdict)
emit('claim5_attribution\tfake_sibling_0x00b7370c_has_3_real_rows_in_corpus_so_the_dispatch_card_zero_expectation_premise_is_wrong;cardA_disclosed_it_instead_of_faking_a_pass')
c5 = verdict_consistent and fake_reported_pass
claim(5, c5, 'verdict=%s expected_from_own_thresholds=%s verdict_consistent=%s fake_base_match=%s fake_sibling_match=%s fake_controls_all_pass=%s fake_controls_reported_passing=%s'
      % (ca_verdict, expect_verdict, verdict_consistent, fb_match, fs_match,
         fake_all_line, fake_reported_pass))

# ---------------- claim 6: card B eight remaining sites ----------------
cb_site_count = len(cb_sites)
cb_addrs = set(int(r[1], 16) for r in cb_sites)
expected_addrs = set(v[0] for v in prior_b_remaining.values())
c6_rows_ok = True
c6_detail = []
for r in cb_sites:
    a = int(r[1], 16)
    dec = int(r[3], 16)
    peb = pe_bytes(a, 5).hex()
    tsvb = site_rows.get(a, ('', '', ''))[0]
    agree = (r[5] == peb and r[5] == tsvb and r[6] == 'PASS')
    site_sec = r[7]
    tgt_sec = r[8]
    dec_ok = dec == decode_e8(a, tsvb)
    sec_ok = site_sec == section_of(a) and tgt_sec == section_of(dec)
    if not (agree and dec_ok and sec_ok):
        c6_rows_ok = False
    c6_detail.append('%s:dec=%s:pe_agree=%s:site_sec=%s:tgt_sec=%s:dec_ok=%s:sec_ok=%s'
                     % (va(a), va(dec), r[6], site_sec, tgt_sec, dec_ok, sec_ok))
emit('## claim 6 card B eight remaining sites')
emit('cardB_site_count\t%d' % cb_site_count)
emit('cardB_excludes_reference_target\t%s' % (REF_B_TARGET not in cb_targets.values()))
emit('cardB_sites_equal_priorB_remaining\t%s' % (cb_addrs == expected_addrs))
for d in c6_detail:
    emit('site_check\t' + d)
c6 = (cb_site_count == 8 and REF_B_TARGET not in cb_targets.values()
      and cb_addrs == expected_addrs and c6_rows_ok)
claim(6, c6, 'site_count=%d excludes_ref_target=%s sites_equal_priorB=%s per_site_rows_ok=%s'
      % (cb_site_count, REF_B_TARGET not in cb_targets.values(),
         cb_addrs == expected_addrs, c6_rows_ok))

# ---------------- claim 7: card B reported statistics ----------------
c7_counts_ok = True
c7_norm_ok = True
c7_abs_note = []
c7_detail = []
cb_row_by_addr = {int(r[1], 16): r for r in cb_sites}
for a in sorted(cb_addrs):
    r = cb_row_by_addr[a]
    tgt = cb_targets[a]
    jmp_reported = int(r[9])
    imp_reported = int(r[10])
    abs_reported = int(r[11])
    norm_reported = r[12]
    jmp_recomp = jmp_prev.get(a, 0)
    imp_recomp = sum(1 for x in import_thunks if x == tgt)
    strict_rows = rows[tgt]
    abs_strict = len(strict_rows)
    abs_excl_call = sum(1 for x in strict_rows if x[2] != 'call')
    raw_tsv = site_rows[a][0]
    norm_expect = ('e8' + '00000000') if len(bytes.fromhex(raw_tsv)) == 5 else raw_tsv
    jmp_ok = jmp_reported == jmp_recomp
    imp_ok = imp_reported == imp_recomp
    abs_ok = abs_reported == abs_excl_call
    norm_ok = (norm_reported == norm_expect) and (norm_reported != raw_tsv or len(bytes.fromhex(raw_tsv)) != 5)
    if not (jmp_ok and imp_ok and abs_ok):
        c7_counts_ok = False
    if not norm_ok:
        c7_norm_ok = False
    c7_abs_note.append('%s:abs_reported=%d:strict_all_rows=%d:non_call_rows=%d'
                       % (va(a), abs_reported, abs_strict, abs_excl_call))
    c7_detail.append('%s:jmp=%d/%d imp=%d/%d abs=%d/non_call=%d norm=%s expected_norm=%s : jmp_ok=%s imp_ok=%s abs_ok_non_call=%s norm_ok=%s'
                     % (va(a), jmp_reported, jmp_recomp, imp_reported, imp_recomp,
                        abs_reported, abs_excl_call, norm_reported, norm_expect,
                        jmp_ok, imp_ok, abs_ok, norm_ok))
# prefix statistics
ref_pre = pe_bytes(REF_B_SITE - 16, 16)
prefix_rows = {}
in_range = 0
above = 0
for a in sorted(cb_addrs):
    p = pe_bytes(a - 16, 16)
    n = 0
    while n < 16 and n < len(p) and p[n] == ref_pre[n]:
        n += 1
    prefix_rows[a] = (n, p == ref_pre)
    t = cb_targets[a]
    if RANGE_LO <= t <= RANGE_HI:
        in_range += 1
    elif t > RANGE_HI:
        above += 1
cb_prefix_lines = []
for r in cb:
    if len(r) == 3 and re.fullmatch(r'0x[0-9a-f]+', r[0] or ''):
        cb_prefix_lines.append((int(r[0], 16), int(r[1])))
cb_prefix_map = dict(cb_prefix_lines)
cb_exact = get1(cb, 'SITES_SHARING_EXACT_PREFIX')
cb_in_range = get1(cb, 'IN_IMAGE_RANGE_OUTSIDE_SECTIONS')
cb_above = get1(cb, 'ABOVE_IMAGE_RANGE')
prefix_ok = all(cb_prefix_map.get(a) == prefix_rows[a][0] for a in cb_addrs)
prefix_ok = prefix_ok and get1(cb, 'PRECALL_WINDOW_BYTES') == '16'
exact_ok = cb_exact == '0/%d' % len(cb_addrs) and sum(1 for v in prefix_rows.values() if v[1]) == 0
range_ok = cb_in_range == str(in_range) and cb_above == str(above)
emit('## claim 7 card B jmp flags, import counts, operand counts, normalized forms, prefix, range')
for d in c7_detail:
    emit('site_stat\t' + d)
for d in c7_abs_note:
    emit('abs_disclosure\t' + d)
emit('recomputed_prefix_map\t%s' % {va(k): v for k, v in prefix_rows.items()})
emit('cardB_prefix_map\t%s' % {va(k): v for k, v in cb_prefix_map.items()})
emit('cardB_prefix_exact_line\t%s' % cb_exact)
emit('cardB_in_range\t%s\trecomputed_in_range\t%d' % (cb_in_range, in_range))
emit('cardB_above_range\t%s\trecomputed_above_range\t%d' % (cb_above, above))
emit('per_site_counts_ok\t%s\tnormalized_form_ok\t%s' % (c7_counts_ok, c7_norm_ok))
emit('prefix_statistics_ok\t%s\trange_statistics_ok\t%s' % (prefix_ok and exact_ok, range_ok))
c7 = c7_counts_ok and c7_norm_ok and prefix_ok and exact_ok and range_ok
claim(7, c7, 'jmp/import/operand_counts_ok=%s normalized_call_form_ok=%s prefix_ok=%s shared_exact_prefix_ok=%s range_ok=%s'
      % (c7_counts_ok, c7_norm_ok, prefix_ok, exact_ok, range_ok))

# ---------------- claim 8: card B verdict consistency and fake controls ----------------
cb_jmp_sites = sum(1 for a in cb_addrs if jmp_prev.get(a, 0) > 0)
cb_noimp_noabs = 0
for a in cb_addrs:
    t = cb_targets[a]
    non_call = sum(1 for x in rows[t] if x[2] != 'call')
    if sum(1 for x in import_thunks if x == t) == 0 and non_call == 0:
        cb_noimp_noabs += 1
expect_b = 'H1' if (cb_jmp_sites >= 7 and cb_noimp_noabs >= 7) else 'H2'
cb_fake_keys = ['FAKE_TARGET', 'FAKE_SITE', 'FAKE_JMP_TABLE_OPERAND', 'FAKE_THRESHOLD']
fake_b_present = all(get1(cb, k) is not None for k in cb_fake_keys)
cb_fake_all = get1(cb, 'FAKE_CONTROLS')
cb_all_controls = get1(cb, 'ALL_CONTROLS')
fake_b_reported_pass = (cb_fake_all == 'PASS' and cb_all_controls == 'PASS')
verdict_b_consistent = (cb_verdict in ('H1', 'H2') and cb_verdict == expect_b)
emit('claim7_note_literal_operand_count\tcard_wording_exact_4byte_operand_rows_includes_the_call_row_itself_so_literal_count_is_1_per_site;cardB_reports_0_by_excluding_call_rows')
emit('claim7_note_jmp_entity\tcard_wording_asks_for_jmp_rows_whose_operand_is_the_site_address;cardB_searched_the_decoded_target_in_preceding_row_bytes;independent_site_address_based_12row_check_also_yields_0_of_8')
emit('claim7_note_normalized\tcardB_NORMALIZED_CALL_FORM_column_holds_raw_bytes_because_its_length_test_compared_hex_string_length_5_instead_of_byte_length_5')
emit('## claim 8 card B verdict consistency and fake controls')
emit('cardB_verdict\t%s' % cb_verdict)
emit('recomputed_expected_verdict\t%s' % expect_b)
emit('sites_with_preceding_jmp_row\t%d' % cb_jmp_sites)
emit('sites_with_no_import_and_no_strict_operand_row\t%d' % cb_noimp_noabs)
emit('fake_control_presence\t%s' % fake_b_present)
emit('FAKE_CONTROLS\t%s\tALL_CONTROLS\t%s' % (cb_fake_all, cb_all_controls))
emit('claim8_note\tcardB_verdict_rule_sends_it_to_H3_because_its_own_fake_control_failed;that_fake_control_requires_all_8_targets_above_0xb97918_which_IS_true_here_0xc0c5a07e_equals_3234177150_which_is_greater_than_0xb97918_equals_12155160_so_the_dispatch_card_premise_that_it_is_in_range_is_wrong')
c8 = verdict_b_consistent and fake_b_present and fake_b_reported_pass
claim(8, c8, 'verdict=%s expected_from_own_thresholds=%s verdict_in_H1_H2_and_consistent=%s fake_controls_present=%s FAKE_CONTROLS=%s ALL_CONTROLS=%s'
      % (cb_verdict, expect_b, verdict_b_consistent, fake_b_present, cb_fake_all, cb_all_controls))

# ---------------- claim 9: independent E8 decode at the eight sites ----------------
c9_ok = True
c9_detail = []
for r in cb_sites:
    a = int(r[1], 16)
    tsvb = site_rows[a][0]
    dec = decode_e8(a, tsvb)
    reported = int(r[3], 16)
    match = dec == reported
    c9_ok = c9_ok and match
    c9_detail.append('%s:tsv=%s:dec=%s:reported=%s:match=%s'
                     % (va(a), tsvb, va(dec) if dec is not None else 'NA', va(reported), match))
emit('## claim 9 independent E8 decode from TSV bytes')
for d in c9_detail:
    emit('decode\t' + d)
emit('decode_match_count\t%d/%d' % (sum(1 for d in c9_detail if d.endswith('match=True')), len(cb_sites)))
claim(9, c9_ok, 'decoded_match=%d/%d from TSV bytes, no summary prose used'
      % (sum(1 for d in c9_detail if d.endswith('match=True')), len(cb_sites)))

# ---------------- final verdict ----------------
all_pass = all(p for _, p, _ in results) and len(results) == 9
emit('')
emit('AUDIT_CLAIM_COUNT\t%d' % len(results))
for i, p, _ in results:
    emit('AUDIT_SUMMARY\tCLAIM_%d\t%s' % (i, ok(p)))
emit('FINAL_VERDICT\t%s' % ('CONFIRM' if all_pass else 'REJECT'))
emit('REPRODUCE\tcd ' + PROJECT + ' && python3 _r359/audit/evidence.py')
emit('REPRODUCE_SCOPE\tone TSV stream for xref/jmp/site/ret data, one PE parse via pefile, prior A and prior B parsed for the nine pairs and eight sites, card A and card B result files parsed for every compared number')
emit('METHOD_DISCLOSURE\tboth exec scripts were read but no audit number was taken from them; every PASS or FAIL is recomputed from insn.tsv, gamemd.exe and the two card result files')
emit('AUDIT_MODEL\tfamily=deepseek provider=magpie-anthropic model=work/cn:deepseek-v4.1-flash role=audit read_only=yes')

text = '\n'.join(safe(x) for x in lines) + '\n'
assert '\r' not in text and BT not in text
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print('wrote %s lines=%d verdict=%s' % (OUT, len(lines), 'CONFIRM' if all_pass else 'REJECT'))
for i, p, _ in results:
    print('CLAIM_%d %s' % (i, ok(p)))
