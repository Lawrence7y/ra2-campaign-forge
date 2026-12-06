import hashlib
import json
import os
import re
import struct

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUT = os.path.join(ROOT, '_r323j', 'lead', 'verify.txt')
A_RES = os.path.join(ROOT, '_r323j', 'cardA', 'result.txt')
A_SUM = os.path.join(ROOT, '_r323j', 'cardA', 'SUMMARY_A.md')
A_SCR = os.path.join(ROOT, '_r323j', 'cardA', 'evidence.py')
A_OUT = os.path.join(ROOT, '_r323j', 'cardA', 'stdout.txt')
B_RES = os.path.join(ROOT, '_r323j', 'cardB', 'result.txt')
B_SUM = os.path.join(ROOT, '_r323j', 'cardB', 'SUMMARY_B.md')
B_SCR = os.path.join(ROOT, '_r323j', 'cardB', 'evidence.py')
IMAGE_BASE = 0x400000

EXPECT = {
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'sym': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
    'a_scr': '0f5cb998f9fff460504bcf66d597b5cd2b642bdb35ca4f7c39b99b7eab1a068a',
    'a_res': '1f8ffe27f2ec31ad35daa4dfa8e97f4da15c3f300abb7099efb12f4755e015c8',
    'a_sum': '45ca130ff638db7946541d12038e6047d231dba537b1b241fe59b1c5c5a15007',
    'b_scr': 'd36d4fdb542ae41aba85e0f3cdecac347bf1790f2066f2934e5a9e2fc4b5729e',
    'b_res': '09cb6863446b33c765d804a51551264a1dfef6b9e130c9233fc2674bd731c3fd',
    'b_sum': '0cde8b4aaac46a5ef78cc0b4ae34f49647c55b1256f24aeb68f7b6105af9c65b',
}

VT_M = 0x7ed8e4
VT_B = 0x7ee258
OBJ_M = 0x7ed8e0
OBJ_B = 0x7ee254
VF_M = [0x5ac270, 0x597a30, 0x597760, 0x597d50, 0x597d60, 0x597f80, 0x597fa0, 0x597fc0, 0x597fe0]
VF_B = [0x5c10d0, 0x5c1090, 0x5c10b0]
ANCHORS = [0x597a2b, 0x597755, 0x597d5a, 0x5c13ca]
EXACT_STARTS = [0x597760, 0x597a30, 0x597d60, 0x5c10d0]
INSTALL_SITES = [0x5956cb, 0x5c1024, 0x5c1067]
FAKE_SET = [0x597756, 0x597a2c, 0x597d5b, 0x5c13cb]
CORR_FAKE = 0x5c13cd
FAKE_GLOBAL = 0x87cb90
POS_VPTR_REF = 0x7ed94c
POS_VPTR_SITE = 0x595cf4


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def pe_sections(path):
    data = open(path, 'rb').read()
    off = struct.unpack_from('<I', data, 0x3c)[0]
    nsec = struct.unpack_from('<H', data, off + 6)[0]
    optsz = struct.unpack_from('<H', data, off + 20)[0]
    secbase = off + 24 + optsz
    secs = []
    for i in range(nsec):
        o = secbase + 40 * i
        vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', data, o + 8)
        secs.append((vaddr, vsize, rsize, raddr))
    return data, secs


def read_va(data, secs, va, n):
    rva = va - IMAGE_BASE
    for vaddr, vsize, rsize, raddr in secs:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            off = raddr + (rva - vaddr)
            return data[off:off + n]
    return b''


def u32(data, secs, va):
    b = read_va(data, secs, va, 4)
    return struct.unpack_from('<I', b, 0)[0] if len(b) == 4 else None


checks = []


def chk(name, cond, detail):
    checks.append((name, bool(cond), str(detail)))


hashes = {
    'tsv': sha(TSV),
    'pe': sha(PE),
    'sym': sha(SYM),
    'a_scr': sha(A_SCR),
    'a_res': sha(A_RES),
    'a_sum': sha(A_SUM),
    'a_out': sha(A_OUT),
    'b_scr': sha(B_SCR),
    'b_res': sha(B_RES),
    'b_sum': sha(B_SUM),
}
for key in EXPECT:
    chk('hash_' + key, hashes[key] == EXPECT[key], hashes[key])
chk('cardA_stdout_equals_result', hashes['a_out'] == hashes['a_res'], hashes['a_out'])

sym = json.load(open(SYM, 'r'))
classes = sym['classes']
m_info = classes['MapSeedClass']
b_info = classes['MultiplayerBattleTeam']
chk('sym_mapseed_vtable', int(m_info['vtable_va'], 16) == VT_M, m_info['vtable_va'])
chk('sym_mbt_vtable', int(b_info['vtable_va'], 16) == VT_B, b_info['vtable_va'])
chk('sym_mapseed_vfuncs', [int(x, 16) for x in m_info['vfuncs']] == VF_M, len(VF_M))
chk('sym_mbt_vfuncs', [int(x, 16) for x in b_info['vfuncs']] == VF_B, len(VF_B))

pe_data, secs = pe_sections(PE)
chk('pe_vt_m_slot0', u32(pe_data, secs, VT_M) == 0x5ac270, hex(u32(pe_data, secs, VT_M)))
chk('pe_vt_m_slot1', u32(pe_data, secs, VT_M + 4) == 0x597a30, hex(u32(pe_data, secs, VT_M + 4)))
chk('pe_vt_b_slot0', u32(pe_data, secs, VT_B) == 0x5c10d0, hex(u32(pe_data, secs, VT_B)))
chk('pe_vt_m_obj', u32(pe_data, secs, VT_M - 4) == 0x805940, hex(u32(pe_data, secs, VT_M - 4)))
chk('pe_vt_b_obj', u32(pe_data, secs, VT_B - 4) == 0x8060f0, hex(u32(pe_data, secs, VT_B - 4)))
m_slots = [u32(pe_data, secs, VT_M + 4 * i) for i in range(len(VF_M))]
b_slots = [u32(pe_data, secs, VT_B + 4 * i) for i in range(len(VF_B))]
chk('pe_mapseed_all_slots', m_slots == VF_M, '%d/%d' % (sum(1 for x, y in zip(m_slots, VF_M) if x == y), len(VF_M)))
chk('pe_mbt_all_slots', b_slots == VF_B, '%d/%d' % (sum(1 for x, y in zip(b_slots, VF_B) if x == y), len(VF_B)))

near_bytes = {}
for a in ANCHORS:
    near_bytes[a] = read_va(pe_data, secs, a, 3).hex()
chk('pe_nearby_rets', near_bytes[0x597a2b] == 'c20400' and near_bytes[0x597755] == 'c20400' and near_bytes[0x597d5a] == 'c20400' and near_bytes[0x5c13ca].startswith('c3'), near_bytes)
exact_start_bytes = {}
for a in EXACT_STARTS:
    exact_start_bytes[a] = read_va(pe_data, secs, a, 3).hex()
chk('pe_exact_starts_not_ret', all(not exact_start_bytes[a].startswith(('c2', 'c3')) for a in EXACT_STARTS), exact_start_bytes)
install_bytes = {}
for a in INSTALL_SITES:
    install_bytes[a] = read_va(pe_data, secs, a, 6).hex()
chk('pe_install_0x5956cb', install_bytes[0x5956cb] == 'c706e4d87e00', install_bytes[0x5956cb])
chk('pe_install_0x5c1024', install_bytes[0x5c1024] == 'c70658e27e00', install_bytes[0x5c1024])
chk('pe_install_0x5c1067', install_bytes[0x5c1067] == 'c70658e27e00', install_bytes[0x5c1067])

TOKEN_WATCH = {VT_M, VT_B, OBJ_M, OBJ_B, POS_VPTR_REF, FAKE_GLOBAL, CORR_FAKE}
TOKEN_WATCH.update(VF_M)
TOKEN_WATCH.update(VF_B)
TOKEN_WATCH.update(ANCHORS)
TOKEN_WATCH.update(FAKE_SET)
RAW_WATCH = {VT_M, VT_B}
RAW_WATCH.update(VF_M)
RAW_WATCH.update(VF_B)
RAW_WATCH.update(ANCHORS)
raw_patterns = {v: struct.pack('<I', v) for v in RAW_WATCH}
token_hits = {v: [] for v in TOKEN_WATCH}
raw_hits = {v: [] for v in RAW_WATCH}
xfer_targets = set(EXACT_STARTS + ANCHORS + INSTALL_SITES)
xfer_hits = {v: [] for v in xfer_targets}
body_end = {}
body_start_row = {}
rows_total = 0
e8e9_total = 0
re_hex = re.compile(r'(?<![0-9a-f])0x([0-9a-f]{6,8})(?![0-9a-f])', re.I)

with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        try:
            bs = bytes.fromhex(p[1])
        except ValueError:
            continue
        mn, ops = p[2], p[3]
        rows_total += 1
        for tok in re_hex.findall(ops):
            v = int(tok, 16)
            if v in TOKEN_WATCH:
                token_hits[v].append((a, bs.hex(), mn, ops))
        for v, pat in raw_patterns.items():
            start = 0
            while True:
                idx = bs.find(pat, start)
                if idx < 0:
                    break
                raw_hits[v].append(a)
                start = idx + 1
        if bs and bs[0] in (0xe8, 0xe9) and len(bs) == 5:
            e8e9_total += 1
            target = a + 5 + struct.unpack_from('<i', bs, 1)[0]
            if target in xfer_hits:
                xfer_hits[target].append((a, bs.hex(), mn))
        for s in EXACT_STARTS:
            if a >= s and s not in body_end and mn in ('ret', 'retn'):
                body_end[s] = a
                body_start_row[s] = (a, bs.hex(), mn, ops)

chk('tsv_rows', rows_total == 1392706, rows_total)
chk('tsv_e8e9_total', e8e9_total == 71538, e8e9_total)
chk('dec_vt_m_count', len(token_hits[VT_M]) == 1, token_hits[VT_M])
chk('dec_vt_b_count', len(token_hits[VT_B]) == 2, token_hits[VT_B])
chk('dec_vf_counts_zero', all(len(token_hits[v]) == 0 for v in VF_M + VF_B), [len(token_hits[v]) for v in VF_M + VF_B])
chk('dec_anchor_counts_zero', all(len(token_hits[v]) == 0 for v in ANCHORS), [len(token_hits[v]) for v in ANCHORS])
chk('raw_vt_m_count', len(raw_hits[VT_M]) == 1, raw_hits[VT_M])
chk('raw_vt_b_count', len(raw_hits[VT_B]) == 2, raw_hits[VT_B])
chk('raw_vf_counts_zero', all(len(raw_hits[v]) == 0 for v in VF_M + VF_B), [len(raw_hits[v]) for v in VF_M + VF_B])
chk('raw_anchor_counts_zero', all(len(raw_hits[v]) == 0 for v in ANCHORS), [len(raw_hits[v]) for v in ANCHORS])
chk('dec_install_0x5956cb', any(a == 0x5956cb for a, b, m, o in token_hits[VT_M]), True)
chk('dec_install_0x5c1024', any(a == 0x5c1024 for a, b, m, o in token_hits[VT_B]), True)
chk('dec_install_0x5c1067', any(a == 0x5c1067 for a, b, m, o in token_hits[VT_B]), True)
chk('pos_vptr_ref_present', len(token_hits[POS_VPTR_REF]) == 1 and token_hits[POS_VPTR_REF][0][0] == POS_VPTR_SITE, (POS_VPTR_REF, len(token_hits[POS_VPTR_REF]), token_hits[POS_VPTR_REF][:1]))
chk('fake_global_zero', len(token_hits[FAKE_GLOBAL]) == 0, len(token_hits[FAKE_GLOBAL]))
for i, v in enumerate(FAKE_SET[:3]):
    chk('fake_zero_%d' % i, len(token_hits[v]) == 0, len(token_hits[v]))
chk('cardA_negb_reproduced', len(token_hits[0x5c13cb]) == 1, token_hits[0x5c13cb])
chk('corrected_fake_zero', len(token_hits[CORR_FAKE]) == 0, len(token_hits[CORR_FAKE]))
chk('xfer_vfuncs_zero', all(len(xfer_hits[v]) == 0 for v in EXACT_STARTS), [len(xfer_hits[v]) for v in EXACT_STARTS])
chk('xfer_anchors_zero', all(len(xfer_hits[v]) == 0 for v in ANCHORS), [len(xfer_hits[v]) for v in ANCHORS])
chk('xfer_install_zero', all(len(xfer_hits[v]) == 0 for v in INSTALL_SITES), [len(xfer_hits[v]) for v in INSTALL_SITES])

body_ranges = {s: (s, body_end[s]) for s in EXACT_STARTS if s in body_end}
chk('four_body_ends_found', len(body_ranges) == 4, sorted(hex(v) for v in body_end.values()))
body_stats = {s: {'rows': 0, 'bytes': 0, 'calls': 0, 'indirect': 0, 'vptr_dec': 0, 'vptr_raw': 0, 'fake': 0} for s in EXACT_STARTS}
branch_negb = []
vptr_sets = {VT_M, VT_B, OBJ_M, OBJ_B}
raw_vptr_patterns = [struct.pack('<I', v) for v in vptr_sets]
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        try:
            bs = bytes.fromhex(p[1])
        except ValueError:
            continue
        mn, ops = p[2], p[3]
        if a == 0x5c138a and mn == 'jne' and '0x5c13cb' in ops:
            branch_negb.append((a, bs.hex(), mn, ops))
        for s, (lo, hi) in body_ranges.items():
            if lo <= a <= hi:
                st = body_stats[s]
                st['rows'] += 1
                st['bytes'] += len(bs)
                if mn == 'call':
                    st['calls'] += 1
                    if not re.fullmatch(r'0x[0-9a-f]+', ops, re.I):
                        st['indirect'] += 1
                if mn == 'jmp' and not re.fullmatch(r'0x[0-9a-f]+', ops, re.I):
                    st['indirect'] += 1
                for tok in re_hex.findall(ops):
                    if int(tok, 16) in vptr_sets:
                        st['vptr_dec'] += 1
                    if int(tok, 16) == FAKE_GLOBAL:
                        st['fake'] += 1
                if any(pat in bs for pat in raw_vptr_patterns):
                    st['vptr_raw'] += 1
chk('cardA_negb_branch_reproduced', len(branch_negb) == 1, branch_negb)
expect_body = {
    0x597760: (185, 663, 0x5979f4, 'c20800'),
    0x597a30: (185, 708, 0x597cf1, 'c20400'),
    0x597d60: (120, 468, 0x597f31, 'c20800'),
    0x5c10d0: (11, 30, 0x5c10eb, 'c20400'),
}
for s, (rows_exp, bytes_exp, end_exp, final_exp) in expect_body.items():
    st = body_stats[s]
    chk('body_rows_%x' % s, st['rows'] == rows_exp, st['rows'])
    chk('body_bytes_%x' % s, st['bytes'] == bytes_exp, st['bytes'])
    chk('body_end_%x' % s, body_end[s] == end_exp, hex(body_end[s]))
    chk('body_final_%x' % s, body_start_row[s][1] == final_exp, body_start_row[s][1])
    chk('body_vptr_zero_%x' % s, st['vptr_dec'] == 0 and st['vptr_raw'] == 0, (st['vptr_dec'], st['vptr_raw']))
    chk('body_indirect_zero_%x' % s, st['indirect'] == 0, st['indirect'])
    chk('body_fake_zero_%x' % s, st['fake'] == 0, st['fake'])

a_res_b = open(A_RES, 'rb').read()
b_res_b = open(B_RES, 'rb').read()
chk('a_result_lf', a_res_b.count(b'\r') == 0 and a_res_b.count(b'`') == 0, (a_res_b.count(b'\r'), a_res_b.count(b'`')))
chk('b_result_lf', b_res_b.count(b'\r') == 0 and b_res_b.count(b'`') == 0, (b_res_b.count(b'\r'), b_res_b.count(b'`')))
a_text = a_res_b.decode('utf-8')
b_text = b_res_b.decode('utf-8')
chk('a_controls_4of5', 'CONTROL_TOTAL 4/5 PASS' in a_text and 'CONTROL NEG_B_fake_addresses_zero_decoded_hits FAIL' in a_text, True)
chk('a_verdict_h1', 'DEC_EXACT_TOTAL 3 RAW_EXACT_TOTAL 3 XFER_EXACT_TOTAL 0' in a_text, True)
chk('b_controls_4of4', 'total_pass=4 total_controls=4' in b_text, True)
chk('b_verdict_h2', 'verdict=H2' in b_text and 'vptr_hits=0' in b_text, True)

lines = ['R323J lead rule-D independent recomputation', '']
for name, ok, detail in checks:
    lines.append('%s\t%s\t%s' % ('PASS' if ok else 'FAIL', name, detail))
npass = sum(1 for _, ok, _ in checks if ok)
nfail = len(checks) - npass
lines.append('TOTAL\t%d\t%d\t%d' % (len(checks), npass, nfail))
lines.append('VERDICT_A\tH1\t3 exact vtable installation sites; 0 exact vfunc transfers')
lines.append('VERDICT_B\tH2\tno stable field-level signature in four exact-entry bodies')
lines.append('LEAD_CORRECTION\tNEG_B\t0x5c13cb is a real jne target at 0x5c138a; corrected fake 0x5c13cd has zero decoded refs')
data = ('\n'.join(lines) + '\n').encode('utf-8')
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'wb') as f:
    f.write(data)
print('\n'.join(lines[-8:]))
if nfail:
    raise SystemExit(1)
