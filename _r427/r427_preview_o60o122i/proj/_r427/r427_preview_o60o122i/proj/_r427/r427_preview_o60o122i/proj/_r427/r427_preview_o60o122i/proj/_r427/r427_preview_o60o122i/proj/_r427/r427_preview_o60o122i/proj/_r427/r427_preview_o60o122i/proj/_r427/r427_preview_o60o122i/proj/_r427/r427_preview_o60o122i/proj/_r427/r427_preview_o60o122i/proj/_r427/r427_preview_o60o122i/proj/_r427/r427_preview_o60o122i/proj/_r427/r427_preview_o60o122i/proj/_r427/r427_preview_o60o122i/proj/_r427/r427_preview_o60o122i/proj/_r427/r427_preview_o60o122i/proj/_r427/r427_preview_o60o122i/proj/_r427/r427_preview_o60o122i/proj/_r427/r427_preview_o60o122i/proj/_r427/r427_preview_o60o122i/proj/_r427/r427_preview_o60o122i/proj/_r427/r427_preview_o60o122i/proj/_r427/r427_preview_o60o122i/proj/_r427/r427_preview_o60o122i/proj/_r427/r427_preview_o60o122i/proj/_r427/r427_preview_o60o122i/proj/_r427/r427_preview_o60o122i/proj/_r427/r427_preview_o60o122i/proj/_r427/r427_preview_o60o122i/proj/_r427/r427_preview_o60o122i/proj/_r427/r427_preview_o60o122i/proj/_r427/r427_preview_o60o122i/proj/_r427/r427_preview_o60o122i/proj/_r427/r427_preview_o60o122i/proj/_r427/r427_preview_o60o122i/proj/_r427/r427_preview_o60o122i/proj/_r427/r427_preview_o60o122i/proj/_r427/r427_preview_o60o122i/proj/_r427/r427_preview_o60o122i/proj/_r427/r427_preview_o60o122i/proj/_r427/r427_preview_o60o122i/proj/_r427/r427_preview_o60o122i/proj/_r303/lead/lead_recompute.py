#!/usr/bin/env python3
"""R303 lead independent recompute. One TSV streaming pass plus small PE reads.
Positive and negative controls are asserted; all numbers are measured, never estimated."""
import os, sys, re, hashlib, pefile

B = '/home/t628/projects/ra2-campaign-forge/'
TSV = B + '_r281_lead/insn.tsv'
EXE = B + 'ra2bench/gamemd.exe'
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

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

CHK = []
def ck(name, ok, detail=''):
    CHK.append((name, bool(ok), detail))
    print(('PASS' if ok else 'FAIL'), name, detail)

# --- PE byte anchors, all from prior-round established addresses ---
anchors = [
    ('A_setter_cmp',        0x7cf76c, '3df8030000'),
    ('A_setter_jbe',        0x7cf771, '7603'),
    ('A_setter_store',      0x7cf778, 'a384c58700'),
    ('A_cmp_global',        0x7d0f9a, '3b3584c58700'),
    ('A_cmp_ja',            0x7d0fa0, '7742'),
    ('A_entry_setter',      0x7cf768, '8b442404'),
    ('A_entry_comparator',  0x7d0f45, '558bec53'),
    ('B_body_count_load',   0x7cfe1c, 'a1948bb700'),
    ('B_body_base_load',    0x7cfe5f, '8b0d988bb700'),
    ('B_field_c_store',     0x7cfe9a, '89460c'),
    ('B_field_0_store',     0x7cfeb7, '893e'),
    ('B_field_4_store',     0x7cfeb9, '897e04'),
    ('B_count_inc',         0x7cfebc, 'ff05948bb700'),
    ('B_ret_esi',           0x7cfec8, '8bc6'),
]
for name, va, hx in anchors:
    got = rb(va, len(hx) // 2)
    ck(name, got is not None and got.hex() == hx, got.hex() if got else 'UNMAPPED')

HEX = re.compile(r'0[xX]([0-9a-fA-F]+)')
def toks(ops):
    out = set()
    for h in HEX.findall(ops):
        try:
            out.add(int(h, 16))
        except ValueError:
            pass
    return out

n = 0
fake_585_refs = 0
fake_1d_calls = 0
refs_87c584 = 0
calls_to_targets = []
window = {}
# R302 established first ret 0x7cf775 makes 0x7cf768 a 14-byte leaf setter;
# 0x7d0f45 first ret is 0x7d107c. Use the true leaf boundary, not a broad window.
SETTER_LO, SETTER_HI = 0x7cf768, 0x7cf776
CMP_LO, CMP_HI = 0x7d0f45, 0x7d107d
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
        m, ops, b = p[2], p[3], p[1]
        t = toks(ops)
        if 0x87c585 in t:
            fake_585_refs += 1
        if 0x87c584 in t:
            refs_87c584 += 1
        if m == 'call' and ops.startswith('0x'):
            try:
                tgt = int(ops, 16)
                if tgt == 0x7cfe1d:
                    fake_1d_calls += 1
                if SETTER_LO <= tgt < SETTER_HI or CMP_LO <= tgt < CMP_HI:
                    calls_to_targets.append((a, b, tgt))
            except ValueError:
                pass
        if 0x7cfda0 <= a < 0x7cff40 or 0x7cf768 - 0x80 <= a < 0x7cf768 + 0x80 or 0x7d0f45 - 0x80 <= a < 0x7d0f45 + 0x80:
            window[a] = (b, m, ops)

ck('tsv_rows_1392706', n == 1392706, str(n))
ck('fake_87c585_zero_refs', fake_585_refs == 0, str(fake_585_refs))
ck('fake_7cfe1d_zero_calls', fake_1d_calls == 0, str(fake_1d_calls))
ck('global_87c584_referenced', refs_87c584 >= 2, str(refs_87c584))
need = [0x7cf768, 0x7cf76c, 0x7cf771, 0x7cf778, 0x7d0f45, 0x7d0f9a, 0x7d0fa0,
        0x7cfdf5, 0x7cfdfb, 0x7cfe08, 0x7cfe1c, 0x7cfe5f, 0x7cfe9a, 0x7cfeb7,
        0x7cfeb9, 0x7cfebc, 0x7cfec8, 0x7cfecc]
ck('window_rows_present', all(a in window for a in need), 'window=%d' % len(window))
mismatch = []
for a, (b, m, o) in window.items():
    try:
        bb = bytes.fromhex(b)
    except ValueError:
        continue
    pb = rb(a, len(bb))
    if pb is None or pb != bb:
        mismatch.append(hex(a))
ck('tsv_pe_window_bytes', not mismatch, 'mismatch=' + str(mismatch[:8]))
ck('sha_tsv', sha(TSV) == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', sha(TSV))
ck('sha_exe', sha(EXE) == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha(EXE))

print('TSV_CALLS_TO_RANGES', len(calls_to_targets))
for a, b, tgt in sorted(calls_to_targets):
    print('CALL_SITE', hex(a), b, 'TARGET', hex(tgt))
print('CHECKS', len(CHK), 'PASS', sum(x[1] for x in CHK), 'FAIL', sum(not x[1] for x in CHK))
sys.exit(0 if all(x[1] for x in CHK) else 1)
