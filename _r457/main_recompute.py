#!/usr/bin/env python3
"""R457 main-session recompute (rule D): static anchors, control flow, C11 windows/gate pins.
All reads only; writes nothing outside stdout.
"""
import hashlib
import os
import sys

BASE = '/home/t628/projects/ra2-campaign-forge'
R14 = BASE + '/lead/next_re_20261117_r14'
EXE = BASE + '/ra2bench/gamemd.exe'
sys.path.insert(0, R14)

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import recheck_verify as rv

PASSES = []
FAILS = []

def check(name, got, want):
    ok = got == want
    (PASSES if ok else FAILS).append((name, got, want))
    print('%-4s %-42s got=%r want=%r' % ('PASS' if ok else 'FAIL', name, got, want))

data = open(EXE, 'rb').read()
pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
sec = pe.sections[0]
va0 = ib + sec.VirtualAddress
raw = sec.PointerToRawData
text = data[raw:raw + sec.Misc_VirtualSize]

check('EXE_SHA256', hashlib.sha256(data).hexdigest(),
      '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
check('.text_SHA256', hashlib.sha256(text).hexdigest(),
      'bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e')
check('imagebase', hex(ib), '0x400000')
check('.text_VA', hex(va0), '0x401000')

def off(va):
    return raw + va - va0

print('\n=== ANCHORS ===')
anchors = {
    0x7CF821: '894df0', 0x7CF97A: '8b4df0', 0x7CF97D: '8d0cf9',
    0x7CF986: '8b4df0', 0x7CF989: '8d0cf9', 0x7CF980: '8b4904',
    0x7CF983: '894a04', 0x7CF98C: '894a08', 0x7CF98F: '895104',
    0x7CF992: '8b4a04', 0x7CF995: '895108', 0x7CF998: '8b4a04',
    0x7CF99B: '3b4a08', 0x7CF99E: '7563', 0x7CF9A0: '8a4c0704',
    0x7CF9A4: '83ff20', 0x7CF9A7: '884d0f', 0x7CF9AA: 'fec1',
    0x7CF9AC: '884c0704', 0x7CF9B0: '7325', 0x7CF9B2: '807d0f00',
    0x7CF9B6: '750e', 0x7CF9C4: '0919', 0x7CF9D3: '0918',
    0x7CF9EA: '095904', 0x7CF9FE: '0938', 0x7CFA00: '8b5df4',
    0x7CFA03: '8b45f0', 0x7CFA06: '891a', 0x7CFA08: '895c13fc',
    0x7CFA0C: 'ff08', 0x7CFA0E: '0f85fa000000',
}
for va, hx in anchors.items():
    b = bytes.fromhex(hx)
    here = data[off(va):off(va) + len(b)].hex() == hx
    wrong1 = data[off(va) + 1:off(va) + 1 + len(b)] == b
    check('anchor@%08X' % va, (here, wrong1), (True, False))
for hx in ['deadbeef', 'deadbeeffadedeaf', '894f05', '8a4c0705']:
    check('control_%s' % hx, (text.count(bytes.fromhex(hx)), data.count(bytes.fromhex(hx))), (0, 0))
for va, hx, n in [(0x7CF821, '894df0', 5), (0x7CF97D, '8d0cf9', 4),
                  (0x7CF97A, '8b4df0', 31), (0x7CF9A0, '8a4c0704', 2),
                  (0x7CF9AC, '884c0704', 2), (0x7CFA06, '891a', 35),
                  (0x7CFA0C, 'ff08', 151)]:
    check('text_count_%s' % hx, text.count(bytes.fromhex(hx)), n)

print('\n=== LOCAL CONTROL FLOW ===')
md = Cs(CS_ARCH_X86, CS_MODE_32)
local = list(md.disasm(data[off(0x7CF980):off(0x7CFA10)], 0x7CF980))
by_addr = {i.address: i for i in local}
jumps = [(i.address, i.mnemonic, i.op_str) for i in local if i.mnemonic.startswith('j')]
print('jumps:')
for j in jumps:
    print('  %08X %s %s' % j)
check('jump_count_0x7CF980_0x7CFA10', len(jumps), 5)
check('cmp_at_0x7CF99B', by_addr[0x7CF99B].op_str, 'ecx, dword ptr [edx + 8]')
check('jne_at_0x7CF99E', by_addr[0x7CF99E].op_str, '0x7cfa03')
or_writes = [i.address for i in local if i.mnemonic == 'or' and i.op_str.startswith('dword ptr')]
check('dword_or_writes', or_writes, [0x7CF9C4, 0x7CF9D3, 0x7CF9EA, 0x7CF9FE])
byte_ops = [(i.address, i.mnemonic, i.op_str) for i in local if 0x7CF9A0 <= i.address <= 0x7CF9AC]
check('byte_counter_ops', byte_ops,
      [(0x7CF9A0, 'mov', 'cl, byte ptr [edi + eax + 4]'),
       (0x7CF9A4, 'cmp', 'edi, 0x20'),
       (0x7CF9A7, 'mov', 'byte ptr [ebp + 0xf], cl'),
       (0x7CF9AA, 'inc', 'cl'),
       (0x7CF9AC, 'mov', 'byte ptr [edi + eax + 4], cl')])

# Direct-call census: byte-level E8 rel32 candidates, each confirmed by a locally
# aligned linear disassembly window. Avoids disasm_lite chunk-start misalignment.
raw_hits = []
for k in range(len(text) - 5):
    if text[k] != 0xE8:
        continue
    rel = int.from_bytes(text[k + 1:k + 5], 'little', signed=True)
    if va0 + k + 5 + rel == 0x7CF7E8:
        raw_hits.append((k, va0 + k))
confirmed = []
for k, va in raw_hits:
    lo = max(0, k - 16)
    ins = list(md.disasm(data[raw + lo:raw + k + 5], va0 + lo))
    if any(i.address == va and i.mnemonic == 'call' and i.op_str.strip().lower().lstrip('0x') == '7cf7e8'
           for i in ins):
        confirmed.append(hex(va))
check('raw_E8_rel32_candidates', len(raw_hits), 3)
check('direct_xrefs_to_0x7CF7E8', confirmed, ['0x7c9406', '0x7d0fd8', '0x7d101c'])

print('\n=== C11 WINDOWS AND PIN IMPLICATIONS ===')
rows = {}
for line in open(R14 + '/DISC_RECHECK.tsv', encoding='utf-8'):
    r = line.rstrip('\n').split('\t')
    if len(r) == 7 and r[0].strip().isdigit():
        rows[int(r[0])] = r
ids = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
check('C11_LANDABLE_ids', sorted(ids), [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28])
min_windows = {}
for n in ids:
    r = rows[n]
    est_at = rv._load_establish()[n][1]
    cand = sorted(k for k, w in rv.ROUND_WINDOWS.items() if w[0] > est_at)
    k = cand[0]
    w0, w1 = rv.ROUND_WINDOWS[k][0], rv.ROUND_WINDOWS[k][1]
    anchor = 'sha256:' + hashlib.sha256(r[3].encode('utf-8')).hexdigest()
    prod = r[4].strip().replace('\\', '/')
    exists = os.path.isfile(os.path.join(BASE, prod))
    min_windows[n] = (k, w0.isoformat(), w1.isoformat(), anchor, exists, r[6].strip())
    print('id=%2d minR=%d at=%s product=%s col7=%s' % (n, k, w1.isoformat(), exists, r[6][:18]))
check('all_12_products_exist', all(v[4] for v in min_windows.values()), True)
check('all_12_claim_none', all(not v[5].startswith('有') for v in min_windows.values()), True)
check('claims_none_rows_total', sum(1 for r in rows.values() if not r[6].strip().startswith('有')), 19)
check('claims_you_rows_total', sum(1 for r in rows.values() if r[6].strip().startswith('有')), 12)
check('frozen_rows_total', len(rv._load_establish()), 28)
check('round_windows_count', len(rv.ROUND_WINDOWS), 28)
check('window_widening_selfcheck', rv._widening_selfcheck()[0], True)

print('\n=== GATE RECHECK VERIFIER NEGATIVE/COVERAGE ===')
# Exercise the verifier on the 12 rows using in-memory rows with a tempfile-produced
# self-description line; never touches the real product files.
import tempfile
ok_count = 0
neg_count = 0
for n in ids:
    r = rows[n]
    k, w0, w1, anchor, exists, _ = min_windows[n]
    good = ('DISC_RECHECK discipline=%d round=R%03d at=%s anchors=%s conclusion=PASS'
            % (n, k, w1, anchor))
    with tempfile.TemporaryDirectory() as td:
        tp = os.path.join(td, 'product.txt')
        open(tp, 'w', encoding='utf-8').write(good + '\n')
        testrow = list(r)
        testrow[4] = tp
        ok, detail = rv.verify_recheck_line(BASE, testrow)
        if ok:
            ok_count += 1
        else:
            print('VERIFY_NEG id=%d detail=%s' % (n, detail))
        # negative controls: wrong at, wrong anchors, wrong conclusion
        for bad_line in [
            good.replace('at=' + w1, 'at=2026-11-22T00:00:00+08:00'),
            good.replace(anchor, 'sha256:' + '0' * 64),
            good.replace('conclusion=PASS', 'conclusion=MAYBE'),
        ]:
            open(tp, 'w', encoding='utf-8').write(bad_line + '\n')
            ok2, _ = rv.verify_recheck_line(BASE, testrow)
            if not ok2:
                neg_count += 1
check('temp_verify_pass_count', ok_count, 12)
check('temp_verify_negative_rejects', neg_count, 36)

print('\n=== SUMMARY ===')
print('PASSES', len(PASSES), 'FAILS', len(FAILS))
for f in FAILS:
    print('FAILED', f)
sys.exit(1 if FAILS else 0)
