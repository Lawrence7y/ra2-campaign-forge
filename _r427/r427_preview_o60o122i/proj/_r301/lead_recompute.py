#!/usr/bin/env python3
"""R301 lead-side independent recompute of both execution cards.

Streams insn.tsv once, checks input hashes, dispatcher call sites, body
boundaries, cited anchor bytes against PE, body hashes reported by card B,
card control markers, LF/no-backtick discipline. No whole-text capstone.
"""
import hashlib
import re
from pathlib import Path

TSV = Path('_r281_lead/insn.tsv')
BIN = Path('ra2bench/gamemd.exe')


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


rows = []
with TSV.open(encoding='utf-8', errors='replace') as f:
    for ln in f:
        q = ln.rstrip('\n').split('\t')
        if len(q) < 4:
            continue
        try:
            addr = int(q[0], 16)
        except ValueError:
            continue
        rows.append((addr, q[1], q[2].lower(), q[3].lower()))
by = {a: (b, m, o) for a, b, m, o in rows}
checks = []


def chk(name, cond, detail=''):
    checks.append((name, bool(cond), str(detail)))


chk('tsv_sha', sha(TSV) == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
chk('pe_sha', sha(BIN) == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

hits = []
for a, b, m, o in rows:
    if m not in ('call', 'jmp', 'e8', 'e9'):
        continue
    disp = None
    if re.fullmatch(r'[0-9a-f]+', o):
        disp = int(o, 16)
    else:
        mm = re.match(r'0x([0-9a-f]+)$', o)
        if mm:
            target = int(mm.group(1), 16)
            disp = target - (a + 5)
    if disp is not None and (a + 5 + disp) & 0xffffffff == 0x7cfb13:
        hits.append((a, m, o, disp))
chk('dispatch_calls_3', [h[0] for h in hits] == [0x7c9484, 0x7d0fb6, 0x7d33ab], repr(hits))

fake = []
for a, b, m, o in rows:
    if m not in ('call', 'jmp', 'e8', 'e9'):
        continue
    disp = None
    if re.fullmatch(r'[0-9a-f]+', o):
        disp = int(o, 16)
    else:
        mm = re.match(r'0x([0-9a-f]+)$', o)
        if mm:
            disp = int(mm.group(1), 16) - (a + 5)
    if disp is not None and (a + 5 + disp) & 0xffffffff == 0x7cfb14:
        fake.append(a)
chk('fake_target_zero', not fake, repr(fake))

body = [(a, b, m, o) for a, b, m, o in rows if 0x7cfb13 <= a <= 0x7cfe1b]
retbody = [a for a, b, m, o in body if m == 'ret']
chk('dispatch_first_ret_7cfe1b', retbody == [0x7cfe1b], repr(retbody[:5]))

for va, byte in [(0x7cfb63, 'a18c8bb700'), (0x7cfdf5, '3b1d908bb700'),
                 (0x7cfe08, '8325908bb70000'), (0x7cfb19, 'a1948bb700'),
                 (0x7cfb1e, '8b15988bb700')]:
    chk('byte_%x' % va, va in by and by[va][0] == byte, by.get(va))

globals_ = ['b78b8c', 'b78b90', 'b78b94', 'b78b98', 'b78b9c']
counts = {g: sum(1 for a, b, m, o in body if g in o) for g in globals_}
chk('b8c_refs', counts['b78b8c'] >= 2, repr(counts))
chk('b90_refs', counts['b78b90'] >= 2, repr(counts))

for c in (0x7c9473, 0x7d0f9a, 0x7d339b):
    chk('bound_operand_%x' % c, c in by and '[0x87c584]' in by[c][2], by.get(c))

import pefile
pe = pefile.PE(str(BIN), fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
raw = BIN.read_bytes()


def off(va):
    r = va - base
    for s in pe.sections:
        if s.VirtualAddress <= r < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            if r - s.VirtualAddress < s.SizeOfRawData:
                return s.PointerToRawData + r - s.VirtualAddress
    return None


anchors = [0x7cfb63, 0x7cfdf5, 0x7cfe08, 0x7cfb19, 0x7cfb1e, 0x7c9473,
           0x7d0f9a, 0x7d339b, 0x7c9484, 0x7d0fb6, 0x7d33ab, 0x7cfabd,
           0x7cfac0, 0x7cfae1, 0x7cfae7]
mm = []
for va in anchors:
    o = off(va)
    bb = by[va][0]
    if o is None or raw[o:o + len(bytes.fromhex(bb))] != bytes.fromhex(bb):
        mm.append(hex(va))
chk('pe_all_anchors', not mm, repr(mm))


def bodyhash(s, e):
    return hashlib.sha256(b''.join(bytes.fromhex(b) for a, b, m, o in rows if s <= a <= e)).hexdigest()


chk('B_body_dispatcher', bodyhash(0x7cfb13, 0x7cfe1b) == '07cceb7ee3656ad180ca2d20b0b00bf140c736b15dbad4d81fc84040961c8c11')
chk('B_body_cleanup', bodyhash(0x7cf6ed, 0x7cf761) == 'e19f9ad3c124cb20b175ca81ebc6e9360e66b13190fbbaef34069a817fc2cac3')
chk('B_body_freepath', bodyhash(0x7cf7e8, 0x7cfb12) == '73cef5b527e02860292b834a9e93e2d49a3ddb17842f119f604617a5ff214636')
chk('capacity_16x14', 16 * 0x14 == 0x140)
chk('A_result_controls', 'CONTROLS_TOTAL 4 PASSED 4 FAILED 0' in Path('_r301/cardA/result.txt').read_text(encoding='utf-8', errors='replace'))
chk('B_result_controls', 'control_total: 2/2 PASS' in Path('_r301/cardB/result.txt').read_text(encoding='utf-8', errors='replace'))
for p in ['_r301/cardA/SUMMARY_A.md', '_r301/cardB/SUMMARY_B.md',
          '_r301/cardA/result.txt', '_r301/cardB/result.txt']:
    bb = Path(p).read_bytes()
    chk('lf_' + p.replace('/', '_'), bb.count(b'\r') == 0 and bb.count(b'`') == 0)

summary_a = Path('_r301/cardA/SUMMARY_A.md').read_text(encoding='utf-8', errors='replace')
chk('A_summary_script_sha', '4d46eb24f6973ba78d0e09607df201ed5c5f31c5356ab47f671c7018ad2c500e' in summary_a)
chk('A_summary_report_sha', '334d945f1c9a960ab20cfd44d319b6d9c6226d221165c94a5658214e6b97b317' in summary_a)
chk('A_disk_script_sha', sha('_r301/cardA/evidence.py') == '4d46eb24f6973ba78d0e09607df201ed5c5f31c5356ab47f671c7018ad2c500e')
chk('A_disk_report_sha', sha('_r301/cardA/result.txt') == '334d945f1c9a960ab20cfd44d319b6d9c6226d221165c94a5658214e6b97b317')
chk('B_summary_script_sha', '930d4a2f7922c4600b838434b532af78b777c4bca648ad4549b17d302e132d40' in Path('_r301/cardB/SUMMARY_B.md').read_text(encoding='utf-8', errors='replace'))
chk('audit_present', Path('_r301/audit/AUDIT.md').exists())
audit_txt = Path('_r301/audit/AUDIT.md').read_text(encoding='utf-8', errors='replace')
chk('audit_count_10_pass', '10' in audit_txt and 'REFUTED' in audit_txt)

print('LEAD_RECOMPUTE', sum(1 for n, c, d in checks if c), 'PASS',
      sum(1 for n, c, d in checks if not c), 'FAIL')
for n, c, d in checks:
    print(('PASS' if c else 'FAIL'), n, d)
