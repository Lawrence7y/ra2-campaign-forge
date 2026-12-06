#!/usr/bin/env python3
"""R447 main-session independent rule-D verification (one shot, positive+negative controls).
Anchors were measured from disk before card recovery; card-specific new anchors are added
after recovery by editing the ANCHORS list with measured (not guessed) values."""
import hashlib, re, sys
from pathlib import Path
BASE = Path('/home/t628/projects/ra2-campaign-forge')
LEAD = BASE / 'lead/next_re_20261117_r14'
EXE = BASE / 'ra2bench/gamemd.exe'
OUT = BASE / '_r447/verify_final.txt'
res = []
def chk(name, got, want):
    ok = (got == want)
    res.append((name, ok, got, want))
    return ok
def sha(b): return hashlib.sha256(b).hexdigest()
data = EXE.read_bytes()
raw = lambda va: va - 0x400000
def at(va, n): return data[raw(va):raw(va)+n].hex()
chk('sha_exe', sha(data), '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('size_exe', len(data), 4825360)
# pre-measured anchors (main session, before card recovery)
ANCHORS = [
 (0x7CF7BD, 5, 'a1948bb700'),
 (0x7C93F9, 5, 'e8bf630000'),
 (0x7C9405, 1, '50'), (0x7C9406, 5, 'e8dd630000'),
 (0x7D0F88, 5, 'e830e8ffff'), (0x7D0F8E, 4, '89450c85'),
 (0x7D0FD8, 5, 'e80be8ffff'), (0x7D101C, 5, 'e8c7e7ffff'),
 (0x7CF7F1, 3, '8b4d08'), (0x7CF7F6, 3, '8b4110'), (0x7CF7FB, 3, '2b710c'),
 (0x7CFB00, 3, '8b4508'), (0x7CFB03, 5, 'a3908bb700'), (0x7CFB08, 6, '8935888bb700'),
 (0x7CD9F5, 8, '558bec8b45085683'),
 (0x7CDA56, 8, '558bec8b4508ff34'),
 # card A new anchors (measured independently before writing this line)
 (0x7CF7C2, 3, '8d0c80'), (0x7CF7C5, 5, 'a1988bb700'), (0x7CF7CA, 3, '8d0c88'),
 (0x7CF7D1, 4, '8b542404'), (0x7CF7E0, 3, '83c014'), (0x7CF7E5, 2, '33c0'),
 (0x7CF7E7, 1, 'c3'), (0x7D0F49, 3, '8b5d08'), (0x7D0FD4, 1, '53'),
 (0x7D1018, 1, '53'), (0x7C93E9, 4, '8b742408'), (0x7C9404, 1, '56'),
 # card B new anchors (measured independently)
 (0x7CDA55, 1, 'c3'), (0x7CDA6A, 1, 'c3'), (0x7CDA44, 5, 'e80d000000'),
]
for va, n, want in ANCHORS:
    chk('bytes@%X' % va, at(va, n), want)
# E8 rel32 xrefs, lite (no detail), full file single pass
xr = {0x7CF7E8: [], 0x7CF7BD: [], 0x7CD9F5: [], 0x7CDA56: []}
i = 0
while True:
    i = data.find(b'\xE8', i)
    if i < 0 or i + 5 > len(data): break
    dst = 0x400000 + i + 5 + int.from_bytes(data[i+1:i+5], 'little', signed=True)
    if dst in xr: xr[dst].append(0x400000 + i)
    i += 1
chk('xref_7CF7E8', sorted(xr[0x7CF7E8]), [0x7C9406, 0x7D0FD8, 0x7D101C])
chk('xref_7CF7BD', sorted(xr[0x7CF7BD]), [0x7C93F9, 0x7D0F88, 0x7D108A])
chk('xref_7CD9F5_count', len(xr[0x7CD9F5]), 55)
chk('xref_7CDA56_count', len(xr[0x7CDA56]), 71)
chk('xref_7CD9F5_has_internal_pair', 0x7CDA26 in xr[0x7CD9F5], True)
chk('xref_7CDA56_has_no_E8_body', all(not (0x7CDA56 <= x < 0x7CDA6B) for x in xr[0x7CDA56]), True)
# state-slot literal counts
for pat, name, want in [
 (bytes.fromhex('908bb700'), 'B78B90', 21),
 (bytes.fromhex('888bb700'), 'B78B88', 8),
 (bytes.fromhex('8c8bb700'), 'B78B8C', 4),
 (bytes.fromhex('8e8bb700'), 'B78B8E', 0),
]:
    chk('literal_' + name, data.count(pat), want)
# negative controls: fake addresses and fake slot; leaf boundary
chk('neg_fake_differs_leaf', at(0x7CF7BC, 1), 'c3')
chk('neg_fake_differs_cda', at(0x7CDA57, 8) != at(0x7CDA56, 8), True)
# second-argument push order: esi at 0x7C9406; ebx at both 0x7D0Fxx call sites
chk('second_arg_0x7C9406', at(0x7C9404, 2), '5650')
chk('second_arg_0x7D0FD8', at(0x7D0FD4, 1), '53')
chk('second_arg_0x7D101C', at(0x7D1018, 1), '53')
# leaf bound expression: both global loads feed one ecx expression, not independent mutually exclusive EAX sources
chk('leaf_bound_expression', at(0x7CF7C2, 3) + at(0x7CF7CA, 3), '8d0c808d0c88')
# C11 current-state independent check
def tsv(p): return [l.split('\t') for l in (LEAD / p).read_text(errors='replace').splitlines()]
recheck, unver = tsv('DISC_RECHECK.tsv'), tsv('DISC_UNVERIFIABLE.tsv')
chk('recheck_rows', len(recheck) - 1, 31)
chk('unverifiable_rows', len(unver) - 1, 12)
chk('recheck_sha16', sha((LEAD / 'DISC_RECHECK.tsv').read_bytes())[:16], '31bdf1642bd8d10e')
chk('unver_sha16', sha((LEAD / 'DISC_UNVERIFIABLE.tsv').read_bytes())[:16], '5fc21cfece52f1e4')
twelve = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
for r in recheck[1:]:
    n = int(r[0])
    if n in twelve:
        chk('c11_id%d_col7_none' % n, r[6].strip().startswith('无'), True)
chk('fake9999_absent', any(r[0] == '9999' for r in recheck[1:] + unver[1:]), False)
# C16 floor table pin, unchanged unless a governance card explicitly re-pins
gd = (LEAD / 'check_disc.py').read_bytes()
chk('check_disc_sha', sha(gd), 'c29b3ab21b12b1234bb3e3fff181825ec63a72079cd6b77119b53572290c97af')
m = re.search(r'C16_FLOORS\s*=\s*\{(.*?)\n\}', gd.decode('utf-8', 'replace'), re.S)
floors = {int(k): int(v) for k, v in re.findall(r'(\d+)\s*:\s*(\d+)', m.group(1))}
chk('floor733', floors.get(733), 1360)
chk('floor_sha', sha('\n'.join('%d:%d' % (k, floors[k]) for k in sorted(floors)).encode()),
    '41b8d1e21d31bffd6152a3ebba289c3752f908604cd734832f8dbd23e9e40846')
passed = sum(1 for _, ok, _, _ in res if ok)
lines = ['R447 main-session rule-D verification (one shot; positive+negative controls)',
         'checks_total=%d checks_pass=%d checks_fail=%d' % (len(res), passed, len(res) - passed)]
for n, ok, g, w in res:
    lines.append('  %s %s got=%r want=%r' % ('PASS' if ok else 'FAIL', n, g, w))
lines += ['task_2477: requested=80, actual=__FILL_A__, overtime=__FILL_A__',
          'task_2478: requested=80, actual=__FILL_B__, overtime=__FILL_B__']
OUT.write_text('\n'.join(lines) + '\n')
print('\n'.join(lines[:2]))
print('FAILURES:', [n for n, ok, _, _ in res if not ok] or 'none')
print('wrote', OUT)
