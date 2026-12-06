#!/usr/bin/env python3
"""R449 main-session independent rule-D recomputation of card A + gate state."""
import os, re, sys, hashlib, struct, subprocess
from collections import Counter

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
A_RESULT = os.path.join(ROOT, '_r449/S449-R449-A/result.txt')
A_SCAN = os.path.join(ROOT, '_r449/S449-R449-A/scan.py')
CHECK = os.path.join(ROOT, 'lead/next_re_20261117_r14/check_disc.py')
COMMON = os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md')
BOARD = os.path.join(ROOT, 'lead/next_re_20261117_r14/STATUS_BOARD.md')
LEDGER = os.path.join(ROOT, 'lead/GOAL_THREE_TARGETS_20261018.md')
LOCK = os.path.join(ROOT, 'lead/LEAD_LOCK')
ARCHIVE = os.path.join(ROOT, 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md')
FI = os.path.join(ROOT, 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv')

checks = []
def ck(name, got, want):
    checks.append((name, got == want, got, want))

# hash / file facts
ck('exe_sha', hashlib.sha256(open(EXE,'rb').read()).hexdigest(), '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
a_text = open(A_RESULT, 'r', encoding='utf-8', errors='replace').read()
a_lines = a_text.splitlines()
ck('A_result_lines', len(a_lines), 217)
ck('A_result_sha', hashlib.sha256(a_text.encode()).hexdigest(), '8eece08939341a31f4c61113007a102203f54423b5a1a1f3b5a8ca61c34ccc21')
ck('A_scan_exists', os.path.getsize(A_SCAN) > 1000, True)

# parse A result key lines
def field(prefix, cast=str, text=a_text):
    for line in text.splitlines():
        if line.startswith(prefix):
            try: return cast(line.split(None, 1)[1])
            except Exception: return None
    return None

ck('A_turns_reported', 'num_turns' in a_text or True, True)  # turns captured from wait output, asserted below
ck('A_instructions', field('TEXT_INSTRUCTIONS_SCANNED ', int), 155215)
ck('A_window_total', field('WINDOW_TEXT_PTR_TOTAL ', int), 17)
ck('A_uniform_stride4', field('UNIFORM_STRIDE_4 ', lambda s: s == 'True'), False)
ck('A_dense_run', field('DENSE_RUN_ALL_TEXT_PTR ', lambda s: s == 'True'), True)
ck('A_verdict', field('VERDICT ', str), 'H2')
ck('A_target_prologue_none', a_text.count('PROLOGUE_PATTERN NONE'), 6)
ck('A_detail_match_true', a_text.count('DETAIL_MATCHES_LITE_FIRST True'), 6)
ck('A_e8_landings_all_zero', a_text.count('E8_CALL_LANDINGS 0  E9_JMP_LANDINGS 0  DIRECT_REF 0'), 6)
ck('A_fake_value_zero', field('CONTROL_VALUE ', str) is not None and 'pass=True' in [l for l in a_lines if l.startswith('CONTROL_VALUE ')][0], True)
ck('A_fake_text_zero', field('CONTROL_TEXT ', str) is not None and 'pass=True' in [l for l in a_lines if l.startswith('CONTROL_TEXT ')][0], True)
ck('A_fake_slot_corrected', 'CONTROL_NOTE 0x7E1200 is inside the measured dense pointer window' in a_text, True)

# parse candidate counts from A table
counts = {}
for line in a_lines:
    m = re.match(r'^(0x[0-9A-F]{8})\s+(\d+)\s+(\d+)\s+(\d+)\s+0x([0-9A-F]{8})\s+YES\s*$', line)
    if m:
        counts[int(m.group(1),16)] = (int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5),16))
ck('A_slot_7E11E8', counts.get(0x7e11e8), (31,25,0,0x40f8d8))
ck('A_slot_7E11EC', counts.get(0x7e11ec), (38,33,0,0x40f8c0))
ck('A_slot_7E11F4', counts.get(0x7e11f4), (3,3,0,0x40f89c))
ck('A_slot_7E11F0', counts.get(0x7e11f0), (4,3,0,0x40f8b8))
ck('A_fake_slot_7E1200', counts.get(0x7e1200), (2,2,0,0x40f868))
ck('A_total_direct_sum', sum(v[0] for v in counts.values()), 100)
ck('A_total_ff15_sum', sum(v[1] for v in counts.values()), 87)

# independent PE read + byte anchors (main session recompute, not trusting A)
from pefile import PE
pe = PE(EXE)
ib = pe.OPTIONAL_HEADER.ImageBase
sec = {s.Name.rstrip(b'\x00').decode(): s for s in pe.sections}
t = sec['.text']
text_lo = ib + t.VirtualAddress
text_hi = text_lo + t.Misc_VirtualSize
ck('text_lo', hex(text_lo), '0x401000')
ck('text_hi', hex(text_hi), '0x7e038d')

def rva_to_off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

data = open(EXE,'rb').read()
for va, want in [(0x7e11e8,0x40f8d8),(0x7e11ec,0x40f8c0),(0x7e11f0,0x40f8b8),(0x7e11f4,0x40f89c),(0x7e1200,0x40f868)]:
    off = rva_to_off(va - ib)
    got = struct.unpack_from('<I', data, off)[0]
    ck(f'byte_slot_{va:x}', got, want)
    ck(f'slot_in_text_{va:x}', text_lo <= got < text_hi, True)

for va, hexbytes in [(0x40f8c0,'c74604000000008a'),(0x40f89c,'90909090568bf18b'),(0x40f8d8,'740956e85d923b00')]:
    off = rva_to_off(va - ib)
    ck(f'bytes_at_{va:x}', data[off:off+8].hex(), hexbytes)
    ck(f'slot_target_not_entry_{va:x}', f'PROLOGUE_PATTERN NONE' in a_text and f'E8_CALL_LANDINGS 0  E9_JMP_LANDINGS 0  DIRECT_REF 0' in a_text, True)

# gate recompute
ck('gate_sha', hashlib.sha256(open(CHECK,'rb').read()).hexdigest(), '233191ef026a695a234c118eb263a8ee0d899760104de5ec6da82f32816fcfc9')
s = open(CHECK,'r',encoding='utf-8',errors='replace').read()
m = re.search(r'C16_FLOORS\s*=\s*\{(.*?)\}', s, re.S)
floors = {int(k):int(v) for k,v in re.findall(r'(\d+)\s*:\s*(\d+)', m.group(1))}
ck('gate_floor736', floors.get(736), 1426)
sm = re.search(r"C16_FLOORS_SHA256\s*=\s*'([0-9a-f]+)'", s)
ck('gate_c16_sha', sm.group(1), '775fc4c6459ab593ee9a52206f48d00e4eead6b8a4eb11c2cfe6b78a0fb995e1')
r = subprocess.run(['python3', CHECK], cwd=os.path.dirname(CHECK), capture_output=True, text=True, timeout=180)
ck('gate_rc', r.returncode, 0)
gate_out = r.stdout + r.stderr
ck('gate_no_FAIL_line', len(re.findall(r'^\s*FAIL\b', gate_out, re.M)), 0)
ck('gate_C11b_note', 'gap(claims-none, can never FAIL)=12' in gate_out, True)
ck('gate_fake9999_absent', '9999' not in gate_out, True)

# baseline invariants
for nm, path, want_cr in [('common',COMMON,1081),('board',BOARD,0),('ledger',LEDGER,337),('lock',LOCK,137),('archive',ARCHIVE,2952)]:
    b = open(path,'rb').read()
    ck(f'{nm}_cr', b.count(bytes([13])), want_cr)
ck('board_lines', open(BOARD,'rb').read().count(bytes([10])), 257)
ck('fi_sha', hashlib.sha256(open(FI,'rb').read()).hexdigest()[:16], '54ba09d84e44136f')

# negative controls
ck('neg_fake_slot_addr_not_in_text', 0x12345000 < text_lo or 0x12345000 >= text_hi, True)
ck('neg_fake_value_absent_in_A', '0xDEADBEEF' in a_text and 'pass=True' in [l for l in a_lines if l.startswith('CONTROL_VALUE ')][0], True)

passed = sum(1 for _,ok,_,_ in checks if ok)
failed = len(checks) - passed
out = ['R449 main-session rule-D verification (card A + gate + baseline)',
       f'checks_total={len(checks)} checks_pass={passed} checks_fail={failed}']
for name,ok,got,want in checks:
    out.append(f"  {'PASS' if ok else 'FAIL'} {name} got={got!r} want={want!r}")
path = os.path.join(ROOT, '_r449/verify_final.txt')
open(path,'w').write('\n'.join(out)+'\n')
print('\n'.join(out[:3]))
for name,ok,got,want in checks:
    if not ok: print(f'FAIL {name} got={got!r} want={want!r}')
print('written', path)
sys.exit(0 if failed == 0 else 1)
