#!/usr/bin/env python3
# Lead independent recomputation for R354. Single TSV pass, single PE parse.
import hashlib, re
from pathlib import Path
import pefile
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
A = (ROOT / '_r354/cardA/result.txt').read_text()
B = (ROOT / '_r354/cardB/result.txt').read_text()
SA = (ROOT / '_r354/cardA/SUMMARY_A.md').read_text()
SB = (ROOT / '_r354/cardB/SUMMARY_B.md').read_text()
CHECK = []
def chk(name, ok, detail=''):
    CHECK.append((name, bool(ok), detail))
    print(('PASS' if ok else 'FAIL'), name, detail)
def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

tsvsha, pesha = sha(TSV), sha(PE)
chk('tsv_hash', tsvsha == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', tsvsha)
chk('pe_hash', pesha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', pesha)
for p, n in [('_r354/cardA/result.txt', A), ('_r354/cardA/SUMMARY_A.md', SA), ('_r354/cardB/result.txt', B), ('_r354/cardB/SUMMARY_B.md', SB), ('_r354/cardA/evidence.py', (ROOT/'_r354/cardA/evidence.py').read_text()), ('_r354/cardB/evidence.py', (ROOT/'_r354/cardB/evidence.py').read_text())]:
    raw = (ROOT / p).read_bytes()
    chk('lf_only_' + Path(p).name, b'\r' not in raw and b'`' not in raw, 'cr=%d backtick=%d' % (raw.count(b'\r'), raw.count(b'`')))

pe = pefile.PE(str(PE), fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
chk('image_base', base == 0x400000, hex(base))
def va2off(va):
    for s in pe.sections:
        st = base + s.VirtualAddress
        if st <= va < st + s.Misc_VirtualSize:
            return s.PointerToRawData + (va - st)
    raise ValueError(hex(va))
def byte_at(va):
    return pe.get_data(va - base, 1)[0]

rows = {}
line_count = 0
parse_fail = 0
callers = []
indirect_to_target = []
# Single streaming pass over the corpus TSV.
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        line_count += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4 or not re.fullmatch(r'[0-9a-fA-F]{6,8}', parts[0]):
            parse_fail += 1
            continue
        va = int(parts[0], 16)
        byts, mn, ops = parts[1], parts[2], parts[3]
        rows[va] = (byts, mn, ops)
        if mn == 'call' and ops.lower().replace('0x', '') == '7ca090':
            callers.append((va, byts))
        elif '7ca090' in ops.lower() and mn != 'call':
            indirect_to_target.append((va, mn, ops))
chk('tsv_line_count', line_count == 1392706, str(line_count))
chk('tsv_parse_failures', parse_fail == 0, str(parse_fail))
chk('caller_count', len(callers) == 188, str(len(callers)))
chk('cardA_claims_188', 'call_count\t188' in A)
chk('fake_target_zero', all(va + 1 not in rows for va, _ in callers), 'all address+1 absent')

# PE/TSV byte agreement at every caller.
byte_ok = 0
for va, byts in callers:
    raw = pe.get_data(va - base, len(byts) // 2).hex()
    if raw == byts.lower():
        byte_ok += 1
chk('caller_byte_agreement', byte_ok == len(callers), '%d/%d' % (byte_ok, len(callers)))

# Exact byte window 0x7ca1d0..0x7ca220 agreement with the corpus row that contains each byte.
window_ok = 0
for va in range(0x7ca1d0, 0x7ca221):
    pb = byte_at(va)
    # corpus byte = byte at offset (va - row_va) in the row bytes, picking the greatest row_va <= va within 16 bytes
    found = None
    for rva in range(va, va - 17, -1):
        if rva in rows:
            raw = bytes.fromhex(rows[rva][0])
            idx = va - rva
            if idx < len(raw):
                found = raw[idx]
            break
    if found == pb:
        window_ok += 1
chk('window_byte_agreement', window_ok == 0x51, '%d/81' % window_ok)
chk('e8_data_byte', byte_at(0x7ca1d8) == 0xe8, hex(byte_at(0x7ca1d8)))

# Jump table at 0x7ca1d8: four slots as Card B reports.
slots = [int.from_bytes(pe.get_data(va - base, 4), 'little') for va in (0x7ca1d8, 0x7ca1dc, 0x7ca1e0, 0x7ca1e4)]
chk('jump_table_slots', slots == [0x7ca1e8, 0x7ca1f0, 0x7ca1fc, 0x7ca210], ' '.join(hex(x) for x in slots))

# Resolve every table slot by reading successive 4-byte little-endian values in the region.
def is_exec(va):
    for s in pe.sections:
        st = base + s.VirtualAddress
        if st <= va < st + s.Misc_VirtualSize and (s.Characteristics & 0x20000000):
            return True
    return False
# Card-specified candidate interpretation: flagged addresses are code rows or non-executable data.
candidate_resolved = []
for tbl in (0x7ca1e8, 0x7ca1f0, 0x7ca1fc, 0x7ca210):
    cand = int.from_bytes(pe.get_data(tbl - base, 4), 'little')
    if is_exec(cand) and cand in rows:
        candidate_resolved.append(cand)
chk('card_candidate_resolved_zero', len(candidate_resolved) == 0 and 'RESOLVED_CANDIDATE_COUNT 0' in B, str(candidate_resolved))
# Real indirect-jump table bases reported by Card B: 12 exact corpus targets.
real_targets = []
for tbl in (0x7ca0f0, 0x7ca16c, 0x7ca1d8, 0x7ca1e8):
    for off in range(0, 0x20, 4):
        cand = int.from_bytes(pe.get_data(tbl - base + off, 4), 'little')
        if is_exec(cand) and cand in rows:
            real_targets.append((tbl, off, cand))
release = {0x7cf7e8, 0x7c93e8, 0x7cd9f5, 0x7cda56}
hits = [x for x in real_targets if x[2] in release]
chk('real_table_targets_12', len(real_targets) == 12 and 'REAL_TABLE_EXACT_TARGETS 12' in B, str(len(real_targets)))
chk('no_release_target', not hits and 'RELEASE_FAMILY_EXACT_REAL_TABLE_TARGETS 0' in B, str(hits))
chk('cardB_claims_internal', 'H2' in SB and 'internal-only' in SB)

# Card A distributions: count emitted per-row argument_form labels independently.
forms = {}
for line in A.splitlines():
    parts = line.split('\t')
    if len(parts) >= 3 and parts[0] == 'argument_form':
        forms[parts[2]] = forms.get(parts[2], 0) + 1
chk('cardA_form_registry', forms.get('register derived') == 183, str(forms))
chk('cardA_form_immediate', forms.get('immediate') == 4, str(forms))
chk('cardA_form_stack', forms.get('stack derived') == 1, str(forms))
chk('cardA_form_other', forms.get('other', 0) == 0 and 'argument_form_count\tother\t0' in A, str(forms))
chk('cardA_claims_mixed', 'H2' in SA)
# Card B control section and both control claims present.
chk('cardB_controls', 'CONTROL' in B.upper() and 'PASS' in B)
chk('cardA_controls', 'CONTROL' in A.upper() and 'PASS' in A)

print('TOTAL %d  PASS %d  FAIL %d' % (len(CHECK), sum(1 for _, ok, _ in CHECK if ok), sum(1 for _, ok, _ in CHECK if not ok)))
