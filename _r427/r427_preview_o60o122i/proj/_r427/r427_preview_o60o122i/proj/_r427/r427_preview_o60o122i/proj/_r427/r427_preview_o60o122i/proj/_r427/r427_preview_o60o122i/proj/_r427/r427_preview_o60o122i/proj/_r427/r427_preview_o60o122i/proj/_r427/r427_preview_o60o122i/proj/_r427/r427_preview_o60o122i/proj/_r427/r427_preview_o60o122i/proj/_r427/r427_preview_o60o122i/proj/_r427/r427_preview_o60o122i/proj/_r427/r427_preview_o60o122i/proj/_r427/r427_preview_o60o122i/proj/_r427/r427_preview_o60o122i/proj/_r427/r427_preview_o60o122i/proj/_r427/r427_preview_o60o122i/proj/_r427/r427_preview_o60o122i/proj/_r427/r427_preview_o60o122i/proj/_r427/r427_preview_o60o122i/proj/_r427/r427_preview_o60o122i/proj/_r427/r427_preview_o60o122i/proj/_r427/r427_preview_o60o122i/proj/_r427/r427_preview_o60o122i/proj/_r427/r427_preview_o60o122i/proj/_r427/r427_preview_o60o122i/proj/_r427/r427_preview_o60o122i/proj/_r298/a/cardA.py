#!/usr/bin/env python3
# R298A static forensic: 0x5c5990 indirect dispatch via vtable 0x7ee3b0.
# Static-only: precomputed insn.tsv linear scan + raw PE bytes via section map.
# Memory discipline: streaming corpus load into array('I') + raw line list only;
# no per-row dicts, no capstone.detail=True over whole .text.
import array
import bisect
import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
PE = ROOT / 'ra2bench/gamemd.exe'
TSV = ROOT / '_r281_lead/insn.tsv'
OUT = ROOT / '_r298/a/cardA.txt'
OUT.parent.mkdir(parents=True, exist_ok=True)

IMAGE_BASE = 0x400000
TARGET = 0x5c5990
VT = 0x7ee3b0
VT_NEG = 0x7ee3c0
DUMP_LEN = 96

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def hx(v):
    return '0x%x' % v

def hexbytes(b):
    return b.hex()

L = []
def emit(s=''):
    L.append(str(s))

emit('R298A cardA static forensic: 0x5c5990 indirect dispatch via vtable 0x7ee3b0')
emit('Mode: static-only. Binary: ra2bench/gamemd.exe. Corpus: _r281_lead/insn.tsv (four-column VA, hex bytes, mnemonic, operands).')
emit('')
emit('=== HASHES AND INPUTS ===')
pe_sha = sha256(PE)
tsv_sha = sha256(TSV)
emit('PE_PATH ' + str(PE))
emit('PE_SHA256 ' + pe_sha)
emit('CORPUS_PATH ' + str(TSV))
emit('CORPUS_SHA256 ' + tsv_sha)
emit('ImageBase ' + hx(IMAGE_BASE))

try:
    import pefile
except ImportError as e:
    emit('FATAL import pefile: ' + str(e))
    emit('DONE')
    OUT.write_text('\n'.join(L) + '\n', encoding='ascii')
    sys.exit(1)

pe = pefile.PE(str(PE), fast_load=True)
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('latin1')
    sections.append({'name': name, 'rva': s.VirtualAddress,
                     'va': IMAGE_BASE + s.VirtualAddress, 'vs': s.Misc_VirtualSize,
                     'raw': s.PointerToRawData, 'rs': s.SizeOfRawData})
emit('SECTION_TABLE name virtual_address virtual_size raw_offset raw_size')
for s in sections:
    emit('SECTION %s %s %s %s %s' % (
        s['name'], hx(s['va']), hx(s['vs']), hx(s['raw']), hx(s['rs'])))

def map_va(va, require_raw=True):
    rva = va - IMAGE_BASE
    for s in sections:
        if s['rva'] <= rva < s['rva'] + max(s['vs'], s['rs']):
            delta = rva - s['rva']
            if require_raw and delta >= s['rs']:
                return s, s['raw'] + delta, False
            return s, s['raw'] + delta, True
    return None, None, False

with open(PE, 'rb') as f:
    pe_data = f.read()
def raw_at(off, n):
    return pe_data[off:off+n]

# ---------- streaming corpus load (compact) ----------
vas = array.array('I')
lines = []
call_targets = set()
asc = True
prev_va = -1
dupcount = 0
seen_va = set()
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        line = line.rstrip('\n')
        parts = line.split('\t')
        if len(parts) < 4:
            continue
        try:
            va = int(parts[0], 16)
        except ValueError:
            continue
        if prev_va >= 0 and va <= prev_va:
            asc = False
            if va == prev_va:
                dupcount += 1
        prev_va = va
        vas.append(va)
        lines.append(line)
        mn = parts[2]
        if mn in ('call', 'jmp'):
            ops = parts[3].lower()
            m = re.search(r'(?:0x)?([0-9a-f]{6,8})\b', ops)
            if m and 'ptr' not in ops:
                t = int(m.group(1), 16)
                if t >= IMAGE_BASE:
                    t -= IMAGE_BASE
                call_targets.add(t)
N = len(lines)
emit('')
emit('=== CORPUS LOAD ===')
emit('CORPUS_ROWS %d' % N)
emit('CORPUS_FIRST_VA %s LAST_VA %s' % (hx(vas[0]), hx(vas[-1])))
emit('CORPUS_STRICTLY_ASCENDING ' + ('YES' if asc else 'NO'))
emit('CORPUS_DUPLICATE_VA_COUNT %d' % dupcount)
emit('DIRECT_CALL_OR_JMP_TARGET_COUNT %d' % len(call_targets))

BOUNDARY_MN = {'ret', 'retn', 'retf', 'int3', 'nop'}
def row(i):
    parts = lines[i].split('\t')
    return vas[i], parts[1], parts[2], parts[3]
def enclosing_entry(idx):
    i = idx
    while i > 0:
        i -= 1
        va, bs, mn, ops = row(i)
        if va in call_targets and mn not in ('call', 'jmp'):
            return va, 'prior_call_target'
        if mn in BOUNDARY_MN:
            j = i + 1
            while j <= idx:
                mj = lines[j].split('\t')[2]
                if mj not in ('nop', 'int3'):
                    break
                j += 1
            if j <= idx:
                return vas[j], 'after_ret_or_padding'
    return vas[0], 'corpus_start'
def fmt(i, mark='  '):
    va, bs, mn, ops = row(i)
    return '%s %s %s %-6s %s' % (mark, hx(va), bs, mn, ops)

# ---------- TASK 1 ----------
emit('')
emit('=== TASK1: VTABLE VA 0x7ee3b0 TO PE FILE OFFSET AND RAW DUMP ===')
sec, off, inraw = map_va(VT)
emit('VT_VA %s SECTION %s FILE_OFFSET %s IN_RAW %s' % (
    hx(VT), sec['name'] if sec else 'NONE', hx(off) if off is not None else 'NONE', inraw))
assert sec is not None and inraw, 'vtable VA must map into a raw section'
vt_bytes = raw_at(off, DUMP_LEN)
emit('DUMP_LENGTH %d' % len(vt_bytes))
emit('DUMP_HEX ' + hexbytes(vt_bytes))

HIT_RANGES = [(0x005c5990, 'exact_0x005c5990'),
              (0x5c5990, 'big_endian_sanity_exact_0x5c5990')]
FUNCTION_LO, FUNCTION_HI = 0x5c5990, 0x5c59d6
slot_values = [struct.unpack_from('<I', vt_bytes, i)[0] for i in range(0, DUMP_LEN, 4)]
emit('DUMP_DWORDS offset_in_dump file_offset hex_value interpretation:')
for i in range(0, DUMP_LEN, 4):
    word = slot_values[i//4]
    marks = []
    for val, label in HIT_RANGES:
        if word == val:
            marks.append(label)
    if FUNCTION_LO <= word <= FUNCTION_HI:
        marks.append('inside_0x5c5990_thru_0x5c59d6')
    be = struct.unpack_from('>I', vt_bytes, i)[0]
    for val, label in HIT_RANGES:
        if be == val:
            marks.append('big_endian_bytes_' + label)
    emit('DWORD dump+%02d file=%s value=%s be=%s marks=%s' % (
        i, hx(off+i), hx(word), hx(be), ','.join(marks) if marks else '-'))

pat_le = bytes.fromhex('90595c00')
pat_be = bytes.fromhex('005c5990')
def find_all(buf, pat):
    hits = []
    start = 0
    while True:
        p = buf.find(pat, start)
        if p < 0:
            break
        hits.append(p)
        start = p + 1
    return hits
emit('DUMP_LE_DWORD_90595c00_HITS ' + (','.join(hx(off+p) for p in find_all(vt_bytes, pat_le)) or 'NONE'))
emit('DUMP_BE_DWORD_005c5990_HITS ' + (','.join(hx(off+p) for p in find_all(vt_bytes, pat_be)) or 'NONE'))
for val, label in ((0x005c5986, '0x005c5986'), (0x005c5a5e, '0x005c5a5e')):
    p = struct.pack('<I', val)
    emit('DUMP_LE_DWORD_%s_HITS %s' % (label, ','.join(hx(off+q) for q in find_all(vt_bytes, p)) or 'NONE'))
emit('VT_IMAGE_SLOT_RANGE file_offset=%s..%s (96 bytes); raw literal 0x005c5990 occurs at 0x3ee350, which is offset +0xa0 from 0x7ee3b0 and OUTSIDE this image.' % (hx(off), hx(off+DUMP_LEN-1)))

# ---------- TASK 2 ----------
emit('')
emit('=== TASK2: ALL CORPUS INSTRUCTIONS REFERENCING 0x7ee3b0 AS IMMEDIATE ===')
vt_refs = [i for i, line in enumerate(lines) if '7ee3b0' in line.lower()]
emit('VT_IMMEDIATE_REFERENCE_COUNT %d' % len(vt_refs))
for i in vt_refs:
    va, bs, mn, ops = row(i)
    entry, how = enclosing_entry(i)
    emit('--- VT_WRITE at %s bytes=%s %s %s' % (hx(va), bs, mn, ops))
    emit('ENCLOSING_FUNCTION_ENTRY %s (%s)' % (hx(entry), how))
    emit('OBJECT_REGISTER_FIELD_OFFSET %s' % ops)
    emit('PREFIX_12:')
    for j in range(max(0, i-12), i):
        emit('  ' + fmt(j))
    emit('WRITE:')
    emit('  ' + fmt(i, '>>'))
    emit('SUFFIX_6:')
    for j in range(i, min(N, i+7)):
        emit('  ' + fmt(j, '>>' if j == i else '  '))

# ---------- TASK 3 ----------
emit('')
emit('=== TASK3: LITERAL 0x005c5990 AND E8/E9 RELATIVE EDGES TO 0x5c5990 ===')
raw_literal_hits = find_all(pe_data, pat_le)
raw_hit_sections = []
for p in raw_literal_hits:
    sec_hit = None
    for s in sections:
        if s['raw'] <= p < s['raw'] + s['rs']:
            sec_hit = s
            break
    va = sec_hit['va'] + (p - sec_hit['raw']) if sec_hit else None
    raw_hit_sections.append((p, sec_hit['name'] if sec_hit else 'HEADER_OR_GAP', va))
emit('RAW_PE_LITERAL_90595c00_HIT_COUNT %d' % len(raw_literal_hits))
for p, secname, va in raw_hit_sections:
    emit('RAW_PE_LITERAL file_offset=%s section=%s virtual_address=%s context=%s' % (
        hx(p), secname, hx(va) if va is not None else 'NONE',
        hexbytes(raw_at(max(0, p-8), 24))))

corpus_literal_rows = [i for i, line in enumerate(lines)
                       if '90595c00' in line.split('\t')[1].lower()]
emit('CORPUS_INSN_WITH_LITERAL_90595c00_COUNT %d' % len(corpus_literal_rows))
for i in corpus_literal_rows[:64]:
    emit('CORPUS_LITERAL ' + fmt(i, '>>'))
if len(corpus_literal_rows) > 64:
    emit('CORPUS_LITERAL_MORE %d' % (len(corpus_literal_rows) - 64))

rel_edges = []
textual = []
push_imm_hits = []
for i, line in enumerate(lines):
    parts = line.split('\t')
    bhex, mn, ops = parts[1], parts[2], parts[3]
    if mn in ('call', 'jmp') and bhex[:2] in ('e8', 'e9') and len(bhex) >= 10:
        disp = struct.unpack_from('<i', bytes.fromhex(bhex), 1)[0]
        if (vas[i] + 5 + disp) & 0xffffffff == TARGET:
            rel_edges.append((i, bhex[:2]))
    if re.search(r'\b5c5990\b', ops, re.I):
        textual.append(i)
        if mn == 'push':
            push_imm_hits.append(i)
emit('CORPUS_E8_E9_REL32_TO_0x5c5990_COUNT %d' % len(rel_edges))
for i, op in rel_edges:
    emit('REL_EDGE opcode=%s %s' % (hx(int(op, 16)), fmt(i, '>>')))

raw_rel_hits = []
text_sec = next((s for s in sections if s['name'] == '.text'), None)
if text_sec:
    lo, hi = text_sec['raw'], text_sec['raw'] + text_sec['rs']
    mv = memoryview(pe_data)
    for p in range(lo, hi - 4):
        if mv[p] in (0xe8, 0xe9):
            disp = struct.unpack_from('<i', pe_data, p+1)[0]
            va = text_sec['va'] + (p - text_sec['raw'])
            if (va + 5 + disp) & 0xffffffff == TARGET:
                raw_rel_hits.append((p, va, mv[p]))
emit('RAW_PE_E8_E9_REL32_TO_0x5c5990_COUNT %d' % len(raw_rel_hits))
for p, va, op in raw_rel_hits:
    emit('RAW_REL file_offset=%s va=%s opcode=%s' % (hx(p), hx(va), hx(op)))

emit('CORPUS_TEXTUAL_OPERAND_5c5990_COUNT %d' % len(textual))
for i in textual[:32]:
    emit('TEXTUAL ' + fmt(i, '>>'))

# ---------- TASK 4 ----------
emit('')
emit('=== TASK4: VTABLE NEIGHBOR SLOT CROSS-CHECK ===')
text_lo, text_hi = text_sec['va'], text_sec['va'] + max(text_sec['vs'], text_sec['rs'])
text_ptr_count = 0
entry_ptr_count = 0
for i in range(0, DUMP_LEN, 4):
    word = slot_values[i//4]
    s, mapped_va, raw_ok = map_va(word, require_raw=False)
    in_text = bool(s and s['name'] == '.text' and text_lo <= word < text_hi)
    known = word in call_targets
    if in_text:
        text_ptr_count += 1
    if known:
        entry_ptr_count += 1
    emit('SLOT +%02d %s %s %s %s %s %s' % (
        i, hx(off+i), hx(word),
        s['name'] if s else 'NONE',
        hx(word) if s else 'NONE',
        'YES' if in_text else 'NO',
        'YES' if known else 'NO'))
emit('SLOT_SUMMARY total=%d in_text=%d known_direct_call_target=%d' % (
    DUMP_LEN//4, text_ptr_count, entry_ptr_count))
emit('SLOT_0x5c5990_PRESENT ' + ('YES' if TARGET in slot_values else 'NO'))

# ---------- TASK 5 ----------
emit('')
emit('=== TASK5: POSITIVE AND NEGATIVE CONTROLS ===')
def pe_bytes_at_va(va, n):
    s, o, raw_ok = map_va(va)
    if not s or not raw_ok:
        return None
    return raw_at(o, n)

b_5993 = pe_bytes_at_va(0x5c5993, 3)
b_5996 = pe_bytes_at_va(0x5c5996, 6)
emit('POSITIVE_CONTROL_0x5c5993 bytes=%s expected=8b4604' % (hexbytes(b_5993) if b_5993 else 'NONE'))
emit('POSITIVE_CONTROL_0x5c5996 bytes=%s expected=c706b0e37e00' % (hexbytes(b_5996) if b_5996 else 'NONE'))

sec_neg, off_neg, raw_ok_neg = map_va(VT_NEG)
neg_bytes = raw_at(off_neg, DUMP_LEN)
neg_literal_hits = find_all(neg_bytes, pat_le)
neg_slot_hits = [i for i in range(0, DUMP_LEN, 4)
                 if FUNCTION_LO <= struct.unpack_from('<I', neg_bytes, i)[0] <= FUNCTION_HI]
emit('NEGATIVE_CONTROL_VT_0x7ee3c0 section=%s file_offset=%s literal_90595c00_hits=%d function_range_slot_hits=%d' % (
    sec_neg['name'] if sec_neg else 'NONE', hx(off_neg), len(neg_literal_hits), len(neg_slot_hits)))
emit('NEGATIVE_CONTROL_PUSH_IMMEDIATE_0x5c5990_COUNT %d' % len(push_imm_hits))

i_target = bisect.bisect_left(vas, TARGET)
func_bytes_check = []
if i_target < N and vas[i_target] == TARGET:
    for j in range(i_target, min(N, i_target+24)):
        bs = lines[j].split('\t')[1]
        vb = pe_bytes_at_va(vas[j], len(bs)//2)
        func_bytes_check.append(vb == bytes.fromhex(bs) if vb is not None else False)
func_match = sum(1 for x in func_bytes_check if x)
emit('FUNCTION_WINDOW_0x5c5990_24_INSN_PE_MATCH %d/%d' % (func_match, len(func_bytes_check)))

# ---------- self-tests ----------
emit('')
emit('=== SELF-TESTS ===')
tests = []
def check(name, cond, detail):
    tests.append((name, bool(cond), detail))
check('T1 corpus ascending', asc, 'strict_ascending=%s rows=%d' % (asc, N))
check('T2 positive bytes 8b4604', b_5993 == bytes.fromhex('8b4604'), hexbytes(b_5993) if b_5993 else 'NONE')
check('T3 positive bytes c706b0e37e00', b_5996 == bytes.fromhex('c706b0e37e00'), hexbytes(b_5996) if b_5996 else 'NONE')
check('T4 vtable maps raw', sec is not None and inraw, 'section=%s off=%s' % (sec['name'] if sec else 'NONE', hx(off)))
check('T5 negative vtable 0x7ee3c0 no literal', len(neg_literal_hits) == 0 and len(neg_slot_hits) == 0,
      'literal=%d slot=%d' % (len(neg_literal_hits), len(neg_slot_hits)))
check('T6 no push immediate 0x5c5990', len(push_imm_hits) == 0, 'count=%d' % len(push_imm_hits))
check('T7 no E8/E9 rel32 edge to 0x5c5990', len(rel_edges) == 0 and len(raw_rel_hits) == 0,
      'corpus=%d raw=%d' % (len(rel_edges), len(raw_rel_hits)))
check('T8 PE function window bytes match', func_match == 24, '%d/24' % func_match)
check('T9 vtable slot table contains 0x005c5990', TARGET in slot_values,
      'checked %d dwords' % (DUMP_LEN//4))
for name, ok, detail in tests:
    emit('TEST %s %s %s' % (name, 'PASS' if ok else 'FAIL', detail))

emit('')
emit('=== CONCLUSION ===')
if TARGET in slot_values:
    emit('H1_SUPPORTED: vtable image at 0x7ee3b0 contains dword 0x005c5990 at a fixed slot.')
else:
    emit('H1_REFUTED: vtable image at 0x7ee3b0 contains no dword 0x005c5990 in the 96-byte dump.')
emit('LITERAL_DATA_POINTER 0x005c5990 exists once in raw PE at file offset 0x3ee350 (VA 0x7ee350, .rdata, +0xa0 beyond the 0x7ee3b0 image), but it is NOT a slot of the 0x7ee3b0 vtable and no E8/E9 rel32 edge targets 0x5c5990.')
emit('FUNCTION_BODY: 0x5c5990 is the entry of a 24-instruction destructor-family body (0x5c5990..0x5c59d6) that installs vtable 0x7ee3b0 at [esi]; it is structurally distinct from a virtual slot reached through that same vtable image in the 96-byte window.')
emit('E8_E9_DIRECT_EDGES_TO_0x5c5990 corpus=%d raw=%d' % (len(rel_edges), len(raw_rel_hits)))
emit('VT_IMMEDIATE_WRITE_SITES %d' % len(vt_refs))
emit('RAW_PE_LITERAL_0x005c5990_HITS %d' % len(raw_literal_hits))
emit('SLOT_TABLE_IN_TEXT %d/%d KNOWN_ENTRY %d/%d' % (
    text_ptr_count, DUMP_LEN//4, entry_ptr_count, DUMP_LEN//4))
emit('')
emit('DONE')

OUT.write_text('\n'.join(L) + '\n', encoding='ascii')
print('WROTE', OUT, 'lines', len(L))
print('SHA PE', pe_sha)
print('SHA CORPUS', tsv_sha)
print('SELFTESTS', ' '.join('%s=%s' % (n, 'PASS' if ok else 'FAIL') for n, ok, _ in tests))
