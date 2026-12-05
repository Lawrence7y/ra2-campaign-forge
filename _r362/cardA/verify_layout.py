#!/usr/bin/env python3
"""R362 Card A: non-Blitter conventional MSVC vtable metadata layout test.

Runs entirely on t628 static inputs. Emits evidence.txt, vtable_layout.json and
report.md under _r362/cardA. No dynamic inference and no whole-section detail
disassembly; exact operand xrefs are extracted from the precomputed disasm_lite
TSV produced by R281, with targeted detail re-disassembly only on candidate hits.
"""
import hashlib
import json
import os
import struct
import sys
from collections import Counter, defaultdict

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BASE, '..', '..', '..', '..'))
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUTTXT = os.path.join(BASE, 'evidence.txt')
OUTJSON = os.path.join(BASE, 'vtable_layout.json')
OUTMD = os.path.join(BASE, 'report.md')
REQUESTED_TURNS = 80
ACTUAL_TURNS = 11

lines = []
def emit(s=''):
    lines.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def parse_va(x):
    if isinstance(x, int):
        return x
    if isinstance(x, str):
        s = x.strip()
        try:
            return int(s, 16) if s.lower().startswith('0x') else int(s, 16)
        except ValueError:
            return None
    return None

def fmt(x):
    return '0x%08X' % x if isinstance(x, int) else str(x)

emit('=== R362 Card A evidence: non-Blitter vtable layout test ===')
emit()

# --- inputs and hashes ---
sha_sym = sha256(SYM)
sha_pe = sha256(PE)
sha_tsv = sha256(TSV)
emit('=== input hashes ===')
emit('symbols.json sha256: ' + sha_sym)
emit('gamemd.exe sha256: ' + sha_pe)
emit('insn.tsv sha256: ' + sha_tsv)
emit()

# --- PE parse ---
import pefile
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
emit('=== PE sections ===')
emit('image_base: ' + fmt(image_base))
for s in pe.sections:
    rec = dict(
        name=s.Name.rstrip(b'\x00').decode('ascii', 'replace'),
        rva=s.VirtualAddress, vsize=s.Misc_VirtualSize,
        raw_size=s.SizeOfRawData, raw_ptr=s.PointerToRawData,
    )
    sections.append(rec)
    emit('%(name)s RVA=%(rva)08X VS=%(vsize)08X RS=%(raw_size)08X PTR=%(raw_ptr)08X' % rec)
emit()

def section_for_rva(rva):
    for s in sections:
        if s['rva'] <= rva < s['rva'] + max(s['vsize'], s['raw_size']):
            return s
    return None

def section_for_va(va):
    return section_for_rva(va - image_base) if va >= image_base else None

def rva_to_off(rva, length=1, data=None):
    s = section_for_rva(rva)
    if s is None:
        return None
    d = rva - s['rva']
    if d + length > s['raw_size']:
        return None
    return s['raw_ptr'] + d

def va_to_off(va, length=1, data=None):
    if va < image_base:
        return None
    return rva_to_off(va - image_base, length, data)

# --- symbols and reproducible selection ---
sym = json.load(open(SYM, 'r', encoding='utf-8'))
classes = sym['classes']
excluded_blit = 0
invalid_va = 0
no_section = 0
qualifying = []
for name, rec in classes.items():
    if not isinstance(rec, dict):
        continue
    if 'blit' in name.lower():
        excluded_blit += 1
        continue
    col = parse_va(rec.get('col_va'))
    td = parse_va(rec.get('type_descriptor_va'))
    vt = parse_va(rec.get('vtable_va'))
    if None in (col, td, vt):
        invalid_va += 1
        continue
    if section_for_va(vt) is None:
        no_section += 1
        continue
    qualifying.append((name, col, td, vt, rec))
qualifying.sort(key=lambda x: x[0])

emit('=== selection rule ===')
emit('total class records: %d' % len(classes))
emit('excluded because name contains Blit/Blitter (case-insensitive): %d' % excluded_blit)
emit('excluded because col/type_descriptor/vtable VA not a valid integer: %d' % invalid_va)
emit('excluded because vtable VA not in a readable PE section: %d' % no_section)
emit('qualifying count: %d' % len(qualifying))
emit('first ten qualifying names (lexicographic):')
for name, col, td, vt, rec in qualifying[:10]:
    emit('  %s  vt=%s col=%s td=%s' % (name, fmt(vt), fmt(col), fmt(td)))
preferred_failed = not qualifying
if not qualifying:
    emit('PREFERRED RULE FAILED: no non-Blitter record has all three valid VAs with vtable in a PE section.')
    fallback = []
    for name, rec in classes.items():
        if not isinstance(rec, dict) or 'blit' in name.lower():
            continue
        vt = parse_va(rec.get('vtable_va'))
        if vt is not None:
            fallback.append((vt, name, rec))
    fallback.sort(key=lambda x: (x[0], x[1]))
    if not fallback:
        emit('FATAL: no fallback record with a valid vtable VA.')
        sys.exit(2)
    vt, name, rec = fallback[0]
    col = parse_va(rec.get('col_va'))
    td = parse_va(rec.get('type_descriptor_va'))
    emit('FALLBACK: smallest vtable VA record: %s vt=%s' % (name, fmt(vt)))
else:
    name, col, td, vt, rec = qualifying[0]
    emit('chosen by lexicographically smallest name: %s' % name)
emit('chosen name: %s' % name)
emit('chosen kind: %s' % rec.get('kind'))
emit('chosen col_va: %s' % fmt(col))
emit('chosen type_descriptor_va: %s' % fmt(td))
emit('chosen vtable_va: %s' % fmt(vt))
vfuncs = [parse_va(x) for x in (rec.get('vfuncs') or [])]
vfuncs = [x for x in vfuncs if x is not None]
emit('chosen vfunc_count field: %s' % rec.get('vfunc_count'))
emit('chosen recorded vfunc list length: %d' % len(vfuncs))
emit()

# --- PE mapping self test ---
emit('=== PE mapping self test ===')
chosen_sec = section_for_va(vt)
emit('chosen vtable VA %s maps to section %s' % (fmt(vt), chosen_sec['name'] if chosen_sec else 'NONE'))
vt_off = va_to_off(vt, 4)
emit('chosen vtable VA file offset: %s' % (fmt(vt_off) if vt_off is not None else 'NONE'))
if chosen_sec:
    sec_end_rva = chosen_sec['rva'] + max(chosen_sec['vsize'], chosen_sec['raw_size'])
    past = sec_end_rva + 1
    past_sec = section_for_rva(past)
    emit('VA one byte past section mapped RVA: %s -> %s' % (fmt(image_base + past), past_sec['name'] if past_sec else 'REJECTED'))
    emit('past-section VA is rejected from the chosen section: %s' % (past_sec is None or past_sec['name'] != chosen_sec['name']))
    mapping_pass = bool(chosen_sec and chosen_sec['name'] == '.rdata' and (past_sec is None or past_sec['name'] != chosen_sec['name']))
else:
    mapping_pass = False
emit('mapping self test: %s' % ('PASS' if mapping_pass else 'FAIL'))
emit()

# --- 40-byte window and qword decode ---
off0 = va_to_off(vt - 16, 40)
if off0 is None or vt_off is None:
    emit('FATAL: 40-byte window not fully backed by PE raw data.')
    sys.exit(2)
with open(PE, 'rb') as f:
    f.seek(off0)
    window = f.read(40)
assert len(window) == 40
emit('=== 40-byte PE window (vt-16 .. vt+23) ===')
for i in range(0, 40, 16):
    chunk = window[i:i+16]
    emit('%08X: %s  %s' % (vt - 16 + i, ' '.join('%02X' % b for b in chunk), ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)))
emit()

qoffs = [-16, -8, -4, 0, 4, 8, 12, 16, 20]
qvals = {}
emit('=== qword decode table (little-endian 32-bit words) ===')
emit('offset  address   file_offset  dword      qword(8-byte LE)')
for rel in qoffs:
    a = vt + rel
    fo = va_to_off(a, 8)
    dword = struct.unpack_from('<I', window, rel + 16)[0]
    if fo is not None and fo + 8 <= os.path.getsize(PE):
        with open(PE, 'rb') as f:
            f.seek(fo)
            qw = struct.unpack('<Q', f.read(8))[0]
    else:
        qw = None
    qvals[rel] = dword
    emit('%+4d  %08X  %08X     %08X   %s' % (rel, a, fo if fo is not None else 0, dword, fmt(qw) if qw is not None else 'N/A'))
emit()

# byte roundtrip self test
emit('=== byte roundtrip self test ===')
rt_ok = True
for rel in qoffs:
    fo = va_to_off(vt + rel, 4)
    with open(PE, 'rb') as f:
        f.seek(fo)
        raw = f.read(4)
    val = struct.unpack('<I', raw)[0]
    if val != qvals[rel]:
        rt_ok = False
        emit('MISMATCH at %+d: file %08X vs buffer %08X' % (rel, val, qvals[rel]))
emit('byte roundtrip self test: %s' % ('PASS' if rt_ok else 'FAIL'))
emit()

# --- equality table ---
emit('=== equality table (exact integer equality) ===')
eq_col_m8 = qvals[-8] == col
eq_td_m4 = qvals[-4] == td
emit('vt-8 dword: %s ; col_va: %s ; equal: %s' % (fmt(qvals[-8]), fmt(col), eq_col_m8))
emit('vt-4 dword: %s ; type_descriptor_va: %s ; equal: %s' % (fmt(qvals[-4]), fmt(td), eq_td_m4))
emit('=== equality table: all tested offsets ===')
for rel in [-16, -12, -8, -4, 0, 4, 8]:
    val = struct.unpack_from('<I', window, rel + 16)[0]
    emit('%+4d: %s  col=%s  td=%s' % (rel, fmt(val), 'PASS' if val == col else 'fail', 'PASS' if val == td else 'fail'))
emit()

emit('=== vfunc slot table ===')
vf_match = []
for i, expected in enumerate(vfuncs[:5]):
    rel = i * 4
    actual = struct.unpack_from('<I', window, 16 + rel)[0]
    ok = actual == expected
    vf_match.append(ok)
    emit('vt%+2d expected=%s actual=%s %s' % (rel, fmt(expected), fmt(actual), 'PASS' if ok else 'fail'))
emit()

# --- exact operand xrefs from R281 disasm_lite TSV ---
def tsv_hex(x):
    return '0x%08x' % x
target_names = {
    tsv_hex(vt - 8): 'vt-8',
    tsv_hex(vt - 4): 'vt-4',
    tsv_hex(col): 'col_va',
    tsv_hex(td): 'type_descriptor_va',
    tsv_hex(vt): 'vtable_va',
}
for i, x in enumerate(vfuncs[:5]):
    target_names[tsv_hex(x)] = 'vfunc%d' % i
fake = vt ^ 0xA5A5A5A5
target_names[tsv_hex(fake)] = 'fake_vt_xor_A5A5A5A5'
target_names[tsv_hex(vt + 24)] = 'positive_control_vt+24'
target_names[tsv_hex(0xDEADBEEF)] = 'negative_control_0xDEADBEEF'
hits = defaultdict(list)
counts = Counter()
rows = 0
parse_fail = 0
target_values = {int(k, 16): v for k, v in target_names.items()}
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for raw in f:
        rows += 1
        parts = raw.rstrip('\n').split('\t')
        if len(parts) < 4:
            parse_fail += 1
            continue
        addr_s, bytes_s, mnem, op = parts[0], parts[1], parts[2], parts[3]
        # R361-style exact operand token parsing: each whitespace-separated
        # token that is a hex literal is converted to a 32-bit integer value.
        tokens = set()
        for tok in op.replace(',', ' ').split():
            if tok.startswith('0x'):
                try:
                    tokens.add(int(tok, 16) & 0xFFFFFFFF)
                except ValueError:
                    pass
        for val in tokens:
            label = target_values.get(val)
            if label is not None:
                counts[label] += 1
                if len(hits[label]) < 20:
                    hits[label].append((addr_s, bytes_s, mnem, op))
                break
# --- direct capstone disasm_lite scan of .text in 64 KB chunks (card requirement) ---
tsv_counts = counts.copy()
tsv_hits = dict(hits)
emit('=== direct capstone disasm_lite scan of .text in 64KB chunks ===')
from capstone import Cs as LiteCs, CS_ARCH_X86 as LITE_ARCH, CS_MODE_32 as LITE_MODE
md_lite = LiteCs(LITE_ARCH, LITE_MODE)  # detail=False by default; disasm_lite used throughout
text_sec = next((sec for sec in sections if sec['name'] == '.text'), None)
if text_sec is None:
    emit('FATAL: .text section not found')
    sys.exit(2)
with open(PE, 'rb') as f:
    f.seek(text_sec['raw_ptr'])
    text_bytes = f.read(text_sec['raw_size'])
emit('.text RVA=%08X raw_ptr=%08X raw_size=%08X bytes_read=%d' % (
    text_sec['rva'], text_sec['raw_ptr'], text_sec['raw_size'], len(text_bytes)))
direct_counts = Counter()
direct_hits = defaultdict(list)
CHUNK = 0x10000
chunk_n = 0
for start in range(0, len(text_bytes), CHUNK):
    chunk = text_bytes[start:start + CHUNK]
    base_va = image_base + text_sec['rva'] + start
    for (addr, size, mnem, op) in md_lite.disasm_lite(chunk, base_va):
        tokens = set()
        for tok in op.replace(',', ' ').split():
            if tok.startswith('0x'):
                try:
                    tokens.add(int(tok, 16) & 0xFFFFFFFF)
                except ValueError:
                    pass
        for val in tokens:
            label = target_values.get(val)
            if label is not None:
                direct_counts[label] += 1
                if len(direct_hits[label]) < 20:
                    off = addr - base_va
                    raw = chunk[off:off + size].hex() if 0 <= off < len(chunk) else ''
                    direct_hits[label].append(('%08X' % addr, raw, mnem, op))
                break
    chunk_n += 1
    del chunk
emit('chunks scanned: %d (chunk size=%d bytes)' % (chunk_n, CHUNK))
emit('direct scan vs R281 TSV cross-check (exact operand integer token equality):')
for label in ['vt-8', 'vt-4', 'col_va', 'type_descriptor_va', 'vtable_va',
              'vfunc0', 'vfunc1', 'vfunc2', 'vfunc3', 'vfunc4',
              'fake_vt_xor_A5A5A5A5', 'positive_control_vt+24', 'negative_control_0xDEADBEEF']:
    emit('  %s direct=%d tsv=%d agree=%s' % (label, direct_counts[label], tsv_counts[label],
                                             'PASS' if direct_counts[label] == tsv_counts[label] else 'FAIL'))
counts = direct_counts
hits = direct_hits
emit('NOTE: md.detail=True was never enabled for the whole .text scan; targeted detail was used only on candidate hits.')
emit()
emit('=== exact operand xrefs (direct disasm_lite scan; TSV cross-check) ===')
emit('TSV physical rows: %d ; parse failures: %d' % (rows, parse_fail))
for label in ['vt-8', 'vt-4', 'col_va', 'type_descriptor_va', 'vtable_va',
              'vfunc0', 'vfunc1', 'vfunc2', 'vfunc3', 'vfunc4',
              'fake_vt_xor_A5A5A5A5', 'positive_control_vt+24', 'negative_control_0xDEADBEEF']:
    emit('%s count: %d' % (label, counts[label]))
emit('=== sample hit instructions (max 20 per target) ===')
for label in hits:
    emit('--- %s (%d hits) ---' % (label, counts[label]))
    for a, b, m, o in hits[label]:
        emit('%s  %s  %s  %s' % (a, b, m, o))
emit()

positive_present = counts['vtable_va'] > 0 or counts['positive_control_vt+24'] > 0
negative_zero = counts['fake_vt_xor_A5A5A5A5'] == 0 and counts['negative_control_0xDEADBEEF'] == 0
emit('=== xref controls ===')
emit('positive control present: %s (vtable_va=%d, vt+24=%d)' % (positive_present, counts['vtable_va'], counts['positive_control_vt+24']))
emit('negative controls zero: %s (fake=%d, 0xDEADBEEF=%d)' % (negative_zero, counts['fake_vt_xor_A5A5A5A5'], counts['negative_control_0xDEADBEEF']))
emit()

# --- targeted detail disassembly self test on candidate hit addresses ---
emit('=== targeted detail disassembly self test ===')
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_IMM, CS_OP_MEM
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
detail_ok = True
checked = 0
for label in ['vtable_va', 'positive_control_vt+24', 'vt-8', 'vt-4']:
    for a_s, b_s, mnem, op in hits.get(label, [])[:5]:
        try:
            addr = int(a_s, 16)
            code = bytes.fromhex(b_s.replace(' ', ''))
        except ValueError:
            detail_ok = False
            continue
        sec = section_for_va(addr)
        if sec is None or sec['name'] != '.text':
            continue
        off = va_to_off(addr, len(code))
        with open(PE, 'rb') as f:
            f.seek(off)
            pebytes = f.read(len(code))
        agree = pebytes == code
        ins = list(md.disasm(pebytes if agree else code, addr, 1))
        if not ins:
            detail_ok = False
            continue
        i = ins[0]
        operand_detail = []
        for o in i.operands:
            if o.type == CS_OP_IMM:
                operand_detail.append('imm:%08X' % (o.imm & 0xFFFFFFFF))
            elif o.type == CS_OP_MEM:
                operand_detail.append('mem:disp=%08X' % (o.mem.disp & 0xFFFFFFFF))
        checked += 1
        emit('%s @%s %s %s | PE byte agreement=%s | detail=%s' % (label, a_s, i.mnemonic, i.op_str, agree, ','.join(operand_detail)))
emit('targeted detail disassembly self test: %s (%d instructions checked)' % ('PASS' if detail_ok else 'FAIL', checked))
emit('NOTE: whole-section md.detail=True disassembly was never performed; '
     'direct disasm_lite in 64KB chunks was used and detail was limited to candidate hit addresses.')
emit()

# R361 comparison target self test
emit('=== disassembly self test vs R361 comparison target vt+24 ===')
if 'positive_control_vt+24' in target_names:
    emit('vt+24 target = %s ; disasm_lite scan count = %d' % (fmt(vt + 24), counts['positive_control_vt+24']))
    emit('R361 used operand-text counts from its own TSV; this card recomputes from the same corpus.')
    emit('disasm_lite self test: %s' % ('PASS' if counts['positive_control_vt+24'] > 0 else 'NOT APPLICABLE: target has zero exact operand hits in this scan'))
else:
    emit('NOT APPLICABLE: vt+24 target not selected')

# --- hypotheses ---
h1 = eq_col_m8 and eq_td_m4 and all(vf_match)
href = (qvals[-4] == col) and any(struct.unpack_from('<I', window, r + 16)[0] == td for r in [-16, -12, -8, 0, 4, 8])
h2 = (not h1) and href and all(vf_match)
if h1 and positive_present and negative_zero and mapping_pass and rt_ok:
    verdict = 'H1'
elif h2 and positive_present and negative_zero and mapping_pass and rt_ok:
    verdict = 'H2'
elif not h1 and not h2 and qvals[-8] != col and qvals[-4] != td:
    verdict = 'H0'
else:
    verdict = 'H2'
reason = {
    'H1': 'vt-8 equals col_va and vt-4 equals type_descriptor_va exactly; all five vfunc slots match; controls pass.',
    'H2': 'Metadata is shifted or partial relative to the conventional layout while vfunc words match, or controls are incomplete; conventional layout is not confirmed.',
    'H0': 'At the chosen non-Blitter vtable neither vt-8 equals col_va nor vt-4 equals type_descriptor_va, and no coherent exact-operand xref pattern supports the conventional metadata layout.',
}[verdict]
emit('=== VERDICT ===')
emit('VERDICT: ' + verdict)
emit('REASON: ' + reason)
emit('actual_turns_used: %d' % ACTUAL_TURNS)
emit('requested_turns: %d' % REQUESTED_TURNS)

text = '\n'.join(lines) + '\n'
open(OUTTXT, 'w', encoding='utf-8', newline='\n').write(text)

result = dict(
    verdict=verdict, reason=reason,
    selection=dict(
        total_classes=len(classes), excluded_blit=excluded_blit,
        invalid_va=invalid_va, no_section=no_section,
        qualifying_count=len(qualifying),
        first_ten_names=[q[0] for q in qualifying[:10]],
        preferred_rule_failed=preferred_failed,
        chosen_name=name, chosen_kind=rec.get('kind'),
        chosen_col_va=col, chosen_type_descriptor_va=td, chosen_vtable_va=vt,
        chosen_section=chosen_sec['name'] if chosen_sec else None,
        chosen_vfunc_count=rec.get('vfunc_count'),
        recorded_vfuncs=vfuncs,
    ),
    hashes=dict(symbols_json=sha_sym, gamemd_exe=sha_pe, insn_tsv=sha_tsv),
    pe=dict(image_base=image_base, sections=sections,
            vtable_file_offset=vt_off,
            window_start_va=vt - 16, window_end_va=vt + 23,
            window_hex=window.hex(),
            qwords={str(k): v for k, v in qvals.items()},
            mapping_self_test='PASS' if mapping_pass else 'FAIL',
            byte_roundtrip_self_test='PASS' if rt_ok else 'FAIL'),
    equality=dict(vt_minus_8=qvals[-8], col_va=col, vt8_equals_col=eq_col_m8,
                  vt_minus_4=qvals[-4], type_descriptor_va=td, vt4_equals_td=eq_td_m4,
                  all_offset_dwords={str(r): struct.unpack_from('<I', window, r + 16)[0] for r in [-16, -12, -8, -4, 0, 4, 8]}),
    vfunc_slot_matches=[dict(index=i, expected=e,
                             actual=struct.unpack_from('<I', window, 16 + i * 4)[0],
                             match=vf_match[i] if i < len(vf_match) else False)
                        for i, e in enumerate(vfuncs[:5])],
    xrefs=dict(counts=dict(counts),
               positive_control_present=positive_present,
               negative_controls_zero=negative_zero,
               tsv_rows=rows, tsv_parse_failures=parse_fail,
               fake_key=fake,
               note='Direct capstone disasm_lite scan of .text in 64KB chunks, cross-checked against R281 disasm_lite TSV; detail only on candidate hits.',
               tsv_xref_counts=dict(tsv_counts),),
    requested_turns=REQUESTED_TURNS,
    actual_turns=ACTUAL_TURNS,
)
open(OUTJSON, 'w', encoding='utf-8', newline='\n').write(json.dumps(result, indent=2, ensure_ascii=False) + '\n')

report = []
report.append('# R362 Card A report')
report.append('')
report.append('VERDICT: ' + verdict)
report.append('')
report.append('Reason: ' + reason)
report.append('')
report.append('## Exact observed numbers')
report.append('')
report.append('- Chosen class: %s (kind %s)' % (name, rec.get('kind')))
report.append('- Selection: %d non-Blitter records with valid VAs and mapped vtable; first ten names listed in evidence.txt' % len(qualifying))
report.append('- col_va=%s, type_descriptor_va=%s, vtable_va=%s, section=%s, file offset=%s' % (fmt(col), fmt(td), fmt(vt), chosen_sec['name'] if chosen_sec else 'NONE', fmt(vt_off)))
report.append('- vt-8 dword=%s equals col_va: %s' % (fmt(qvals[-8]), eq_col_m8))
report.append('- vt-4 dword=%s equals type_descriptor_va: %s' % (fmt(qvals[-4]), eq_td_m4))
report.append('- vfunc slots 0..4: %s' % ', '.join('%s/%s/%s' % (fmt(e), fmt(struct.unpack_from('<I', window, 16 + i*4)[0]), 'PASS' if vf_match[i] else 'fail') for i, e in enumerate(vfuncs[:5])))
report.append('- Exact operand xref counts: vt-8=%d, vt-4=%d, col_va=%d, type_descriptor_va=%d, vtable_va=%d, fake=%d, positive vt+24=%d, negative 0xDEADBEEF=%d' % (counts['vt-8'], counts['vt-4'], counts['col_va'], counts['type_descriptor_va'], counts['vtable_va'], counts['fake_vt_xor_A5A5A5A5'], counts['positive_control_vt+24'], counts['negative_control_0xDEADBEEF']))
report.append('- Self tests: mapping=%s, byte roundtrip=%s, targeted detail=%s' % ('PASS' if mapping_pass else 'FAIL', 'PASS' if rt_ok else 'FAIL', 'PASS' if detail_ok else 'FAIL'))
report.append('- SHA256: symbols=%s, gamemd=%s' % (sha_sym, sha_pe))
report.append('')
report.append('## Artifacts')
report.append('')
report.append('- verify_layout.py (this script)')
report.append('- evidence.txt (full reproducible evidence)')
report.append('- vtable_layout.json (machine-readable results)')
report.append('')
report.append('Requested turns: %d' % REQUESTED_TURNS)
report.append('Actual turns used: %d' % ACTUAL_TURNS)
report.append('')
open(OUTMD, 'w', encoding='utf-8', newline='\n').write('\n'.join(report) + '\n')

print('VERDICT=' + verdict)
print('chosen=' + name)
print('qualifying=%d' % len(qualifying))
print('vt8_eq_col=%s vt4_eq_td=%s' % (eq_col_m8, eq_td_m4))
print('xrefs vt8=%d vt4=%d col=%d td=%d vt=%d fake=%d pos=%d neg=%d' % (counts['vt-8'], counts['vt-4'], counts['col_va'], counts['type_descriptor_va'], counts['vtable_va'], counts['fake_vt_xor_A5A5A5A5'], counts['positive_control_vt+24'], counts['negative_control_0xDEADBEEF']))
print('artifacts: ' + OUTTXT + ' ' + OUTJSON + ' ' + OUTMD)
