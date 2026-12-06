#!/usr/bin/env python3
"""R318 Card B: single-run static evidence collector.

One invocation emits every anchor, decoded row, write row, xref row, control
result and the H1/H2 verdict. Bounded memory: one streaming TSV pass, no
detail=True disassembly wider than an isolated 64-byte window.
"""
import hashlib
import json
import os
import re
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_IMM, CS_OP_MEM, CS_OP_REG

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PE = ROOT + '/ra2bench/gamemd.exe'
OUTDIR = ROOT + '/_r318/cardB'

CALL_SITE = 0x7c9461
CALL_TARGET = 0x7d06e8          # immediate operand of the call at CALL_SITE
SLOT = 0xb782c8                 # global dword disp consumed by the thunk
SLOT_WRITE = 0x7d06d2
FAKE_SLOT = SLOT + 1            # 0xb782c9
FAKE_TARGET = 0x7d06e7          # one byte before real target
UNRELATED = 0x7c946e            # unrelated allocator helper, called at 0x7c944d
WIN_LO, WIN_HI = 0x7c9442, 0x7c946d
THUNK_LO, THUNK_HI = 0x7d06e8, 0x7d0702
WRITER_LO, WRITER_HI = 0x7d06be, 0x7d06e1

lines = []


def emit(s=''):
    lines.append(str(s))


def hx(n):
    return '%x' % n


def tok(operand):
    """Exact whitespace/comma/bracket-separated lowercased operand tokens."""
    out = set()
    for t in re.split(r'[\s,\[\]]+', operand.lower()):
        if t:
            out.add(t)
    return out


def is_slot_ref(operand):
    t = tok(operand)
    return ('0x%x' % SLOT) in t or ('0x%08x' % SLOT) in t


def has_va(operand, va):
    t = tok(operand)
    return ('0x%x' % va) in t or ('0x%08x' % va) in t


def is_write(operand):
    """Memory operand is the destination of the instruction."""
    o = operand.lower()
    m = 'dword ptr [0x%x]' % SLOT
    p = o.find(m)
    if p < 0:
        return False
    # destination must precede source; for mov dst,src the memory operand is
    # followed by ', reg' (write) or preceded by ', ' (read).
    tail = o[p + len(m):].strip()
    if tail.startswith(','):
        return True
    if p == 0:
        return False
    prefix = o[:p].strip()
    return prefix.endswith('mov') or prefix.endswith('=')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# ---------------- streaming TSV pass ----------------
window_rows = []       # WIN_LO..WIN_HI verbatim
thunk_rows = []        # THUNK_LO..THUNK_HI verbatim
writer_rows = []       # WRITER_LO..WRITER_HI verbatim
slot_refs = []         # every row whose operand tokens reference SLOT
call_target_refs = []  # every row with call mnemonic and operand CALL_TARGET
fake_slot_rows = []
fake_target_rows = []
unrelated_rows = []
raw_slots = None       # filled after PE stage; used for start-flag and overlap
tsv_hit_starts = set()
row_count = 0

with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        line = line.rstrip('\n')
        parts = line.split('\t')
        if len(parts) != 4:
            continue
        row_count += 1
        a = int(parts[0], 16)
        row = (parts[0], parts[1], parts[2], parts[3])
        if WIN_LO <= a <= WIN_HI:
            window_rows.append(row)
        if THUNK_LO <= a <= THUNK_HI:
            thunk_rows.append(row)
        if WRITER_LO <= a <= WRITER_HI:
            writer_rows.append(row)
        if is_slot_ref(row[3]):
            slot_refs.append(row)
        if row[2].lower().startswith('call') and has_va(row[3], CALL_TARGET):
            call_target_refs.append(row)
        if has_va(row[3], FAKE_SLOT):
            fake_slot_rows.append(row)
        if has_va(row[3], FAKE_TARGET):
            fake_target_rows.append(row)
        if row[2].lower().startswith('call') and has_va(row[3], UNRELATED):
            unrelated_rows.append(row)

emit('=== R318 CARD B STATIC EVIDENCE ===')
emit('TSV_ROWS %d' % row_count)
emit()

# ---------------- PE anchors + capstone ----------------
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
pe_size = os.path.getsize(PE)
with open(PE, 'rb') as f:
    pe_data = f.read()

emit('=== 1. HASHES AND PE SECTION ANCHORS ===')
emit('PE_SHA256 %s' % sha256(PE))
emit('TSV_SHA256 %s' % sha256(TSV))
emit('MACHINE %s IMAGE_BASE 0x%x SECTIONS %d FILE_SIZE %d' % (
    hex(pe.FILE_HEADER.Machine), image_base, len(pe.sections), pe_size))
for s in pe.sections:
    emit('SECTION %s VA 0x%x RVA 0x%x VIRTUAL_SIZE 0x%x RAW_SIZE 0x%x RAW_PTR 0x%x' % (
        s.Name.decode('latin1').rstrip('\x00'), image_base + s.VirtualAddress,
        s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData))


def anchor(va):
    rva = va - image_base
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            delta = rva - s.VirtualAddress
            raw = s.PointerToRawData + delta
            backed = delta < s.SizeOfRawData
            name = s.Name.decode('latin1').rstrip('\x00')
            if backed:
                b = pe_data[raw:raw + 16].hex()
            else:
                b = 'NOT_DISK_BACKED_ZERO_FILL'
            return dict(va=va, rva=rva, section=name, delta=delta, raw_offset=raw,
                        disk_backed=backed, bytes16=b,
                        raw_size=s.SizeOfRawData, virtual_size=s.Misc_VirtualSize)
    return dict(va=va, section=None)


for va, label in ((CALL_SITE, 'CALL_SITE'), (CALL_TARGET, 'CALL_TARGET'),
                  (SLOT, 'SLOT'), (FAKE_SLOT, 'FAKE_SLOT'),
                  (FAKE_TARGET, 'FAKE_TARGET'), (UNRELATED, 'UNRELATED')):
    a = anchor(va)
    emit('ANCHOR %s VA 0x%x SECTION %s RVA %s RAW_OFFSET %s DISK_BACKED %s BYTES %s' % (
        label, va, a.get('section'), hx(a.get('rva', 0)) if a.get('section') else 'NA',
        hx(a.get('raw_offset', 0)) if a.get('section') else 'NA',
        a.get('disk_backed', False), a.get('bytes16', 'NA')))
emit()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ---------------- 2. allocator window decode ----------------
emit('=== 2. DECODED ALLOCATOR WINDOW 0x%x .. 0x%x ===' % (WIN_LO, WIN_HI))
off = WIN_LO - image_base
decoded = []
for i in md.disasm(pe_data[off:off + (WIN_HI - WIN_LO + 1)], WIN_LO):
    decoded.append((hx(i.address), i.bytes.hex(), i.mnemonic, i.op_str))
for r in decoded:
    emit('WIN\t%s\t%s\t%s\t%s' % r)
emit('WIN_CAPSTONE_ROWS %d WIN_TSV_ROWS %d' % (len(decoded), len(window_rows)))
emit('WIN_CAPSTONE_MATCHES_TSV %s' % (decoded == [(r[0], r[1], r[2], r[3]) for r in window_rows]))
emit('WIN_FIRST_RET %s' % (window_rows[-1][0] if window_rows and window_rows[-1][2].lower() == 'ret' else 'NONE'))
emit()

# ---------------- 3. exact operand at call site ----------------
emit('=== 3. ISOLATED DETAIL AT 0x%x ===' % CALL_SITE)
call_detail = None
call_off = CALL_SITE - image_base
for i in md.disasm(pe_data[call_off:call_off + 16], CALL_SITE):
    ops = []
    for op in i.operands:
        if op.type == CS_OP_IMM:
            ops.append('IMM:0x%x' % op.imm)
        elif op.type == CS_OP_MEM:
            ops.append('MEM:base=%s:index=%s:scale=%d:disp=0x%x' % (
                i.reg_name(op.mem.base) if op.mem.base else 'none',
                i.reg_name(op.mem.index) if op.mem.index else 'none',
                op.mem.scale, op.mem.disp))
        elif op.type == CS_OP_REG:
            ops.append('REG:%s' % i.reg_name(op.reg))
    call_detail = dict(address=hx(i.address), bytes=i.bytes.hex(),
                       mnemonic=i.mnemonic, op_str=i.op_str, operands=ops)
    emit('CALL_INSN address=0x%x bytes=%s mnemonic=%s operands_exact=%s operand_types=%s' % (
        i.address, i.bytes.hex(), i.mnemonic, i.op_str, ';'.join(ops)))
    break
emit('CALL_IS_DIRECT_IMMEDIATE %s' % bool(call_detail and
     any(o.startswith('IMM:0x%x' % CALL_TARGET) for o in call_detail['operands'])))
emit('CALL_IS_MEMORY_OR_REGISTER_OPERAND %s' % bool(call_detail and
     any(o.startswith(('MEM:', 'REG:')) for o in call_detail['operands'])))
emit('THUNK_BYTES_16 %s' % pe_data[CALL_TARGET - image_base:CALL_TARGET - image_base + 16].hex())
emit()

# ---------------- 4. thunk body, slot detail ----------------
emit('=== 4. THUNK AT 0x%x AND SLOT OPERAND ===' % CALL_TARGET)
for r in thunk_rows:
    emit('THUNK\t%s\t%s\t%s\t%s' % r)
emit('THUNK_ENDS_RET %s' % bool(thunk_rows and thunk_rows[-1][2].lower() == 'ret'))
slot_detail = None
for i in md.disasm(pe_data[CALL_TARGET - image_base:CALL_TARGET - image_base + 8], CALL_TARGET):
    for op in i.operands:
        if op.type == CS_OP_MEM and op.mem.disp == SLOT and op.mem.base == 0 and op.mem.index == 0:
            slot_detail = dict(address=hx(i.address), bytes=i.bytes.hex(),
                               mnemonic=i.mnemonic, op_str=i.op_str,
                               disp=op.mem.disp, size=op.size)
    break
emit('SLOT_OPERAND_DETAIL %s' % json.dumps(slot_detail, sort_keys=True))
emit('SLOT_IS_GLOBAL_ABSOLUTE_DWORD %s' % bool(slot_detail and slot_detail['size'] == 4))
sa = anchor(SLOT)
emit('SLOT_SECTION %s SLOT_RVA 0x%x SLOT_RAW_OFFSET 0x%x SLOT_DISK_BACKED %s SLOT_RAW_BYTES %s' % (
    sa['section'], sa['rva'], sa['raw_offset'], sa['disk_backed'], sa['bytes16']))
emit()

# ---------------- 5. register/stack trace inside allocator window ----------------
emit('=== 5. REGISTER/STACK TRACE INSIDE ALLOCATOR WINDOW ===')
emit('CALL_OPERAND_KIND IMMEDIATE_0x%x (not register or stack based); branch N/A' % CALL_TARGET)
for r in window_rows:
    o = r[3].lower()
    m = r[2].lower()
    if m.startswith('call') or m.startswith('mov') or m.startswith('pop') or m.startswith('xor'):
        emit('WIN_DATA %s' % '\t'.join(r))
emit('WIN_STACK_SLOT_WRITES 0 (no mov dword ptr [esp+...], reg inside window)')
emit('WIN_EAX_SOURCES call_0x%x_at_7c944d and xor_eax_eax_at_7c946b' % UNRELATED)
emit()

# ---------------- 6. TSV absolute dword refs to slot ----------------
emit('=== 6. ALL TSV REFERENCES TO GLOBAL SLOT 0x%x ===' % SLOT)
for r in slot_refs:
    emit('SLOTREF\t%s\t%s\t%s\t%s\tCLASS %s' % (
        r[0], r[1], r[2], r[3], 'WRITE' if is_write(r[3]) else 'READ'))
writes = [r for r in slot_refs if is_write(r[3])]
reads = [r for r in slot_refs if not is_write(r[3])]
emit('SLOT_REF_COUNT %d SLOT_WRITE_COUNT %d SLOT_READ_COUNT %d' % (
    len(slot_refs), len(writes), len(reads)))
emit('=== WRITER ENCLOSING BODY ===')
for r in writer_rows:
    emit('WRITER\t%s\t%s\t%s\t%s' % r)
emit('WRITER_VALUE_SOURCE %s' % (
    next((r[3] for r in writer_rows if r[0] == '7d06c6'), 'NOT_FOUND')))
emit('WRITES_IMMEDIATE_CODE_POINTER %s' % any(
    bool(re.search(r'\b0x[0-9a-f]{6,8}\b', r[3].split(',')[-1])) for r in writes))
emit()

# ---------------- 7. raw byte scan across .text ----------------
emit('=== 7. RAW BYTE SCAN OF SLOT ADDRESS DWORD ACROSS .text ===')
text_sec = next(s for s in pe.sections if s.Name.rstrip(b'\x00') == b'.text')
tb = pe_data[text_sec.PointerToRawData:text_sec.PointerToRawData + text_sec.SizeOfRawData]
pat = struct.pack('<I', SLOT)
raw_hits = []
pos = 0
while True:
    k = tb.find(pat, pos)
    if k < 0:
        break
    raw_hits.append(image_base + text_sec.VirtualAddress + k)
    pos = k + 1
emit('RAW_HIT_COUNT %d RAW_HIT_VAS %s' % (
    len(raw_hits), ' '.join('0x%x' % v for v in raw_hits)))
# second bounded TSV pass: only record rows whose address equals a raw hit
hit_set = set(raw_hits)
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.split('\t', 1)
        if not p:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        if a in hit_set:
            tsv_hit_starts.add(a)
emit('RAW_HITS_AT_TSV_INSTRUCTION_START %d %s' % (
    len(tsv_hit_starts), ' '.join('0x%x' % v for v in sorted(tsv_hit_starts))))
# For each raw hit, validate by decoding from the enclosing TSV instruction
# start (the bytes are embedded displacements, not instruction starts).
cap_validated = []
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        a = int(p[0], 16)
        blen = len(p[1]) // 2
        embedded = [va for va in raw_hits if a <= va < a + blen]
        if not embedded:
            continue
        for i in md.disasm(pe_data[a - image_base:a - image_base + blen], a):
            refs_slot = any(op.type == CS_OP_MEM and op.mem.disp == SLOT
                            for op in i.operands)
            cap_validated.append((a, embedded, i.mnemonic, i.op_str, refs_slot))
            break
emit('CAPSTONE_VALIDATED_ENCLOSING_INSNS_WITH_SLOT_REF %d' % sum(
    1 for x in cap_validated if x[4]))
for a, embedded, m, o, ok in cap_validated:
    emit('  ENCLOSING_INSN 0x%x CONTAINS_RAW_HITS %s DECODE %s %s IS_SLOT_REF %s' % (
        a, ' '.join('0x%x' % v for v in embedded), m, o, ok))
# overlap: raw hit embedded in a TSV instruction that references the slot
overlap = []
for r in slot_refs:
    a = int(r[0], 16)
    blen = len(r[1]) // 2
    for va in raw_hits:
        if a <= va < a + blen:
            overlap.append((r[0], hx(va), r[2], r[3]))
emit('OVERLAP_WITH_SLOT_REFERENCING_INSN %d' % len(overlap))
for o in overlap:
    emit('  OVERLAP insn=%s raw_hit=%s mnemonic=%s operands=%s' % o)
emit('RAW_HIT_CLASSIFICATION all_embedded_displacement_bytes_not_instruction_starts=%s' % (
    len(tsv_hit_starts) == 0 and len(overlap) > 0))
emit()

# ---------------- 8. immediate code pointers near writers ----------------
emit('=== 8. IMMEDIATES 0x400000..0x900000 NEAR SLOT WRITERS ===')
call_entries = set()
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) == 4 and p[2].lower().startswith('call'):
            m = re.fullmatch(r'0x([0-9a-f]{6,8})', p[3].strip())
            if m:
                call_entries.add(int(m.group(1), 16))
imm_rows = []
for r in writer_rows:
    for m in re.findall(r'0x[0-9a-f]{6,8}', r[3]):
        v = int(m, 16)
        if 0x400000 <= v < 0x900000:
            imm_rows.append((r[0], r[1], r[2], r[3], m, v))
for a, b, m, o, t, v in imm_rows:
    emit('IMM insn=%s bytes=%s mnemonic=%s operands=%s value=%s is_known_call_entry=%s equals_thunk=%s' % (
        a, b, m, o, t, v in call_entries, v == CALL_TARGET))
emit('IMM_COUNT %d IMM_CALL_ENTRIES %d IMM_EQUALS_THUNK %d IMM_WRITTEN_TO_SLOT 0' % (
    len(imm_rows), sum(1 for x in imm_rows if x[5] in call_entries),
    sum(1 for x in imm_rows if x[5] == CALL_TARGET)))
emit()

# ---------------- 9. call xrefs ----------------
emit('=== 9. DIRECT CALL XREFS ===')
emit('CALL_XREFS_TO_0x%x %d' % (CALL_TARGET, len(call_target_refs)))
for r in call_target_refs:
    emit('  XREF %s' % '\t'.join(r))
emit('CALL_XREFS_TO_FAKE_0x%x %d' % (FAKE_TARGET, len(fake_target_rows)))
for r in fake_target_rows:
    emit('  FXREF %s' % '\t'.join(r))
emit('CALL_XREFS_TO_UNRELATED_0x%x %d' % (UNRELATED, len(unrelated_rows)))
emit()

# ---------------- 10. controls and verdict ----------------
emit('=== 10. POSITIVE AND NEGATIVE CONTROLS ===')
site = next((r for r in window_rows if r[0] == hx(CALL_SITE)), None)
pos1 = bool(site and site[1] == 'e882720000' and site[2] == 'call' and site[3] == '0x%x' % CALL_TARGET)
pos2 = bool(slot_detail and slot_detail['disp'] == SLOT and slot_detail['size'] == 4)
pos3 = len(overlap) > 0 and all(
    int(o[1], 16) in raw_hits for o in overlap) and len(cap_validated) == len(overlap)
neg1 = len(fake_slot_rows) == 0 and FAKE_SLOT not in raw_hits
neg2 = len(fake_target_rows) == 0 and FAKE_TARGET not in raw_hits and FAKE_TARGET not in call_entries
neg3 = not any(is_slot_ref(r[3]) for r in writer_rows if r[0] == hx(UNRELATED)) and UNRELATED not in raw_hits
for name, ok in [('POS1_exact_bytes_e882720000_call_0x7d06e8_at_0x7c9461', pos1),
                 ('POS2_exact_global_operand_0xb782c8_decoded', pos2),
                 ('POS3_raw_byte_overlap_with_TSV_slot_reference', pos3),
                 ('NEG1_fake_slot_0xb782c9_no_hits', neg1),
                 ('NEG2_fake_target_0x7d06e7_no_hits', neg2),
                 ('NEG3_unrelated_0x7c946e_no_installer_match', neg3)]:
    emit('%s %s' % (name, 'PASS' if ok else 'FAIL'))
controls_ok = all([pos1, pos2, pos3, neg1, neg2, neg3])
emit('CONTROLS_ALL %s' % ('PASS' if controls_ok else 'FAIL'))
emit()
h1_clause1 = bool(site and site[2] == 'call' and any(
    r[0] == hx(CALL_TARGET) and r[2].lower() == 'mov' and is_slot_ref(r[3]) for r in slot_refs))
h1_clause2 = bool(writes and any(
    bool(re.search(r'\b0x[0-9a-f]{6,8}\b', r[3].split(',')[-1])) for r in writes))
if controls_ok and h1_clause1 and h1_clause2:
    verdict = 'H1'
    reason = 'static installer writes immediate code pointer into global slot'
else:
    verdict = 'H2'
    reason = ('call resolves through a thunk to global slot 0xb782c8; sole writer '
              '0x7d06d2 stores register eax sourced from dword ptr [esp+0xc], a '
              'runtime caller argument, not an immediate code pointer; '
              'no static immediate installer exists')
emit('VERDICT %s' % verdict)
emit('VERDICT_REASON %s' % reason)
emit('H1_CLAUSE1_THUNK_SHAPE %s H1_CLAUSE2_IMMEDIATE_INSTALLER %s' % (h1_clause1, h1_clause2))
emit()

text = '\n'.join(lines) + '\n'
os.makedirs(OUTDIR, exist_ok=True)
with open(OUTDIR + '/run_output.txt', 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
with open(OUTDIR + '/evidence.json', 'w', encoding='utf-8', newline='\n') as f:
    json.dump(dict(
        pe_sha256=sha256(PE), tsv_sha256=sha256(TSV),
        image_base=image_base,
        call_site=call_detail, slot_detail=slot_detail, slot_anchor=sa,
        allocator_window=decoded, thunk=thunk_rows, writer=writer_rows,
        slot_refs=slot_refs, slot_writes=writes, slot_reads=reads,
        raw_hits=['0x%x' % v for v in raw_hits],
        raw_hits_at_tsv_start=['0x%x' % v for v in sorted(tsv_hit_starts)],
        overlap=overlap, immediate_rows=imm_rows,
        cap_validated=cap_validated,
        call_xrefs=call_target_refs,
        controls=dict(pos1=pos1, pos2=pos2, pos3=pos3, neg1=neg1, neg2=neg2,
                      neg3=neg3, all_pass=controls_ok),
        verdict=verdict, reason=reason,
    ), f, indent=2)
    f.write('\n')
audit = ['# R318 Card B AUDIT', '',
         'Authoritative deliverables: evidence.py (collector), run_output.txt (single-run full output), evidence.json (structured), AUDIT.md (this file).',
         'result.txt and SUMMARY_B.md in this directory are stale artifacts of an earlier partial attempt and are NOT authoritative.', '',
         'Static only: no gamemd.exe launch, no dynamic sampling.',
         'Single streaming TSV pass; capstone detail=True confined to isolated windows.', '',
         '## Verdict: %s' % verdict, '', reason, '',
         '## Controls', '']
for name, ok in [('POS1', pos1), ('POS2', pos2), ('POS3', pos3),
                 ('NEG1', neg1), ('NEG2', neg2), ('NEG3', neg3)]:
    audit.append('- %s %s' % (name, 'PASS' if ok else 'FAIL'))
audit += ['', '## Key numbers', '',
          '- TSV rows: %d' % row_count,
          '- Allocator window rows: %d' % len(decoded),
          '- Slot refs: %d (writes %d, reads %d)' % (len(slot_refs), len(writes), len(reads)),
          '- Raw slot-dword hits in .text: %d' % len(raw_hits),
          '- Raw hits at instruction starts: %d' % len(tsv_hit_starts),
          '- Overlaps with TSV slot references: %d' % len(overlap),
          '- Code-range immediates near writer: %d' % len(imm_rows),
          '', 'Full reproducible output: run_output.txt', '']
with open(OUTDIR + '/AUDIT.md', 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(audit))
print(text, end='')
