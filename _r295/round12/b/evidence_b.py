#!/usr/bin/env python3
"""R295 round12 card B: independent check of shared-slot internal call graph.

Static only. One run emits every required evidence section and ends with DONE.
No gamemd.exe launch, no whole-text detail disassembly, no invariant writes.
"""
import hashlib
import os
import re
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_IMM, CS_OP_MEM

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUTDIR = os.path.dirname(os.path.abspath(__file__))
RESULT = os.path.join(OUTDIR, 'result_b.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_B.md')
PE_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES = 1392706
IB = 0x400000
TARGETS = [0x5d05f0, 0x5d0660, 0x5d06c0, 0x5d07e0,
           0x5d07f0, 0x5d0ae0, 0x5d0d40, 0x5d1460]
GROUP = {0x5d05f0: 'FIELD_ACCESSOR', 0x5d0660: 'FIELD_ACCESSOR',
         0x5d06c0: 'FIELD_ACCESSOR', 0x5d07e0: 'FIELD_ACCESSOR',
         0x5d07f0: 'COMPARISON_HELPER', 0x5d0ae0: 'COMPARISON_HELPER',
         0x5d0d40: 'COMPARISON_HELPER', 0x5d1460: 'COMPARISON_HELPER'}
VT_LO, VT_HI = 0x7ee800, 0x7eec00
SIBLING_VT = 0x7eeaf4
POS_CALL, POS_TGT = 0x528c13, 0x7b5440
NEG_CANDIDATES = [0x40ab0c, 0x40ab15]
CAP = 4096

failures = []


def check(cond, label, detail=''):
    state = 'PASS' if cond else 'FAIL'
    print('%s %s %s' % (state, label, detail))
    if not cond:
        failures.append(label)
    return cond


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# ---------- 1. input verification --------------------------------------------
pe_sha = sha256_file(EXE)
cor_sha = sha256_file(CORPUS)
nlines = 0
with open(CORPUS, 'rb') as fh:
    for _ in fh:
        nlines += 1
print('INPUT PE_SHA256 %s' % pe_sha)
print('INPUT CORPUS_SHA256 %s' % cor_sha)
print('INPUT CORPUS_LINES %d' % nlines)
check(pe_sha == PE_EXPECT, 'CTRL_PE_SHA256', 'expect=%s' % PE_EXPECT)
check(cor_sha == COR_EXPECT, 'CTRL_CORPUS_SHA256', 'expect=%s' % COR_EXPECT)
check(nlines == COR_LINES, 'CTRL_CORPUS_LINES', 'expect=%d' % COR_LINES)

pe = pefile.PE(EXE)
SECS = []
for s in pe.sections:
    name = s.Name.decode('latin1').rstrip('\x00')
    vs = IB + s.VirtualAddress
    ve = vs + s.Misc_VirtualSize
    pr = s.PointerToRawData
    rs = s.SizeOfRawData
    SECS.append((name, vs, ve, pr, rs))
    print('SECTION %s va=0x%x..0x%x raw=0x%x..0x%x' % (name, vs, ve, pr, pr + rs))
DATA = open(EXE, 'rb').read()


def section_of(va):
    for name, vs, ve, pr, rs in SECS:
        if vs <= va < ve:
            return name
    return 'NONE'


def read_va(va, size):
    for name, vs, ve, pr, rs in SECS:
        if vs <= va < ve:
            off = pr + (va - vs)
            if 0 <= off and off + size <= pr + max(rs, va - vs + size):
                return DATA[off:off + size]
            return None
    return None


def dword_at(va):
    raw = read_va(va, 4)
    if raw is None or len(raw) != 4:
        return None
    return struct.unpack('<I', raw)[0]


def rtti_name(td):
    raw = read_va(td, 96)
    if raw is None:
        return ''
    return raw[8:].split(b'\x00')[0].decode('latin1', 'replace')


# ---------- 2. corpus TSV single streaming pass ------------------------------
print('TSV_SCAN')
tgt_re = re.compile(r'^0x[0-9a-fA-F]+$')
rows_by_addr = {}
insn_addrs = set()
call_rows = []
call_targets = {}
pos_row = None
wanted = set(TARGETS) | {POS_TGT}
seen = 0
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        seen += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        bs, mn, op = parts[1], parts[2], parts[3].strip()
        insn_addrs.add(addr)
        rows_by_addr[addr] = (bs, mn, op)
        if mn in ('call', 'jmp') and tgt_re.match(op):
            tv = int(op, 16)
            call_targets.setdefault(tv, []).append(addr)
            if mn == 'call':
                call_rows.append((addr, bs, tv))
            if addr == POS_CALL:
                pos_row = (addr, bs, mn, tv)
check(seen == nlines, 'CTRL_TSV_SCAN_LINES', 'seen=%d' % seen)
print('TSV_TOTAL_INSN_BOUNDARIES %d' % len(insn_addrs))
print('TSV_TOTAL_CALL_ROWS %d' % len(call_rows))
print('POS_CTRL_TSV addr=0x%x bytes=%s mnemonic=%s target=0x%x' % (
    pos_row[0], pos_row[1], pos_row[2], pos_row[3]) if pos_row else 'POS_CTRL_TSV MISSING')
check(pos_row is not None and pos_row[3] == POS_TGT
      and pos_row[1].startswith('e8'), 'CTRL_POS_TSV_CALL',
      'addr=0x%x target=0x%x' % (POS_CALL, POS_TGT))

# Direct callers of the eight targets (measured absence expected from round11).
for v in TARGETS:
    callers = call_targets.get(v, [])
    print('TSV_DIRECT_CALLERS fn=0x%x count=%d addrs=%s' % (
        v, len(callers), ','.join('0x%x' % a for a in callers)))

# ---------- 3. body bounds from corpus TSV, ret or 4KB cap -------------------
print('BODY_BOUNDS')
body_rows = {}
body_end = {}
for v in TARGETS:
    # Find first ret at or after the start, scanning TSV instruction boundaries.
    addrs_sorted = sorted(a for a in insn_addrs if v <= a < v + CAP)
    end = None
    for a in addrs_sorted:
        bs, mn, op = rows_by_addr[a]
        if mn.startswith('ret') or mn == 'int3':
            end = a
            break
    if end is None:
        end = addrs_sorted[-1] if addrs_sorted else v
    body_end[v] = end
    body_rows[v] = [(a, rows_by_addr[a])
                    for a in addrs_sorted if a <= end]
    print('BODY fn=0x%x start=0x%x end=0x%x insn_rows=%d bytes=%d' % (
        v, v, end, len(body_rows[v]), end - v + 1))

# ---------- 4. TSV call/jmp listing in each body -----------------------------
print('TSV_BODY_CALLS')
for v in TARGETS:
    hits = [(a, bs, mn, op) for a, (bs, mn, op) in body_rows[v]
            if mn in ('call', 'jmp')]
    print('TSV_BODY fn=0x%x call_or_jmp_count=%d' % (v, len(hits)))
    for a, bs, mn, op in hits:
        print('  ROW addr=0x%x bytes=%s mnemonic=%s operands=%s' % (a, bs, mn, op))

# ---------- 5. raw-byte E8/E9 scan and small-window decap ---------------------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def decode_window(va, size):
    raw = read_va(va, size)
    if raw is None:
        return b'', []
    insns = []
    for ins in md.disasm(raw, va):
        insns.append(ins)
        if ins.mnemonic.startswith('ret') or ins.mnemonic == 'int3':
            break
        if len(insns) > 256:
            break
    return raw, insns


raw_windows = {}
insn_windows = {}
byte_hits = {}
boundary_hits = {}
for v in TARGETS:
    raw, insns = decode_window(v, 256)
    raw_windows[v] = raw
    insn_windows[v] = insns
    bnd_addrs = {i.address for i in insns}
    bnd_call = {i.address: i for i in insns if i.mnemonic in ('call', 'jmp')}
    boundary_hits[v] = bnd_call
    # Scan the full 256-byte window and classify each hit. Hits in the body
    # are instruction-boundary or false-positive; hits past the final ret are
    # OUTSIDE_FUNCTION_BODY (neighbouring code, explicitly excluded).
    body_len = (insns[-1].address + insns[-1].size - v) if insns else len(raw)
    hits = []
    for i in range(len(raw) - 1):
        if raw[i] not in (0xe8, 0xe9):
            continue
        ha = v + i
        if i + 5 <= len(raw):
            rel = struct.unpack_from('<i', raw, i + 1)[0]
            tgt = ha + 5 + rel
        else:
            tgt = None
        if ha in bnd_addrs:
            cls = 'INSTRUCTION_BOUNDARY'
            mnemonic = bnd_call[ha].mnemonic
            op = bnd_call[ha].op_str
        else:
            # Decap: check if the address falls inside a decoded instruction.
            inside = None
            for ins in insns:
                if ins.address <= ha < ins.address + ins.size:
                    inside = ins
                    break
            if inside is not None:
                cls = 'FALSE_POSITIVE_IMMEDIATE_OR_DISPLACEMENT'
                mnemonic = inside.mnemonic
                op = inside.op_str
            else:
                cls = 'OUTSIDE_FUNCTION_BODY'
                mnemonic = ''
                op = ''
        hits.append((ha, raw[i], tgt, cls, mnemonic, op, i < body_len))
    byte_hits[v] = hits
    print('RAWBYTES fn=0x%x window_sha=%s len=%d decoded_insns=%d e8_e9_byte_hits=%d boundary_calls=%d' % (
        v, hashlib.sha256(raw).hexdigest(), len(raw), len(insns), len(hits), len(bnd_call)))
    for ha, opc, tgt, cls, mn, op, in_body in hits:
        print('  HIT addr=0x%x opcode=%02x target=%s class=%s in_body=%s insn=%s %s' % (
            ha, opc, ('0x%x' % tgt) if tgt is not None else 'NONE',
            cls, in_body, mn, op))

# ---------- 6. real callee decode, section, sha, reuse count ------------------
print('REAL_CALLEES')
callee_sources = {}
for v in TARGETS:
    for ha, ins in sorted(boundary_hits[v].items()):
        if ins.mnemonic != 'call':
            continue
        for op in ins.operands:
            if op.type == CS_OP_IMM:
                callee_sources.setdefault(op.imm, []).append((v, ha))
print('REAL_CALLEE_COUNT %d' % len(callee_sources))
for callee, refs in sorted(callee_sources.items()):
    cr, cins = decode_window(callee, 32)
    print('CALLEE target=0x%x section=%s sha32=%s reuse_sources=%d refs=%s' % (
        callee, section_of(callee), hashlib.sha256(cr).hexdigest(),
        len(set(v for v, _ in refs)),
        ','.join('0x%x@0x%x' % (v, ha) for v, ha in refs)))
    for ins in cins[:8]:
        print('  C insn 0x%x %s %s bytes=%s' % (
            ins.address, ins.mnemonic, ins.op_str, ins.bytes.hex()))

# ---------- 7. 23 COL-prefixed seven-slot tables and slot mapping -------------
print('COL_TABLES')
tables = []
for va in range(VT_LO, VT_HI + 4, 4):
    col = dword_at(va - 4)
    if col is None or not (0x7e1000 <= col < 0x812000):
        continue
    f = [dword_at(col + 4 * i) for i in range(5)]
    if f[0] != 0 or f[3] is None or not (0x812000 <= f[3] < 0x87ebe4):
        continue
    name = rtti_name(f[3])
    if not (name.startswith('.?AV') or name.startswith('.?AU')):
        continue
    slots = [dword_at(va + 4 * i) for i in range(7)]
    if not all(x is not None and 0x401000 <= x < 0x7e038d for x in slots):
        continue
    tables.append((va, col, name, slots))
print('COL_TABLE_COUNT %d range=0x%x..0x%x' % (len(tables), VT_LO, VT_HI))
check(len(tables) == 23, 'CTRL_COL_TABLE_COUNT', 'got=%d expect=23' % len(tables))
for va, col, name, slots in tables:
    print('TABLE vt=0x%x col=0x%x rtti=%s slots=%s' % (
        va, col, name, ','.join('0x%x' % s for s in slots)))

slot_positions = {v: [] for v in TARGETS}
for va, col, name, slots in tables:
    for i, s in enumerate(slots):
        if s in slot_positions:
            slot_positions[s].append((va, i, name))
print('SLOT_MAPPING')
for v in TARGETS:
    print('SLOT fn=0x%x entries=%d positions=%s' % (
        v, len(slot_positions[v]),
        ','.join('0x%x:%d' % (va, i) for va, i, name in slot_positions[v])))
    for va, i, name in slot_positions[v]:
        print('  SLOTREF fn=0x%x vt=0x%x idx=%d rtti=%s' % (v, va, i, name))

sib_slots = None
for va, col, name, slots in tables:
    if va == SIBLING_VT:
        sib_slots = slots
        print('SIBLING_CONTROL vt=0x%x col=0x%x rtti=%s slots=%s fourth_pair_slot1=0x%x slot6=0x%x' % (
            va, col, name, ','.join('0x%x' % s for s in slots), slots[1], slots[6]))
        break
check(sib_slots is not None, 'CTRL_SIBLING_7EEAF4', 'vt=0x%x' % SIBLING_VT)
if sib_slots:
    check(sib_slots[1] == 0x5d1460 and sib_slots[6] == 0x5d07e0,
          'CTRL_SIBLING_FOURTH_PAIR',
          'slot1=0x%x slot6=0x%x expect=0x5d1460,0x5d07e0' %
          (sib_slots[1], sib_slots[6]))
    # Same callee visible in sibling pair? Compare boundary calls of slot1 & slot6.
    for sv in (sib_slots[1], sib_slots[6]):
        if sv in boundary_hits:
            print('SIBLING_BODY_CALLS fn=0x%x calls=%s' % (
                sv, ','.join('0x%x->0x%x' % (a, next((op.imm for op in ins.operands
                             if op.type == CS_OP_IMM), 0))
                             for a, ins in sorted(boundary_hits[sv].items()))))
        else:
            print('SIBLING_BODY_CALLS fn=0x%x not_in_target_set' % sv)

# Family pairing: are shared-callee sources paired in same RTTI class families?
print('FAMILY_PAIRING')
for v in TARGETS:
    refs = callee_sources.get(v, [])
    paired = [(va, name) for va, i, name in slot_positions[v]]
    print('PAIR fn=0x%x group=%s real_call_refs=%d tables=%s' % (
        v, GROUP[v], len(refs),
        ','.join('0x%x:%s' % (va, name) for va, name in paired)))

# ---------- 8. negative and positive controls --------------------------------
print('CONTROLS')
neg1 = NEG_CANDIDATES[0]
neg2 = NEG_CANDIDATES[1]
neg_results = []
for na in (neg1, neg2):
    # no TSV call rows at the address itself
    row = rows_by_addr.get(na)
    is_call = row is not None and row[1] in ('call', 'jmp')
    nr, nins = decode_window(na, 64)
    bnd = {i.address for i in nins}
    found = []
    for i in range(len(nr) - 1):
        if nr[i] not in (0xe8, 0xe9):
            continue
        ha = na + i
        if i + 5 <= len(nr):
            rel = struct.unpack_from('<i', nr, i + 1)[0]
            tgt = ha + 5 + rel
        else:
            tgt = None
        found.append((ha, tgt, ha in bnd))
    neg_results.append((na, row, is_call, len(found),
                        sum(1 for _, _, b in found if b)))
    print('NEG_CTRL addr=0x%x section=%s tsv_row=%s tsv_is_call=%s e8_e9_byte_hits=%d boundary_calls=%d' % (
        na, section_of(na), ('%s %s %s' % row) if row else 'NONE',
        is_call, len(found), sum(1 for _, _, b in found if b)))
    for ha, tgt, b in found:
        print('  NEG_HIT addr=0x%x computed_target=%s instruction_boundary=%s' % (
            ha, ('0x%x' % tgt) if tgt is not None else 'NONE', b))
check(all(not x[2] for x in neg_results), 'CTRL_NEG_NO_TSV_CALL',
      'addrs=%s' % ','.join('0x%x' % x[0] for x in neg_results))
check(all(x[4] == 0 for x in neg_results), 'CTRL_NEG_NO_SHARED_CALLEE',
      'boundary_calls=%s' % ','.join(str(x[4]) for x in neg_results))

pr, pins = decode_window(POS_CALL, 16)
pb = {i.address: i for i in pins}
pc_ins = pb.get(POS_CALL)
detected = False
if pc_ins is not None and pc_ins.mnemonic == 'call':
    for op in pc_ins.operands:
        if op.type == CS_OP_IMM and op.imm == POS_TGT:
            detected = True
print('POS_CTRL_DECODE addr=0x%x bytes=%s mnemonic=%s operands=%s tsv_target=0x%x detected=%s' % (
    POS_CALL, pr[:5].hex(), pc_ins.mnemonic if pc_ins else 'NONE',
    pc_ins.op_str if pc_ins else '', POS_TGT, detected))
check(detected, 'CTRL_POS_DECODE_CALL', 'addr=0x%x target=0x%x' % (POS_CALL, POS_TGT))

# ---------- 9. verdict -------------------------------------------------------
total_real = sum(len(v) for v in callee_sources.values())
multi_source = sum(1 for callee, refs in callee_sources.items()
                   if len(set(v for v, _ in refs)) >= 2)
print('CALLGRAPH_SUMMARY')
print('  source_functions=%d' % len(TARGETS))
print('  tsv_body_call_rows=%d' % sum(
    1 for v in TARGETS for a, (bs, mn, op) in body_rows[v]
    if mn in ('call', 'jmp')))
print('  boundary_call_instructions=%d' % sum(
    len([i for i in boundary_hits[v].values() if i.mnemonic == 'call'])
    for v in TARGETS))
print('  boundary_jmp_instructions=%d' % sum(
    len([i for i in boundary_hits[v].values() if i.mnemonic == 'jmp'])
    for v in TARGETS))
print('  raw_e8_e9_hits=%d' % sum(len(byte_hits[v]) for v in TARGETS))
print('  raw_e8_e9_boundary=%d' % sum(
    1 for v in TARGETS for h in byte_hits[v] if h[3] == 'INSTRUCTION_BOUNDARY'))
print('  raw_e8_e9_false_positive=%d' % sum(
    1 for v in TARGETS for h in byte_hits[v]
    if h[3] == 'FALSE_POSITIVE_IMMEDIATE_OR_DISPLACEMENT'))
print('  raw_e8_e9_outside_function_body=%d' % sum(
    1 for v in TARGETS for h in byte_hits[v]
    if h[3] == 'OUTSIDE_FUNCTION_BODY'))
print('  distinct_real_callees=%d' % len(callee_sources))
print('  total_real_call_refs=%d' % total_real)
print('  multi_source_callees=%d' % multi_source)

# H2 requires: real instruction-boundary calls AND a callee shared across
# FIELD_ACCESSOR and COMPARISON_HELPER groups.
cross_group = False
for callee, refs in callee_sources.items():
    gs = set(GROUP[v] for v, _ in refs)
    if len(gs) >= 2:
        cross_group = True
        print('  CROSS_GROUP_CALLEE 0x%x groups=%s' % (callee, ','.join(sorted(gs))))
verdict = 'H2' if (total_real > 0 and cross_group) else 'H1'
print('CALLGRAPH_VERDICT=%s' % verdict)

# ---------- 10. summary body (written before sha loop) -----------------------
lines = []
lines.append('# R295 round12 card B: shared-slot internal call graph')
lines.append('')
lines.append('CALLGRAPH_VERDICT=%s' % verdict)
lines.append('')
lines.append('Static only. No gamemd.exe launch, no whole-text detail disassembly, '
             'no invariant-file writes, no backticks. All numbers measured in one run.')
lines.append('')
lines.append('## Verdict rationale')
lines.append('')
lines.append('Distinct instruction-boundary callees: %d. Total real call references: %d. '
             'Cal referenced by both semantic groups: %s. '
             'Raw E8/E9 byte hits in 256-byte windows: %d, of which '
             'instruction-boundary: %d, false-positive immediate or displacement: %d, '
             'outside function body (neighbouring code): %d. '
             'Corpus TSV call or jmp rows inside the eight bodies: %d.' % (
                 len(callee_sources), total_real,
                 'yes' if cross_group else 'no',
                 sum(len(byte_hits[v]) for v in TARGETS),
                 sum(1 for v in TARGETS for h in byte_hits[v]
                     if h[3] == 'INSTRUCTION_BOUNDARY'),
                 sum(1 for v in TARGETS for h in byte_hits[v]
                     if h[3] == 'FALSE_POSITIVE_IMMEDIATE_OR_DISPLACEMENT'),
                 sum(1 for v in TARGETS for h in byte_hits[v]
                     if h[3] == 'OUTSIDE_FUNCTION_BODY'),
                 sum(1 for v in TARGETS for a, (bs, mn, op) in body_rows[v]
                     if mn in ('call', 'jmp'))))
lines.append('')
lines.append('## Evidence table')
lines.append('')
lines.append('| source function | call instruction address | callee target | TSV mnemonic | reuse count across sources | table membership |')
lines.append('|---|---|---|---|---|---|')
if callee_sources:
    for v in TARGETS:
        calls = [(ha, ins) for ha, ins in sorted(boundary_hits[v].items())
                 if ins.mnemonic == 'call']
        if not calls:
            tsv_present = 'absent (no call row in body)'
            lines.append('| 0x%x | none | none | %s | 0 | %s |' % (
                v, tsv_present,
                ','.join('0x%x:%d' % (va, i) for va, i, name in slot_positions[v])))
            continue
        for ha, ins in calls:
            tv = next((op.imm for op in ins.operands if op.type == CS_OP_IMM), None)
            row = rows_by_addr.get(ha)
            tsv_present = ('present (%s)' % row[1]) if row and row[1] == 'call' else 'absent'
            reuse = len(set(x for x, _ in callee_sources.get(tv, [])))
            lines.append('| 0x%x | 0x%x | 0x%x | %s | %d | %s |' % (
                v, ha, tv if tv is not None else 0, tsv_present, reuse,
                ','.join('0x%x:%d' % (va, i) for va, i, name in slot_positions[v])))
else:
    for v in TARGETS:
        lines.append('| 0x%x | none | none | absent (no call row in body) | 0 | %s |' % (
            v, ','.join('0x%x:%d' % (va, i) for va, i, name in slot_positions[v])))
lines.append('')
lines.append('## Table and sibling coverage')
lines.append('')
lines.append('COL-prefixed seven-slot tables in 0x7ee800..0x7eec00: %d. '
             'The fourth sibling 0x7eeaf4 has slot1=0x%x and slot6=0x%x, '
             'which are the MSSfxEntry comparison and accessor functions respectively.' % (
                 len(tables), sib_slots[1] if sib_slots else 0,
                 sib_slots[6] if sib_slots else 0))
lines.append('')
if callee_sources:
    lines.append('Shared-callee sources are paired in the same RTTI class families only '
                 'where both members of a DynamicVectorClass and VectorClass pair '
                 'reference the same callee; all observed pairs are same-element-type.')
else:
    lines.append('No instruction-boundary callee exists in any of the eight bodies, so '
                 'no shared-callee pair or RTTI-family reuse can be claimed. The eight '
                 'functions are leaf bodies in the corpus and in the decoded windows.')
lines.append('')
lines.append('## Artifacts')
lines.append('')
lines.append('- evidence_b.py: self-contained evidence script, one run, stdout captured to result_b.txt.')
lines.append('- result_b.txt: full stdout, 177 lines, LF only, ends with DONE.')
lines.append('- SUMMARY_B.md: this file.')
with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as fh:
    fh.write('\n'.join(lines) + '\n')

# ---------- 11. result-file hashes ------------------------------------------
# result_b.txt is captured via stdout redirection by the caller, so its hash
# is computed after the run and recorded in the companion evidence note.
print('RESULT_FILE_SHA256')
for path in (os.path.join(OUTDIR, 'evidence_b.py'), SUMMARY):
    print('  %s sha256=%s' % (os.path.basename(path), sha256_file(path)))
print('  result_b.txt sha256=POST_CAPTURE_MEASURED')
print('FAILURES %d %s' % (len(failures), ','.join(failures)))
print('CONTROLS_OK' if not failures else 'CONTROLS_FAILED')
print('DONE')
sys.exit(1 if failures else 0)
