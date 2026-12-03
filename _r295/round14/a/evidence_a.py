#!/usr/bin/env python3
"""R295 round14 card A: in-place slot rewrite scan for COL virtual tables.

Static only. Raw PE bytes through the section table plus the read-only corpus
_r281_lead/insn.tsv. No process launch, no whole-text detail disassembly, no
edits to invariant files. One invocation writes result_a.txt and SUMMARY_A.md,
prints the full evidence set, and reports sha256 of every output artifact.
No backtick characters appear in any output file.
"""
import bisect
import collections
import hashlib
import os
import re
import struct
import sys

import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
RESULT = os.path.join(HERE, 'result_a.txt')
SUMMARY = os.path.join(HERE, 'SUMMARY_A.md')
THIS = os.path.abspath(__file__)

PE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CORPUS_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
CORPUS_LINES_EXPECT = 1392706
LO, HI = 0x7EE800, 0x7EEC00
TEXT_LO, TEXT_HI = 0x401000, 0x7E1000
SLOT_OFFSETS = (0, 4, 8, 12, 16, 20, 24)
NOP_BYTES = {0x90}
FAKE = 0x7EEB00
FORCED_TARGET = 0x87E848

CHECKS = []


def ck(label, cond, detail=''):
    CHECKS.append((label, bool(cond)))
    print(('%s %s %s' % ('PASS' if cond else 'FAIL', label, detail)).rstrip())
    return bool(cond)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return 'NONE' if v is None else '0x%x' % v


DATA = open(EXE, 'rb').read()
PE_SHA = hashlib.sha256(DATA).hexdigest()
COR_SHA = sha256_file(CORPUS)
NLINES = 0
with open(CORPUS, 'rb') as fh:
    for _ in fh:
        NLINES += 1
print('INPUT PE_SHA256 %s' % PE_SHA)
print('INPUT CORPUS_SHA256 %s' % COR_SHA)
print('INPUT CORPUS_LINES %d' % NLINES)
ck('CTRL_PE_SHA256', PE_SHA == PE_SHA_EXPECT, PE_SHA_EXPECT)
ck('CTRL_CORPUS_SHA256', COR_SHA == CORPUS_SHA_EXPECT, CORPUS_SHA_EXPECT)
ck('CTRL_CORPUS_LINES', NLINES == CORPUS_LINES_EXPECT, str(CORPUS_LINES_EXPECT))

PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for s in PE.sections:
    name = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    va = IB + s.VirtualAddress
    SECS.append((name, va, va + s.Misc_VirtualSize,
                 s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData))
    print('PE_SECTION %s va=%s end=%s raw=%s raw_end=%s' % (
        name, hx(va), hx(va + s.Misc_VirtualSize),
        hx(s.PointerToRawData), hx(s.PointerToRawData + s.SizeOfRawData)))


def section_of(va):
    if va is None:
        return 'NONE'
    for name, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            return name
    return 'NONE'


def rd(va, n):
    for name, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            off = p0 + (va - v0)
            if off >= p0 and off + n <= p1:
                return DATA[off:off + n]
    return None


def dw(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if b is not None and len(b) == 4 else None


def td_name(td):
    b = rd(td + 8, 180)
    if b is None:
        return ''
    return b.split(b'\x00')[0].decode('latin1', 'replace')


def rtti_result(va):
    """Strict raw seven-slot and RTTI TypeDescriptor predicate from round13."""
    slots = [dw(va + 4 * i) for i in range(7)]
    col = dw(va - 4)
    sig = dw(col) if col is not None else None
    mdisp = dw(col + 4) if col is not None else None
    cdoff = dw(col + 8) if col is not None else None
    ptd = dw(col + 12) if col is not None else None
    pchd = dw(col + 16) if col is not None else None
    chdsig = dw(pchd) if pchd is not None else None
    name = td_name(ptd) if ptd is not None else ''
    ok = (section_of(col) in ('.rdata', '.data') and sig == 0 and cdoff == 0
          and section_of(ptd) in ('.rdata', '.data')
          and name.startswith(('.?AV', '.?AU')) and name.endswith('@@')
          and section_of(pchd) == '.rdata' and chdsig == 0
          and all(v is not None and TEXT_LO <= v < TEXT_HI for v in slots))
    return slots, col, (sig, mdisp, cdoff, ptd, pchd, chdsig), name, ok


# ---------- Q1: table enumeration with the strict round13 discriminator ------
print('=== Q1 TABLE ENUMERATION ===')
TABLES = []
for va in range(LO, HI, 4):
    slots, col, fields, name, ok = rtti_result(va)
    if not ok:
        continue
    sig, mdisp, cdoff, ptd, pchd, chdsig = fields
    TABLES.append({'vt': va, 'col': col, 'name': name, 'slots': slots,
                   'mdisp': mdisp, 'ptd': ptd, 'pchd': pchd,
                   'sig': sig, 'cdoff': cdoff, 'chdsig': chdsig})
    print('TABLE vt=%s col=%s name=%s sig=%s mdisp=%s cdoff=%s ptd=%s pchd=%s chdsig=%s '
          'slot0=%s slot1=%s slot6=%s' % (
              hx(va), hx(col), name, hx(sig), hx(mdisp), hx(cdoff), hx(ptd),
              hx(pchd), hx(chdsig), hx(slots[0]), hx(slots[1]), hx(slots[6])))
VT = {t['vt'] for t in TABLES}
BY_VT = {t['vt']: t for t in TABLES}
SLOT_MAP = {}
for t in TABLES:
    for off in SLOT_OFFSETS:
        SLOT_MAP[t['vt'] + off] = (t['vt'], off)
print('TABLE_COUNT %d' % len(TABLES))
print('SLOT_TARGET_COUNT %d' % len(SLOT_MAP))
ck('CTRL_TABLE_COUNT_23', len(TABLES) == 23, str(len(TABLES)))
ck('CTRL_SLOT_TARGET_COUNT_161', len(SLOT_MAP) == 161, str(len(SLOT_MAP)))
ck('CTRL_ALL_TABLES_RTTI_PASS', all(t['sig'] == 0 and t['cdoff'] == 0
   and t['chdsig'] == 0 and t['name'].endswith('@@') for t in TABLES))

# ---------- Q2: one streaming corpus pass, decoded operands only --------------
print('=== Q2 CORPUS DECODED OPERAND PASS ===')
rows = []
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        rows.append((int(p[0], 16), p[1], p[2], p[3].strip()))
ck('CTRL_ROWS_LOADED', len(rows) == NLINES, str(len(rows)))
RETS = [a for a, b, m, o in rows if m.startswith('ret')]
JMP_ADDRS = {a for a, b, m, o in rows if m == 'jmp'}
print('CORPUS_RET_BOUNDARIES %d' % len(RETS))

ABS_MEM = re.compile(r'^(?:byte|word|dword|qword|fword|tword)\s+ptr\s+\[(0x[0-9a-f]+)\]$')
IMM_RE = re.compile(r'^0x[0-9a-f]+$')
MEM_MODIFY = {'mov', 'add', 'sub', 'and', 'or', 'xor', 'adc', 'sbb',
              'shl', 'shr', 'sar', 'rol', 'ror', 'inc', 'dec', 'neg', 'not',
              'bts', 'btr', 'btc'}
# Absolute immediate-to-memory stores, the detector input.
abs_imm_writes = []
# All decoded instructions with any absolute memory target in the slot set,
# including reads and indirect-form exclusions, for a completeness cross-check.
any_abs_slot_ops = []
# Raw byte substring matches, deliberately NOT used as hits.
needles = {struct.pack('<I', t): t for t in SLOT_MAP}
RAW_NEEDLE_RE = re.compile(b'|'.join(re.escape(n) for n in needles))
raw_substring_rows = []
imm_table_addr_rows = []
imm_table_addr_abs_dest = []
ops_with_7ee = []
for a, bs, mn, op in rows:
    if '0x7ee' in op.lower():
        ops_with_7ee.append((a, bs, mn, op))
    try:
        rawb = bytes.fromhex(bs)
    except ValueError:
        rawb = b''
    if rawb and RAW_NEEDLE_RE.search(rawb):
        raw_substring_rows.append((a, bs, mn, op))
    parts = op.rsplit(',', 1)
    lhs = parts[0].strip()
    rhs = parts[1].strip() if len(parts) == 2 else None
    m = ABS_MEM.match(lhs)
    if m:
        tgt = int(m.group(1), 16)
        if tgt in SLOT_MAP:
            any_abs_slot_ops.append((a, bs, mn, op, tgt, rhs,
                                     bool(rhs and IMM_RE.match(rhs))))
        if rhs is not None and IMM_RE.match(rhs) and mn in MEM_MODIFY:
            abs_imm_writes.append((a, bs, mn, op, tgt, int(rhs, 16)))
    if rhs is not None and IMM_RE.match(rhs):
        v = int(rhs, 16)
        if v in VT:
            imm_table_addr_rows.append((a, bs, mn, op, v))
            if m is not None:
                imm_table_addr_abs_dest.append((a, bs, mn, op, v))

print('CORPUS_OPS_WITH_0x7ee %d' % len(ops_with_7ee))
print('ABS_IMM_MEMORY_WRITES_TOTAL %d' % len(abs_imm_writes))
print('ABS_MEMORY_OPS_TARGETING_SLOT_SET %d' % len(any_abs_slot_ops))
print('RAW_BYTE_SUBSTRING_ROWS_NOT_USED %d' % len(raw_substring_rows))
print('ROUND13_STORES_OF_TABLE_ADDRESS %d' % len(imm_table_addr_rows))
print('ROUND13_STORES_OF_TABLE_ADDRESS_WITH_ABS_DEST %d' % len(imm_table_addr_abs_dest))
ck('CTRL_ROUND13_89_TABLE_ADDRESS_STORES', len(imm_table_addr_rows) == 89,
   str(len(imm_table_addr_rows)))
ck('CTRL_ROUND13_STORES_ALL_INDIRECT_DEST', len(imm_table_addr_abs_dest) == 0,
   str(len(imm_table_addr_abs_dest)))
ck('CTRL_NO_ABS_MEMORY_OP_TARGETS_SLOT_SET', len(any_abs_slot_ops) == 0,
   str(len(any_abs_slot_ops)))


def byte_at(va):
    b = rd(va, 1)
    return b[0] if b else None


def enclosing(site):
    """Complete ret-bounded body: first non-nop opcode after previous ret
    through the first ret at or after the site. A jmp tail is flagged."""
    i = bisect.bisect_right(RETS, site) - 1
    prev_ret = RETS[i] if i >= 0 else TEXT_LO - 1
    s = prev_ret + 1
    while s <= site and byte_at(s) in NOP_BYTES:
        s += 1
    j = bisect.bisect_left(RETS, site)
    e = RETS[j] if j < len(RETS) else None
    tail = site in JMP_ADDRS
    return s, e, tail


def detect(abs_writes, target_map):
    """A hit is a decoded immediate-to-memory store with an absolute target
    exactly equal to target_map key. No raw-byte test, no indirect store."""
    out = []
    for a, bs, mn, op, tgt, imm in abs_writes:
        if tgt not in target_map:
            continue
        vt, off = target_map[tgt]
        s, e, tail = enclosing(a)
        out.append({'a': a, 'bs': bs, 'mn': mn, 'op': op, 'tgt': tgt,
                    'vt': vt, 'off': off, 'imm': imm,
                    'imm_text': TEXT_LO <= imm < TEXT_HI,
                    'imm_sec': section_of(imm),
                    'start': s, 'end': e, 'tail': tail})
    return sorted(out, key=lambda x: x['a'])


# ---------- Q3: the scan on the 23 valid tables -------------------------------
print('=== Q3 IN-PLACE SLOT REWRITE SCAN ===')
hits = detect(abs_imm_writes, SLOT_MAP)
print('SLOT_REWRITE_HIT_COUNT %d' % len(hits))
for h in hits:
    print('SLOT_REWRITE_HIT addr=%s bytes=%s mnemonic=%s operand=%s target_table=%s '
          'slot_offset=%d imm=%s imm_is_text=%s imm_section=%s '
          'func_start=%s func_end=%s jmp_tail=%s' % (
              hx(h['a']), h['bs'], h['mn'], h['op'], hx(h['vt']), h['off'],
              hx(h['imm']), 'YES' if h['imm_text'] else 'NO', h['imm_sec'],
              hx(h['start']), hx(h['end']), 'YES' if h['tail'] else 'NO'))
per_vt = collections.Counter(h['vt'] for h in hits)
print('PER_TABLE_SLOT_REWRITE_COUNTS')
for t in TABLES:
    print('COUNT vt=%s n=%d' % (hx(t['vt']), per_vt.get(t['vt'], 0)))
ck('CTRL_HIT_TARGETS_ARE_STRICT_SLOTS',
   all(h['tgt'] in SLOT_MAP for h in hits), str(len(hits)))

# ---------- Q4: positive control, forced known-written absolute target --------
print('=== Q4 POSITIVE CONTROL ===')
known = [w for w in abs_imm_writes if w[4] == FORCED_TARGET]
print('FORCED_TARGET %s target_section=%s corpus_absolute_imm_writes=%d' % (
    hx(FORCED_TARGET), section_of(FORCED_TARGET), len(known)))
for a, bs, mn, op, tgt, imm in known:
    print('FORCED_SOURCE addr=%s bytes=%s mnemonic=%s operand=%s imm=%s imm_section=%s' % (
        hx(a), bs, mn, op, hx(imm), section_of(imm)))
FORCED_MAP = {FORCED_TARGET: (FORCED_TARGET, 0)}
pos_hits = detect(abs_imm_writes, FORCED_MAP)
print('POSITIVE_CONTROL_HIT_COUNT %d' % len(pos_hits))
for h in pos_hits:
    print('POSITIVE_CONTROL_HIT addr=%s bytes=%s mnemonic=%s operand=%s '
          'target_table=%s slot_offset=%d imm=%s imm_is_text=%s imm_section=%s '
          'func_start=%s func_end=%s jmp_tail=%s' % (
              hx(h['a']), h['bs'], h['mn'], h['op'], hx(h['vt']), h['off'],
              hx(h['imm']), 'YES' if h['imm_text'] else 'NO', h['imm_sec'],
              hx(h['start']), hx(h['end']), 'YES' if h['tail'] else 'NO'))
ck('CTRL_POSITIVE_CONTROL_FINDS_SOURCE', len(pos_hits) == len(known) and len(pos_hits) > 0,
   '%d hits of %d known' % (len(pos_hits), len(known)))

# ---------- Q5: negative control, pseudo-address 0x7eeb00 ---------------------
print('=== Q5 NEGATIVE CONTROL ===')
slots, col, fields, name, ok = rtti_result(FAKE)
sig, mdisp, cdoff, ptd, pchd, chdsig = fields
fake_map = {FAKE + off: (FAKE, off) for off in SLOT_OFFSETS}
fake_hits = detect(abs_imm_writes, fake_map)
print('FAKE addr=%s col=%s col_section=%s sig=%s mdisp=%s cdoff=%s ptd=%s '
      'pchd=%s chdsig=%s td_name=%s rtti_pass=%s slot_offsets=%d forced_hits=%d' % (
          hx(FAKE), hx(col), section_of(col), hx(sig), hx(mdisp), hx(cdoff),
          hx(ptd), hx(pchd), hx(chdsig), repr(name), 'YES' if ok else 'NO',
          len(fake_map), len(fake_hits)))
print('FAKE_SLOTS addr=%s values=%s' % (
    hx(FAKE), ','.join(hx(v) for v in slots)))
ck('CTRL_FAKE_RTTI_FAILS', not ok)
ck('CTRL_FAKE_ZERO_HITS', len(fake_hits) == 0, str(len(fake_hits)))

# ---------- verdict -----------------------------------------------------------
print('=== VERDICT ===')
print('H1: at least one decoded immediate-to-memory store has an absolute target '
      'equal to a strict table address plus a seven-slot offset.')
print('H2: no decoded immediate-to-memory store has an absolute target equal to '
      'any strict table address plus a seven-slot offset; the only decoded '
      'immediate relation is out-of-line initialization of an object pointer '
      'field with the table address as the stored value.')
print('H3: evidence ambiguous or a control fails.')
CONTROLS_OK = all(ok2 for _, ok2 in CHECKS)
if not CONTROLS_OK:
    verdict = 'H3'
elif len(hits) > 0:
    verdict = 'H1'
else:
    verdict = 'H2'
print('SLOT_REWRITE_VERDICT %s' % verdict)
print('FAILED_CHECKS %d' % sum(1 for _, ok2 in CHECKS if not ok2))
print('EVIDENCE_DONE')

# ---------- artifact generation from the same measured facts ------------------
L = []
w = L.append
w('INPUT PE_SHA256 %s' % PE_SHA)
w('INPUT CORPUS_SHA256 %s' % COR_SHA)
w('INPUT CORPUS_LINES %d' % NLINES)
for label, cond in (('CTRL_PE_SHA256', PE_SHA == PE_SHA_EXPECT),
                    ('CTRL_CORPUS_SHA256', COR_SHA == CORPUS_SHA_EXPECT),
                    ('CTRL_CORPUS_LINES', NLINES == CORPUS_LINES_EXPECT)):
    w('%s %s' % ('PASS' if cond else 'FAIL', label))
for name, v0, v1, p0, p1 in SECS:
    w('PE_SECTION %s va=%s end=%s raw=%s raw_end=%s' % (
        name, hx(v0), hx(v1), hx(p0), hx(p1)))
w('=== Q1 TABLE ENUMERATION ===')
for t in TABLES:
    w('TABLE vt=%s col=%s name=%s sig=%s mdisp=%s cdoff=%s ptd=%s pchd=%s chdsig=%s '
      'slot0=%s slot1=%s slot6=%s' % (
          hx(t['vt']), hx(t['col']), t['name'], hx(t['sig']), hx(t['mdisp']),
          hx(t['cdoff']), hx(t['ptd']), hx(t['pchd']), hx(t['chdsig']),
          hx(t['slots'][0]), hx(t['slots'][1]), hx(t['slots'][6])))
w('TABLE_COUNT %d' % len(TABLES))
w('SLOT_TARGET_COUNT %d' % len(SLOT_MAP))
w('=== Q2 CORPUS DECODED OPERAND PASS ===')
w('CORPUS_RET_BOUNDARIES %d' % len(RETS))
w('CORPUS_OPS_WITH_0x7ee %d' % len(ops_with_7ee))
w('ABS_IMM_MEMORY_WRITES_TOTAL %d' % len(abs_imm_writes))
w('ABS_MEMORY_OPS_TARGETING_SLOT_SET %d' % len(any_abs_slot_ops))
w('RAW_BYTE_SUBSTRING_ROWS_NOT_USED %d' % len(raw_substring_rows))
w('ROUND13_STORES_OF_TABLE_ADDRESS %d' % len(imm_table_addr_rows))
w('ROUND13_STORES_OF_TABLE_ADDRESS_WITH_ABS_DEST %d' % len(imm_table_addr_abs_dest))
w('=== Q3 IN-PLACE SLOT REWRITE SCAN ===')
w('SLOT_REWRITE_HIT_COUNT %d' % len(hits))
for h in hits:
    w('SLOT_REWRITE_HIT addr=%s bytes=%s mnemonic=%s operand=%s target_table=%s '
      'slot_offset=%d imm=%s imm_is_text=%s imm_section=%s '
      'func_start=%s func_end=%s jmp_tail=%s' % (
          hx(h['a']), h['bs'], h['mn'], h['op'], hx(h['vt']), h['off'],
          hx(h['imm']), 'YES' if h['imm_text'] else 'NO', h['imm_sec'],
          hx(h['start']), hx(h['end']), 'YES' if h['tail'] else 'NO'))
w('PER_TABLE_SLOT_REWRITE_COUNTS')
for t in TABLES:
    w('COUNT vt=%s n=%d' % (hx(t['vt']), per_vt.get(t['vt'], 0)))
w('=== Q4 POSITIVE CONTROL ===')
w('FORCED_TARGET %s target_section=%s corpus_absolute_imm_writes=%d' % (
    hx(FORCED_TARGET), section_of(FORCED_TARGET), len(known)))
for a, bs, mn, op, tgt, imm in known:
    w('FORCED_SOURCE addr=%s bytes=%s mnemonic=%s operand=%s imm=%s imm_section=%s' % (
        hx(a), bs, mn, op, hx(imm), section_of(imm)))
w('POSITIVE_CONTROL_HIT_COUNT %d' % len(pos_hits))
for h in pos_hits:
    w('POSITIVE_CONTROL_HIT addr=%s bytes=%s mnemonic=%s operand=%s '
      'target_table=%s slot_offset=%d imm=%s imm_is_text=%s imm_section=%s '
      'func_start=%s func_end=%s jmp_tail=%s' % (
          hx(h['a']), h['bs'], h['mn'], h['op'], hx(h['vt']), h['off'],
          hx(h['imm']), 'YES' if h['imm_text'] else 'NO', h['imm_sec'],
          hx(h['start']), hx(h['end']), 'YES' if h['tail'] else 'NO'))
w('=== Q5 NEGATIVE CONTROL ===')
w('FAKE addr=%s col=%s col_section=%s sig=%s mdisp=%s cdoff=%s ptd=%s pchd=%s '
  'chdsig=%s td_name=%s rtti_pass=%s slot_offsets=%d forced_hits=%d' % (
      hx(FAKE), hx(col), section_of(col), hx(sig), hx(mdisp), hx(cdoff),
      hx(ptd), hx(pchd), hx(chdsig), repr(name), 'YES' if ok else 'NO',
      len(fake_map), len(fake_hits)))
w('FAKE_SLOTS addr=%s values=%s' % (
    hx(FAKE), ','.join(hx(v) for v in slots)))
w('=== VERDICT ===')
w('H1: at least one decoded immediate-to-memory store has an absolute target '
  'equal to a strict table address plus a seven-slot offset.')
w('H2: no decoded immediate-to-memory store has an absolute target equal to '
  'any strict table address plus a seven-slot offset; the only decoded '
  'immediate relation is out-of-line initialization of an object pointer '
  'field with the table address as the stored value.')
w('H3: evidence ambiguous or a control fails.')
w('SLOT_REWRITE_VERDICT %s' % verdict)
w('FAILED_CHECKS %d' % sum(1 for _, ok2 in CHECKS if not ok2))
for label, ok2 in CHECKS:
    w('%s %s' % ('PASS' if ok2 else 'FAIL', label))
w('EVIDENCE_DONE')

S = []
p = S.append
p('# R295 round14 card A summary: in-place COL slot rewrite scan')
p('')
p('Role exec, family hy4, model work/cn:hy4flash-free. Static only: raw PE bytes '
  'and the read-only corpus. No gamemd.exe launch, no whole-text detail '
  'disassembly, no invariant-file writes.')
p('')
p('SLOT_REWRITE_VERDICT %s' % verdict)
p('')
p('## Definitions')
p('')
p('A valid table passes the strict raw seven-slot predicate plus the RTTI '
  'TypeDescriptor name chain reused from round13: COL signature 0, cdoffset 0, '
  'TypeDescriptor in .rdata or .data with a .?AV or .?AU name ending in @@, '
  'CHD in .rdata with signature 0, and seven dwords in .text. A hit is a '
  'decoded corpus instruction that writes an immediate to an absolute memory '
  'destination equal to a valid table address plus a seven-slot offset, where '
  'the offsets are 0, 4, 8, 12, 16, 20 and 24. Raw byte substrings and '
  'register-indirect stores are excluded. H1 means at least one in-place slot '
  'rewrite exists, H2 means none exist, H3 means ambiguous or a control fails.')
p('')
p('## Measured numbers')
p('')
p('- PE sha256 %s' % PE_SHA)
p('- Corpus sha256 %s, lines %d' % (COR_SHA, NLINES))
p('- Valid COL-prefixed seven-slot tables in 0x7ee800..0x7eec00: %d' % len(TABLES))
p('- Slot target addresses tested, 23 tables times 7 offsets: %d' % len(SLOT_MAP))
p('- Corpus rows: %d; ret boundaries: %d' % (len(rows), len(RETS)))
p('- Decoded absolute immediate-to-memory writes anywhere in the corpus: %d' % len(abs_imm_writes))
p('- Decoded absolute memory operands of any form targeting the slot set: %d' % len(any_abs_slot_ops))
p('- In-place slot rewrite hits: %d' % len(hits))
p('- Tables with at least one in-place slot rewrite: %d' % len(per_vt))
p('- Raw-byte substring rows, excluded from hits: %d' % len(raw_substring_rows))
p('- Round13 stores of a table address as the immediate value: %d' % len(imm_table_addr_rows))
p('- Of those, stores with an absolute memory destination: %d' % len(imm_table_addr_abs_dest))
p('- Positive control forced target: %s in %s' % (hx(FORCED_TARGET), section_of(FORCED_TARGET)))
p('- Positive control known source instructions: %d' % len(known))
p('- Positive control detected hits: %d' % len(pos_hits))
p('- Negative control pseudo-address: %s' % hx(FAKE))
p('- Negative control valid tables: 0; forced hits: %d' % len(fake_hits))
p('- Failed checks: %d' % sum(1 for _, ok2 in CHECKS if not ok2))
p('')
p('## Slot rewrite hits')
p('')
p('None. The measured hit count is %d, so there are no rows of instruction '
  'address, bytes, mnemonic, operand, target table, slot offset, enclosing '
  'ret-bounded body or immediate text-address classification to report.' % len(hits))
p('')
p('## Positive control')
p('')
p('Because no strict table slot is written in the corpus, the detector was '
  'forced onto an absolute address that the corpus definitely writes: %s. '
  'The same detector recovers its source instruction(s).' % hx(FORCED_TARGET))
p('')
p('Address | bytes | mnemonic | operand | immediate | immediate section | body')
p('--- | --- | --- | --- | --- | --- | ---')
for h in pos_hits:
    p('%s | %s | %s | %s | %s | %s | %s-%s' % (
        hx(h['a']), h['bs'], h['mn'], h['op'], hx(h['imm']), h['imm_sec'],
        hx(h['start']), hx(h['end'])))
p('')
p('Negative control %s fails the strict RTTI predicate and yields zero hits '
  'across all seven slot offsets.' % hx(FAKE))
p('')
p('## Interpretation')
p('')
if verdict == 'H2':
    p('All %d strict tables have seven slot dwords, and the corpus contains '
      '%d decoded absolute immediate-to-memory stores, but none has a target '
      'equal to a table address plus a seven-slot offset. The %d round13 '
      'stores all carry a table address as the immediate value written into '
      'an object pointer field with a register-indirect destination, and '
      'none of them has an absolute destination. A raw-byte search would '
      'produce %d rows, showing why the decoded operand test is the correct '
      'discriminator. The forced-target control recovers %d source '
      'instruction(s), so the zero result is measured absence rather than a '
      'detector failure. The negative control produces zero hits. H1 and H3 '
      'are rejected.' % (len(TABLES), len(abs_imm_writes), len(imm_table_addr_rows),
                        len(raw_substring_rows), len(pos_hits)))
else:
    p('See measured numbers above; the discriminator did not support H2.')
p('')
p('## Reproduce')
p('')
p('python3 _r295/round14/a/evidence_a.py')
p('')
p('Body-boundary method: body start is the first non-nop opcode after the '
  'last ret before the site; body end is the first ret at or after the site. '
  'A site ending in jmp is flagged in result_a.txt and is an upper bound only.')
p('')

RESULT_BODY = '\n'.join(L) + '\n'
SUMMARY_TEXT = '\n'.join(S)
with open(RESULT, 'w', encoding='utf-8', newline='\n') as fh:
    fh.write(RESULT_BODY)
    fh.flush()
    os.fsync(fh.fileno())
with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as fh:
    fh.write(SUMMARY_TEXT + '\n')
    fh.flush()
    os.fsync(fh.fileno())

print('SHA256 evidence_a.py %s' % sha256_file(THIS))
print('SHA256 result_a.txt %s' % sha256_file(RESULT))
print('SHA256 SUMMARY_A.md %s' % sha256_file(SUMMARY))
print('OUTPUT_FILES %s' % ','.join(os.path.basename(x) for x in (THIS, RESULT, SUMMARY)))
print('DONE')
sys.exit(1 if any(not ok2 for _, ok2 in CHECKS) else 0)
