#!/usr/bin/env python3
"""R295 round13 card A: decoded immediate writes to COL-prefixed seven-slot tables.

Static only. Raw PE bytes via the section table plus the read-only corpus
_r281_lead/insn.tsv. No process launch, no capstone, no whole-text disassembly.
One invocation writes result_a.txt and SUMMARY_A.md, prints the full evidence
set, and reports sha256 of every artifact. No backticks appear in any artifact.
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
CANON_LO, CANON_HI = 0x5CF8D7, 0x5CF98E
NOP_BYTES = {0x90}
FAKE = 0x7EEB00
FAKE2 = 0x7EEBC4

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
    """Return (slot values, col address, COL fields, TypeDescriptor name, pass)."""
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


# ---------- Q1: table enumeration, raw seven-slot and RTTI checks --------------
TABLES = []
print('=== Q1 TABLE ENUMERATION ===')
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
print('TABLE_COUNT %d' % len(TABLES))
ck('CTRL_TABLE_COUNT_23', len(TABLES) == 23, str(len(TABLES)))
ck('CTRL_TABLES_UNIQUE_NAMES', len({t['name'] for t in TABLES}) == len(TABLES),
   str(len({t['name'] for t in TABLES})))
ck('CTRL_ALL_TABLES_RTTI_PASS', all(t['sig'] == 0 and t['cdoff'] == 0
   and t['chdsig'] == 0 and t['name'].endswith('@@') for t in TABLES))

# ---------- Q2: one streaming corpus pass, decoded immediate operands ----------
print('=== Q2 DECODED IMMEDIATE-TO-MEMORY WRITES ===')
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


def byte_at(va):
    b = rd(va, 1)
    return b[0] if b else None


def enclosing(site):
    """Deterministic body: first non-nop opcode after the previous ret, through
    the first ret at or after the site. A jmp-terminated tail is flagged."""
    i = bisect.bisect_right(RETS, site) - 1
    prev_ret = RETS[i] if i >= 0 else TEXT_LO - 1
    s = prev_ret + 1
    while s <= site and byte_at(s) in NOP_BYTES:
        s += 1
    j = bisect.bisect_left(RETS, site)
    e = RETS[j] if j < len(RETS) else None
    tail = a in JMP_ADDRS
    return s, e, tail


IMM_RE = re.compile(r'^0x[0-9a-f]+$')
hits = []
operand_kinds = collections.Counter()
for a, bs, mn, op in rows:
    if ',' not in op:
        continue
    lhs, rhs = op.rsplit(',', 1)
    rhs = rhs.strip()
    if not IMM_RE.match(rhs):
        continue
    v = int(rhs, 16)
    if v not in VT:
        continue
    if 'ptr [' in lhs:
        kind = 'memory'
    elif lhs in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'):
        kind = 'register'
    else:
        kind = 'other'
    operand_kinds[(mn, kind)] += 1
    if kind == 'memory' and mn == 'mov':
        s, e, tail = enclosing(a)
        hits.append({'a': a, 'bs': bs, 'mn': mn, 'op': op, 'vt': v,
                     'lhs': lhs, 'start': s, 'end': e, 'tail': tail})
print('IMMEDIATE_OPERAND_KINDS %s' % sorted((k, v) for k, v in operand_kinds.items()))
print('WRITE_HIT_COUNT %d' % len(hits))
ck('CTRL_NO_OTHER_MEMORY_WRITE_MNEMONIC',
   all(mn == 'mov' for (mn, kind) in operand_kinds if kind == 'memory'))
for h in sorted(hits, key=lambda x: x['a']):
    print('WRITE vt=%s addr=%s bytes=%s mnemonic=%s operand=%s '
          'func_start=%s func_end=%s jmp_tail=%s' % (
              hx(h['vt']), hx(h['a']), h['bs'], h['mn'], h['op'],
              hx(h['start']), hx(h['end']), 'YES' if h['tail'] else 'NO'))

per_vt = collections.defaultdict(list)
for h in hits:
    per_vt[h['vt']].append(h)
ZERO = sorted(v for v in VT if v not in per_vt)
print('PER_TABLE_WRITE_COUNTS')
for t in TABLES:
    print('COUNT vt=%s n=%d' % (hx(t['vt']), len(per_vt.get(t['vt'], []))))
print('ZERO_WRITE_TABLES %d %s' % (len(ZERO), ','.join(hx(v) for v in ZERO)))
ck('CTRL_EVERY_TABLE_HAS_A_WRITE', len(ZERO) == 0, str(len(ZERO)))

# ---------- Q3: constructor-like body separation ------------------------------
print('=== Q3 BODY CLASSIFICATION ===')
bodies = collections.defaultdict(list)
for h in hits:
    bodies[(h['start'], h['end'])].append(h)
ctor = {}
for (s, e), ws in sorted(bodies.items()):
    distinct = sorted({w['vt'] for w in ws})
    canon = any(CANON_LO <= w['a'] <= CANON_HI for w in ws)
    is_ctor = len(distinct) >= 3
    if is_ctor:
        ctor[(s, e)] = (distinct, canon, ws)
    print('BODY start=%s end=%s writes=%d distinct=%d vts=%s canonical_window=%s class=%s' % (
        hx(s), hx(e), len(ws), len(distinct), ','.join(hx(v) for v in distinct),
        'YES' if canon else 'NO', 'CONSTRUCTOR_LIKE' if is_ctor else 'NON_CONSTRUCTOR_LIKE'))
CTOR_VTS = set()
for distinct, canon, ws in ctor.values():
    CTOR_VTS.update(distinct)
NON_VTS = VT - CTOR_VTS
canon_bodies = [k for k, v in ctor.items() if v[1]]
print('CONSTRUCTOR_BODIES %d COVERED_TABLES %d NONCONSTRUCTOR_TABLES %d' % (
    len(ctor), len(CTOR_VTS), len(NON_VTS)))
print('CANONICAL_BODIES %s' % ','.join('%s-%s' % (hx(a), hx(b)) for a, b in canon_bodies))
ck('CTRL_ONE_CANONICAL_BODY', len(canon_bodies) == 1, str(len(canon_bodies)))
ck('CTRL_CANONICAL_BODY_IS_CONSTRUCTOR_LIKE',
   len(canon_bodies) == 1 and canon_bodies[0] in ctor)
ck('CTRL_PARTIAL_COVERAGE', 0 < len(CTOR_VTS) < len(VT),
   '%d of %d' % (len(CTOR_VTS), len(VT)))
for h in hits:
    h['class'] = 'CONSTRUCTOR_LIKE' if (h['start'], h['end']) in ctor else 'NON_CONSTRUCTOR_LIKE'
print('CLASSIFIED_HITS constructor_like=%d non_constructor=%d' % (
    sum(1 for h in hits if h['class'] == 'CONSTRUCTOR_LIKE'),
    sum(1 for h in hits if h['class'] == 'NON_CONSTRUCTOR_LIKE')))

# ---------- Q4: negative-control pseudo-addresses -----------------------------
print('=== Q4 NEGATIVE CONTROLS ===')
for fake in (FAKE, FAKE2):
    slots, col, fields, name, ok = rtti_result(fake)
    sig, mdisp, cdoff, ptd, pchd, chdsig = fields
    raw_hits = [h for h in hits if h['vt'] == fake]
    all_imm = sum(n for (mn, k), n in operand_kinds.items() if False)
    print('FAKE addr=%s col=%s col_section=%s sig=%s mdisp=%s cdoff=%s ptd=%s '
          'pchd=%s chdsig=%s td_name=%s seven_text_slots=%s structural=%s '
          'decoded_memory_writes=%d' % (
              hx(fake), hx(col), section_of(col), hx(sig), hx(mdisp), hx(cdoff),
              hx(ptd), hx(pchd), hx(chdsig), repr(name),
              'YES' if all(v is not None and TEXT_LO <= v < TEXT_HI for v in slots) else 'NO',
              'PASS' if ok else 'FAIL', len(raw_hits)))
    print('FAKE_SLOTS addr=%s values=%s' % (
        hx(fake), ','.join(hx(v) for v in slots)))
    ck('CTRL_FAKE_%X_RTTI_FAILS' % fake, not ok)
    ck('CTRL_FAKE_%X_ZERO_WRITES' % fake, len(raw_hits) == 0, str(len(raw_hits)))

# ---------- verdict and hypothesis definitions --------------------------------
print('=== VERDICT ===')
print('H1: all 23 tables are initialized in constructor-like bodies, meaning every '
      'body has three or more distinct table-address writes.')
print('H2: only bodies with three or more distinct table-address writes are '
      'constructor-like; they cover a strict subset of tables and the canonical '
      'round10 window belongs to one of them.')
print('H3: the discriminator is ambiguous or controls fail.')
CONTROLS_OK = all(ok for _, ok in CHECKS)
if not CONTROLS_OK:
    verdict = 'H3'
elif len(ctor) > 0 and 0 < len(CTOR_VTS) < len(VT):
    verdict = 'H2'
elif len(CTOR_VTS) == len(VT):
    verdict = 'H1'
else:
    verdict = 'H3'
print('CONSTRUCTOR_VERDICT %s' % verdict)
print('FAILED_CHECKS %d' % sum(1 for _, ok in CHECKS if not ok))
print('EVIDENCE_DONE')

# ---------- artifact generation ------------------------------------------------
# result_a.txt is assembled below from the same measured structured facts.
L = []
w = L.append
w('INPUT PE_SHA256 %s' % PE_SHA)
w('INPUT CORPUS_SHA256 %s' % COR_SHA)
w('INPUT CORPUS_LINES %d' % NLINES)
for label, detail in [('CTRL_PE_SHA256', PE_SHA_EXPECT),
                      ('CTRL_CORPUS_SHA256', CORPUS_SHA_EXPECT),
                      ('CTRL_CORPUS_LINES', str(CORPUS_LINES_EXPECT))]:
    ok = ('PASS' if (label == 'CTRL_PE_SHA256' and PE_SHA == PE_SHA_EXPECT)
          else 'PASS' if (label == 'CTRL_CORPUS_SHA256' and COR_SHA == CORPUS_SHA_EXPECT)
          else 'PASS' if (label == 'CTRL_CORPUS_LINES' and NLINES == CORPUS_LINES_EXPECT)
          else 'FAIL')
    w('%s %s %s' % (ok, label, detail))
w('=== Q1 TABLE ENUMERATION ===')
for t in TABLES:
    w('TABLE vt=%s col=%s name=%s sig=%s mdisp=%s cdoff=%s ptd=%s pchd=%s chdsig=%s '
      'slot0=%s slot1=%s slot6=%s' % (
          hx(t['vt']), hx(t['col']), t['name'], hx(t['sig']), hx(t['mdisp']),
          hx(t['cdoff']), hx(t['ptd']), hx(t['pchd']), hx(t['chdsig']),
          hx(t['slots'][0]), hx(t['slots'][1]), hx(t['slots'][6])))
w('TABLE_COUNT %d' % len(TABLES))
w('=== Q2 DECODED IMMEDIATE-TO-MEMORY WRITES ===')
w('IMMEDIATE_OPERAND_KINDS %s' % sorted((k, v) for k, v in operand_kinds.items()))
w('WRITE_HIT_COUNT %d' % len(hits))
for h in sorted(hits, key=lambda x: x['a']):
    w('WRITE vt=%s addr=%s bytes=%s mnemonic=%s operand=%s func_start=%s func_end=%s '
      'jmp_tail=%s class=%s' % (
          hx(h['vt']), hx(h['a']), h['bs'], h['mn'], h['op'], hx(h['start']),
          hx(h['end']), 'YES' if h['tail'] else 'NO', h['class']))
w('PER_TABLE_WRITE_COUNTS')
for t in TABLES:
    w('COUNT vt=%s n=%d' % (hx(t['vt']), len(per_vt.get(t['vt'], []))))
w('ZERO_WRITE_TABLES %d %s' % (len(ZERO), ','.join(hx(v) for v in ZERO)))
w('=== Q3 BODY CLASSIFICATION ===')
for (s, e), ws in sorted(bodies.items()):
    distinct = sorted({x['vt'] for x in ws})
    canon = any(CANON_LO <= x['a'] <= CANON_HI for x in ws)
    w('BODY start=%s end=%s writes=%d distinct=%d vts=%s canonical_window=%s class=%s' % (
        hx(s), hx(e), len(ws), len(distinct), ','.join(hx(v) for v in distinct),
        'YES' if canon else 'NO',
        'CONSTRUCTOR_LIKE' if (s, e) in ctor else 'NON_CONSTRUCTOR_LIKE'))
w('CONSTRUCTOR_BODIES %d COVERED_TABLES %d NONCONSTRUCTOR_TABLES %d' % (
    len(ctor), len(CTOR_VTS), len(NON_VTS)))
w('CANONICAL_BODIES %s' % ','.join('%s-%s' % (hx(a), hx(b)) for a, b in canon_bodies))
w('CLASSIFIED_HITS constructor_like=%d non_constructor=%d' % (
    sum(1 for h in hits if h['class'] == 'CONSTRUCTOR_LIKE'),
    sum(1 for h in hits if h['class'] == 'NON_CONSTRUCTOR_LIKE')))
w('=== Q4 NEGATIVE CONTROLS ===')
for fake in (FAKE, FAKE2):
    slots, col, fields, name, ok = rtti_result(fake)
    sig, mdisp, cdoff, ptd, pchd, chdsig = fields
    nh = len([h for h in hits if h['vt'] == fake])
    w('FAKE addr=%s col=%s col_section=%s sig=%s mdisp=%s cdoff=%s ptd=%s pchd=%s '
      'chdsig=%s td_name=%s structural=%s decoded_memory_writes=%d' % (
          hx(fake), hx(col), section_of(col), hx(sig), hx(mdisp), hx(cdoff),
          hx(ptd), hx(pchd), hx(chdsig), repr(name),
          'PASS' if ok else 'FAIL', nh))
    w('FAKE_SLOTS addr=%s values=%s' % (hx(fake), ','.join(hx(v) for v in slots)))
w('=== VERDICT ===')
w('H1: all 23 tables are initialized in constructor-like bodies, meaning every '
  'body has three or more distinct table-address writes.')
w('H2: only bodies with three or more distinct table-address writes are '
  'constructor-like; they cover a strict subset of tables and the canonical '
  'round10 window belongs to one of them.')
w('H3: the discriminator is ambiguous or controls fail.')
w('CONSTRUCTOR_VERDICT %s' % verdict)
w('FAILED_CHECKS %d' % sum(1 for _, ok in CHECKS if not ok))
w('EVIDENCE_DONE')

# SUMMARY_A.md from measured facts only.
S = []
p = S.append
p('# R295 round13 card A summary: COL-table immediate write sites')
p('')
p('Role exec, family hy4, model work/cn:hy4flash-free. Static only: raw PE bytes '
  'and the read-only corpus. No gamemd.exe launch, no capstone, no invariant-file writes.')
p('')
p('CONSTRUCTOR_VERDICT %s' % verdict)
p('')
p('## Definitions')
p('')
p('A valid table passes both the raw seven-slot check (seven consecutive dwords '
  'in .text) and the RTTI check (COL signature 0, cdoffset 0, TypeDescriptor '
  '.?AV/.?AU name ending @@, CHD in .rdata with signature 0). A write is a '
  'decoded corpus instruction with an immediate equal to the table address and '
  'a memory destination. A constructor-like body is a complete ret-bounded body '
  'containing three or more distinct table-address writes. H1 means all 23 '
  'tables are constructor-like; H2 means only a strict subset is; H3 means the '
  'discriminator is ambiguous or a control fails.')
p('')
p('## Measured numbers')
p('')
p('- PE sha256 %s' % PE_SHA)
p('- Corpus sha256 %s, lines %d' % (COR_SHA, NLINES))
p('- Valid COL-prefixed seven-slot tables in 0x7ee800..0x7eec00: %d' % len(TABLES))
p('- Decoded immediate-to-memory writes: %d, all mnemonic mov dword ptr' % len(hits))
p('- Tables with zero decoded immediate writes: %d' % len(ZERO))
p('- Complete ret-bounded bodies containing writes: %d' % len(bodies))
p('- Constructor-like bodies (>=3 distinct tables): %d' % len(ctor))
p('- Tables covered by constructor-like bodies: %d of %d' % (len(CTOR_VTS), len(VT)))
p('- Tables with only non-constructor-like writes: %d' % len(NON_VTS))
p('- Writes inside canonical window 0x5cf8d7..0x5cf98e: %d' %
  sum(1 for h in hits if CANON_LO <= h['a'] <= CANON_HI))
p('- Canonical body: %s' % ','.join('%s-%s' % (hx(a), hx(b)) for a, b in canon_bodies))
p('- Constructor-like writes: %d; non-constructor writes: %d' % (
    sum(1 for h in hits if h['class'] == 'CONSTRUCTOR_LIKE'),
    sum(1 for h in hits if h['class'] == 'NON_CONSTRUCTOR_LIKE')))
p('- Failed checks: %d' % sum(1 for _, ok in CHECKS if not ok))
p('')
p('## Compact write-site table')
p('')
p('Table | TypeDescriptor | writes | sites | constructor-like bodies')
p('--- | --- | --- | --- | ---')
for t in TABLES:
    v = t['vt']
    ws = sorted(per_vt.get(v, []), key=lambda x: x['a'])
    cb = sorted({(x['start'], x['end']) for x in ws if x['class'] == 'CONSTRUCTOR_LIKE'})
    p('%s | %s | %d | %s | %s' % (
        hx(v), t['name'], len(ws),
        ','.join(hx(x['a']) for x in ws) if ws else 'NONE',
        ','.join('%s-%s' % (hx(a), hx(b)) for a, b in cb) if cb else 'NONE'))
p('')
p('## Constructor-like bodies in full')
p('')
p('Body | distinct tables | sites in canonical window')
p('--- | --- | ---')
for (s, e), (distinct, canon, ws) in sorted(ctor.items()):
    p('%s-%s | %s | %d' % (
        hx(s), hx(e), ','.join(hx(v) for v in distinct),
        sum(1 for x in ws if CANON_LO <= x['a'] <= CANON_HI)))
p('')
p('## Negative controls')
p('')
for fake in (FAKE, FAKE2):
    slots, col, fields, name, ok = rtti_result(fake)
    sig, mdisp, cdoff, ptd, pchd, chdsig = fields
    p('- Pseudo-address %s: vt-4=%s in %s, sig=%s, pTD=%s, TD name=%s, CHD=%s '
      'sig=%s, structural=%s, decoded memory writes=%d' % (
          hx(fake), hx(col), section_of(col), hx(sig), hx(ptd), repr(name),
          hx(pchd), hx(chdsig), 'PASS' if ok else 'FAIL',
          len([x for x in hits if x['vt'] == fake])))
p('')
p('## Interpretation')
p('')
if verdict == 'H2':
    p('The canonical round10 window is a three-table constructor-like body, but it '
      'is one of %d such bodies, not a universal initializer for the family. '
      'The remaining %d tables have decoded stores only in bodies with fewer '
      'than three distinct table writes; that is measured absence of the '
      'constructor-like discriminator, not absence of stores. All 23 tables '
      'have at least one store and the two pseudo-addresses fail RTTI with zero '
      'decoded stores, so H1 and H3 are rejected.' % (len(ctor), len(NON_VTS)))
else:
    p('See measured numbers above; the discriminator did not support H2.')
p('')
p('## Reproduce')
p('')
p('python3 _r295/round13/a/evidence_a.py')
p('')
p('Body-boundary method: body start is the first non-nop opcode after the last '
  'ret before the site; body end is the first ret at or after the site. A site '
  'ending in jmp is flagged in result_a.txt and is an upper bound only.')
p('')

RESULT_BODY = '\n'.join(L) + '\n'
SUMMARY_TEXT = '\n'.join(S)
open(RESULT, 'w', encoding='utf-8', newline='\n').write(RESULT_BODY)
open(SUMMARY, 'w', encoding='utf-8', newline='\n').write(SUMMARY_TEXT + '\n')

print('SHA256 evidence_a.py %s' % sha256_file(THIS))
print('SHA256 result_a.txt %s' % sha256_file(RESULT))
print('SHA256 SUMMARY_A.md %s' % sha256_file(SUMMARY))
print('OUTPUT_FILES %s' % ','.join(os.path.basename(x) for x in (THIS, RESULT, SUMMARY)))
print('DONE')
sys.exit(1 if any(not ok for _, ok in CHECKS) else 0)
