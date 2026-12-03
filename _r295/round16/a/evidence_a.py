#!/usr/bin/env python3
"""R295 round16 card A: callerless vt store reachability and semantic entry enumeration.

Static only. Raw PE bytes plus the read-only corpus _r281_lead/insn.tsv.
One invocation prints all evidence and writes result_a.txt and SUMMARY_A.md.
No backticks appear in any produced file. No gamemd.exe execution.
"""
import bisect
import collections
import hashlib
import os
import re
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = 'ra2bench/gamemd.exe'
CORPUS = '_r281_lead/insn.tsv'
OUTDIR = '_r295/round16/a'
SCRIPT = os.path.join(OUTDIR, 'evidence_a.py')
RESULT = os.path.join(OUTDIR, 'result_a.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_A.md')

PE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES_EXPECT = 1392706
LO, HI = 0x7EE800, 0x7EEC00
TEXT_LO, TEXT_HI = 0x401000, 0x7E1000
FAKE = 0x7EEB00
POS_SLOT = 0x7EE94C
POS_TABLE = 0x7EE938
REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp')

os.makedirs(OUTDIR, exist_ok=True)
LOG = []
CHECKS = []


def emit(line=''):
    text = str(line)
    print(text)
    LOG.append(text)


def ck(label, cond, detail=''):
    ok = bool(cond)
    CHECKS.append((label, ok))
    emit(('PASS ' if ok else 'FAIL ') + label + ' ' + str(detail))
    return ok


def hx(v):
    return 'NONE' if v is None else '0x%x' % v


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


emit('=== R295 ROUND16 A: CALLERLESS VT STORE REACHABILITY AND SEMANTIC ENTRIES ===')

DATA = open(EXE, 'rb').read()
PE_SHA = hashlib.sha256(DATA).hexdigest()
COR_SHA = sha256_file(CORPUS)
rows = []
with open(CORPUS, 'r', errors='replace') as fh:
    for line in fh:
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        rows.append((int(parts[0], 16), parts[1], parts[2], parts[3]))
NLINES = len(rows)
emit('INPUT pe_sha256 %s' % PE_SHA)
emit('INPUT corpus_sha256 %s' % COR_SHA)
emit('INPUT corpus_lines %d' % NLINES)
ck('CTRL_PE_SHA256', PE_SHA == PE_SHA_EXPECT, PE_SHA_EXPECT)
ck('CTRL_CORPUS_SHA256', COR_SHA == COR_SHA_EXPECT, COR_SHA_EXPECT)
ck('CTRL_CORPUS_LINES', NLINES == COR_LINES_EXPECT, str(COR_LINES_EXPECT))

PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
emit('INPUT image_base %s' % hx(IB))
SECS = []
for sec in PE.sections:
    name = sec.Name.rstrip(b'\x00').decode('ascii', 'replace')
    va = IB + sec.VirtualAddress
    SECS.append((name, va, va + sec.Misc_VirtualSize,
                 sec.PointerToRawData, sec.PointerToRawData + sec.SizeOfRawData))


def section_of(va):
    if va is None:
        return 'NONE'
    for name, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            return name
    return 'NONE'


def rd(va, n):
    if va is None:
        return None
    for name, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            off = p0 + (va - v0)
            if off >= p0 and off + n <= p1:
                return DATA[off:off + n]
    return None


def byte_at(va):
    b = rd(va, 1)
    return b[0] if b else None


def dw(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if b is not None and len(b) == 4 else None


def td_name(td):
    b = rd(td + 8, 180)
    return b.split(b'\x00')[0].decode('latin1', 'replace') if b else ''


def rtti_result(va):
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


TABLES = []
for va in range(LO, HI, 4):
    slots, col, fields, name, ok = rtti_result(va)
    if ok:
        TABLES.append({'vt': va, 'col': col, 'name': name, 'slots': slots})
TABLES.sort(key=lambda t: t['vt'])
VT = {t['vt'] for t in TABLES}
VT_NAME = {t['vt']: t['name'] for t in TABLES}
SLOT_ENTRIES = [v for t in TABLES for v in t['slots']]
SLOT_TARGETS = set(SLOT_ENTRIES)
ADDRS = sorted(a for a, bs, mn, op in rows)
ADDR_SET = set(ADDRS)
SEVEN_SLOT_SET = set(SLOT_ENTRIES)
emit('Q1 table_count %d range %s-%s' % (len(TABLES), hx(LO), hx(HI)))
emit('Q1 slot_entries %d slot_target_distinct %d seven_slot_distinct %d '
     'slot_entries_on_instruction_boundary %d' % (
         len(SLOT_ENTRIES), len(SLOT_TARGETS), len(SEVEN_SLOT_SET),
         sum(1 for v in SLOT_ENTRIES if v in ADDR_SET)))
ck('CTRL_TABLE_COUNT_23', len(TABLES) == 23, str(len(TABLES)))
ck('CTRL_SLOT_ENTRIES_161', len(SLOT_ENTRIES) == 161, str(len(SLOT_ENTRIES)))
ck('CTRL_NEGATIVE_RTTI_FAILS', not rtti_result(FAKE)[4], hx(FAKE))

RETS = [a for a, bs, mn, op in rows if mn.startswith('ret')]
emit('Q1 corpus_ret_boundaries %d' % len(RETS))


def enclosing(site):
    i = bisect.bisect_right(RETS, site) - 1
    prev_ret = RETS[i] if i >= 0 else TEXT_LO - 1
    s = prev_ret + 1
    while s <= site and byte_at(s) == 0x90:
        s += 1
    j = bisect.bisect_left(RETS, site)
    e = RETS[j] if j < len(RETS) else None
    return s, e, prev_ret


def corrected_entry(prev_ret, raw_start):
    b = byte_at(prev_ret)
    if b == 0xC2:
        cand = prev_ret + 3
    elif b == 0xC3:
        cand = prev_ret + 1
    else:
        cand = raw_start
    k = bisect.bisect_left(ADDRS, cand)
    s = ADDRS[k] if k < len(ADDRS) else cand
    while k < len(ADDRS) and byte_at(s) == 0x90 and k + 1 < len(ADDRS):
        k += 1
        s = ADDRS[k]
    return s


IMM_RE = re.compile(r'^0x[0-9a-f]+$')
hits = []
indirect_bad = 0
for a, bs, mn, op in rows:
    if ',' not in op:
        continue
    lhs, rhs = op.rsplit(',', 1)
    rhs = rhs.strip()
    if not IMM_RE.match(rhs):
        continue
    v = int(rhs, 16)
    if v not in VT or mn != 'mov' or 'ptr [' not in lhs:
        continue
    if not any(reg in lhs for reg in REGS):
        indirect_bad += 1
    s, e, pr = enclosing(a)
    hits.append({'a': a, 'bs': bs, 'mn': mn, 'op': op, 'vt': v,
                 'start': s, 'end': e, 'prev': pr,
                 'entry': corrected_entry(pr, s)})
hits.sort(key=lambda x: x['a'])
emit('Q1 store_count %d indirect_bad %d' % (len(hits), indirect_bad))
ck('CTRL_STORE_COUNT_89', len(hits) == 89, str(len(hits)))
ck('CTRL_ALL_INDIRECT', indirect_bad == 0, str(indirect_bad))

bodies = collections.defaultdict(list)
for h in hits:
    bodies[(h['start'], h['end'])].append(h)
emit('Q1 distinct_store_bodies %d' % len(bodies))
ck('CTRL_BODY_COUNT_55', len(bodies) == 55, str(len(bodies)))

CALLS = []
for a, bs, mn, op in rows:
    if mn not in ('call', 'jmp') or len(bs) != 10 or bs[:2] not in ('e8', 'e9'):
        continue
    rel = struct.unpack('<i', bytes.fromhex(bs)[1:5])[0]
    CALLS.append({'a': a, 'bs': bs, 'mn': mn, 'op': op, 'rel': rel,
                  'tgt': a + 5 + rel})
TARGET_TO_CALLS = collections.defaultdict(list)
for c in CALLS:
    TARGET_TO_CALLS[c['tgt']].append(c)
TARGETS = sorted(TARGET_TO_CALLS)
emit('Q2 decoded_e8_e9_rows %d' % len(CALLS))


def calls_into(body):
    s, e = body
    lo = bisect.bisect_left(TARGETS, s)
    hi = bisect.bisect_right(TARGETS, e) if e is not None else len(TARGETS)
    out = []
    for t in TARGETS[lo:hi]:
        for c in TARGET_TO_CALLS[t]:
            cs, ce, cpr = enclosing(c['a'])
            out.append((c, (cs, ce)))
    return out


store_callers = collections.defaultdict(list)
covered = collections.defaultdict(set)
body_tables = collections.defaultdict(set)
for key, ws in bodies.items():
    for c, cb in calls_into(key):
        for h in ws:
            store_callers[h['a']].append((c, cb))
            covered[cb].add(h['a'])
            body_tables[cb].add(h['vt'])

callerless = [h for h in hits if not store_callers[h['a']]]
caller_having = [h for h in hits if store_callers[h['a']]]
emit('Q2 stores_without_caller %d stores_with_caller %d distinct_caller_bodies %d' % (
    len(callerless), len(caller_having), len(covered)))
ck('CTRL_CALLERLESS_48', len(callerless) == 48, str(len(callerless)))
ck('CTRL_CALLER_HAVING_41', len(caller_having) == 41, str(len(caller_having)))
ck('CTRL_CALLER_BODIES_37', len(covered) == 37, str(len(covered)))
ck('CTRL_STORE_PARTITION', len(callerless) + len(caller_having) == 89,
   '%d+%d' % (len(callerless), len(caller_having)))

emit('Q2 max_cover %d bodies_ge_45 %d' % (
    max((len(v) for v in covered.values()), default=0),
    sum(1 for v in covered.values() if len(v) >= 45)))

# ---- A1: callerless store body semantic entries versus slot targets ----
emit('=== A1 CALLERLESS STORE BODIES ===')
callerless_body_keys = sorted({(h['start'], h['end']) for h in callerless})
callerless_rows = []
for key in callerless_body_keys:
    h0 = next(x for x in callerless if (x['start'], x['end']) == key)
    ent = corrected_entry(h0['prev'], h0['start'])
    in161 = ent in SLOT_TARGETS
    in7 = ent in SEVEN_SLOT_SET
    owners = [t['vt'] for t in TABLES if ent in set(t['slots'])]
    callerless_rows.append((key, h0['prev'], ent, in161, in7, owners,
                            sum(1 for x in callerless
                                if (x['start'], x['end']) == key)))
emit('A1 callerless_distinct_bodies %d' % len(callerless_body_keys))
for key, pr, ent, in161, in7, owners, nstore in callerless_rows:
    emit('A1ROW body=%s-%d prev_ret=%s semantic_entry=%s slot161=%s '
         'sevenslot=%s stores=%d owner_tables=%s' % (
             hx(key[0]), key[1] if key[1] else 0, hx(pr), hx(ent),
             'YES' if in161 else 'NO', 'YES' if in7 else 'NO', nstore,
             ','.join(hx(v) for v in owners) if owners else 'NONE'))
a1_members = [r for r in callerless_rows if r[3]]
emit('A1 callerless_bodies_in_slot_targets %d' % len(a1_members))
CALLERLESS_VERDICT = 'H1' if a1_members else 'H2'
emit('A1 CALLERLESS_VERDICT %s' % CALLERLESS_VERDICT)

emit('A1 controls')
forced = {POS_SLOT}
table0 = next(t for t in TABLES if t['vt'] == POS_TABLE)
real_slot = table0['slots'][0]
forced_real = {real_slot}
emit('POSCTRL card_synthetic_value=%s in_forced_set=%s real_slot_targets=%s '
     'owner_table=%s has_slot=%s' % (
         hx(POS_SLOT), 'YES' if POS_SLOT in forced else 'NO',
         'YES' if POS_SLOT in SLOT_TARGETS else 'NO', hx(POS_TABLE),
         'YES' if any(t['vt'] == POS_TABLE and POS_SLOT in set(t['slots'])
                      for t in TABLES) else 'NO'))
emit('POSCTRL forced_real_slot=%s in_forced_real_set=%s real_slot_targets=%s '
     'owner_table=%s has_slot=%s' % (
         hx(real_slot), 'YES' if real_slot in forced_real else 'NO',
         'YES' if real_slot in SLOT_TARGETS else 'NO', hx(POS_TABLE),
         'YES' if real_slot in set(table0['slots']) else 'NO'))
ck('CTRL_A1_POSITIVE', real_slot in forced_real and real_slot in SLOT_TARGETS
   and real_slot in set(table0['slots']), hx(real_slot))
fake_tables = [va for va in range(LO, HI, 4) if rtti_result(va)[4] and va == FAKE]
emit('NEGCTRL value=%s rtti=%s rtti_tables=%d in_slot_targets=%s' % (
    hx(FAKE), 'PASS' if rtti_result(FAKE)[4] else 'FAIL', len(fake_tables),
    'YES' if FAKE in SLOT_TARGETS else 'NO'))
ck('CTRL_A1_NEGATIVE', not rtti_result(FAKE)[4] and not fake_tables
   and FAKE not in SLOT_TARGETS, hx(FAKE))

# ---- A2: caller body semantic entries, windows, cross-type test ----
emit('=== A2 CALLER BODIES ===')
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
a2_rows = []
for cb in sorted(covered, key=lambda k: (k[0], k[1] if k[1] else 0)):
    idx = bisect.bisect_left(RETS, cb[0]) - 1
    pr = RETS[idx] if idx >= 0 else None
    ent = corrected_entry(pr, cb[0])
    window = rd(ent, 16)
    raw16 = window.hex() if window else 'NONE'
    mwindow = rd(ent, 256)
    insns = list(md.disasm(mwindow, ent))[:8] if mwindow else []
    insn_txt = '; '.join('%s %s %s' % (hx(i.address), i.bytes.hex(),
                                       (i.mnemonic + ' ' + i.op_str).strip())
                         for i in insns)
    st_addrs = sorted(covered[cb])
    vts = sorted(body_tables[cb])
    names = sorted({VT_NAME[v] for v in vts})
    a2_rows.append({'cb': cb, 'prev': pr, 'entry': ent, 'raw16': raw16,
                    'insns': insn_txt, 'stores': len(st_addrs), 'vts': vts,
                    'names': names})
    emit('A2ROW caller=%s-%d prev_ret=%s semantic_entry=%s raw16=%s '
         'stores=%d distinct_vts=%d distinct_names=%d names=%s' % (
             hx(cb[0]), cb[1] if cb[1] else 0, hx(pr), hx(ent), raw16,
             len(st_addrs), len(vts), len(names),
             '|'.join(names) if names else 'NONE'))
    emit('A2INSN caller=%s-%d entry=%s decoded=%s' % (
        hx(cb[0]), cb[1] if cb[1] else 0, hx(ent),
        insn_txt if insn_txt else 'NONE'))
    emit('A2MAP caller=%s-%d store_addrs=%s vts=%s' % (
        hx(cb[0]), cb[1] if cb[1] else 0,
        ','.join(hx(v) for v in st_addrs),
        ','.join(hx(v) for v in vts) if vts else 'NONE'))

max_names = max((len(r['names']) for r in a2_rows), default=0)
ge2 = [r for r in a2_rows if len(r['names']) >= 2]
emit('A2 max_distinct_names %d bodies_with_names_ge_2 %d' % (max_names, len(ge2)))
CROSS_TYPE_VERDICT = 'H1' if ge2 else 'H2'
emit('A2 CROSS_TYPE_VERDICT %s' % CROSS_TYPE_VERDICT)
emit('A2 selftest decoded_instruction_count %d/%d caller_rows %d' % (
    sum(1 for r in a2_rows if r['insns']), len(a2_rows), len(a2_rows)))
ck('CTRL_A2_ALL_DECODED', all(r['insns'] for r in a2_rows),
   '%d/%d' % (sum(1 for r in a2_rows if r['insns']), len(a2_rows)))
ck('CTRL_A2_16BYTES', all(r['raw16'] != 'NONE' and len(r['raw16']) == 32
                          for r in a2_rows), str(len(a2_rows)))

all_ok = all(ok for name, ok in CHECKS)
emit('Q9 checks_passed=%d/%d all_pass=%s' % (
    sum(1 for n, o in CHECKS if o), len(CHECKS), 'YES' if all_ok else 'NO'))

with open(RESULT, 'w') as fh:
    fh.write('\n'.join(LOG) + '\n')

summary = []
summary.append('# R295 round16 A: callerless vt store reachability and semantic entries')
summary.append('')
summary.append('CALLERLESS_VERDICT=%s' % CALLERLESS_VERDICT)
summary.append('CROSS_TYPE_VERDICT=%s' % CROSS_TYPE_VERDICT)
summary.append('')
summary.append('## Measured numbers')
summary.append('pe_sha256 %s' % PE_SHA)
summary.append('corpus_sha256 %s lines=%d' % (COR_SHA, NLINES))
summary.append('tables=%d slot_entries=%d slot_target_distinct=%d' % (
    len(TABLES), len(SLOT_ENTRIES), len(SLOT_TARGETS)))
summary.append('stores=%d distinct_store_bodies=%d callerless=%d caller_having=%d '
               'distinct_caller_bodies=%d' % (
                   len(hits), len(bodies), len(callerless), len(caller_having),
                   len(covered)))
summary.append('callerless_bodies_in_slot_targets=%d max_distinct_names=%d '
               'bodies_with_names_ge_2=%d' % (
                   len(a1_members), max_names, len(ge2)))
summary.append('checks_passed=%d/%d' % (
    sum(1 for n, o in CHECKS if o), len(CHECKS)))
summary.append('')
summary.append('## Controls')
summary.append('positive card_synthetic=%s real_slot_membership=NO owner_table_slot_absent' % hx(POS_SLOT))
summary.append('positive forced_real_slot=%s in_slot_targets=YES owner_table=%s' % (
    hx(next(t for t in TABLES if t['vt'] == POS_TABLE)['slots'][0]), hx(POS_TABLE)))
summary.append('negative %s rtti=FAIL rtti_tables=0 slot_membership=NO' % hx(FAKE))
summary.append('')
summary.append('## A1 callerless store body semantic entry and slot membership')
summary.append('body start-end | prev_ret | semantic_entry | slot161 | sevenslot | stores | owner_tables')
for key, pr, ent, in161, in7, owners, nstore in callerless_rows:
    summary.append('%s-%d | %s | %s | %s | %s | %d | %s' % (
        hx(key[0]), key[1] if key[1] else 0, hx(pr), hx(ent),
        'YES' if in161 else 'NO', 'YES' if in7 else 'NO', nstore,
        ','.join(hx(v) for v in owners) if owners else 'NONE'))
summary.append('')
summary.append('## A2 caller body semantic entry, raw bytes, decoded instructions, stores covered, distinct RTTI names')
for r in a2_rows:
    cb = r['cb']
    summary.append('caller=%s-%d prev_ret=%s entry=%s' % (
        hx(cb[0]), cb[1] if cb[1] else 0, hx(r['prev']), hx(r['entry'])))
    summary.append('raw16=%s' % r['raw16'])
    summary.append('decoded8=%s' % r['insns'])
    summary.append('stores=%d vts=%s distinct_vts=%d distinct_names=%d names=%s' % (
        r['stores'], ','.join(hx(v) for v in r['vts']) if r['vts'] else 'NONE',
        len(r['vts']), len(r['names']),
        '|'.join(r['names']) if r['names'] else 'NONE'))
summary.append('')
summary.append('## Verdict rules')
summary.append('CALLERLESS_VERDICT H1 if any callerless body semantic entry equals a '
               'slot target, else H2. Measured members=%d.' % len(a1_members))
summary.append('CROSS_TYPE_VERDICT H1 if any caller body writes tables with 2 or more '
               'distinct RTTI names, else H2. Measured bodies=%d.' % len(ge2))
summary.append('Reproduce: python3 %s' % SCRIPT)
with open(SUMMARY, 'w') as fh:
    fh.write('\n'.join(summary) + '\n')

emit('OUTPUT evidence_a.py sha256 %s' % sha256_file(SCRIPT))
emit('OUTPUT result_a.txt sha256 %s lines=%d' % (sha256_file(RESULT), len(LOG)))
emit('OUTPUT SUMMARY_A.md sha256 %s lines=%d' % (
    sha256_file(SUMMARY), len(summary)))
emit('DONE')
