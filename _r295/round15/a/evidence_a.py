#!/usr/bin/env python3
"""R295 round15 card A: caller chain of the 89 out-of-line vt pointer stores.

Static only: raw PE bytes plus the read-only corpus _r281_lead/insn.tsv.
One invocation writes result_a.txt and SUMMARY_A.md, prints all numbers and
sha256 of each output file. No backticks appear in any artifact.
"""
import bisect
import collections
import hashlib
import os
import re
import struct

import pefile

EXE = 'ra2bench/gamemd.exe'
CORPUS = '_r281_lead/insn.tsv'
OUTDIR = '_r295/round15/a'
RESULT = os.path.join(OUTDIR, 'result_a.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_A.md')

PE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES_EXPECT = 1392706
LO, HI = 0x7EE800, 0x7EEC00
TEXT_LO, TEXT_HI = 0x401000, 0x7E1000
FAKE = 0x7EEB00
NAMED = [0x7B4620, 0x7B46F0, 0x7B6760, 0x7C8B3D]
REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp')

os.makedirs(OUTDIR, exist_ok=True)
LOG = []


def emit(line=''):
    text = str(line)
    print(text)
    LOG.append(text)


CHECKS = []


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


emit('=== R295 ROUND15 A: CALLER CHAIN OF 89 VT POINTER STORES ===')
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
        TABLES.append({'vt': va, 'col': col, 'name': name})
VT = {t['vt'] for t in TABLES}
emit('Q1 table_count %d range %s-%s' % (len(TABLES), hx(LO), hx(HI)))
ck('CTRL_TABLE_COUNT_23', len(TABLES) == 23, str(len(TABLES)))
ck('CTRL_NEGATIVE_RTTI_FAILS', not rtti_result(FAKE)[4], hx(FAKE))

ADDRS = sorted(a for a, bs, mn, op in rows)
ADDR_SET = set(ADDRS)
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
    while byte_at(s) == 0x90 and k + 1 < len(ADDRS):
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
site_txt = '\n'.join('%s %s %s %s %s %s %s' % (
    hx(h['a']), h['bs'], h['mn'], h['op'], hx(h['vt']),
    hx(h['start']), hx(h['end'])) for h in hits)
SITE_SHA = hashlib.sha256(site_txt.encode()).hexdigest()
emit('Q1 sorted_site_list_sha256 %s' % SITE_SHA)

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
caller_calls = collections.defaultdict(list)
for key, ws in bodies.items():
    for c, cb in calls_into(key):
        caller_calls[cb].append(c)
        for h in ws:
            store_callers[h['a']].append((c, cb))
covered = collections.defaultdict(set)
body_tables = collections.defaultdict(set)
for h in hits:
    for c, cb in store_callers[h['a']]:
        covered[cb].add(h['a'])
        body_tables[cb].add(h['vt'])
total_reach_pairs = sum(len(v) for v in store_callers.values())
reached_stores = sum(1 for h in hits if store_callers[h['a']])
emit('Q2 callers_into_store_bodies %d distinct_caller_bodies %d' % (
    total_reach_pairs, len(caller_calls)))
emit('Q2 stores_with_caller %d stores_without_caller %d' % (
    reached_stores, len(hits) - reached_stores))
ck('CTRL_CALLER_SEARCH_NONVACUOUS', total_reach_pairs > 0, str(total_reach_pairs))

emit('Q4 histogram coverage_count -> number_of_caller_bodies')
hist = collections.Counter(len(v) for v in covered.values())
for k in sorted(hist, reverse=True):
    emit('HIST cover=%d bodies=%d' % (k, hist[k]))
top = sorted(covered.items(), key=lambda kv: (-len(kv[1]), kv[0]))
emit('Q4 top_caller_bodies')
for cb, cov in top[:20]:
    emit('TOP caller=%s-%d stores=%d tables=%d' % (
        hx(cb[0]), cb[1] if cb[1] else 0, len(cov), len(body_tables[cb])))
big = [(cb, cov) for cb, cov in covered.items() if len(cov) >= 45]
emit('Q4 max_cover %d bodies_ge_45 %d' % (
    max((len(v) for v in covered.values()), default=0), len(big)))
emit('INFO SINGLE_BODY_GE45 %s max=%d' % (
    'YES' if big else 'NO', max((len(v) for v in covered.values()), default=0)))

emit('Q5 named_callee_crosscheck')
named_detail = []
for t in NAMED:
    cs = TARGET_TO_CALLS.get(t, [])
    r = [h for h in hits if h['start'] <= t <= h['end']]
    emit('CALLEE target=%s calls=%d stores_reached=%d' % (hx(t), len(cs), len(r)))
    for c in cs[:4]:
        emit('CALLEE_HIT target=%s caller=%s bytes=%s' % (hx(t), hx(c['a']), c['bs']))
    named_detail.append((t, len(cs), len(r)))

emit('Q6 per_table unique_vs_shared')
per_table = []
for t in TABLES:
    vt = t['vt']
    ws = [h for h in hits if h['vt'] == vt]
    uniq = shared = none = 0
    for h in ws:
        cbs = {cb for c, cb in store_callers[h['a']]}
        if not cbs:
            none += 1
        elif all(len(body_tables[cb]) == 1 for cb in cbs):
            uniq += 1
        else:
            shared += 1
    emit('PTABLE vt=%s stores=%d unique=%d shared=%d no_caller=%d' % (
        hx(vt), len(ws), uniq, shared, none))
    per_table.append((vt, len(ws), uniq, shared, none))

emit('Q7 controls')
pc = [r for r in rows if r[0] == 0x5D0626]
pc_ok = bool(pc) and pc[0][1].startswith('e8') and pc[0][2] == 'call'
pc_tgt = None
if pc:
    pc_tgt = pc[0][0] + 5 + struct.unpack('<i', bytes.fromhex(pc[0][1])[1:5])[0]
emit('POSCTRL addr=0x5d0626 bytes=%s mnemonic=%s target=%s' % (
    pc[0][1] if pc else 'NONE', pc[0][2] if pc else 'NONE', hx(pc_tgt)))
ck('CTRL_POSITIVE_CALL', pc_ok and pc_tgt == 0x7C8B3D, hx(pc_tgt))
neg_stores = [h for h in hits if h['vt'] == FAKE]
neg_calls = TARGET_TO_CALLS.get(FAKE, [])
emit('NEGCTRL addr=%s rtti=%s stores=%d callers=%d' % (
    hx(FAKE), 'PASS' if rtti_result(FAKE)[4] else 'FAIL',
    len(neg_stores), len(neg_calls)))
ck('CTRL_NEGATIVE_ZERO_HITS', not neg_stores and not neg_calls,
   '%d/%d' % (len(neg_stores), len(neg_calls)))

c2_bodies = [((s, e), pr, h['entry']) for (s, e), ws in bodies.items()
             for h in ws if byte_at(pr := enclosing(h['a'])[2]) == 0xC2]
emit('Q7 ret_correction_c2_bodies %d' % len(c2_bodies))
if c2_bodies:
    key, pr, ent = c2_bodies[0]
    emit('RETSELFTEST raw_start=%s prev_ret=%s prev_byte=%s corrected=%s '
         'raw_is_boundary=%s corrected_is_boundary=%s' % (
             hx(key[0]), hx(pr), hx(byte_at(pr)), hx(ent),
             'YES' if (pr + 1) in ADDR_SET else 'NO',
             'YES' if ent in ADDR_SET else 'NO'))
ck('CTRL_RET_CORRECTION_SELFTEST', bool(c2_bodies) and
   any(ent == pr + 3 and ent in ADDR_SET and (pr + 1) not in ADDR_SET
       for key, pr, ent in c2_bodies), str(len(c2_bodies)))

emit('Q8 detector_selftests')
probe_calls = TARGET_TO_CALLS.get(0x7C8B3D, [])
emit('SELFTEST positive forced_target=0x7c8b3d calls=%d' % len(probe_calls))
for c in probe_calls[:3]:
    emit('SELFTEST positive caller=%s bytes=%s' % (hx(c['a']), c['bs']))
emit('SELFTEST negative pseudo_target=0x7eeb00 calls=%d' % len(neg_calls))
ck('CTRL_DETECTOR_POSITIVE', len(probe_calls) > 0 and
   any(c['a'] == 0x5D0626 for c in probe_calls), str(len(probe_calls)))
ck('CTRL_DETECTOR_NEGATIVE', len(neg_calls) == 0, str(len(neg_calls)))

all_ok = all(ok for name, ok in CHECKS)
if not all_ok:
    verdict = 'H3'
elif big and any(len(body_tables[cb]) >= 2 for cb, cov in big):
    verdict = 'H1'
else:
    verdict = 'H2'
emit('Q9 CALLER_VERDICT %s checks_passed=%d/%d' % (
    verdict, sum(1 for n, o in CHECKS if o), len(CHECKS)))

with open(RESULT, 'w') as fh:
    fh.write('\n'.join(LOG) + '\n')

summary = []
summary.append('# R295 round15 A: caller chain verdict')
summary.append('')
summary.append('Verdict: %s' % verdict)
summary.append('')
summary.append('## Measured numbers')
summary.append('pe_sha256 %s' % PE_SHA)
summary.append('corpus_sha256 %s lines=%d' % (COR_SHA, NLINES))
summary.append('tables=%d stores=%d distinct_store_bodies=%d' % (
    len(TABLES), len(hits), len(bodies)))
summary.append('sorted_site_list_sha256 %s' % SITE_SHA)
summary.append('decoded_e8_e9_rows=%d caller_reach_pairs=%d '
               'distinct_caller_bodies=%d' % (
                   len(CALLS), total_reach_pairs, len(caller_calls)))
summary.append('stores_with_caller=%d stores_without_caller=%d max_cover=%d '
               'bodies_ge_45=%d' % (
                   reached_stores, len(hits) - reached_stores,
                   max((len(v) for v in covered.values()), default=0), len(big)))
summary.append('checks_passed=%d/%d' % (
    sum(1 for n, o in CHECKS if o), len(CHECKS)))
summary.append('')
summary.append('## Store-to-caller histogram (covered stores -> caller bodies)')
for k in sorted(hist, reverse=True):
    summary.append('cover=%d bodies=%d' % (k, hist[k]))
summary.append('Top caller bodies:')
for cb, cov in top[:10]:
    summary.append('caller=%s-%d stores=%d tables=%d' % (
        hx(cb[0]), cb[1] if cb[1] else 0, len(cov), len(body_tables[cb])))
summary.append('')
summary.append('## Per-table unique versus shared')
for vt, n, u, s, none in per_table:
    summary.append('vt=%s stores=%d unique=%d shared=%d no_caller=%d' % (
        hx(vt), n, u, s, none))
summary.append('')
summary.append('## Controls and selftests')
summary.append('positive_call 0x5d0626 bytes=%s target=%s' % (
    pc[0][1] if pc else 'NONE', hx(pc_tgt)))
summary.append('negative_rtti %s stores=%d callers=%d' % (
    'FAIL' if rtti_result(FAKE)[4] else 'PASS', len(neg_stores), len(neg_calls)))
summary.append('ret_correction c2_bodies=%d self_test=%s' % (
    len(c2_bodies), 'PASS' if bool(c2_bodies) and any(
        ent == pr + 3 and ent in ADDR_SET and (pr + 1) not in ADDR_SET
        for key, pr, ent in c2_bodies) else 'FAIL'))
for t, nc, nr in named_detail:
    summary.append('named_callee %s calls=%d stores_reached=%d' % (
        hx(t), nc, nr))
summary.append('')
summary.append('Verdict rule: H1 if one caller body reaches at least 45 stores '
               'across distinct tables; H2 if dedicated per-table entries with '
               'no such shared caller; H3 if any control fails.')
summary.append('Reproduce: python3 _r295/round15/a/evidence_a.py')
with open(SUMMARY, 'w') as fh:
    fh.write('\n'.join(summary) + '\n')

emit('OUTPUT result_a.txt sha256 %s lines=%d' % (sha256_file(RESULT), len(LOG)))
emit('OUTPUT SUMMARY_A.md sha256 %s lines=%d' % (
    sha256_file(SUMMARY), len(summary)))
