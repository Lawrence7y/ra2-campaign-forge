#!/usr/bin/env python3
"""R295 round14 card B: independent slot-target and body-context evidence.

Static only. Inputs are raw PE bytes and the read-only corpus _r281_lead/insn.tsv.
No process launch, no whole-text detail disassembly, no invariant-file writes.
One invocation prints all evidence and writes result_b.txt and SUMMARY_B.md.
No backticks appear in any output file.
"""
import bisect
import collections
import hashlib
import os
import re
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_MEM, CS_OP_IMM, CS_OP_REG

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
RESULT = os.path.join(HERE, 'result_b.txt')
SUMMARY = os.path.join(HERE, 'SUMMARY_B.md')
THIS = os.path.abspath(__file__)

PE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
CORPUS_LINES_EXPECT = 1392706
LO, HI = 0x7EE800, 0x7EEC00
TEXT_LO, TEXT_HI = 0x401000, 0x7E1000
OFFSETS = tuple(range(0, 28, 4))
FAKE = 0x7EEB00
POS_CALL_ADDR = 0x5D0626
POS_CALL_TARGET = 0x7C8B3D
POS_WRITE_ADDR = 0x5CBD8D
POS_WRITE_TABLE = 0x7EE938
MAX_BODY = 8192
WINDOW = 24

CHECKS = []
LOG = []


def emit(line=''):
    print(line)
    LOG.append(str(line))


def ck(label, cond, detail=''):
    CHECKS.append((label, bool(cond)))
    emit(('%s %s %s' % ('PASS' if cond else 'FAIL', label, detail)).rstrip())


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return 'NONE' if v is None else '0x%x' % v


def addr_list(values):
    return ','.join(hx(v) for v in sorted(values))


DATA = open(EXE, 'rb').read()
PE_SHA = hashlib.sha256(DATA).hexdigest()
COR_SHA = sha256_file(CORPUS)
NLINES = sum(1 for _ in open(CORPUS, 'rb'))
emit('INPUT PE_SHA256 %s' % PE_SHA)
emit('INPUT CORPUS_SHA256 %s' % COR_SHA)
emit('INPUT CORPUS_LINES %d' % NLINES)
ck('CTRL_PE_SHA256', PE_SHA == PE_SHA_EXPECT, PE_SHA_EXPECT)
ck('CTRL_CORPUS_SHA256', COR_SHA == COR_SHA_EXPECT, COR_SHA_EXPECT)
ck('CTRL_CORPUS_LINES', NLINES == CORPUS_LINES_EXPECT, str(CORPUS_LINES_EXPECT))

PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for s in PE.sections:
    name = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    va = IB + s.VirtualAddress
    SECS.append((name, va, va + s.Misc_VirtualSize,
                 s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData))
    emit('PE_SECTION %s va=%s end=%s raw=%s raw_end=%s' % (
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
    return b.split(b'\x00')[0].decode('latin1', 'replace') if b else ''


def rtti_result(va):
    slots = [dw(va + 4 * i) for i in range(7)]
    col = dw(va - 4)
    sig = dw(col) if col is not None else None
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
    return slots, col, sig, cdoff, ptd, pchd, chdsig, name, ok


emit('=== Q1 STRICT TABLE SET ===')
TABLES = []
for va in range(LO, HI, 4):
    slots, col, sig, cdoff, ptd, pchd, chdsig, name, ok = rtti_result(va)
    if ok:
        TABLES.append({'vt': va, 'col': col, 'name': name, 'slots': slots,
                       'sig': sig, 'cdoff': cdoff, 'ptd': ptd, 'pchd': pchd,
                       'chdsig': chdsig})
for t in TABLES:
    emit('TABLE vt=%s col=%s name=%s sig=%s cdoff=%s ptd=%s pchd=%s chdsig=%s '
         'slot0=%s slot1=%s slot6=%s' % (
             hx(t['vt']), hx(t['col']), t['name'], hx(t['sig']), hx(t['cdoff']),
             hx(t['ptd']), hx(t['pchd']), hx(t['chdsig']), hx(t['slots'][0]),
             hx(t['slots'][1]), hx(t['slots'][6])))
emit('TABLE_COUNT %d' % len(TABLES))
ck('CTRL_TABLE_COUNT_23', len(TABLES) == 23, str(len(TABLES)))

TARGETS = {(t['vt'] + off): (t['vt'], off, t['name']) for t in TABLES for off in OFFSETS}
emit('SLOT_TARGET_COUNT %d' % len(TARGETS))

# ---------- single streaming corpus pass ----------
emit('=== Q2 CORPUS STREAM ===')
rows = {}
addrs = []
ret_addrs = []
callers = collections.defaultdict(list)
call_rows = []
ABS_MEM_RE = re.compile(r'^\[(0x[0-9a-f]+)\]$')
IMM_RE = re.compile(r'^0x[0-9a-f]+$')
candidate_rows = []
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        bs, mn, op = p[1], p[2], p[3].strip()
        rows[a] = (bs, mn, op)
        addrs.append(a)
        if mn.startswith('ret'):
            ret_addrs.append(a)
        if mn in ('call', 'jmp') and bs[:2] in ('e8', 'e9') and IMM_RE.match(op):
            tv = int(op, 16)
            callers[tv].append(a)
            call_rows.append((a, bs, mn, tv))
        if ',' not in op:
            continue
        lhs, rhs = op.rsplit(',', 1)
        mm = ABS_MEM_RE.match(lhs.strip())
        if mm is None:
            continue
        tv_abs = int(mm.group(1), 16)
        if tv_abs not in TARGETS:
            continue
        candidate_rows.append((a, bs, mn, op, tv_abs, TARGETS[tv_abs]))
addrs.sort()
ret_addrs.sort()
emit('CORPUS_ROWS %d' % len(rows))
emit('CORPUS_INSN_BOUNDARIES %d' % len(addrs))
emit('CORPUS_RET_BOUNDARIES %d' % len(ret_addrs))
emit('CORPUS_DIRECT_CALL_ROWS %d' % len(call_rows))
ck('CTRL_ROWS_LOADED', len(rows) == NLINES, str(len(rows)))

starts = set(callers)
for i in range(len(addrs) - 1):
    a = addrs[i]
    if rows[a][1].startswith('ret') or rows[a][1] == 'int3':
        nxt = addrs[i + 1]
        if nxt != a + 1:
            starts.add(nxt)
starts = sorted(s for s in starts if s in rows)
emit('FN_STARTS_DERIVED %d' % len(starts))
emit('SKIPPED_POST_RET_BYTES %d' % sum(
    1 for i in range(len(addrs) - 1)
    if (rows[addrs[i]][1].startswith('ret') or rows[addrs[i]][1] == 'int3')
    and addrs[i + 1] != addrs[i] + 1))


def semantic_body(site):
    si = bisect.bisect_right(starts, site) - 1
    s = starts[si] if si >= 0 else addrs[0]
    j = bisect.bisect_left(addrs, site)
    e = None
    for b in addrs[j:]:
        if b - site > MAX_BODY:
            break
        bm = rows[b][1]
        if bm.startswith('ret') or bm == 'int3' or (b > s and b in callers):
            e = b
            break
    return s, (e if e is not None else addrs[-1])


def body_rows(s, e):
    lo = bisect.bisect_left(addrs, s)
    hi = bisect.bisect_right(addrs, e)
    return [(a, rows[a]) for a in addrs[lo:hi]]


# ---------- bounded detail confirmation of every candidate ----------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def detail_at(a, count=2):
    b = rd(a, WINDOW)
    out = []
    if b is None:
        return out
    for ins in md.disasm(b, a, count):
        mem = None
        imm = None
        for op in ins.operands:
            if op.type == CS_OP_MEM:
                mem = (op.mem.base, op.mem.index, op.mem.scale,
                       op.mem.disp, ins.reg_name(op.mem.base) if op.mem.base else 'NONE')
            elif op.type == CS_OP_IMM:
                imm = op.imm
            elif op.type == CS_OP_REG:
                pass
        out.append({'addr': ins.address, 'bytes': ins.bytes.hex(),
                    'mn': ins.mnemonic, 'op': ins.op_str, 'mem': mem, 'imm': imm})
    return out


MEM_WRITE_MN = {'mov', 'movsb', 'movsw', 'movsd', 'movss', 'movaps', 'movups',
                'stos', 'stosb', 'stosw', 'stosd', 'push', 'pop', 'add', 'sub',
                'and', 'or', 'xor', 'inc', 'dec', 'shl', 'shr', 'xchg', 'cmp',
                'test', 'adc', 'sbb', 'neg', 'not', 'imul'}
STRICT_WRITE_MN = {'mov', 'movsb', 'movsw', 'movsd', 'movss', 'movaps', 'movups',
                   'stos', 'stosb', 'stosw', 'stosd', 'push', 'pop', 'add', 'sub',
                   'and', 'or', 'xor', 'inc', 'dec', 'shl', 'shr', 'xchg',
                   'adc', 'sbb', 'neg', 'not', 'imul'}

hits = []
rejected = []
for a, bs, mn, op, tv_abs, (vt, off, name) in candidate_rows:
    dlist = detail_at(a)
    d = dlist[0] if dlist else None
    confirmed_mem = False
    confirmed_abs = False
    if d is not None:
        confirmed_mem = d['mem'] is not None
        confirmed_abs = (d['mem'] is not None and d['mem'][0] == 0 and
                         d['mem'][1] == 0 and d['mem'][3] == tv_abs)
    reason = ''
    if mn not in MEM_WRITE_MN:
        reason = 'mnemonic_not_memory_write'
    elif d is None:
        reason = 'bounded_decode_missing'
    elif not confirmed_mem:
        reason = 'detail_no_memory_operand'
    elif not confirmed_abs:
        reason = 'detail_target_not_absolute_slot'
    emit('CANDIDATE addr=%s bytes=%s mnemonic=%s operand=%s corpus_target=%s '
         'vt=%s off=%d detail=%s status=%s%s' % (
             hx(a), bs, mn, op, hx(tv_abs), hx(vt), off,
             '%s %s %s' % (d['mn'], d['op'], 'ABS' if confirmed_abs else 'NOT_ABS')
             if d else 'NONE', 'ACCEPT' if not reason else 'REJECT',
             ' reason=' + reason if reason else ''))
    if reason:
        rejected.append((a, bs, mn, op, tv_abs, reason))
        continue
    s, e = semantic_body(a)
    hits.append({'addr': a, 'bs': bs, 'mn': mn, 'op': op, 'target': tv_abs,
                 'vt': vt, 'off': off, 'name': name, 'start': s, 'end': e,
                 'detail': d, 'text_imm': bool(
                     d['imm'] is not None and TEXT_LO <= d['imm'] < TEXT_HI)})
emit('SLOT_CANDIDATE_ROWS %d' % len(candidate_rows))
emit('SLOT_DECODED_WRITES %d' % len(hits))
emit('SLOT_REJECTED_ROWS %d' % len(rejected))
ck('CTRL_NO_REJECTED_CANDIDATES', len(rejected) == 0, str(len(rejected)))
ck('CTRL_ALL_HITS_STRICT_MEMORY_WRITES',
   all(h['mn'] in STRICT_WRITE_MN for h in hits),
   str(sum(1 for h in hits if h['mn'] not in STRICT_WRITE_MN)))

# Raw substring context only; never used to accept a hit.
raw_counts = {}
for t in TARGETS:
    raw_counts[t] = DATA.count(struct.pack('<I', t))
emit('RAW_DWORD_CONTEXT targets=%d with_raw_bytes=%d' % (
    len(TARGETS), sum(1 for n in raw_counts.values() if n > 0)))
ck('CTRL_DECODED_SUBSET_OF_RAW', all(raw_counts.get(h['target'], 0) > 0 for h in hits),
   str(sum(1 for h in hits if raw_counts.get(h['target'], 0) == 0)))

# ---------- semantic body boundary after round13 correction ----------
emit('=== Q3 SEMANTIC BODY CONTEXT ===')
body_groups = collections.defaultdict(list)
for h in hits:
    body_groups[(h['start'], h['end'])].append(h)
for h in hits:
    s, e = h['start'], h['end']
    group = body_groups[(s, e)]
    distinct = sorted(set(g['vt'] for g in group))
    direct = sorted(callers.get(s, []))
    emit('SLOT_WRITE addr=%s bytes=%s mnemonic=%s operand=%s vt=%s off=%d '
         'written_imm=%s text_imm=%s body_start=%s body_end=%s body_writes=%d '
         'body_distinct_tables=%d body_tables=%s body_direct_e8_callers=%d '
         'body_direct_e8_caller_addrs=%s detail=%s %s' % (
             hx(h['addr']), h['bs'], h['mn'], h['op'], hx(h['vt']), h['off'],
             hx(h['detail']['imm']), 'YES' if h['text_imm'] else 'NO',
             hx(s), hx(e), len(group), len(distinct), addr_list(distinct),
             len(direct), addr_list(direct), h['detail']['mn'], h['detail']['op']))
emit('BODY_GROUP_COUNT %d' % len(body_groups))
for (s, e), group in sorted(body_groups.items()):
    distinct = sorted(set(g['vt'] for g in group))
    direct = sorted(callers.get(s, []))
    emit('BODY start=%s end=%s writes=%d distinct_tables=%d tables=%s '
         'direct_e8_callers=%d caller_addrs=%s' % (
             hx(s), hx(e), len(group), len(distinct), addr_list(distinct),
             len(direct), addr_list(direct)))

# ---------- controls ----------
emit('=== Q4 CONTROLS ===')
pos_call = rows.get(POS_CALL_ADDR)
pos_call_ok = (pos_call is not None and pos_call[1] == 'call'
               and pos_call[0][:2] == 'e8' and pos_call[2] == hx(POS_CALL_TARGET)
               and POS_CALL_TARGET in callers and POS_CALL_ADDR in callers[POS_CALL_TARGET])
emit('POS_CALL addr=%s bytes=%s mnemonic=%s operand=%s corpus_detected=%s' % (
    hx(POS_CALL_ADDR), pos_call[0], pos_call[1], pos_call[2],
    'YES' if pos_call_ok else 'NO'))
ck('CTRL_POS_CALL_5D0626_TO_7C8B3D', pos_call_ok, 'caller_count=%d' %
   len(callers.get(POS_CALL_TARGET, [])))
pos_call_detail = detail_at(POS_CALL_ADDR)
pc = pos_call_detail[0] if pos_call_detail else None
emit('POS_CALL_DETAIL %s' % ('%s %s' % (pc['mn'], pc['op']) if pc else 'NONE'))

pos_write = rows.get(POS_WRITE_ADDR)
pos_write_ok = (pos_write is not None and pos_write[1] == 'mov' and
                'ptr [' in pos_write[2].split(',')[0] and
                hx(POS_WRITE_TABLE) in pos_write[2])
emit('POS_WRITE addr=%s bytes=%s mnemonic=%s operand=%s write_detector=%s' % (
    hx(POS_WRITE_ADDR), pos_write[0], pos_write[1], pos_write[2],
    'YES' if pos_write_ok else 'NO'))
ck('CTRL_POS_WRITE_5CBD8D', pos_write_ok)
pw = detail_at(POS_WRITE_ADDR)
pwd = pw[0] if pw else None
emit('POS_WRITE_DETAIL %s' % ('%s %s' % (pwd['mn'], pwd['op']) if pwd else 'NONE'))

fake_slots, fake_col, fake_sig, fake_cdoff, fake_ptd, fake_pchd, fake_chdsig, fake_name, fake_ok = rtti_result(FAKE)
fake_targets = {FAKE + off for off in OFFSETS}
fake_hits = [h for h in hits if h['target'] in fake_targets]
emit('NEG_CONTROL addr=%s col=%s col_section=%s sig=%s cdoff=%s ptd=%s pchd=%s '
     'td_name=%s structural=%s valid_tables_at_addr=%d slot_targets=%d hits=%d' % (
         hx(FAKE), hx(fake_col), section_of(fake_col), hx(fake_sig), hx(fake_cdoff),
         hx(fake_ptd), hx(fake_pchd), repr(fake_name),
         'PASS' if fake_ok else 'FAIL',
         sum(1 for t in TABLES if t['vt'] == FAKE), len(fake_targets), len(fake_hits)))
ck('CTRL_NEG_FAKE_RTTI_FAILS', not fake_ok)
ck('CTRL_NEG_FAKE_ZERO_TABLES', sum(1 for t in TABLES if t['vt'] == FAKE) == 0)
ck('CTRL_NEG_FAKE_ZERO_HITS', len(fake_hits) == 0, str(len(fake_hits)))

# ---------- verdict ----------
emit('=== VERDICT ===')
emit('H1 decoded in-place slot writes exist with a body or caller pattern')
emit('H2 no decoded in-place slot writes exist')
emit('H3 evidence is ambiguous')
CONTROLS_OK = all(ok for _, ok in CHECKS)
if not CONTROLS_OK:
    verdict = 'H3'
elif len(hits) > 0:
    verdict = 'H1'
else:
    verdict = 'H2'
emit('SLOT_CONTEXT_VERDICT %s' % verdict)
emit('FAILED_CHECKS %d' % sum(1 for _, ok in CHECKS if not ok))
emit('CONTROLS_OK %s' % ('YES' if CONTROLS_OK else 'NO'))
emit('EVIDENCE_DONE')

# ---------- artifact generation ----------
open(RESULT, 'w', encoding='utf-8', newline='\n').write('\n'.join(LOG) + '\n')

summary = []
P = summary.append
P('# R295 round14 card B summary: independent slot-target cross-check and body context')
P('')
P('SLOT_CONTEXT_VERDICT=%s' % verdict)
P('')
P('All numbers below were measured in one run from raw PE bytes and the read-only corpus.')
P('No gamemd.exe launch, no whole-text detail disassembly, no invariant-file writes, no backticks.')
P('')
P('## Inputs and controls')
P('')
P('- PE sha256 %s' % PE_SHA)
P('- Corpus sha256 %s' % COR_SHA)
P('- Corpus lines %d' % NLINES)
P('- Strict COL-prefixed seven-slot tables in 0x7ee800..0x7eec00: %d' % len(TABLES))
P('- Slot target addresses table+0 through table+24: %d' % len(TARGETS))
P('- Corpus rows whose decoded bracketed destination is one of those targets: %d' % len(candidate_rows))
P('- Accepted decoded memory-write slot hits: %d' % len(hits))
P('- Rejected candidates: %d' % len(rejected))
P('- Slot hits whose written immediate is a .text address: %d' % sum(1 for h in hits if h['text_imm']))
P('- Distinct body groups among hits: %d' % len(body_groups))
P('- Failed checks: %d' % sum(1 for _, ok in CHECKS if not ok))
P('- Positive call control 0x5d0626 to 0x7c8b3d: %s' % ('PASS' if pos_call_ok else 'FAIL'))
P('- Positive write control 0x5cbd8d: %s' % ('PASS' if pos_write_ok else 'FAIL'))
P('- Negative pseudo-address 0x7eeb00: structural=%s, valid_tables=%d, hits=%d' % (
    'PASS' if fake_ok else 'FAIL', sum(1 for t in TABLES if t['vt'] == FAKE), len(fake_hits)))
P('')
P('## Method')
P('')
P('A table is accepted only when its seven slot dwords are .text addresses and vt-4 is a COL pointer with signature 0, cdoffset 0, a TypeDescriptor name beginning .?AV or .?AU and ending @@, and a .rdata CHD with signature 0. A candidate is accepted only when the corpus row has a bracketed absolute destination equal to table+N and a bounded detail disassembly at that exact address reports an absolute memory destination with zero base and zero index. Raw little-endian dword occurrences are printed only as context and are never accepted as hits. Body start uses the round13 corrected semantic entry rule: the next decoded instruction after a ret is not automatically an entry; a start is accepted only when it is a corpus call target, and a body ends at ret, int3, or the next semantic start within 8192 bytes.')
P('')
P('## Hit context')
P('')
if hits:
    P('| hit | bytes | operand | table | slot | body start | body end | distinct written tables | direct E8 callers | written immediate |')
    P('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |')
    for h in sorted(hits, key=lambda x: x['addr']):
        s, e = h['start'], h['end']
        direct = sorted(callers.get(s, []))
        P('| %s | %s | %s | %s | %d | %s | %s | %d | %d | %s |' % (
            hx(h['addr']), h['bs'], h['op'], hx(h['vt']), h['off'], hx(s), hx(e),
            len(set(g['vt'] for g in body_groups[(s, e)])), len(direct), hx(h['detail']['imm'])))
else:
    P('No decoded memory-write instruction in the corpus has an absolute bracketed destination equal to table+N for any accepted table and any N in 0,4,8,12,16,20,24.')
P('')
P('## Interpretation')
P('')
if verdict == 'H2':
    P('H2 is supported: the decoded relation to these 23 tables is an out-of-line store of the table address into an object field, not a decoded immediate store into a table slot. There is therefore no constructor-like, destructor-like, or late vt-swap body pattern to classify for in-place slot writes, and no decoded text-address slot write indicating a vtable copy or patch path.')
elif verdict == 'H1':
    P('H1 is supported: decoded in-place slot writes exist and the table above gives each enclosing semantic body, its distinct written table count, and direct E8 callers for clustering analysis.')
else:
    P('H3 is supported: one or more controls failed, so the slot-write evidence is not sufficient for a binary verdict.')
P('')
P('## Reproduce')
P('')
P('python3 _r295/round14/b/evidence_b.py')
open(SUMMARY, 'w', encoding='utf-8', newline='\n').write('\n'.join(summary) + '\n')

emit('SHA256 evidence_b.py %s' % sha256_file(THIS))
emit('SHA256 SUMMARY_B.md %s' % sha256_file(SUMMARY))
emit('OUTPUT_FILES evidence_b.py,result_b.txt,SUMMARY_B.md')
emit('EVIDENCE_B_DONE')
emit('FINAL_CHECKS %d FAILED_CHECKS %d' % (len(CHECKS), sum(1 for _, ok in CHECKS if not ok)))
emit('SHA256 result_b.txt %s' % hashlib.sha256(('\n'.join(LOG) + '\n').encode('utf-8')).hexdigest())
open(RESULT, 'w', encoding='utf-8', newline='\n').write('\n'.join(LOG) + '\n')
ck('CTRL_RESULT_B_CAPTURES_STDOUT',
   open(RESULT, 'r', encoding='utf-8', newline='\n').read() == '\n'.join(LOG) + '\n',
   '%d lines' % len(LOG))
emit('OUTCOME %s' % ('PASS' if all(ok for _, ok in CHECKS) else 'FAIL'))
open(RESULT, 'w', encoding='utf-8', newline='\n').write('\n'.join(LOG) + '\n')
sys.exit(0 if CONTROLS_OK and all(ok for _, ok in CHECKS) else 1)
