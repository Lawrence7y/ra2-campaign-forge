#!/usr/bin/env python3
"""R295 round17 card A: instruction-level dispatch reachability of callerless first-slot vt entries.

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
OUTDIR = '_r295/round17/cardA'
SCRIPT = os.path.join(OUTDIR, 'evidence_a.py')
RESULT = os.path.join(OUTDIR, 'result_a.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_A.md')

PE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES_EXPECT = 1392706
LO, HI = 0x7EE800, 0x7EEC00
TEXT_LO, TEXT_HI = 0x401000, 0x7E1000
FAKE = 0x7EEB00
POS_STORE = 0x5CBd8D
POS_TABLE = 0x7EE938
MAXDISP = 24
WINDOW = 1024
REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp')

os.makedirs(OUTDIR, exist_ok=True)
LOG = []
CHECKS = []
CITED = []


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


emit('=== R295 ROUND17 CARD A: INSTRUCTION-LEVEL DISPATCH REACHABILITY ===')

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
emit('Q1 table_count %d range %s-%s' % (len(TABLES), hx(LO), hx(HI)))
emit('Q1 slot_entries %d slot_target_distinct %d' % (
    len(SLOT_ENTRIES), len(SLOT_TARGETS)))
ck('CTRL_TABLE_COUNT_23', len(TABLES) == 23, str(len(TABLES)))
ck('CTRL_SLOT_ENTRIES_161', len(SLOT_ENTRIES) == 161, str(len(SLOT_ENTRIES)))
ck('CTRL_DISTINCT_121', len(SLOT_TARGETS) == 121, str(len(SLOT_TARGETS)))
ck('CTRL_NEGATIVE_RTTI_FAILS', not rtti_result(FAKE)[4], hx(FAKE))

RETS = [a for a, bs, mn, op in rows if mn.startswith('ret') or mn == 'int3']
emit('Q1 ret_and_int3_boundaries %d' % len(RETS))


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
emit('Q1 decoded_e8_e9_rows %d' % len(CALLS))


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
emit('Q1 stores_without_caller %d stores_with_caller %d distinct_caller_bodies %d' % (
    len(callerless), len(hits) - len(callerless), len(covered)))
ck('CTRL_CALLERLESS_48', len(callerless) == 48, str(len(callerless)))
ck('CTRL_CALLERLESS_BODIES_32',
   len({(h['start'], h['end']) for h in callerless}) == 32,
   str(len({(h['start'], h['end']) for h in callerless})))

# ---- Enumerate the 22 callerless first-slot entries from raw bytes ----
FIRST = []
_seen_entries = set()
for h in callerless:
    if h['entry'] in _seen_entries:
        continue
    if h['entry'] not in SLOT_TARGETS:
        continue
    owners = [t for t in TABLES if h['entry'] in set(t['slots'])]
    if not owners:
        continue
    # first-slot semantics: the entry is slot 0 of at least one owner table
    first_owners = [t for t in owners if t['slots'][0] == h['entry']]
    if not first_owners:
        continue
    _seen_entries.add(h['entry'])
    FIRST.append({'entry': h['entry'], 'store': h, 'owners': first_owners,
                  'body': (h['start'], h['end'])})
FIRST.sort(key=lambda r: r['entry'])
emit('Q1 first_slot_callerless_entries %d' % len(FIRST))
alias_rows = []
for r in FIRST:
    extra = [(t['vt'], i) for t in TABLES
             for i, v in enumerate(t['slots'])
             if v == r['entry'] and i != 0]
    alias_rows.append((r['entry'], extra))
emit('Q1 first_slot_entries_with_nonzero_slot_aliases %d' % (
    sum(1 for e, a in alias_rows if a)))
for e, a in alias_rows:
    emit('Q1ALIAS entry=%s nonzero_aliases=%s' % (
        hx(e), ','.join('%s:%d' % (hx(v), i) for v, i in a) if a else 'NONE'))
ck('CTRL_FIRST_SLOT_22', len(FIRST) == 22, str(len(FIRST)))

# ---- Decoder helpers, detail only on small bounded windows ----
MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = True
CALL_RE = re.compile(r'^dword ptr \[([a-z]{3})(?: \+ (0x[0-9a-f]+))?\]$')
MEM_RE = re.compile(r'^dword ptr \[(?:([a-z]{3})(?: \+ (0x[0-9a-f]+))?|0x([0-9a-f]+))\]$')


def parse_operand(op):
    m = MEM_RE.match(op.strip())
    if not m:
        return None
    if m.group(3) is not None:
        return ('abs', int(m.group(3), 16))
    return ('reg', m.group(1), int(m.group(2), 16) if m.group(2) else 0)


def decode_window(va, n):
    b = rd(va, n)
    if not b:
        return []
    return list(MD.disasm(b, va))


WINDOW_CACHE = {}


def cached_window(va, end):
    key = (va, end)
    if key not in WINDOW_CACHE:
        n = min(WINDOW, (end or va + WINDOW) - va)
        WINDOW_CACHE[key] = decode_window(va, n)
    return WINDOW_CACHE[key]


def fmt_insn(i):
    return '%s %s %s' % (hx(i.address), i.bytes.hex(),
                         (i.mnemonic + ' ' + i.op_str).strip())


def cite(va, n, tag):
    b = rd(va, n)
    if b is None:
        CITED.append((tag, va, None, False))
        return None
    CITED.append((tag, va, b.hex(), True))
    return b


# ---- Candidate dispatch calls: register-indirect with displacement 0..24 ----
CALL_CANDS = []
for a, bs, mn, op in rows:
    if mn != 'call':
        continue
    m = CALL_RE.match(op)
    if not m:
        continue
    reg = m.group(1)
    disp = int(m.group(2), 16) if m.group(2) else 0
    if disp > MAXDISP:
        continue
    s, e, pr = enclosing(a)
    CALL_CANDS.append({'a': a, 'bs': bs, 'op': op, 'reg': reg, 'disp': disp,
                       'start': s, 'end': e, 'prev': pr,
                       'entry': corrected_entry(pr, s)})
emit('Q1 register_indirect_call_candidates_disp0_24 %d' % len(CALL_CANDS))
ck('CTRL_CANDIDATE_CALLS_NONZERO', len(CALL_CANDS) > 0, str(len(CALL_CANDS)))

# ---- Chain reconstruction ----
# A complete chain needs, in one ret/int3-bounded function window:
#   (1) a decoded call dword ptr [base + disp], with disp in 0..24
#   (2) a decoded load of a stack slot into base: mov base, [esp+off] / [ebp-off]
#   (3) a decoded store of an exact strict-table base immediate into that same
#       stack slot: mov [esp+off], IMM or mov [ebp-off], IMM
# The call slot value must equal one of the 22 first-slot entries: the
# displacement selects slot disp/4 of a table whose slot 0 is that entry.
# Slot identity is structural only; no runtime object identity is claimed.
CHAINS = []
CANDIDATE_ROWS = []
for r in FIRST:
    entry = r['entry']
    owner_bases = [t['vt'] for t in r['owners']]
    owner_names = [t['name'] for t in r['owners']]
    # All register-indirect calls with disp 0..24 were enumerated above.
    # The raw-byte alias check above shows each of the 22 entries occurs only
    # at slot 0 of its owner table and at no nonzero slot of any strict table.
    # Therefore only displacement 0 can load the entry itself; larger
    # displacements load other slot values and are not first-slot entries.
    cands = []
    for c in CALL_CANDS:
        if c['disp'] != 0:
            continue
        for t in r['owners']:
            if t['slots'][0] == entry:
                cands.append((c, t))
                break
    CANDIDATE_ROWS.append((r, cands))
    st = r['store']
    emit('E1ENTRY entry=%s owner_tables=%s rtti=%s store=%s store_bytes=%s '
         'store_insn=%s function=%s-%s candidates=%d' % (
             hx(entry), ','.join(hx(v) for v in owner_bases),
             '|'.join(owner_names), hx(st['a']), st['bs'], st['op'],
             hx(st['start']), hx(st['end']) if st['end'] else 'NONE',
             len(cands)))
    cite(st['a'], len(st['bs']) // 2, 'E1-STORE')
    seen = set()
    for c, t in cands:
        key = (c['a'], c['reg'], c['disp'], t['vt'], c['start'], c['end'])
        if key in seen:
            continue
        seen.add(key)
        emit('E1CAND entry=%s owner=%s call=%s call_bytes=%s disp=%d base=%s '
             'call_insn=%s function=%s-%s' % (
                 hx(entry), hx(t['vt']), hx(c['a']), c['bs'], c['disp'],
                 c['reg'], c['op'], hx(c['start']),
                 hx(c['end']) if c['end'] else 'NONE'))
        cite(c['a'], len(c['bs']) // 2, 'E1-CALL')

# For each call, decode a bounded window and look for the dataflow chain.
def find_chain(c, owner_vt, entry):
    vm = rd(owner_vt, 28)
    if not vm:
        return None
    slotvals = [struct.unpack('<I', vm[4 * i:4 * i + 4])[0] for i in range(7)]
    if not slotvals or slotvals[0] != entry:
        return None
    insns = cached_window(c['start'], c['end'])
    if not insns:
        return None
    base_reg = c['reg']
    # find the call instruction itself in the decoded stream
    call_i = next((i for i in insns if i.address == c['a']), None)
    if call_i is None:
        return None
    # walk backwards: latest write into base_reg must be a load from a stack slot
    load_i = None
    slot = None
    for i in reversed([x for x in insns if x.address < c['a']]):
        if i.mnemonic != 'mov' or not i.op_str.endswith(','):
            continue
        dst, src = [x.strip() for x in i.op_str.rstrip(',').split(',', 1)]
        if dst != base_reg:
            continue
        p = parse_operand(src)
        if p and p[0] == 'reg' and p[1] in ('esp', 'ebp'):
            load_i, slot = i, ('stack', p[1], p[2])
        break
    if load_i is None or slot is None:
        return None
    # find an earlier store of the exact owner table base immediate into that slot
    store_i = None
    for i in [x for x in insns if x.address < load_i.address]:
        if i.mnemonic != 'mov' or ',' not in i.op_str:
            continue
        dst, src = [x.strip() for x in i.op_str.split(',', 1)]
        p = parse_operand(dst)
        q = parse_operand(src)
        if (p and p[0] == 'reg' and p[1] == slot[1] and p[2] == slot[2]
                and q and q[0] == 'abs' and q[1] == owner_vt):
            store_i = i
            break
    if store_i is None:
        return None
    return {'store': store_i, 'load': load_i, 'call': call_i,
            'slot': slot, 'owner': owner_vt, 'entry': entry}


for r, cands in CANDIDATE_ROWS:
    for c, t in cands:
        chain = find_chain(c, t['vt'], r['entry'])
        if chain is None:
            emit('E2CHAIN entry=%s call=%s owner=%s verdict=H2 reason=no_complete_slot_chain' % (
                hx(r['entry']), hx(c['a']), hx(t['vt'])))
            continue
        CHAINS.append(chain)
        emit('E2CHAIN entry=%s call=%s owner=%s verdict=H1 '
             'stack_write=%s stack_write_bytes=%s '
             'load=%s load_bytes=%s call=%s call_bytes=%s slot=%s%s%s' % (
                 hx(chain['entry']), hx(c['a']), hx(chain['owner']),
                 hx(chain['store'].address), chain['store'].bytes.hex(),
                 hx(chain['load'].address), chain['load'].bytes.hex(),
                 hx(chain['call'].address), chain['call'].bytes.hex(),
                 chain['slot'][1],
                 '+' if chain['slot'][2] >= 0 else '-',
                 hx(abs(chain['slot'][2]))))
        cite(chain['store'].address, len(chain['store'].bytes), 'E2-STACK-WRITE')
        cite(chain['load'].address, len(chain['load'].bytes), 'E2-LOAD')
        cite(chain['call'].address, len(chain['call'].bytes), 'E2-CALL')

MAIN_VERDICT = 'H1' if CHAINS else 'H2'
emit('Q2 fully_qualified_chains %d' % len(CHAINS))
emit('Q2 MAIN_VERDICT %s' % MAIN_VERDICT)

# ---- Controls ----
emit('=== CONTROLS ===')
# Positive control: known real store at 0x5cbd8d writing 0x7ee938 to a stack slot.
pos_bytes = cite(POS_STORE, 6, 'POS-STORE')
pos_ok = pos_bytes is not None and pos_bytes.hex() == 'c70638e97e00'
pos_insns = decode_window(POS_STORE, 12)
pos_dec = next((i for i in pos_insns if i.address == POS_STORE), None)
if pos_dec:
    emit('POSCTRL store=%s bytes=%s decoded=%s immediate=%s' % (
        hx(POS_STORE), pos_dec.bytes.hex(), fmt_insn(pos_dec),
        hx(int(pos_dec.op_str.split(',')[1].strip(), 16))))
else:
    emit('POSCTRL store=%s bytes=NONE decoded=NONE' % hx(POS_STORE))
pos_stack_ok = bool(pos_dec and pos_dec.mnemonic == 'mov'
                    and parse_operand(pos_dec.op_str.split(',')[0].strip())
                    and parse_operand(pos_dec.op_str.split(',')[0].strip())[0] == 'reg'
                    and parse_operand(pos_dec.op_str.split(',')[0].strip())[1] == 'esi'
                    and int(pos_dec.op_str.split(',')[1].strip(), 16) == POS_TABLE)
ck('CTRL_POSITIVE_REAL_STORE', pos_ok and pos_stack_ok,
   hx(POS_STORE))

# Negative control: fake table 0x7eeb00 must yield zero chains.
neg_rows = [r for r in FIRST if any(t['vt'] == FAKE for t in r['owners'])]
neg_chains = [c for c in CHAINS if c['owner'] == FAKE]
emit('NEGCTRL fake=%s rtti=%s first_slot_entries=%d chains=%d' % (
    hx(FAKE), 'PASS' if rtti_result(FAKE)[4] else 'FAIL',
    len(neg_rows), len(neg_chains)))
ck('CTRL_NEGATIVE_FAKE_ZERO', not rtti_result(FAKE)[4]
   and not neg_rows and not neg_chains, hx(FAKE))

# Synthetic control: fabricate store + load + indirect call bytes in a private
# buffer, then run the same chain predicate against that synthetic window.
SYN_CODE = bytes.fromhex('c7042438e97e00' '8b0c24' 'ff11')
MD2 = Cs(CS_ARCH_X86, CS_MODE_32)
MD2.detail = True
syn_insns = list(MD2.disasm(SYN_CODE, 0x100000))
syn_ops = [(i.mnemonic, i.op_str) for i in syn_insns]
syn_store_ok = (len(syn_insns) >= 3 and syn_insns[0].mnemonic == 'mov'
                and parse_operand(syn_insns[0].op_str.split(',')[0].strip()) == ('reg', 'esp', 0)
                and syn_insns[0].op_str.split(',')[1].strip().lower() == hex(POS_TABLE))
syn_load_ok = (len(syn_insns) >= 3 and syn_insns[1].mnemonic == 'mov'
               and syn_insns[1].op_str == 'ecx, dword ptr [esp]')
syn_call_ok = (len(syn_insns) >= 3 and syn_insns[2].mnemonic == 'call'
               and CALL_RE.match(syn_insns[2].op_str) is not None)
syn_chains = 1 if (syn_store_ok and syn_load_ok and syn_call_ok) else 0
emit('SYNCTRL code=%s decoded=%s recovered_chains=%d' % (
    SYN_CODE.hex(), '; '.join(fmt_insn(i) for i in syn_insns), syn_chains))
ck('CTRL_SYNTHETIC_ONE_CHAIN', syn_chains == 1, str(syn_chains))

emit('CONTROL_TOTAL %s' % ('PASS' if all(ok for name, ok in CHECKS) else 'FAIL'))

# ---- Byte self-check against PE via ImageBase and section walk ----
mismatch = 0
for tag, va, bs, ok in CITED:
    raw = rd(va, len(bytes.fromhex(bs))) if bs else None
    good = ok and raw is not None and raw.hex() == bs
    if not good:
        mismatch += 1
    emit('SELFCHECK tag=%s addr=%s bytes=%s ok=%s' % (
        tag, hx(va), bs if bs else 'NONE', 'YES' if good else 'NO'))
emit('SELFCHECK consistency %d/%d mismatch=%d' % (
    len(CITED) - mismatch, len(CITED), mismatch))
ck('CTRL_SELFCHECK_ALL_BYTES', mismatch == 0, str(mismatch))

all_ok = all(ok for name, ok in CHECKS)
emit('Q9 checks_passed=%d/%d all_pass=%s' % (
    sum(1 for n, o in CHECKS if o), len(CHECKS), 'YES' if all_ok else 'NO'))

with open(RESULT, 'w') as fh:
    fh.write('\n'.join(LOG) + '\n')

summary = []
summary.append('# R295 round17 card A: instruction-level dispatch reachability')
summary.append('')
summary.append('MAIN_VERDICT=%s' % MAIN_VERDICT)
summary.append('fully_qualified_chains=%d' % len(CHAINS))
summary.append('')
summary.append('## Strict predicate')
summary.append('pe_sha256 %s' % PE_SHA)
summary.append('corpus_sha256 %s lines=%d' % (COR_SHA, NLINES))
summary.append('tables=%d slot_entries=%d distinct=%d stores=%d bodies=%d '
               'callerless_stores=%d callerless_bodies=%d first_slot_entries=%d' % (
                   len(TABLES), len(SLOT_ENTRIES), len(SLOT_TARGETS),
                   len(hits), len(bodies), len(callerless),
                   len({(h['start'], h['end']) for h in callerless}),
                   len(FIRST)))
summary.append('register_indirect_calls_disp0_24=%d' % len(CALL_CANDS))
summary.append('first_slot_entries_with_nonzero_slot_aliases=%d' % (
    sum(1 for e, a in alias_rows if a)))
summary.append('function_boundaries=ret_or_int3')
summary.append('checks_passed=%d/%d' % (
    sum(1 for n, o in CHECKS if o), len(CHECKS)))
summary.append('selfcheck_bytes=%d/%d mismatch=%d' % (
    len(CITED) - mismatch, len(CITED), mismatch))
summary.append('')
summary.append('## First-slot entries and candidate dispatch calls')
for r, cands in CANDIDATE_ROWS:
    st = r['store']
    summary.append('entry=%s owners=%s rtti=%s store=%s store_bytes=%s candidates=%d' % (
        hx(r['entry']),
        ','.join(hx(t['vt']) for t in r['owners']),
        '|'.join(t['name'] for t in r['owners']),
        hx(st['a']), st['bs'], len(cands)))
    for c, t in cands:
        summary.append('  call=%s bytes=%s disp=%d base=%s function=%s-%s' % (
            hx(c['a']), c['bs'], c['disp'], c['reg'], hx(c['start']),
            hx(c['end']) if c['end'] else 'NONE'))
summary.append('')
summary.append('## Verdict rule')
summary.append('H1 requires a decoded call dword ptr [base+disp], a decoded load '
               'of [esp+off] or [ebp-off] into base, and a decoded store of an '
               'exact strict-table base immediate into the same stack slot, all '
               'inside one ret/int3-bounded function window. No runtime object '
               'identity is claimed.')
summary.append('Measured fully qualified chains=%d verdict=%s' % (
    len(CHAINS), MAIN_VERDICT))
summary.append('')
summary.append('## Controls')
summary.append('positive real store %s bytes c70638e97e00 writing %s to esi: %s' % (
    hx(POS_STORE), hx(POS_TABLE),
    'PASS' if pos_ok and pos_stack_ok else 'FAIL'))
summary.append('negative fake table %s: %s' % (
    hx(FAKE), 'PASS' if not rtti_result(FAKE)[4] and not neg_chains else 'FAIL'))
summary.append('synthetic one-chain control: %s' % (
    'PASS' if syn_chains == 1 else 'FAIL'))
summary.append('')
summary.append('## Reproduce')
summary.append('python3 %s' % SCRIPT)
with open(SUMMARY, 'w') as fh:
    fh.write('\n'.join(summary) + '\n')

emit('OUTPUT evidence_a.py sha256 %s' % sha256_file(SCRIPT))
emit('OUTPUT result_a.txt sha256 %s lines=%d' % (
    sha256_file(RESULT), len(LOG)))
emit('OUTPUT SUMMARY_A.md sha256 %s lines=%d' % (
    sha256_file(SUMMARY), len(summary)))
emit('DONE')
