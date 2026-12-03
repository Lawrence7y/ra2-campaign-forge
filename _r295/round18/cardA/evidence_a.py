#!/usr/bin/env python3
"""R295 round18 card A: all-value all-slot dispatch chain enumeration.

Static only. Raw PE bytes, read-only TSV corpus and RTTI symbol map.
One invocation rebuilds the strict 23-table predicate, enumerates all 121
distinct slot values over all seven slot offsets 0,4,8,12,16,20,24,
searches same-function three-instruction dispatch chains, runs controls,
and writes result_a.txt and SUMMARY_A.md. No gamemd.exe execution.
No whole-text detail disassembly: only disasm_lite on a synthetic buffer.
No backticks appear in any produced file.
"""
import bisect
import collections
import hashlib
import json
import os
import re
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead/insn.tsv')
SYMBOLS = os.path.join(ROOT, 'out/reverse/symbols.json')
OUTDIR = os.path.join(ROOT, '_r295/round18/cardA')
SCRIPT = os.path.join(OUTDIR, 'evidence_a.py')
RESULT = os.path.join(OUTDIR, 'result_a.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_A.md')

PE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES_EXPECT = 1392706
LO, HI = 0x7EE800, 0x7EEC00
TEXT_LO, TEXT_HI = 0x401000, 0x7E1000
FAKE = 0x7EEB00
POS_STORE = 0x5CBD8D
POS_TABLE = 0x7EE938
SLOT_OFFSETS = tuple(range(0, 25, 4))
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


emit('=== R295 ROUND18 CARD A: ALL-VALUE ALL-SLOT DISPATCH CHAINS ===')

DATA = open(EXE, 'rb').read()
PE_SHA = hashlib.sha256(DATA).hexdigest()
COR_SHA = sha256_file(CORPUS)
SYM_SHA = sha256_file(SYMBOLS)
SYM = json.load(open(SYMBOLS, 'r'))
emit('INPUT pe_sha256 %s' % PE_SHA)
emit('INPUT corpus_sha256 %s' % COR_SHA)
emit('INPUT symbols_sha256 %s' % SYM_SHA)
ck('CTRL_PE_SHA256', PE_SHA == PE_SHA_EXPECT, PE_SHA_EXPECT)
ck('CTRL_CORPUS_SHA256', COR_SHA == COR_SHA_EXPECT, COR_SHA_EXPECT)

PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for sec in PE.sections:
    name = sec.Name.rstrip(b'\x00').decode('ascii', 'replace')
    va = IB + sec.VirtualAddress
    SECS.append((name, va, va + sec.Misc_VirtualSize,
                 sec.PointerToRawData, sec.PointerToRawData + sec.SizeOfRawData))
emit('INPUT image_base %s sections %d' % (hx(IB), len(SECS)))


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


def dw(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if b is not None and len(b) == 4 else None


def td_name(td):
    b = rd(td + 8, 180)
    return b.split(b'\x00')[0].decode('latin1', 'replace') if b else ''


SYM_PAIRS = set()
for cname, cval in SYM.get('classes', {}).items():
    if cval.get('vtable_va') and cval.get('col_va'):
        SYM_PAIRS.add((int(cval['vtable_va'], 16), int(cval['col_va'], 16)))
emit('INPUT symbols_classes %d vt_col_pairs %d' % (
    len(SYM.get('classes', {})), len(SYM_PAIRS)))


def rtti_result(va):
    slots = [dw(va + d) for d in SLOT_OFFSETS]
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
    return slots, col, name, ok


TABLES = []
for va in range(LO, HI, 4):
    slots, col, name, ok = rtti_result(va)
    if ok:
        TABLES.append({'vt': va, 'col': col, 'name': name, 'slots': slots})
TABLES.sort(key=lambda t: t['vt'])
VT = {t['vt'] for t in TABLES}
VT_NAME = {t['vt']: t['name'] for t in TABLES}
SLOT_ADDR = {t['vt'] + d for t in TABLES for d in SLOT_OFFSETS}
SLOT_VAL = {t['slots'][i] for t in TABLES for i in range(len(SLOT_OFFSETS))}
ENTRIES = [(t['vt'], i, SLOT_OFFSETS[i], t['slots'][i])
           for t in TABLES for i in range(len(SLOT_OFFSETS))]
emit('Q1 tables %d slot_addresses %d distinct_slot_values %d addr_val_overlap %d' % (
    len(TABLES), len(SLOT_ADDR), len(SLOT_VAL), len(SLOT_ADDR & SLOT_VAL)))
ck('CTRL_TABLES_23', len(TABLES) == 23, str(len(TABLES)))
ck('CTRL_SLOT_ADDR_161', len(SLOT_ADDR) == 161, str(len(SLOT_ADDR)))
ck('CTRL_SLOT_VAL_121', len(SLOT_VAL) == 121, str(len(SLOT_VAL)))
ck('CTRL_ADDR_VAL_DISJOINT', not (SLOT_ADDR & SLOT_VAL), str(len(SLOT_ADDR & SLOT_VAL)))
ck('CTRL_SYMBOLS_RESOLVE_23', all((t['vt'], t['col']) in SYM_PAIRS for t in TABLES),
   str(sum((t['vt'], t['col']) in SYM_PAIRS for t in TABLES)))
ck('CTRL_FAKE_RTTI_FAILS', not rtti_result(FAKE)[3], hx(FAKE))
for t in TABLES:
    emit('Q1TABLE vt=%s col=%s rtti=%s slots=%s' % (
        hx(t['vt']), hx(t['col']), t['name'],
        ','.join(hx(v) for v in t['slots'])))

# ---- One streaming pass over the corpus ----
IMM_RE = re.compile(r'^0x[0-9a-fA-F]+$')
MEM_RE = re.compile(r'^dword ptr \[(.*)\]$')
INNER_RE = re.compile(
    r'^(?:(0x[0-9a-fA-F]+)|([a-z]{3})(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?)$')
REG_WRITE_MN = {'mov', 'lea', 'add', 'sub', 'xor', 'or', 'and', 'pop', 'inc',
                'dec', 'neg', 'not', 'imul', 'xchg', 'shl', 'shr', 'sar',
                'rol', 'ror', 'adc', 'sbb', 'movzx', 'movsx'}


def parse_mem(op):
    m = MEM_RE.match(op.strip())
    if not m:
        return None
    inner = m.group(1).strip()
    q = INNER_RE.match(inner)
    if not q:
        return None
    if q.group(1) is not None:
        return ('abs', int(q.group(1), 16))
    reg = q.group(2)
    if reg not in REGS:
        return None
    disp = 0
    if q.group(3) is not None:
        txt = q.group(4)
        disp = int(txt, 16) if txt.lower().startswith('0x') else int(txt, 10)
        if q.group(3) == '-':
            disp = -disp
    return ('reg', reg, disp)


def classify_store(mn, op):
    if mn != 'mov' or ',' not in op:
        return None
    lhs, rhs = [x.strip() for x in op.split(',', 1)]
    if not IMM_RE.match(rhs):
        return None
    mem = parse_mem(lhs)
    if mem is None:
        return None
    return mem, int(rhs, 16)


def classify_load(mn, op):
    if mn != 'mov' or ',' not in op:
        return None
    lhs, rhs = [x.strip() for x in op.split(',', 1)]
    if lhs not in REGS:
        return None
    mem = parse_mem(rhs)
    if mem is None or mem[0] != 'reg' or mem[1] not in ('esp', 'ebp'):
        return None
    return lhs, (mem[1], mem[2])


def classify_call(mn, op):
    if mn != 'call':
        return None
    mem = parse_mem(op)
    if mem is None or mem[0] != 'reg':
        return None
    if mem[1] not in REGS or mem[2] < 0 or mem[2] > 24:
        return None
    return mem[1], mem[2]


ADDRS = []
RETS = []
CALL_CANDS = []
STORE_ROWS = []
LOAD_ROWS = []
WRITES = collections.defaultdict(list)
nlines = 0
with open(CORPUS, 'r', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        nlines += 1
        a = int(p[0], 16)
        bs, mn, op = p[1], p[2], p[3]
        ADDRS.append(a)
        if mn.startswith('ret') or mn == 'int3':
            RETS.append(a)
        c = classify_call(mn, op)
        if c is not None:
            CALL_CANDS.append({'a': a, 'bs': bs, 'op': op,
                               'reg': c[0], 'disp': c[1]})
        s = classify_store(mn, op)
        if s is not None and s[1] in VT:
            mem, val = s
            STORE_ROWS.append({'a': a, 'bs': bs, 'op': op, 'vt': val, 'mem': mem})
        l = classify_load(mn, op)
        if l is not None:
            LOAD_ROWS.append({'a': a, 'bs': bs, 'op': op,
                              'reg': l[0], 'slot': l[1]})
        if mn in REG_WRITE_MN and ',' in op:
            dst = op.split(',', 1)[0].strip()
            if dst in REGS:
                WRITES[dst].append(a)

ck('CTRL_CORPUS_LINES', nlines == COR_LINES_EXPECT, str(nlines))
emit('Q1 ret_int3_boundaries %d' % len(RETS))
emit('Q1 table_base_immediate_stores %d' % len(STORE_ROWS))
emit('Q1 stack_slot_loads_into_gprs %d' % len(LOAD_ROWS))
emit('Q1 register_indirect_calls_disp0_24 %d' % len(CALL_CANDS))
ck('CTRL_STORES_89', len(STORE_ROWS) == 89, str(len(STORE_ROWS)))
ck('CTRL_CALLS_NONZERO', len(CALL_CANDS) > 0, str(len(CALL_CANDS)))
STORE_BY_ADDR = sorted(STORE_ROWS, key=lambda x: x['a'])
LOAD_BY_ADDR = sorted(LOAD_ROWS, key=lambda x: x['a'])
STORE_ADDRS = [x['a'] for x in STORE_BY_ADDR]
LOAD_ADDRS = [x['a'] for x in LOAD_BY_ADDR]
for reg in WRITES:
    WRITES[reg].sort()
stack_stores = [x for x in STORE_ROWS if x['mem'][0] == 'reg' and x['mem'][1] in ('esp', 'ebp')]
indirect_stores = [x for x in STORE_ROWS if x['mem'][0] == 'reg' and x['mem'][1] not in ('esp', 'ebp')]
abs_stores = [x for x in STORE_ROWS if x['mem'][0] == 'abs']
emit('Q1 store_kind_breakdown stack=%d indirect=%d absolute=%d' % (
    len(stack_stores), len(indirect_stores), len(abs_stores)))


def enclosing(site):
    i = bisect.bisect_right(RETS, site) - 1
    pr = RETS[i] if i >= 0 else TEXT_LO - 1
    s = pr + 1
    b = rd(s, 1)
    while s <= site and b in (b'\x90', b'\xcc'):
        s += 1
        b = rd(s, 1)
    j = bisect.bisect_left(RETS, site)
    e = RETS[j] if j < len(RETS) else None
    return s, e, pr


ENTRY_BY_DISP = collections.defaultdict(list)
for vt, idx, d, val in ENTRIES:
    ENTRY_BY_DISP[d].append((vt, idx, val))


def cite(va, bs, tag):
    raw = rd(va, len(bs) // 2) if bs else None
    ok = raw is not None and raw.hex() == bs
    CITED.append((tag, va, bs, ok))
    return ok


def find_chains_for_call(call, entries, start, end):
    out = []
    a = call['a']
    lo = bisect.bisect_left(STORE_ADDRS, start)
    hi = bisect.bisect_left(STORE_ADDRS, a)
    st_slice = STORE_BY_ADDR[lo:hi]
    if not st_slice:
        return out
    for vt, idx, val in entries:
        if val not in SLOT_VAL:
            continue
        for st in st_slice:
            if st['vt'] != vt:
                continue
            mem = st['mem']
            if mem[0] != 'reg' or mem[1] not in ('esp', 'ebp'):
                continue
            slot = (mem[1], mem[2])
            llo = bisect.bisect_right(LOAD_ADDRS, st['a'])
            lhi = bisect.bisect_left(LOAD_ADDRS, a)
            for ld in LOAD_BY_ADDR[llo:lhi]:
                if ld['reg'] != call['reg'] or ld['slot'] != slot:
                    continue
                wl = WRITES.get(call['reg'], [])
                k = bisect.bisect_right(wl, ld['a'])
                if k < len(wl) and wl[k] < a:
                    continue
                out.append({'call': call, 'store': st, 'load': ld,
                            'vt': vt, 'idx': idx, 'disp': call['disp'],
                            'slot': slot, 'val': val,
                            'start': start, 'end': end})
    return out


CHAINS = []
CANDIDATE_ROWS = []
for c in CALL_CANDS:
    s, e, pr = enclosing(c['a'])
    c['start'], c['end'] = s, e
    ents = ENTRY_BY_DISP.get(c['disp'], [])
    found = find_chains_for_call(c, ents, s, e)
    CANDIDATE_ROWS.append((c, ents, found))
    CHAINS.extend(found)

emit('Q1 candidate_call_rows %d' % len(CANDIDATE_ROWS))
emit('Q2 fully_qualified_chains %d distinct_values_with_chain %d' % (
    len(CHAINS), len({x['val'] for x in CHAINS})))
VERDICT = 'H1' if CHAINS else 'H2'
emit('Q2 CHAIN_VERDICT %s' % VERDICT)

emit('=== CANDIDATE CALLS ===')
for c, ents, found in CANDIDATE_ROWS:
    cite(c['a'], c['bs'], 'CALL-CAND')
    emit('CALL addr=%s bytes=%s reg=%s disp=%d slot_index=%d '
         'entry_count=%d window=%s-%s prev_ret=%s chains=%d' % (
             hx(c['a']), c['bs'], c['reg'], c['disp'], c['disp'] // 4,
             len(ents), hx(c['start']),
             hx(c['end']) if c['end'] else 'NONE', hx(c['end'] and c['start'] - 1),
             len(found)))

emit('=== STORES OF STRICT TABLE BASE IMMEDIATES ===')
for st in STORE_BY_ADDR:
    cite(st['a'], st['bs'], 'BASE-STORE')
    emit('STORE addr=%s bytes=%s value=%s kind=%s mem=%s%s%s insn=%s' % (
        hx(st['a']), st['bs'], hx(st['vt']), st['mem'][0],
        st['mem'][1] if st['mem'][0] == 'reg' else '',
        ('+' if st['mem'][0] == 'reg' and st['mem'][2] >= 0 else '-') if st['mem'][0] == 'reg' else '',
        (hx(abs(st['mem'][2])) if st['mem'][0] == 'reg' and st['mem'][2] else (hx(st['mem'][1]) if st['mem'][0] == 'abs' else '0')),
        st['op']))

emit('=== QUALIFIED CHAINS ===')
for ch in CHAINS:
    emit('CHAIN addr=%s bytes=%s base_reg=%s stack_slot=%s%s%s table_base=%s '
         'slot_index=%d slot_value=%s window=%s-%s' % (
             hx(ch['call']['a']), ch['call']['bs'], ch['call']['reg'],
             ch['slot'][0], '+' if ch['slot'][1] >= 0 else '-',
             hx(abs(ch['slot'][1])), hx(ch['vt']), ch['idx'], hx(ch['val']),
             hx(ch['start']), hx(ch['end']) if ch['end'] else 'NONE'))
    emit('CHAIN_STORE addr=%s bytes=%s insn=%s' % (
        hx(ch['store']['a']), ch['store']['bs'], ch['store']['op']))
    emit('CHAIN_LOAD addr=%s bytes=%s insn=%s' % (
        hx(ch['load']['a']), ch['load']['bs'], ch['load']['op']))
    cite(ch['store']['a'], ch['store']['bs'], 'CHAIN-STORE')
    cite(ch['load']['a'], ch['load']['bs'], 'CHAIN-LOAD')

emit('=== CONTROLS ===')
pos_row = next((x for x in STORE_ROWS if x['a'] == POS_STORE), None)
pos_ok = bool(pos_row and pos_row['vt'] == POS_TABLE and pos_row['bs'] == 'c70638e97e00')
emit('POS_REAL_STORE addr=%s bytes=%s value=%s mem=%s insn=%s status=%s' % (
    hx(POS_STORE), pos_row['bs'] if pos_row else 'NONE',
    hx(pos_row['vt']) if pos_row else 'NONE',
    str(pos_row['mem']) if pos_row else 'NONE',
    pos_row['op'] if pos_row else 'NONE',
    'PASS' if pos_ok else 'FAIL'))
if pos_row:
    cite(pos_row['a'], pos_row['bs'], 'POS-REAL-STORE')
ck('CTRL_POS_REAL_STORE', pos_ok, hx(POS_STORE))

SYN_CODE = bytes.fromhex('c7042438e97e00' '8b0c24' 'ff11')
MD = Cs(CS_ARCH_X86, CS_MODE_32)
syn_rows = []
for aa, sz, mnm, ops in MD.disasm_lite(SYN_CODE, 0x100000):
    syn_rows.append({'a': aa, 'bs': SYN_CODE[aa - 0x100000:aa - 0x100000 + sz].hex(),
                     'op': ops})
syn_ents = [(POS_TABLE, 0, 0, 0)]
syn_call = None
syn_store = None
syn_load = None
for r in syn_rows:
    c = classify_call('call', r['op'])
    if c:
        syn_call = {'a': r['a'], 'bs': r['bs'], 'op': r['op'],
                    'reg': c[0], 'disp': c[1]}
    s = classify_store('mov', r['op'])
    if s:
        syn_store = {'a': r['a'], 'bs': r['bs'], 'op': r['op'],
                     'vt': s[1], 'mem': s[0]}
    l = classify_load('mov', r['op'])
    if l:
        syn_load = {'a': r['a'], 'bs': r['bs'], 'op': r['op'],
                    'reg': l[0], 'slot': l[1]}
syn_chains = []
if syn_call and syn_store and syn_load and syn_store['vt'] == POS_TABLE:
    if (syn_call['reg'] == syn_load['reg']
            and syn_store['mem'] == ('reg', 'esp', 0)
            and syn_load['slot'] == ('esp', 0)
            and syn_store['a'] < syn_load['a'] < syn_call['a']):
        syn_chains.append((syn_store, syn_load, syn_call))
emit('SYN_CODE %s decoded=%s recovered_chains=%d' % (
    SYN_CODE.hex(), '; '.join('%s %s' % (hx(r['a']), r['op']) for r in syn_rows),
    len(syn_chains)))
ck('CTRL_SYNTHETIC_ONE_CHAIN', len(syn_chains) == 1, str(len(syn_chains)))

neg_rtti = rtti_result(FAKE)[3]
neg_tables = [t for t in TABLES if t['vt'] == FAKE]
neg_stores = [s for s in STORE_ROWS if s['vt'] == FAKE]
neg_chains = [c for c in CHAINS if c['vt'] == FAKE]
emit('NEG_FAKE base=%s rtti_ok=%s tables=%d stores=%d chains=%d' % (
    hx(FAKE), neg_rtti, len(neg_tables), len(neg_stores), len(neg_chains)))
ck('CTRL_NEGATIVE_FAKE_ZERO',
   not neg_rtti and not neg_tables and not neg_stores and not neg_chains,
   'rtti=%s tables=%d stores=%d chains=%d' % (
       neg_rtti, len(neg_tables), len(neg_stores), len(neg_chains)))

mismatch = 0
for tag, va, bs, ok in CITED:
    raw = rd(va, len(bs) // 2) if bs else None
    good = bool(ok and raw is not None and raw.hex() == bs)
    if not good:
        mismatch += 1
emit('SELFCHECK cited=%d mismatch=%d' % (len(CITED), mismatch))
ck('CTRL_SELFCHECK_BYTES', mismatch == 0, str(mismatch))

all_ok = all(ok for name, ok in CHECKS)
emit('Q9 checks_passed=%d/%d all_pass=%s' % (
    sum(1 for n, o in CHECKS if o), len(CHECKS), 'YES' if all_ok else 'NO'))

SCRIPT_SHA = sha256_file(SCRIPT)
with open(RESULT, 'w') as fh:
    fh.write('\n'.join(LOG) + '\n')

summary = []
summary.append('# R295 round18 card A: all-value all-slot dispatch chains')
summary.append('')
summary.append('CHAIN_VERDICT=%s' % VERDICT)
summary.append('')
summary.append('## Counts')
summary.append('pe_sha256=%s' % PE_SHA)
summary.append('corpus_sha256=%s lines=%d' % (COR_SHA, nlines))
summary.append('symbols_sha256=%s' % SYM_SHA)
summary.append('strict_tables=%d slot_addresses=%d distinct_slot_values=%d '
               'addr_value_overlap=%d' % (
                   len(TABLES), len(SLOT_ADDR), len(SLOT_VAL),
                   len(SLOT_ADDR & SLOT_VAL)))
summary.append('slot_offsets=%s' % ','.join(str(d) for d in SLOT_OFFSETS))
summary.append('table_base_immediate_stores=%d stack=%d indirect=%d absolute=%d' % (
    len(STORE_ROWS), len(stack_stores), len(indirect_stores), len(abs_stores)))
summary.append('register_indirect_calls_disp0_24=%d' % len(CALL_CANDS))
summary.append('fully_qualified_chains=%d distinct_values_with_chain=%d' % (
    len(CHAINS), len({x['val'] for x in CHAINS})))
summary.append('function_windows=ret_or_int3_bounded')
summary.append('checks_passed=%d/%d selfcheck_mismatch=%d' % (
    sum(1 for n, o in CHECKS if o), len(CHECKS), mismatch))
summary.append('')
summary.append('## Qualified chains')
if not CHAINS:
    summary.append('None. Zero fully qualified chains at every slot offset 0..24 '
                   'across all 121 distinct slot values.')
else:
    for ch in CHAINS:
        summary.append('addr=%s bytes=%s base_reg=%s stack_slot=%s%s%s '
                       'table_base=%s slot_index=%d slot_value=%s window=%s-%s' % (
                           hx(ch['call']['a']), ch['call']['bs'], ch['call']['reg'],
                           ch['slot'][0], '+' if ch['slot'][1] >= 0 else '-',
                           hx(abs(ch['slot'][1])), hx(ch['vt']), ch['idx'],
                           hx(ch['val']), hx(ch['start']),
                           hx(ch['end']) if ch['end'] else 'NONE'))
summary.append('')
summary.append('## Predicate and verdict rule')
summary.append('A strict table has an RTTI COL name resolving through '
               'symbols.json, seven consecutive dword slot pointers at offsets '
               '0,4,8,12,16,20,24 all within .text, and an address/value set '
               'intersection of zero. A qualified chain requires, in one '
               'ret/int3-bounded function window, an immediate store of the '
               'exact owning table base into a stack slot, a load of that same '
               'stack slot into the call base register with no intervening '
               'write to that register, and a register-indirect call '
               'dword ptr [reg+disp] whose disp equals the entry byte offset. '
               'H1 if any chain exists, otherwise H2. No runtime object '
               'identity or cross-function dataflow is claimed.')
summary.append('')
summary.append('## Controls')
summary.append('positive real store 0x5cbd8d c70638e97e00 value 0x7ee938: %s' % (
    'PASS' if pos_ok else 'FAIL'))
summary.append('synthetic chain c7042438e97e00 8b0c24 ff11 recovered_chains=%d: %s' % (
    len(syn_chains), 'PASS' if len(syn_chains) == 1 else 'FAIL'))
summary.append('negative fake table 0x7eeb00 rtti_ok=%s tables=%d stores=%d '
               'chains=%d: %s' % (
                   neg_rtti, len(neg_tables), len(neg_stores), len(neg_chains),
                   'PASS' if not neg_rtti and not neg_tables and not neg_stores
                   and not neg_chains else 'FAIL'))
summary.append('byte selfcheck cited=%d mismatch=%d: %s' % (
    len(CITED), mismatch, 'PASS' if mismatch == 0 else 'FAIL'))
summary.append('')
summary.append('## Reproduce')
summary.append('python3 %s' % SCRIPT)
summary.append('script_sha256=%s' % SCRIPT_SHA)
summary.append('result_sha256=%s' % sha256_file(RESULT))
with open(SUMMARY, 'w') as fh:
    fh.write('\n'.join(summary) + '\n')

emit('OUTPUT script_sha256 %s' % SCRIPT_SHA)
emit('OUTPUT result_sha256 %s lines=%d' % (sha256_file(RESULT), len(LOG)))
emit('OUTPUT summary_sha256 %s lines=%d' % (
    sha256_file(SUMMARY), len(summary)))
emit('DONE')
