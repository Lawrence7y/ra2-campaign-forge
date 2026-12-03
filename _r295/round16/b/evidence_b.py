#!/usr/bin/env python3
"""R295 round16 card B: pointer-memory-loaded vt table provenance scan.

Static only. One invocation. No gamemd.exe launch. No whole-text detail
disassembly. No invariant-file writes. No backticks in any output file.
"""
import bisect
import collections
import hashlib
import os
import re
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_MEM, CS_OP_IMM

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
RESULT = os.path.join(HERE, 'result_b.txt')
SUMMARY = os.path.join(HERE, 'SUMMARY_B.md')
PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES = 1392706
LO, HI = 0x7ee800, 0x7eec00
TEXT_LO, TEXT_HI = 0x401000, 0x7e1000
OFFS = tuple(range(0, 28, 4))
FAKE = 0x7eeb00
POS_W, POS_T = 0x5cbd8d, 0x7ee938
SYN_SITE, SYN_T = 0x640010, 0x7ee938
REGSET = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'}
WRITE_MN = {'mov', 'add', 'sub', 'and', 'or', 'xor', 'adc', 'sbb'}
CHECKS = []
LOG = []


def emit(s=''):
    t = str(s)
    print(t)
    LOG.append(t)


def ck(label, cond, detail=''):
    CHECKS.append((label, bool(cond)))
    emit(('%s %s %s' % ('PASS' if cond else 'FAIL', label, detail)).rstrip())


def hx(v):
    return 'NONE' if v is None else '0x%x' % v


def shaf(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


DATA = open(EXE, 'rb').read()
PE_ACT = hashlib.sha256(DATA).hexdigest()
COR_ACT = shaf(CORPUS)
NL = sum(1 for _ in open(CORPUS, 'rb'))

emit('=== STEP1 INPUT VERIFICATION ===')
emit('INPUT PE_SHA256 %s' % PE_ACT)
emit('INPUT CORPUS_SHA256 %s' % COR_ACT)
emit('INPUT CORPUS_LINES %d' % NL)
ck('CTRL_PE_SHA256', PE_ACT == PE_SHA)
ck('CTRL_CORPUS_SHA256', COR_ACT == COR_SHA)
ck('CTRL_CORPUS_LINES', NL == COR_LINES)

PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
ck('CTRL_IMAGEBASE_400000', IB == 0x400000, hx(IB))
SECS = []
for s in PE.sections:
    nm = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    va = IB + s.VirtualAddress
    SECS.append((nm, va, va + s.Misc_VirtualSize,
                 s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData))
for nm, v0, v1, p0, p1 in SECS:
    emit('SECTION %s va=%s..%s raw=%d..%d' % (nm, hx(v0), hx(v1), p0, p1))


def section_of(va):
    for nm, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            return nm
    return 'NONE'


def rd(va, n):
    for nm, v0, v1, p0, p1 in SECS:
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


emit('=== STEP1 STRICT TABLE REBUILD ===')
TABLES = []
for va in range(LO, HI, 4):
    r = rtti_result(va)
    if r[8]:
        TABLES.append({'vt': va, 'name': r[7]})
BASES = sorted(t['vt'] for t in TABLES)
BASE_SET = set(BASES)
for t in TABLES:
    emit('TABLE vt=%s name=%s' % (hx(t['vt']), t['name']))
emit('TABLE_COUNT %d' % len(TABLES))
emit('TABLE_LIST_SHA256 %s' % hashlib.sha256(
    ','.join('%x' % v for v in BASES).encode()).hexdigest())
assert len(TABLES) == 23, 'strict table count mismatch'
assert POS_T in BASE_SET, 'real positive control table base missing'
ck('CTRL_TABLE_COUNT_23', len(TABLES) == 23, str(len(TABLES)))
TARGETS = {t['vt'] + off for t in TABLES for off in OFFS}
emit('SLOT_TARGET_COUNT %d' % len(TARGETS))
assert len(TARGETS) == 161, 'slot target count mismatch'
ck('CTRL_SLOT_TARGETS_161', len(TARGETS) == 161, str(len(TARGETS)))

emit('=== CORPUS STREAM LOAD ===')
rows = {}
addrs = []
ret_addrs = []
callers = collections.defaultdict(list)
call_sites = set()
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        rows[a] = (p[1], p[2], p[3].strip())
        addrs.append(a)
        if p[2].startswith('ret') or p[2] == 'int3':
            ret_addrs.append(a)
        if p[2] == 'call':
            call_sites.add(a)
            if p[1][:2] in ('e8', 'e9'):
                try:
                    callers[int(p[3].strip(), 16)].append(a)
                except ValueError:
                    pass
addrs.sort()
emit('CORPUS_ROWS %d RET_BOUNDARIES %d CALL_SITES %d' % (
    len(rows), len(ret_addrs), len(call_sites)))
ck('CTRL_ROWS_LOADED', len(rows) == NL, str(len(rows)))


def clean_mem(inner):
    x = inner.strip()
    x = re.sub(r'^(?:ds|es|cs|ss|fs|gs):', '', x)
    x = re.sub(r'\b(?:byte|word|dword|qword)\s+ptr\s+', '', x, flags=re.I)
    return x


BRKT = re.compile(r'\[([^\]]+)\]')
IMM = re.compile(r'^(0x[0-9a-fA-F]+|-?\d+)$')


def parse_mem(op):
    m = BRKT.search(op)
    if not m:
        return None
    inner = clean_mem(m.group(1))
    if re.fullmatch(r'0x[0-9a-fA-F]+', inner):
        return {'kind': 'abs', 'base': None, 'disp': int(inner, 16),
                'index': None, 'inner': inner}
    toks = inner.replace('+', ' + ').replace('-', ' - ').split()
    base = None
    disp = 0
    sign = 1
    idx = None
    for t in toks:
        tl = t.lower()
        if tl == '+':
            sign = 1
            continue
        if tl == '-':
            sign = -1
            continue
        if '*' in tl:
            idx = tl
            sign = 1
            continue
        if tl in REGSET:
            if base is None:
                base = tl
            sign = 1
            continue
        if re.fullmatch(r'0x[0-9a-fA-F]+', tl):
            disp += sign * int(tl, 16)
            sign = 1
            continue
        if re.fullmatch(r'\d+', tl):
            disp += sign * int(tl)
            sign = 1
            continue
    if base is None and idx is None:
        return None
    return {'kind': 'reg', 'base': base, 'disp': disp,
            'index': idx, 'inner': inner}


def parse_imm(s):
    s = s.strip()
    if IMM.fullmatch(s):
        return int(s, 16) if s.lower().startswith('0x') else int(s)
    return None


def split_op(op):
    if ',' in op:
        a, b = op.rsplit(',', 1)
        return a.strip(), b.strip()
    return op.strip(), None


def mem_dest(op):
    lhs, rhs = split_op(op)
    m = parse_mem(lhs)
    if m and m['kind'] == 'reg' and m['base'] is not None:
        return m['base'], m['disp']
    return None


def rhs_imm(op):
    lhs, rhs = split_op(op)
    return parse_imm(rhs) if rhs is not None else None


def collect_writes(rowmap, addrlist):
    out = []
    for a in addrlist:
        bs, mn, op = rowmap[a]
        if mn in WRITE_MN:
            d = mem_dest(op)
            if d is not None:
                out.append((a, d[0], d[1], rhs_imm(op), mn, bs, op))
    return out


writes = collect_writes(rows, addrs)
emit('REG_INDIRECT_WRITES %d' % len(writes))

starts = set(callers)
for i in range(len(addrs) - 1):
    a = addrs[i]
    if (rows[a][1].startswith('ret') or rows[a][1] == 'int3') and addrs[i + 1] != a + 1:
        starts.add(addrs[i + 1])
starts = sorted(s for s in starts if s in rows)
emit('FN_STARTS_DERIVED %d' % len(starts))


def semantic_body(site):
    si = bisect.bisect_right(starts, site) - 1
    s = starts[si] if si >= 0 else addrs[0]
    j = bisect.bisect_left(addrs, site)
    e = addrs[-1]
    for b in addrs[j:]:
        if b - site > 8192:
            break
        bm = rows[b][1]
        if bm.startswith('ret') or bm == 'int3' or bm == 'call' or b in callers:
            e = b
            break
    return s, e


emit('=== STEP2 RAW DWORD OCCURRENCES ===')
site_recs = []
site_val = {}
for nm, v0, v1, p0, p1 in SECS:
    if nm not in ('.data', '.rdata'):
        continue
    raw = DATA[p0:p1]
    for T in BASES:
        pat = struct.pack('<I', T)
        idx = raw.find(pat)
        while idx >= 0:
            va = v0 + idx
            al = (va % 4 == 0)
            site_recs.append((va, nm, al, T))
            site_val[va] = T
            idx = raw.find(pat, idx + 1)
site_recs.sort()
SITES = {va for va, nm, al, T in site_recs if al}
emit('DATA_RDATA_RAW_TOTAL %d ALIGNED %d UNALIGNED %d' % (
    len(site_recs), len(SITES), len(site_recs) - len(SITES)))
for nm in ('.data', '.rdata'):
    for al in (True, False):
        sel = [x for x in site_recs if x[1] == nm and x[3] == al]
        emit('SITE_GROUP section=%s alignment=%s count=%d' % (
            nm, 'aligned' if al else 'unaligned', len(sel)))
        for va, sn, a2, T in sel[:40]:
            emit('SITE section=%s va=%s value=%s alignment=%s' % (
                sn, hx(va), hx(T), 'aligned' if a2 else 'unaligned'))
emit('POINTER_MEMORY_SITES %d' % len(SITES))

text_sec = [s for s in SECS if s[0] == '.text']
text_va0 = text_sec[0][1]
text_raw = DATA[text_sec[0][3]:text_sec[0][4]]
occ_recs = []
for T in BASES:
    pat = struct.pack('<I', T)
    idx = text_raw.find(pat)
    while idx >= 0:
        va = text_va0 + idx
        cls = 'other'
        j = bisect.bisect_right(addrs, va) - 1
        if j >= 0:
            a = addrs[j]
            bs, mn, op = rows[a]
            if a <= va < a + len(bytes.fromhex(bs)):
                if re.search(r',\s*0x%x\s*$' % T, op):
                    cls = 'immediate'
                elif re.search(r'\[[^\]]*0x%x' % T, op):
                    cls = 'displacement'
        occ_recs.append((va, T, cls))
        idx = text_raw.find(pat, idx + 1)
occ_recs.sort()
emit('TEXT_RAW_LE_TOTAL %d' % len(occ_recs))
for cls in ('immediate', 'displacement', 'other'):
    sel = [x for x in occ_recs if x[2] == cls]
    emit('TEXT_RAW_CLASS %s count=%d' % (cls, len(sel)))
    for va, T, c in sel[:40]:
        emit('TEXT_RAW_EXAMPLE va=%s value=%s class=%s' % (hx(va), hx(T), c))


def dword_fn(va):
    return dw(va)


def analyze(rowmap, addrlist, sites, baseset, dread, bodyfun, clearset, wlist, targets):
    state = {}
    loads = []
    for a in addrlist:
        bs, mn, op = rowmap[a]
        if a in clearset:
            state.clear()
        lhs, rhs = split_op(op)
        if mn == 'mov' and rhs is not None and lhs in REGSET:
            src = parse_mem(rhs)
            if src is not None and src['kind'] == 'abs' and src['disp'] in sites:
                va = src['disp']
                val = dread(va)
                if val in baseset:
                    loads.append((a, lhs, val, mn, bs, op, 'L1'))
                    state[lhs] = ('T', val)
                else:
                    state.pop(lhs, None)
            elif src is not None and src['kind'] == 'reg':
                b = src['base']
                d = src['disp']
                matched = False
                st = state.get(b) if b else None
                if st is not None and st[0] == 'S':
                    eff = st[1] + d
                    val = dread(eff)
                    if val in baseset:
                        loads.append((a, lhs, val, mn, bs, op, 'L4'))
                        state[lhs] = ('T', val)
                        matched = True
                if not matched and d in sites:
                    val = dread(d)
                    if val in baseset:
                        loads.append((a, lhs, val, mn, bs, op, 'L3'))
                        state[lhs] = ('T', val)
                        matched = True
                if not matched:
                    state.pop(lhs, None)
            else:
                imm = parse_imm(rhs)
                if imm is not None and imm in baseset:
                    state[lhs] = ('T', imm)
                elif imm is not None and imm in sites:
                    state[lhs] = ('S', imm)
                elif rhs in REGSET:
                    if rhs in state:
                        state[lhs] = state[rhs]
                    else:
                        state.pop(lhs, None)
                else:
                    state.pop(lhs, None)
        elif mn == 'lea' and rhs is not None and lhs in REGSET:
            src = parse_mem(rhs)
            if src is not None and src['kind'] == 'abs':
                va = src['disp']
                if va in sites:
                    loads.append((a, lhs, va, mn, bs, op, 'L2'))
                    state[lhs] = ('S', va)
                elif va in baseset:
                    state[lhs] = ('T', va)
                else:
                    state.pop(lhs, None)
            elif src is not None and src['kind'] == 'reg' and src['base']:
                st = state.get(src['base'])
                eff = st[1] + src['disp'] if st is not None and st[0] == 'S' else None
                if eff is not None and eff in sites:
                    loads.append((a, lhs, eff, mn, bs, op, 'L2r'))
                    state[lhs] = ('S', eff)
                else:
                    state.pop(lhs, None)
            else:
                state.pop(lhs, None)
        elif lhs in REGSET and mn not in ('push', 'pop', 'nop'):
            state.pop(lhs, None)
    chains = []
    for aL, R, val, mnL, bsL, opL, kind in loads:
        if kind not in ('L1', 'L3', 'L4'):
            continue
        s, e = bodyfun(aL)
        for aW, Rw, disp, ri, mnW, bsW, opW in wlist:
            if aL < aW <= e and Rw == R and (val + disp) in targets:
                chains.append((aL, R, val, mnL, bsL, opL, kind,
                               aW, disp, ri, mnW, bsW, opW, val + disp))
    return loads, chains


clearset = set(starts) | set(ret_addrs) | set(call_sites)
loads, chains = analyze(rows, addrs, SITES, BASE_SET, dword_fn,
                        semantic_body, clearset, writes, TARGETS)

emit('=== STEP3 LOADS FROM POINTER SITES ===')
emit('LOAD_HITS %d' % len(loads))
for a, R, val, mn, bs, op, kind in loads:
    emit('LOAD addr=%s bytes=%s mnemonic=%s operands=%s kind=%s reg=%s value=%s' % (
        hx(a), bs, mn, op, kind, R, hx(val)))

emit('=== STEP4 QUALIFYING CHAINS ===')
emit('QUALIFYING_CHAINS %d' % len(chains))
for c in chains:
    aL, R, val, mnL, bsL, opL, kind, aW, disp, ri, mnW, bsW, opW, eff = c
    s, e = semantic_body(aL)
    emit('CHAIN load=%s %s %s reg=%s value=%s kind=%s write=%s %s %s disp=%d eff=%s body=%s..%s' % (
        hx(aL), bsL, mnL, opL, R, hx(val), kind, hx(aW), bsW, opW,
        disp, hx(eff), hx(s), hx(e)))

emit('=== STEP5 BOUNDED DETAIL CONFIRMATION ===')
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
cand = sorted({x[0] for x in loads} | {c[7] for c in chains})[:64]
emit('DETAIL_CANDIDATE_ADDRS %d (cap 64, 16-byte windows, detail True only here)' % len(cand))
detail_info = {}
for a in cand:
    b = rd(a, 16)
    if b is None:
        continue
    for ins in md.disasm(b, a, 1):
        mb = None
        imm = None
        for op in ins.operands:
            if op.type == CS_OP_MEM and op.mem.base:
                mb = ins.reg_name(op.mem.base)
            elif op.type == CS_OP_IMM:
                imm = op.imm
        detail_info[a] = (ins.mnemonic, ins.op_str, mb, imm, ins.bytes.hex())
detail_ok = True
for c in chains:
    aW = c[7]
    R = c[1]
    d = detail_info.get(aW)
    ok = d is not None and d[2] == R
    detail_ok = detail_ok and ok
    emit('DETAIL_CONFIRM write=%s decoded=%s %s mem_base=%s expect=%s status=%s' % (
        hx(aW), d[0] if d else 'NONE', d[1] if d else 'NONE',
        d[2] if d else 'NONE', R, 'PASS' if ok else 'FAIL'))
ck('CTRL_BOUNDED_DETAIL_REGISTER_MATCH', detail_ok, '%d chains' % len(chains))

emit('=== STEP6 CONTROLS ===')
syn_rows = {
    0x1000: ('a110106400', 'mov', 'eax, [0x640010]'),
    0x1005: ('c740043ce97e00', 'mov', '[eax+4], 0x7ee93c'),
    0x100c: ('c3', 'ret', ''),
}
syn_addrs = [0x1000, 0x1005, 0x100c]
syn_sites = {SYN_SITE}


def syn_dread(va):
    if va == SYN_SITE:
        return SYN_T
    return dword_fn(va)


def syn_body(site):
    return 0x1000, 0x100c


syn_writes = collect_writes(syn_rows, syn_addrs)
syn_loads, syn_chains = analyze(syn_rows, syn_addrs, syn_sites, BASE_SET,
                                syn_dread, syn_body, set(), syn_writes, TARGETS)
syn_ok = (len(syn_loads) == 1 and syn_loads[0][2] == SYN_T
          and len(syn_chains) == 1 and syn_chains[0][13] == SYN_T + 4)
emit('POS_SYNTH site=%s value=%s load=%s write=%s loads=%d chains=%d eff=%s status=%s' % (
    hx(SYN_SITE), hx(SYN_T), syn_rows[0x1000][2], syn_rows[0x1005][2],
    len(syn_loads), len(syn_chains),
    hx(syn_chains[0][13]) if syn_chains else 'NONE', 'PASS' if syn_ok else 'FAIL'))
ck('CTRL_POS_SYNTHETIC_POINTER_SITE_CHAIN', syn_ok)

pw = rows.get(POS_W)
pw_dest = mem_dest(pw[2]) if pw is not None else None
pw_ok = (pw is not None and pw[1] == 'mov' and pw[0].startswith('c706')
         and pw_dest is not None and pw_dest[0] == 'esi' and rhs_imm(pw[2]) == POS_T)
emit('POS_VALUE_STORE addr=%s bytes=%s mnemonic=%s operands=%s dest_base=%s value=%s status=%s' % (
    hx(POS_W), pw[0] if pw else 'NONE', pw[1] if pw else 'NONE',
    pw[2] if pw else 'NONE', pw_dest[0] if pw_dest else 'NONE',
    hx(rhs_imm(pw[2])) if pw else 'NONE', 'PASS' if pw_ok else 'FAIL'))
ck('CTRL_POS_VALUE_STORE_5CBD8D', pw_ok)
emit('POS_VALUE_STORE_CONTRAST not a pointer-site load; writes table base into object field')

negative_sites = [va for va in site_recs if va[3] == FAKE]
negative_loads = [x for x in loads if x[2] == FAKE]
negative_struct = rtti_result(FAKE)[8]
emit('NEG addr=%s strict_rtti=%s pointer_sites=%d loads=%d' % (
    hx(FAKE), 'PASS' if negative_struct else 'FAIL',
    len(negative_sites), len(negative_loads)))
ck('CTRL_NEG_FAKE_RTTI_FAILS', not negative_struct)
ck('CTRL_NEG_FAKE_ZERO_SITES', len(negative_sites) == 0, str(len(negative_sites)))
ck('CTRL_NEG_FAKE_ZERO_LOADS', len(negative_loads) == 0, str(len(negative_loads)))

emit('=== STEP7 VERDICT ===')
all_ok = all(ok for _, ok in CHECKS)
emit('POINTER_SITES %d LOADS %d QUALIFYING_CHAINS %d' % (
    len(SITES), len(loads), len(chains)))
emit('H1 at least one pointer-memory-loaded register used as base of a slot-target write')
emit('H2 zero pointer sites or zero loads or zero qualifying chains with controls passing')
verdict = 'H1' if (all_ok and len(chains) > 0) else 'H2'
emit('PTR_PROVENANCE_VERDICT %s' % verdict)
emit('FAILED_CHECKS %d' % sum(1 for _, ok in CHECKS if not ok))

emit('SHA256 evidence_b.py %s' % shaf(os.path.abspath(__file__)))

S = []
P = S.append
P('# R295 round16 card B summary: pointer-memory-loaded vt table provenance scan')
P('')
P('PTR_PROVENANCE_VERDICT=%s' % verdict)
P('')
P('Static only. One run. No gamemd.exe launch, no whole-text detail disassembly,')
P('no invariant-file writes, no backticks. Reproduce: python3 _r295/round16/b/evidence_b.py')
P('')
P('## Measured numbers')
P('')
P('- PE sha256 %s' % PE_ACT)
P('- Corpus sha256 %s, lines %d' % (COR_ACT, NL))
P('- Strict tables %d; table-list sha256 %s' % (
    len(TABLES), hashlib.sha256(','.join('%x' % v for v in BASES).encode()).hexdigest()))
P('- Slot targets %d' % len(TARGETS))
P('- Pointer memory sites (aligned, .data/.rdata) %d' % len(SITES))
P('- Raw dword occurrences in .data/.rdata %d: aligned %d, unaligned %d' % (
    len(site_recs), len(SITES), len(site_recs) - len(SITES)))
P('- Raw LE occurrences in .text %d: immediate %d, displacement %d, other %d' % (
    len(occ_recs),
    sum(1 for x in occ_recs if x[2] == 'immediate'),
    sum(1 for x in occ_recs if x[2] == 'displacement'),
    sum(1 for x in occ_recs if x[2] == 'other')))
P('- Load hits from pointer sites %d' % len(loads))
P('- Qualifying chains %d' % len(chains))
P('- Failed checks %d' % sum(1 for _, ok in CHECKS if not ok))
P('')
P('## Pointer sites by section and alignment')
P('')
P('| section | alignment | count | first addresses |')
P('|---|---|---|---|')
for nm in ('.data', '.rdata'):
    for al in (True, False):
        sel = [x for x in site_recs if x[1] == nm and x[3] == al]
        first = ', '.join(hx(x[0]) for x in sel[:5]) if sel else 'none'
        P('| %s | %s | %d | %s |' % (
            nm, 'aligned' if al else 'unaligned', len(sel), first))
P('')
P('## Loads from those sites')
P('')
if loads:
    P('| addr | bytes | mnemonic | operands | kind | reg | value |')
    P('|---|---|---|---|---|---|---|')
    for a, R, val, mn, bs, op, kind in loads:
        P('| %s | %s | %s | %s | %s | %s | %s |' % (
            hx(a), bs, mn, op, kind, R, hx(val)))
else:
    P('No decoded instruction loads a pointer-memory site into a register.')
P('')
P('## Qualifying chains')
P('')
if chains:
    P('| load addr | load operands | reg | table value | write addr | write operands | disp | effective |')
    P('|---|---|---|---|---|---|---|---|')
    for c in chains:
        P('| %s | %s | %s | %s | %s | %s | %d | %s |' % (
            hx(c[0]), c[5], c[1], hx(c[2]), hx(c[7]), c[11], c[8], hx(c[13])))
else:
    P('No chain exists: no register-indirect slot-target write follows a pointer-site load in the same body.')
P('')
P('## Table-address raw occurrences by location type')
P('')
P('| location type | count | first addresses |')
P('|---|---|---|')
for label, sel in (
        ('.data aligned', [x for x in site_recs if x[1] == '.data' and x[3]]),
        ('.data unaligned', [x for x in site_recs if x[1] == '.data' and not x[3]]),
        ('.rdata aligned', [x for x in site_recs if x[1] == '.rdata' and x[3]]),
        ('.rdata unaligned', [x for x in site_recs if x[1] == '.rdata' and not x[3]]),
        ('.text immediate field', [x for x in occ_recs if x[2] == 'immediate']),
        ('.text displacement field', [x for x in occ_recs if x[2] == 'displacement']),
        ('.text other', [x for x in occ_recs if x[2] == 'other'])):
    first = ', '.join(hx(x[0]) for x in sel[:5]) if sel else 'none'
    P('| %s | %d | %s |' % (label, len(sel), first))
P('')
P('## Controls')
P('')
P('- Synthetic pointer site %s holding %s with mov eax,[site] then mov [eax+4],imm: %s, loads %d, chains %d.' % (
    hx(SYN_SITE), hx(SYN_T), 'PASS' if syn_ok else 'FAIL', len(syn_loads), len(syn_chains)))
P('- Real value store %s: %s (%s %s), contrast only, not a pointer-site load.' % (
    hx(POS_W), 'PASS' if pw_ok else 'FAIL', pw[1] if pw else 'NONE', pw[2] if pw else 'NONE'))
P('- Negative %s: strict RTTI %s, pointer sites %d, loads %d.' % (
    hx(FAKE), 'FAIL as expected' if not negative_struct else 'UNEXPECTED PASS',
    len(negative_sites), len(negative_loads)))
P('- Bounded detail candidates %d; register match %s.' % (
    len(cand), 'PASS' if detail_ok else 'FAIL'))
P('')
P('## Interpretation')
P('')
if verdict == 'H1':
    P('H1: at least one pointer-memory-loaded register is used as the base of a write whose effective address lands in the 161 slot targets within one ret-bounded or call-bounded body.')
else:
    P('H2: no qualifying pointer-memory provenance chain was found. The negative-result residual path is constructively excluded by the pointer-site scan with controls passing.')
P('')
P('## Artifacts')
P('')
P('- evidence_b.py one-shot script; result_b.txt full stdout except final self-hash and DONE lines; SUMMARY_B.md this file.')
open(SUMMARY, 'w', encoding='utf-8', newline='\n').write('\n'.join(S) + '\n')
emit('SHA256 SUMMARY_B.md %s' % shaf(SUMMARY))
open(RESULT, 'w', encoding='utf-8', newline='\n').write('\n'.join(LOG) + '\n')
print('SHA256 evidence_b.py %s' % shaf(os.path.abspath(__file__)))
print('SHA256 result_b.txt %s' % shaf(RESULT))
print('FINAL_CHECKS %d FAILED_CHECKS %d' % (
    len(CHECKS), sum(1 for _, ok in CHECKS if not ok)))
print('DONE')
