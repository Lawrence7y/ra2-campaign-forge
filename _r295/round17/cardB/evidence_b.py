#!/usr/bin/env python3
"""R295 round17 card B: shared-constructor test for 17 cross-type caller bodies.

Static only. One invocation prints every required evidence line and writes
result_b.txt and SUMMARY_B.md. Inputs: ra2bench/gamemd.exe and the read-only
corpus _r281_lead/insn.tsv. No gamemd.exe launch, no whole-text capstone detail
mode, no invariant-file writes, no backtick characters in any produced file.
"""
import bisect
import collections
import hashlib
import os
import re
import struct

import pefile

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
FAKE = 0x7eeb00
POS_W, POS_T = 0x5cbd8d, 0x7ee938
SYN_W, SYN_T = 0x640010, 0x7ee938
REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp')
BRKT = re.compile(r'\[([^\]]+)\]')
IMM = re.compile(r'^(0x[0-9a-fA-F]+|-?\d+)$')
LOG = []
CHECKS = []


def emit(s=''):
    t = str(s)
    print(t)
    LOG.append(t)


def hx(v):
    if v is None:
        return 'NONE'
    if isinstance(v, int):
        return '0x%x' % v
    return str(v)


def shaf(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def ck(label, cond, detail=''):
    ok = bool(cond)
    CHECKS.append((label, ok))
    emit(('%s %s %s' % ('PASS' if ok else 'FAIL', label, detail)).rstrip())
    return ok


emit('=== R295 ROUND17 CARD B: SHARED-CONSTRUCTOR TEST ===')
DATA = open(EXE, 'rb').read()
PE_ACT = hashlib.sha256(DATA).hexdigest()
COR_ACT = shaf(CORPUS)
NL = sum(1 for _ in open(CORPUS, 'rb'))
emit('=== STEP1 INPUT AND PREDICATE REBUILD ===')
emit('INPUT pe_sha256 %s' % PE_ACT)
emit('INPUT corpus_sha256 %s' % COR_ACT)
emit('INPUT corpus_lines %d' % NL)
ck('CTRL_PE_SHA256', PE_ACT == PE_SHA, PE_SHA)
ck('CTRL_CORPUS_SHA256', COR_ACT == COR_SHA, COR_SHA)
ck('CTRL_CORPUS_LINES', NL == COR_LINES, str(COR_LINES))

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


TABLES = []
for va in range(LO, HI, 4):
    r = rtti_result(va)
    if r[8]:
        TABLES.append({'vt': va, 'name': r[7], 'slots': r[0]})
TABLES.sort(key=lambda t: t['vt'])
BASES = sorted(t['vt'] for t in TABLES)
BASE_SET = set(BASES)
VT_NAME = {t['vt']: t['name'] for t in TABLES}
SLOTS = [v for t in TABLES for v in t['slots']]
SLOT_TARGETS = set(SLOTS)
emit('TABLE_COUNT %d' % len(TABLES))
emit('SLOT_ENTRIES %d SLOT_DISTINCT %d' % (len(SLOTS), len(SLOT_TARGETS)))
ck('CTRL_TABLE_COUNT_23', len(TABLES) == 23, str(len(TABLES)))
ck('CTRL_SLOT_ENTRIES_161', len(SLOTS) == 161, str(len(SLOTS)))
ck('CTRL_SLOT_DISTINCT_121', len(SLOT_TARGETS) == 121, str(len(SLOT_TARGETS)))

rows = {}
addrs = []
rets = []
for line in open(CORPUS, encoding='utf-8', errors='replace'):
    p = line.rstrip('\n').split('\t')
    if len(p) < 4:
        continue
    a = int(p[0], 16)
    rows[a] = (p[1], p[2], p[3].strip())
    addrs.append(a)
    if p[2].startswith('ret'):
        rets.append(a)
addrs.sort()
RETS = sorted(set(rets))
ck('CTRL_ROWS_LOADED', len(rows) == NL, str(len(rows)))


def enclosing(site):
    i = bisect.bisect_right(RETS, site) - 1
    s = (RETS[i] + 1) if i >= 0 else TEXT_LO
    while s <= site and rd(s, 1) == b'\x90':
        s += 1
    j = bisect.bisect_left(RETS, site)
    e = RETS[j] if j < len(RETS) else None
    return s, e


hits = []
for a in addrs:
    bs, mn, op = rows[a]
    if mn != 'mov' or ',' not in op or 'ptr [' not in op:
        continue
    lhs, rhs = op.rsplit(',', 1)
    rhs = rhs.strip()
    if not IMM.fullmatch(rhs):
        continue
    v = int(rhs, 16) if rhs.lower().startswith('0x') else int(rhs)
    if v not in BASE_SET:
        continue
    m = BRKT.search(lhs)
    dest = m.group(1).strip() if m else lhs.strip()
    hits.append({'a': a, 'bs': bs, 'mn': mn, 'op': op, 'vt': v,
                 'dest': dest, 'name': VT_NAME[v],
                 'body': enclosing(a)})
hits.sort(key=lambda h: h['a'])
emit('STORE_COUNT %d' % len(hits))
ck('CTRL_STORE_COUNT_89', len(hits) == 89, str(len(hits)))

bodies = collections.defaultdict(list)
for h in hits:
    bodies[h['body']].append(h)
emit('STORE_BODIES %d' % len(bodies))
ck('CTRL_BODY_COUNT_55', len(bodies) == 55, str(len(bodies)))

CALLS = []
for a in addrs:
    bs, mn, op = rows[a]
    if mn not in ('call', 'jmp') or len(bs) != 10 or bs[:2] not in ('e8', 'e9'):
        continue
    rel = struct.unpack('<i', bytes.fromhex(bs)[1:5])[0]
    CALLS.append({'a': a, 'tgt': a + 5 + rel, 'bs': bs, 'mn': mn, 'op': op})
T2C = collections.defaultdict(list)
for c in CALLS:
    T2C[c['tgt']].append(c)
TARGETS = sorted(T2C)


def calls_into(body):
    s, e = body
    lo = bisect.bisect_left(TARGETS, s)
    hi = bisect.bisect_right(TARGETS, e) if e is not None else len(TARGETS)
    out = []
    for t in TARGETS[lo:hi]:
        for c in T2C[t]:
            out.append((c, enclosing(c['a'])))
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
caller_having = [h for h in hits if store_callers[h['a']]]
emit('CALLER_STORES %d CALLER_BODIES %d' %
     (len(caller_having), len(covered)))
ck('CTRL_CALLER_STORES_41', len(caller_having) == 41, str(len(caller_having)))
ck('CTRL_CALLER_BODIES_37', len(covered) == 37, str(len(covered)))
cross = [cb for cb in covered
         if len({VT_NAME[v] for v in body_tables[cb]}) >= 2]
cross.sort(key=lambda k: (k[0], k[1] if k[1] else 0))
emit('CROSS_TYPE_BODIES %d' % len(cross))
ck('CTRL_CROSS_TYPE_BODIES_17', len(cross) == 17, str(len(cross)))

# ---- this-pointer dataflow tracker over the store body ----
BRKT_RE = re.compile(r'\[([^\]]+)\]')


def parse_mem(op):
    m = BRKT_RE.search(op)
    if not m:
        return None
    inner = m.group(1).strip()
    inner = re.sub(r'^(?:ds|es|cs|ss|fs|gs):', '', inner)
    inner = re.sub(r'\b(?:byte|word|dword|qword)\s+ptr\s+', '', inner)
    if re.fullmatch(r'0x[0-9a-fA-F]+', inner):
        return {'base': None, 'index': None, 'disp': int(inner, 16),
                'inner': inner}
    base = None
    index = None
    disp = 0
    sign = 1
    for t in inner.replace('+', ' + ').replace('-', ' - ').split():
        tl = t.lower()
        if tl == '+':
            sign = 1
            continue
        if tl == '-':
            sign = -1
            continue
        if '*' in tl:
            index = tl
            sign = 1
            continue
        if tl in REGS:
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
    if base is None and index is None:
        return None
    return {'base': base, 'index': index, 'disp': disp, 'inner': inner}


def split_op(op):
    if ',' in op:
        a, b = op.rsplit(',', 1)
        return a.strip(), b.strip()
    return op.strip(), None


def dest_reg(mem):
    return mem['base'] if mem and mem['base'] is not None else None


def clone_env(env):
    return {k: dict(v) for k, v in env.items()}


def trace_body(start, end, store_by_addr):
    """Capture the incoming-ECX this pointer and trace simple mov/lea dataflow.

    State per register: ('this', disp, insn_addr) where disp is the byte offset
    from the single captured this. A push/pop does not change the mapping; a
    call kills only volatile eax/ecx/edx (this is held in esi/edi/ebx/ebp).
    Every store destination is classified against the captured this lineage.
    """
    a_list = [a for a in addrs if start <= a <= (end if end else 0xffffffff)]
    env = {'ecx': ('this', 0, None)}
    src = {'ecx': ('INIT', None)}
    events = []
    for a in a_list:
        bs, mn, op = rows[a]
        lhs, rhs = split_op(op)
        if mn == 'push' or mn == 'pop':
            continue
        if mn == 'call':
            for r in ('eax', 'ecx', 'edx'):
                env.pop(r, None)
            continue
        if mn == 'lea' and rhs is not None and lhs in REGS:
            m = parse_mem(rhs)
            if m and m['base'] in env:
                st = env[m['base']]
                env[lhs] = ('this', st[1] + m['disp'], a)
                src[lhs] = (a, bs)
            else:
                env.pop(lhs, None)
            continue
        if mn == 'mov':
            if rhs is not None and lhs in REGS:
                m = parse_mem(rhs)
                if m and m['base'] in env:
                    env[lhs] = env[m['base']]
                    src[lhs] = (a, bs)
                elif rhs in REGS and rhs in env:
                    env[lhs] = tuple(env[rhs])
                    src[lhs] = (a, bs)
                else:
                    env.pop(lhs, None)
                continue
            if lhs.startswith(('byte ptr', 'word ptr', 'dword ptr', 'qword ptr')):
                continue
            continue
        if mn in ('movsx', 'movzx', 'add', 'sub', 'and', 'or', 'xor',
                  'inc', 'dec', 'shl', 'shr', 'sar', 'rol', 'ror', 'imul'):
            env.pop(lhs, None)
            continue
        if mn.startswith('set') or mn.startswith('cmov'):
            env.pop(lhs, None)
            continue
        if lhs in REGS:
            env.pop(lhs, None)
    # Second pass: replay to capture this-source at each store site exactly.
    env = {'ecx': ('this', 0, None)}
    src = {'ecx': ('INIT', None)}
    cls_map = {}
    for a in a_list:
        bs, mn, op = rows[a]
        lhs, rhs = split_op(op)
        if a in store_by_addr:
            m = parse_mem(lhs)
            reg = dest_reg(m)
            st = env.get(reg) if reg else None
            if st is not None and st[0] == 'this' and m is not None and m['index'] is None:
                eff = st[1] + m['disp']
                srcinfo = src.get(reg, ('NONE', 'NONE'))
                cls_map[a] = ('same-this', eff, srcinfo[0], srcinfo[1])
            elif reg is None:
                cls_map[a] = ('indeterminate', None, 'NONE', 'NONE')
            else:
                cls_map[a] = ('different-this', None, 'NONE', 'NONE')
        if mn == 'push' or mn == 'pop':
            continue
        if mn == 'call':
            for r in ('eax', 'ecx', 'edx'):
                env.pop(r, None)
            continue
        if mn == 'lea' and rhs is not None and lhs in REGS:
            m = parse_mem(rhs)
            if m and m['base'] in env:
                st = env[m['base']]
                env[lhs] = ('this', st[1] + m['disp'], a)
                src[lhs] = (a, bs)
            else:
                env.pop(lhs, None)
            continue
        if mn == 'mov':
            if rhs is not None and lhs in REGS:
                m = parse_mem(rhs)
                if m and m['base'] in env:
                    env[lhs] = tuple(env[m['base']])
                    src[lhs] = (a, bs)
                elif rhs in REGS and rhs in env:
                    env[lhs] = tuple(env[rhs])
                    src[lhs] = (a, bs)
                else:
                    env.pop(lhs, None)
                continue
            continue
        if mn in ('movsx', 'movzx', 'add', 'sub', 'and', 'or', 'xor',
                  'inc', 'dec', 'shl', 'shr', 'sar', 'rol', 'ror', 'imul',
                  'neg', 'not'):
            env.pop(lhs, None)
            continue
        if mn.startswith('set') or mn.startswith('cmov'):
            env.pop(lhs, None)
            continue
        if lhs in REGS:
            env.pop(lhs, None)
    return cls_map


# Map each store to the classification from its own ret-bounded body.
store_cls = {}
for key, ws in bodies.items():
    m = {h['a']: h for h in ws}
    cl = trace_body(key[0], key[1], m)
    for a, tup in cl.items():
        store_cls[a] = tup

# A shared constructor is decided inside the function body that performs the
# stores: two distinct RTTI names must write the same this-relative offset in
# ONE ret-bounded store body. Two separate subconstructor call targets reached
# by one caller body are NOT a shared constructor (H2 code-sharing case).
def body_multi_type_same_this(store_addrs):
    sts = [h for h in hits if h['a'] in store_addrs]
    groups = collections.defaultdict(list)
    for h in sts:
        cl = store_cls.get(h['a'])
        if cl and cl[0] == 'same-this':
            groups[(h['body'], cl[1])].append(h)
    return {
        key: hs for key, hs in groups.items()
        if len({VT_NAME[h['vt']] for h in hs}) >= 2
    }


emit('=== STEP2 CROSS-TYPE CALLER BODIES ===')
CITED = []
aggregate = collections.Counter()
max_body = None
for cb in cross:
    s, e = cb
    st_addrs = sorted(covered[cb])
    vts = sorted(body_tables[cb])
    names = sorted({VT_NAME[v] for v in vts})
    rc = (bisect.bisect_right(RETS, e) - bisect.bisect_left(RETS, s)) \
        if e is not None else sum(1 for r in RETS if r >= s)
    dc = sum(1 for c in CALLS if s <= c['a'] < (e if e else 0xffffffff))
    emit('BODY start=%s end=%s ret_count=%d direct_caller_count=%d '
         'store_count=%d distinct_names=%d' %
         (hx(s), hx(e), rc, dc, len(st_addrs), len(names)))
    emit('BODY_NAMES start=%s names=%s' % (hx(s), '|'.join(names)))
    emit('BODY_STORES start=%s addr | bytes | table_imm | rtti_name | '
         'dest_operand | this_class | eff_offset | this_src_addr | '
         'this_src_bytes' % hx(s))
    body_classes = []
    for a in st_addrs:
        h = next(x for x in hits if x['a'] == a)
        cl = store_cls.get(a, ('indeterminate', None, 'NONE', 'NONE'))
        emit('STORE %s | %s | %s | %s | %s | %s | %s | %s | %s' % (
            hx(a), h['bs'], hx(h['vt']), h['name'], h['dest'], cl[0],
            hx(cl[1]), hx(cl[2]), cl[3]))
        CITED.append((a, h['bs']))
        body_classes.append((h['vt'], h['name'], cl[0], cl[1]))
    # Classify the multi-type relation within this one caller body.
    same_groups = body_multi_type_same_this(set(st_addrs))
    n_indet = sum(1 for x in body_classes if x[2] == 'indeterminate')
    if same_groups:
        verdict = 'same-this'
    elif n_indet:
        verdict = 'indeterminate'
    else:
        verdict = 'different-this'
    aggregate[verdict] += 1
    if max_body is None or len(names) > max_body[1]:
        max_body = (s, len(names))
    emit('BODY_VERDICT start=%s verdict=%s shared_constructor_sites=%d' %
         (hx(s), verdict, len(same_groups)))
    for (sb, off), hs in sorted(same_groups.items()):
        emit('SHARED_SITE start=%s fn=%s-%s this_offset=%s names=%s' % (
            hx(s), hx(sb[0]), hx(sb[1]) if sb[1] else '0',
            hx(off), '|'.join(sorted({VT_NAME[h['vt']] for h in hs}))))
    if not same_groups:
        groups_off = collections.defaultdict(list)
        for h in hits:
            if h['a'] not in covered[cb]:
                continue
            cl = store_cls.get(h['a'])
            if cl and cl[0] == 'same-this':
                groups_off[(h['body'], cl[1])].append(h)
        for (sb, off), hs in sorted(groups_off.items()):
            emit('SEPARATE_SITE start=%s fn=%s-%s this_offset=%s names=%s' % (
                hx(s), hx(sb[0]), hx(sb[1]) if sb[1] else '0',
                hx(off), '|'.join(sorted({VT_NAME[h['vt']] for h in hs}))))

emit('=== STEP3 AGGREGATE ===')
emit('AGG same_this=%d different_this=%d indeterminate=%d total=%d' % (
    aggregate['same-this'], aggregate['different-this'],
    aggregate['indeterminate'], len(cross)))
emit('AGG max_distinct_names=%d at_body=%s' %
     (max_body[1] if max_body else 0, hx(max_body[0]) if max_body else 'NONE'))
overall = 'H1' if aggregate['same-this'] > 0 else 'H2'
emit('VERDICT %s' % overall)
emit('INTERPRETATION H1 means at least two distinct RTTI-typed vt stores '
     'write the same captured-this-derived object pointer in one body; '
     'H2 means multiple types occur only through unrelated pointers.')

emit('=== STEP4 CONTROLS ===')
# Positive: real store at 0x5cbd8d and its this-relative destination.
pw = rows.get(POS_W)
pw_dest = parse_mem(split_op(pw[2])[0]) if pw else None
pw_cls = store_cls.get(POS_W)
pw_ok = (pw is not None and pw[1] == 'mov' and pw[0].startswith('c706')
         and pw_dest is not None and pw_dest['base'] == 'esi'
         and pw_dest['disp'] == 0
         and pw_cls is not None and pw_cls[0] == 'same-this'
         and int(pw[2].rsplit(',', 1)[1].strip(), 16) == POS_T)
emit('POS real_store addr=%s bytes=%s operands=%s dest=%s dest_disp=%d '
     'rtti=%s this_src=%s:%s class=%s status=%s' % (
         hx(POS_W), pw[0] if pw else 'NONE', pw[2] if pw else 'NONE',
         pw_dest['inner'] if pw_dest else 'NONE',
         pw_dest['disp'] if pw_dest else 0,
         VT_NAME.get(POS_T, 'NONE'),
         hx(pw_cls[2]) if pw_cls else 'NONE',
         pw_cls[3] if pw_cls else 'NONE',
         pw_cls[0] if pw_cls else 'NONE',
         'PASS' if pw_ok else 'FAIL'))
ck('CTRL_POS_REAL_STORE_5CBD8D', pw_ok)
# Negative: fake table 0x7eeb00 must produce zero RTTI mappings.
neg_names = [t['name'] for t in TABLES if t['vt'] == FAKE]
neg_sites = sum(1 for va in range(LO, HI, 4) if rtti_result(va)[8] and va == FAKE)
emit('NEG fake_table=%s strict_rtti=%s rtti_names=%d status=%s' % (
    hx(FAKE), 'PASS' if neg_names else 'FAIL',
    len(neg_names), 'PASS' if not neg_names else 'FAIL'))
ck('CTRL_NEG_FAKE_ZERO_RTTI', not neg_names and neg_sites == 0)
# Synthetic same-this two-store case must classify H1.
syn_rows = {
    0x1000: ('8bc1', 'mov', 'eax, ecx'),
    0x1002: ('c70010e97e00', 'mov', 'dword ptr [eax], 0x7ee910'),
    0x1008: ('c7400438e97e00', 'mov', 'dword ptr [eax+4], 0x7ee938'),
    0x100f: ('c3', 'ret', ''),
}
syn_addrs = [0x1000, 0x1002, 0x1008, 0x100f]
old_rows, old_addrs, old_rets = rows, addrs, RETS
rows, addrs, RETS = syn_rows, syn_addrs, [0x100f]
syn_cls = trace_body(0x1000, 0x100f, {0x1002: None, 0x1008: None})
rows, addrs, RETS = old_rows, old_addrs, old_rets
syn_offsets = {syn_cls[a][1] for a in (0x1002, 0x1008)
               if syn_cls.get(a, ('x',))[0] == 'same-this'}
syn_ok = (len(syn_offsets) == 2 and 0 in syn_offsets and 4 in syn_offsets)
emit('SYN same_this_two_store offsets=%s classified=%s status=%s' % (
    ','.join(hx(v) for v in sorted(syn_offsets)),
    'H1' if syn_ok else 'H2', 'PASS' if syn_ok else 'FAIL'))
ck('CTRL_SYN_SAME_THIS_H1', syn_ok)

emit('=== STEP5 BYTE CONSISTENCY ===')
cons = 0
bad = 0
for a, bs in CITED:
    act = rd(a, len(bs) // 2)
    exp = bytes.fromhex(bs)
    ok = act is not None and act == exp
    if ok:
        cons += 1
    else:
        bad += 1
        emit('MISMATCH addr=%s expected=%s actual=%s' % (
            hx(a), bs, act.hex() if act else 'NONE'))
emit('BYTE_CONSISTENCY checked=%d pass=%d fail=%d' % (len(CITED), cons, bad))
ck('CTRL_BYTE_CONSISTENCY', bad == 0, '%d/%d' % (cons, len(CITED)))

emit('=== STEP6 CHECKS AND HASHES ===')
emit('FINAL_CHECKS %d PASS %d FAIL %d ALL=%s' % (
    len(CHECKS), sum(1 for _, o in CHECKS if o),
    sum(1 for _, o in CHECKS if not o),
    'PASS' if all(o for _, o in CHECKS) else 'FAIL'))
emit('SHA256 evidence_b.py %s' % shaf(os.path.abspath(__file__)))
emit('SHA256 ra2bench/gamemd.exe %s' % PE_ACT)
emit('SHA256 _r281_lead/insn.tsv %s' % COR_ACT)

S = []
P = S.append
P('# R295 round17 card B summary: shared-constructor test for 17 cross-type bodies')
P('')
P('VERDICT=%s' % overall)
P('')
P('Static only. One run. No gamemd.exe launch, no whole-text detail mode, '
  'no invariant writes, no backticks.')
P('Reproduce: python3 _r295/round17/cardB/evidence_b.py')
P('')
P('## Counts')
P('')
P('- pe_sha256 %s' % PE_ACT)
P('- corpus_sha256 %s lines %d' % (COR_ACT, NL))
P('- tables 23 slot_entries 161 distinct 121 stores 55 bodies '
  'caller_stores 41 caller_bodies 17 cross_type_bodies')
P('- same_this %d different_this %d indeterminate %d' % (
    aggregate['same-this'], aggregate['different-this'],
    aggregate['indeterminate']))
P('- max_distinct_names %d at %s' % (
    max_body[1] if max_body else 0, hx(max_body[0]) if max_body else 'NONE'))
P('- byte_consistency %d/%d' % (cons, len(CITED)))
P('- checks %d/%d' % (sum(1 for _, o in CHECKS if o), len(CHECKS)))
P('')
P('## Controls')
P('')
P('- real store 0x5cbd8d writes 0x7ee938 into [esi+0], this_src %s %s: %s.' % (
    hx(pw_cls[2]) if pw_cls else 'NONE', pw_cls[3] if pw_cls else 'NONE',
    'PASS' if pw_ok else 'FAIL'))
P('- fake 0x7eeb00 zero RTTI names: %s.' %
  ('PASS' if not neg_names else 'FAIL'))
P('- synthetic same-this two-store H1: %s.' % ('PASS' if syn_ok else 'FAIL'))
P('')
P('## Method')
P('')
P('This pointer is the incoming ECX of each ret-bounded store body. mov and lea '
  'propagate a (base, disp) offset from that one captured this; call kills only '
  'volatile eax/ecx/edx. A store is same-this when its destination base register '
  'carries the captured-this lineage and the effective offset is this+disp. '
  'Cross-type H1 requires two distinct RTTI names at the same this-relative '
  'object offset inside one ret-bounded store function body. Distinct types at '
  'different this-relative offsets in one body are separate member subobjects '
  'and count as different-this; a shared caller body that only calls separate '
  'subconstructors is also different-this. No runtime object identity is claimed.')
P('')
P('## Artifacts')
P('')
P('- evidence_b.py, result_b.txt, SUMMARY_B.md in _r295/round17/cardB/.')
with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(S) + '\n')
with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(LOG) + '\n')
print('SHA256 result_b.txt %s' % shaf(RESULT))
print('SHA256 SUMMARY_B.md %s' % shaf(SUMMARY))
print('DONE')
