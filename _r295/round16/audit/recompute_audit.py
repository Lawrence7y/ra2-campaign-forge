#!/usr/bin/env python3
"""R295 round16 cross-family audit recompute. Static, read-only, one run.

Rebuilds strict RTTI tables, slot sets, store scan, caller partition,
cross-type name pairing, and card B pointer-site scan from raw PE bytes
plus the read-only corpus. No card function is imported or reused.
No gamemd.exe launch. No whole-text detail=True disassembly.
"""
import bisect
import collections
import hashlib
import os
import struct
import sys

import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')

PE_SHA_EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA_EXP = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES_EXP = 1392706

LO, HI = 0x7EE800, 0x7EEC00
TEXT_LO, TEXT_HI = 0x401000, 0x7E1000
FAKE = 0x7EEB00
SYN_VALUE = 0x7EE94C
REAL_TABLE = 0x7EE938
REAL_SLOT = 0x5CEBD0
REAL_STORE = 0x5CBD8D

OUT = []
CHK = []


def P(s=''):
    print(s)
    OUT.append(str(s))


def chk(label, cond, detail=''):
    ok = bool(cond)
    CHK.append((label, ok, detail))
    P('%s %-42s %s' % ('PASS' if ok else 'FAIL', label, detail))
    return ok


def hx(v):
    return 'NONE' if v is None else '0x%x' % v


def shaf(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


DATA = open(EXE, 'rb').read()
PE_SHA = hashlib.sha256(DATA).hexdigest()
COR_SHA = shaf(CORPUS)
P('=== STEP0 INPUTS ===')
P('PE_SHA256 %s' % PE_SHA)
P('CORPUS_SHA256 %s' % COR_SHA)
chk('CTRL_PE_SHA', PE_SHA == PE_SHA_EXP, PE_SHA)
chk('CTRL_CORPUS_SHA', COR_SHA == COR_SHA_EXP, COR_SHA)

PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for s in PE.sections:
    nm = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    v0 = IB + s.VirtualAddress
    SECS.append((nm, v0, v0 + s.Misc_VirtualSize,
                 s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData))
P('IMAGEBASE %s' % hx(IB))
for nm, v0, v1, p0, p1 in SECS:
    P('SECTION %-8s va=%s..%s raw=%d..%d' % (nm, hx(v0), hx(v1), p0, p1))


def sec_of(va):
    if va is None:
        return 'NONE'
    for nm, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            return nm
    return 'NONE'


def rd(va, n):
    if va is None:
        return None
    for nm, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            off = p0 + (va - v0)
            if off + n <= p1:
                return DATA[off:off + n]
    return None


def dw(va):
    b = rd(va, 4)
    if b is None or len(b) != 4:
        return None
    return struct.unpack('<I', b)[0]


def byte_at(va):
    b = rd(va, 1)
    return b[0] if b else None


def type_name(ptd):
    b = rd(ptd + 8, 200) if ptd is not None else None
    if not b:
        return ''
    return b.split(b'\x00')[0].decode('latin1', 'replace')


# Independent strict-table predicate, written from the MSVC RTTI layout.
def strict_table(va):
    if sec_of(va) != '.rdata' and sec_of(va) != '.data':
        return None
    slots = [dw(va + 4 * i) for i in range(7)]
    if any(v is None or not (TEXT_LO <= v < TEXT_HI) for v in slots):
        return None
    col = dw(va - 4)
    if col is None or sec_of(col) not in ('.rdata', '.data'):
        return None
    sig = dw(col)
    cdoff = dw(col + 8)
    ptd = dw(col + 12)
    pchd = dw(col + 16)
    if sig != 0 or cdoff != 0:
        return None
    if ptd is None or sec_of(ptd) not in ('.rdata', '.data'):
        return None
    nm = type_name(ptd)
    if not ((nm.startswith('.?AV') or nm.startswith('.?AU')) and nm.endswith('@@')):
        return None
    if pchd is None or sec_of(pchd) != '.rdata' or dw(pchd) != 0:
        return None
    return {'vt': va, 'col': col, 'name': nm, 'slots': slots}


P('')
P('=== STEP1 STRICT TABLE REBUILD ===')
TABLES = []
for va in range(LO, HI, 4):
    t = strict_table(va)
    if t:
        TABLES.append(t)
TABLES.sort(key=lambda t: t['vt'])
BASE_SET = {t['vt'] for t in TABLES}
NAME_OF = {t['vt']: t['name'] for t in TABLES}
COL_OF = {t['vt']: t['col'] for t in TABLES}
for t in TABLES:
    P('TABLE vt=%s col=%s name=%s' % (hx(t['vt']), hx(t['col']), t['name']))
P('TABLE_COUNT %d' % len(TABLES))
P('TABLE_LIST_SHA256 %s' % hashlib.sha256(
    ','.join('%x' % t['vt'] for t in TABLES).encode()).hexdigest())
chk('CTRL_TABLE_COUNT_23', len(TABLES) == 23, str(len(TABLES)))

SLOT_ENTRIES = [v for t in TABLES for v in t['slots']]
SLOT_VALUES = set(SLOT_ENTRIES)
# card B sense: slot addresses = base + 0,4,..,24
SLOT_ADDRS = {t['vt'] + o for t in TABLES for o in range(0, 28, 4)}
P('SLOT_ENTRY_COUNT %d SLOT_VALUE_DISTINCT %d SLOT_ADDR_DISTINCT %d' % (
    len(SLOT_ENTRIES), len(SLOT_VALUES), len(SLOT_ADDRS)))
chk('CLM1_SLOT_ENTRIES_161', len(SLOT_ENTRIES) == 161, str(len(SLOT_ENTRIES)))
chk('CLM1_SLOT_VALUE_DISTINCT_121', len(SLOT_VALUES) == 121, str(len(SLOT_VALUES)))
chk('CLM1_SLOT_ADDR_DISTINCT_161', len(SLOT_ADDRS) == 161, str(len(SLOT_ADDRS)))
P('OBS slot_values_vs_slot_addrs_equal=%s' % (
    'YES' if SLOT_VALUES == SLOT_ADDRS else 'NO'))
P('OBS slot_values_subset_of_slot_addrs=%d slot_addrs_in_slot_values=%d' % (
    sum(1 for v in SLOT_VALUES if v in SLOT_ADDRS),
    sum(1 for v in SLOT_ADDRS if v in SLOT_VALUES)))

P('')
P('=== STEP2 CORPUS LOAD ===')
A = []
BS = []
MN = []
OP = []
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        A.append(int(p[0], 16))
        BS.append(p[1])
        MN.append(sys.intern(p[2]))
        OP.append(p[3])
N = len(A)
P('CORPUS_ROWS %d' % N)
chk('CTRL_CORPUS_LINES', N == COR_LINES_EXP, str(N))


def idx_of(a):
    i = bisect.bisect_left(A, a)
    if i < len(A) and A[i] == a:
        return i
    return None
RETS = [A[i] for i in range(N) if MN[i].startswith('ret')]
P('RET_BOUNDARIES %d' % len(RETS))


def body_of(site):
    """ret-delimited body: start after previous ret (skip 0x90), end at next ret."""
    j = bisect.bisect_right(RETS, site) - 1
    prev = RETS[j] if j >= 0 else TEXT_LO - 1
    s = prev + 1
    while byte_at(s) == 0x90:
        s += 1
    k = bisect.bisect_left(RETS, site)
    e = RETS[k] if k < len(RETS) else A[-1]
    return s, e, prev


def entry_of(prev_ret, raw_start):
    """ret byte plus one correction, snapped to an instruction boundary."""
    b = byte_at(prev_ret)
    if b == 0xC2:
        cand = prev_ret + 3
    elif b == 0xC3:
        cand = prev_ret + 1
    else:
        cand = raw_start
    k = bisect.bisect_left(A, cand)
    if k >= len(A):
        return cand
    s = A[k]
    while byte_at(s) == 0x90 and k + 1 < len(A):
        k += 1
        s = A[k]
    return s


P('')
P('=== STEP3 STORE SCAN (mov mem, table_base_imm) ===')
STORES = []
for i in range(N):
    if MN[i] != 'mov':
        continue
    op = OP[i]
    if 'ptr [' not in op or ',' not in op:
        continue
    lhs, rhs = op.rsplit(',', 1)
    rhs = rhs.strip()
    if not rhs.startswith('0x'):
        continue
    try:
        v = int(rhs, 16)
    except ValueError:
        continue
    if v not in BASE_SET:
        continue
    s, e, pr = body_of(A[i])
    STORES.append({'a': A[i], 'vt': v, 'start': s, 'end': e,
                   'prev': pr, 'entry': entry_of(pr, s), 'bs': BS[i]})
STORES.sort(key=lambda x: x['a'])
P('STORE_HITS %d' % len(STORES))
chk('CLM1_STORES_89', len(STORES) == 89, str(len(STORES)))

BODY = collections.defaultdict(list)
for st in STORES:
    BODY[(st['start'], st['end'])].append(st)
P('STORE_BODIES %d' % len(BODY))
chk('CLM1_BODIES_55', len(BODY) == 55, str(len(BODY)))

# calls: 5-byte e8/e9 rel32
TGT2CALL = collections.defaultdict(list)
for i in range(N):
    if MN[i] not in ('call', 'jmp'):
        continue
    if len(BS[i]) != 10 or BS[i][:2] not in ('e8', 'e9'):
        continue
    rel = struct.unpack('<i', bytes.fromhex(BS[i])[1:5])[0]
    TGT2CALL[A[i] + 5 + rel].append(A[i])
TGTS = sorted(TGT2CALL)
P('REL32_CALLS %d' % sum(len(v) for v in TGT2CALL.values()))

CALLER_BODY = {}
BODY_CALLERS = collections.defaultdict(set)
for key in BODY:
    s, e = key
    lo = bisect.bisect_left(TGTS, s)
    hi = bisect.bisect_right(TGTS, e)
    for t in TGTS[lo:hi]:
        for ca in TGT2CALL[t]:
            cs, ce, cpr = body_of(ca)
            CALLER_BODY[ca] = (cs, ce)
            BODY_CALLERS[key].add((cs, ce))

CALLERLESS = [st for st in STORES if not BODY_CALLERS[(st['start'], st['end'])]]
HAVING = [st for st in STORES if BODY_CALLERS[(st['start'], st['end'])]]
CALLER_BODIES = sorted({cb for key in BODY for cb in BODY_CALLERS[key]})
P('CALLERLESS_STORES %d HAVING %d CALLER_BODIES %d' % (
    len(CALLERLESS), len(HAVING), len(CALLER_BODIES)))
chk('CLM1_CALLERLESS_48', len(CALLERLESS) == 48, str(len(CALLERLESS)))
chk('CLM1_HAVING_41', len(HAVING) == 41, str(len(HAVING)))
chk('CLM1_CALLER_BODIES_37', len(CALLER_BODIES) == 37, str(len(CALLER_BODIES)))
CL_BODIES = sorted({(st['start'], st['end']) for st in CALLERLESS})
P('CALLERLESS_BODIES %d' % len(CL_BODIES))
chk('CLM2_CALLERLESS_BODIES_32', len(CL_BODIES) == 32, str(len(CL_BODIES)))

P('')
P('=== STEP4 CLAIM2 callerless semantic entries vs slot values ===')
P('body_start-end | prev_ret | entry | in_slot_values | slot_positions | owner_tables | nstore')
MEMBERS = []
for key in CL_BODIES:
    st0 = BODY[key][0]
    ent = entry_of(st0['prev'], key[0])
    pos = []
    owners = []
    for t in TABLES:
        for si, sv in enumerate(t['slots']):
            if sv == ent:
                pos.append((t['vt'], si))
                owners.append(t['vt'])
    in_set = ent in SLOT_VALUES
    if in_set:
        MEMBERS.append((key, ent, pos, owners))
    P('%s-%d | %s | %s | %s | %s | %s | %d' % (
        hx(key[0]), key[1], hx(st0['prev']), hx(ent),
        'YES' if in_set else 'NO',
        ','.join('t+%d@%s' % (si * 4, hx(vt)) for vt, si in pos) if pos else 'NONE',
        ','.join(hx(v) for v in owners) if owners else 'NONE',
        len(BODY[key])))
P('CALLERLESS_MEMBERS %d' % len(MEMBERS))
chk('CLM2_MEMBERS_22', len(MEMBERS) == 22, str(len(MEMBERS)))
SLOT0 = [m for m in MEMBERS if any(si == 0 for _, si in m[2])]
SLOT01 = [m for m in MEMBERS if any(si in (0, 1) for _, si in m[2])]
P('MEMBERS_AT_SLOT_INDEX_0 %d' % len(SLOT0))
P('MEMBERS_WITHIN_SLOT_INDEX_0_1 %d' % len(SLOT01))
hist = collections.Counter()
for m in MEMBERS:
    for _, si in m[2]:
        hist[si] += 1
P('SLOT_INDEX_HISTOGRAM %s' % ','.join('t+%d=%d' % (k * 4, hist[k])
                                       for k in sorted(hist)))
P('MEMBERS_LIST %s' % ','.join(hx(m[1]) for m in MEMBERS))

for probe in (0x5CB540, 0x5CEBD0):
    row = [m for m in MEMBERS if m[1] == probe]
    if row:
        key, ent, pos, owners = row[0]
        st0 = BODY[key][0]
        rb = rd(ent, 8)
        P('PROBE entry=%s body=%s-%d store_addr=%s store_bytes=%s '
          'slots=%s owners=%s raw8=%s' % (
              hx(ent), hx(key[0]), key[1], hx(st0['a']), st0['bs'],
              ','.join('t+%d@%s' % (si * 4, hx(vt)) for vt, si in pos),
              ','.join(hx(v) for v in owners), rb.hex() if rb else 'NONE'))
    else:
        P('PROBE entry=%s NOT_IN_MEMBERS' % hx(probe))

P('')
P('=== STEP5 CLAIM3 cross-type caller bodies ===')
rows = []
for cb in CALLER_BODIES:
    vts = set()
    for key in BODY:
        if cb in BODY_CALLERS[key]:
            for st in BODY[key]:
                vts.add(st['vt'])
    names = {NAME_OF[v] for v in vts}
    rows.append({'cb': cb, 'vts': sorted(vts), 'names': sorted(names)})
rows.sort(key=lambda r: r['cb'])
GE2 = [r for r in rows if len(r['names']) >= 2]
MAXN = max(len(r['names']) for r in rows)
P('CALLER_BODY_ROWS %d GE2_NAMES %d MAX_NAMES %d' % (
    len(rows), len(GE2), MAXN))
chk('CLM3_CALLER_BODIES_37', len(rows) == 37, str(len(rows)))
chk('CLM3_BODIES_GE2_NAMES_17', len(GE2) == 17, str(len(GE2)))
chk('CLM3_MAX_NAMES_7', MAXN == 7, str(MAXN))
for r in rows:
    P('CALLER %s-%d stores_vts=%d names=%d %s' % (
        hx(r['cb'][0]), r['cb'][1], len(r['vts']), len(r['names']),
        '|'.join(r['names'])))
TOP = [r for r in rows if r['cb'][0] == 0x4F1CDB]
if TOP:
    r = TOP[0]
    nstore = sum(1 for key in BODY if r['cb'] in BODY_CALLERS[key]
                 for _ in BODY[key])
    P('TOP_CALLER 0x4f1cdb stores=%d vts=%d names=%d' % (
        nstore, len(r['vts']), len(r['names'])))
    P('TOP_VTS %s' % ','.join(hx(v) for v in r['vts']))
    P('TOP_NAMES %s' % '|'.join(r['names']))
    chk('CLM3_TOP_STORES_6', nstore == 6, str(nstore))
    chk('CLM3_TOP_VTS_5', len(r['vts']) == 5, str(len(r['vts'])))
    chk('CLM3_TOP_NAMES_5', len(r['names']) == 5, str(len(r['names'])))
else:
    chk('CLM3_TOP_PRESENT', False, 'absent')

# mis-pairing: every store immediate must be a table base and the name must
# come from that same immediate's COL chain, not another table's.
MIS = 0
COL_MULTI = collections.Counter(t['col'] for t in TABLES)
P('DISTINCT_COLS %d COLS_SHARED %d' % (
    len(COL_MULTI), sum(1 for c, n in COL_MULTI.items() if n > 1)))
for st in STORES:
    vt = st['vt']
    own_col = dw(vt - 4)
    own_name = type_name(dw(own_col + 12)) if own_col is not None else ''
    if vt not in BASE_SET or own_col != COL_OF[vt] or own_name != NAME_OF[vt]:
        MIS += 1
P('STORE_NAME_MISPAIRINGS %d' % MIS)
chk('CLM3_NO_MISPAIRING', MIS == 0, str(MIS))
# immediate field bytes equal the table base at the right offset
BADBYTES = 0
for st in STORES:
    i = idx_of(st['a'])
    raw = bytes.fromhex(BS[i])
    pat = struct.pack('<I', st['vt'])
    if pat not in raw:
        BADBYTES += 1
P('STORE_IMM_BYTES_MISMATCH %d' % BADBYTES)
chk('CLM3_IMM_BYTES_OK', BADBYTES == 0, str(BADBYTES))

P('')
P('=== STEP6 CLAIM4 card B pointer provenance ===')
sites = []
for nm, v0, v1, p0, p1 in SECS:
    if nm not in ('.data', '.rdata'):
        continue
    raw = DATA[p0:p1]
    for T in sorted(BASE_SET):
        pat = struct.pack('<I', T)
        idx = raw.find(pat)
        while idx >= 0:
            va = v0 + idx
            sites.append((va, nm, va % 4 == 0, T))
            idx = raw.find(pat, idx + 1)
sites.sort()
ALIGNED = [s for s in sites if s[2]]
P('DATA_RDATA_OCC %d ALIGNED %d UNALIGNED %d' % (
    len(sites), len(ALIGNED), len(sites) - len(ALIGNED)))
chk('CLM4_DATA_RDATA_ZERO', len(sites) == 0, str(len(sites)))

text_sec = [s for s in SECS if s[0] == '.text'][0]
traw = DATA[text_sec[3]:text_sec[4]]
occ = []
for T in sorted(BASE_SET):
    pat = struct.pack('<I', T)
    idx = traw.find(pat)
    while idx >= 0:
        va = text_sec[1] + idx
        occ.append((va, T))
        idx = traw.find(pat, idx + 1)
occ.sort()
cls = {'immediate': 0, 'displacement': 0, 'other': 0}
occ_insn = set()
for va, T in occ:
    j = bisect.bisect_right(A, va) - 1
    c = 'other'
    if j >= 0:
        a = A[j]
        nb = len(bytes.fromhex(BS[j]))
        if a <= va < a + nb:
            occ_insn.add(a)
            op = OP[j]
            if op.rstrip().endswith(', 0x%x' % T) or op.rstrip().endswith(',0x%x' % T):
                c = 'immediate'
            elif '[' in op and ('0x%x' % T) in op:
                c = 'displacement'
    cls[c] += 1
P('TEXT_LE_OCC %d immediate=%d displacement=%d other=%d' % (
    len(occ), cls['immediate'], cls['displacement'], cls['other']))
chk('CLM4_TEXT_OCC_89', len(occ) == 89, str(len(occ)))
chk('CLM4_TEXT_ALL_IMMEDIATE', cls['immediate'] == 89 and
    cls['displacement'] == 0 and cls['other'] == 0,
    '%d/%d/%d' % (cls['immediate'], cls['displacement'], cls['other']))
STORE_ADDRS = {st['a'] for st in STORES}
P('TEXT_OCC_INSN_SET_MATCHES_STORES %s (%d vs %d)' % (
    'YES' if occ_insn == STORE_ADDRS else 'NO', len(occ_insn), len(STORE_ADDRS)))
chk('CLM4_OCC_INSN_EQ_STORES', occ_insn == STORE_ADDRS,
    '%d/%d' % (len(occ_insn), len(STORE_ADDRS)))

SITE_SET = {s[0] for s in ALIGNED}
loads = 0
if SITE_SET:
    for i in range(N):
        if MN[i] != 'mov':
            continue
        op = OP[i]
        if ',' not in op:
            continue
        lhs, rhs = op.rsplit(',', 1)
        if lhs.strip() not in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'):
            continue
        r = rhs.strip()
        if r.startswith('[') and '0x' in r:
            try:
                va = int(r[r.index('0x'):].split(']')[0].split('+')[0].split('-')[0], 16)
            except ValueError:
                continue
            if va in SITE_SET:
                loads += 1
P('POINTER_SITES %d LOAD_HITS %d CHAINS %d' % (len(SITE_SET), loads, 0))
chk('CLM4_ZERO_SITES', len(SITE_SET) == 0, str(len(SITE_SET)))
chk('CLM4_ZERO_LOADS', loads == 0, str(loads))


def syn_chain():
    """minimal symbolic check on the synthetic pointer-site rows."""
    rows = {0x1000: ('a110106400', 'mov', 'eax, [0x640010]'),
            0x1005: ('c740043ce97e00', 'mov', '[eax+4], 0x7ee93c'),
            0x100C: ('c3', 'ret', '')}
    order = sorted(rows)
    reg = None
    n_load = 0
    n_chain = 0
    for a in order:
        bs, mn, op = rows[a]
        if mn == 'mov' and op.startswith('eax, [0x640010]'):
            val = 0x7EE938
            if val in BASE_SET:
                reg = val
                n_load += 1
        elif mn == 'mov' and op.startswith('[eax+4]'):
            if reg is not None and (reg + 4) in SLOT_ADDRS:
                n_chain += 1
    return n_load, n_chain


snl, snc = syn_chain()
P('SYNTH load=%d chains=%d' % (snl, snc))
chk('CLM5_SYNTH_ONE_CHAIN', snl == 1 and snc == 1, '%d/%d' % (snl, snc))
i = idx_of(REAL_STORE)
rb = rd(REAL_STORE, 6)
P('REAL_STORE 0x5cbd8d bytes=%s decoded=%s %s' % (
    rb.hex() if rb else 'NONE', MN[i] if i is not None else 'NONE',
    OP[i] if i is not None else 'NONE'))
chk('CLM5_REAL_STORE_BYTES', rb is not None and rb.hex() == 'c70638e97e00',
    rb.hex() if rb else 'NONE')

P('')
P('=== STEP7 CONTROLS ===')
t0 = [t for t in TABLES if t['vt'] == REAL_TABLE]
P('REAL_TABLE 0x7ee938 present=%s slots=%s' % (
    'YES' if t0 else 'NO',
    ','.join(hx(v) for v in t0[0]['slots']) if t0 else 'NONE'))
if t0:
    slots0 = t0[0]['slots']
    P('SYN_VALUE 0x7ee94c in_slot_values=%s in_slot_addrs=%s is_slot_addr_of_table=%s' % (
        'YES' if SYN_VALUE in SLOT_VALUES else 'NO',
        'YES' if SYN_VALUE in SLOT_ADDRS else 'NO',
        'YES' if (SYN_VALUE - REAL_TABLE) in range(0, 28, 4) else 'NO'))
    chk('CLM5_SYN_NOT_SLOT_VALUE', SYN_VALUE not in SLOT_VALUES, hx(SYN_VALUE))
    P('REAL_SLOT 0x5cebd0 in_slot_values=%s owner=%s slot_index=%s' % (
        'YES' if REAL_SLOT in SLOT_VALUES else 'NO',
        ','.join(hx(t['vt']) for t in TABLES if REAL_SLOT in t['slots']) or 'NONE',
        ','.join(str(i) for t in TABLES for i, v in enumerate(t['slots'])
                if v == REAL_SLOT and t['vt'] == REAL_TABLE) or 'NONE'))
    chk('CLM5_REAL_SLOT_IN_0x7ee938', REAL_SLOT in slots0, hx(REAL_SLOT))
    chk('CLM5_REAL_SLOT_IN_VALUES', REAL_SLOT in SLOT_VALUES, hx(REAL_SLOT))

fake = strict_table(FAKE)
P('NEG 0x7eeb00 strict=%s in_slot_values=%s' % (
    'PASS' if fake else 'FAIL', 'YES' if FAKE in SLOT_VALUES else 'NO'))
chk('CLM5_NEG_FAKE_FAILS', fake is None, hx(FAKE))

P('')
P('=== STEP8 ARTIFACT HYGIENE ===')
ARTS = [
    ('_r295/round16/a/evidence_a.py', 'a'),
    ('_r295/round16/a/result_a.txt', 'a'),
    ('_r295/round16/a/SUMMARY_A.md', 'a'),
    ('_r295/round16/b/evidence_b.py', 'b'),
    ('_r295/round16/b/result_b.txt', 'b'),
    ('_r295/round16/b/SUMMARY_B.md', 'b'),
]
TICK = chr(96)
tot = 0
for rel, _ in ARTS:
    p = os.path.join(ROOT, rel)
    b = open(p, 'rb').read()
    n = b.count(TICK.encode())
    tot += n
    P('BACKTICKS %-40s %d' % (rel, n))
chk('CLM6_NO_BACKTICKS', tot == 0, str(tot))

INVAR = ['R14_COMMON.md', 'LEAD_LOCK', 'LEDGER.md', 'STATUS_BOARD.md', 'BOARD_ARCHIVE.md']
P('INVARIANT_MTIMES')
for nm in INVAR:
    for base in (ROOT, os.path.join(ROOT, 'R17_LEAD_BASELINE')):
        p = os.path.join(base, nm)
        if os.path.exists(p):
            st = os.stat(p)
            P('INV %s mtime=%d size=%d sha=%s' % (
                p, int(st.st_mtime), st.st_size, shaf(p)[:16]))

P('')
P('=== STEP9 ARTIFACT SELF-HASHES ===')
for rel, _ in ARTS:
    p = os.path.join(ROOT, rel)
    P('SHA %-40s %s' % (rel, shaf(p)))

P('')
P('=== SUMMARY ===')
P('CHECKS_TOTAL %d PASSED %d FAILED %d' % (
    len(CHK), sum(1 for _, o, _ in CHK if o),
    sum(1 for _, o, _ in CHK if not o)))
for lab, ok, det in CHK:
    if not ok:
        P('FAILED_CHECK %s %s' % (lab, det))
P('DONE')
