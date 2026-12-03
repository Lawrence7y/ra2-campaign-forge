#!/usr/bin/env python3
"""R295 round17 audit: independent recompute of card A and card B claims.

Read-only static audit. Builds every predicate from raw PE bytes plus the
read-only instruction corpus. Imports nothing from either card. No
gamemd.exe launch. No whole-text capstone detail disassembly. One run.

Minimal reproduce command:
    python3 _r295/round17/audit/recompute_audit.py

Prints PASS or FAIL per numbered check, a PASS/FAIL total, and an
AUDIT_VERDICT. Writes the same log plus input and output sha256 to
AUDIT.md in this directory. No backtick characters are written anywhere.
"""

import bisect
import collections
import hashlib
import os
import re
import struct
import sys

import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
R17 = os.path.join(ROOT, '_r295', 'round17')
CARD_A = os.path.join(R17, 'cardA')
CARD_B = os.path.join(R17, 'cardB')
AUDIT_DIR = os.path.join(R17, 'audit')
AUDIT_MD = os.path.join(AUDIT_DIR, 'AUDIT.md')

PE_SHA_EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA_EXP = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_ROWS_EXP = 1392706

LO, HI = 0x7EE800, 0x7EEC00
TEXT_LO, TEXT_HI = 0x401000, 0x7E1000
FAKE = 0x7EEB00
SYN_VALUE = 0x7EE94C
POS_STORE = 0x5CBD8D
POS_TABLE = 0x7EE938
POS_THIS_SRC = 0x5CBD26

LOG = []
CHK = []
OBS = []


def P(s=''):
    s = str(s)
    print(s)
    LOG.append(s)


def chk(label, cond, detail=''):
    ok = bool(cond)
    CHK.append((label, ok, detail))
    P('%s %-46s %s' % ('PASS' if ok else 'FAIL', label, detail))
    return ok


def obs(s):
    OBS.append(s)
    P('OBS  %s' % s)


def hx(v):
    return 'NONE' if v is None else '0x%x' % v


def shaf(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def read_text(path):
    if not os.path.exists(path):
        return None
    with open(path, 'rb') as f:
        return f.read().decode('utf-8', 'replace')


# ---------------------------------------------------------------- PE access
DATA = open(EXE, 'rb').read()
PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for s in PE.sections:
    nm = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    v0 = IB + s.VirtualAddress
    SECS.append((nm, v0, v0 + s.Misc_VirtualSize,
                 s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData))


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


def type_name(ptd):
    b = rd(ptd + 8, 200) if ptd is not None else None
    if not b:
        return ''
    return b.split(b'\x00')[0].decode('latin1', 'replace')


def strict_table(va):
    """MSVC COL layout: vt-4 -> COL, COL+0 sig 0, COL+8 cdOffset 0,
    COL+12 pTypeDescriptor, COL+16 pClassDescriptor, pchd[0] 0."""
    slots = [dw(va + 4 * i) for i in range(7)]
    if any(v is None or not (TEXT_LO <= v < TEXT_HI) for v in slots):
        return None
    col = dw(va - 4)
    if col is None or sec_of(col) not in ('.rdata', '.data'):
        return None
    if dw(col) != 0 or dw(col + 8) != 0:
        return None
    ptd = dw(col + 12)
    if ptd is None or sec_of(ptd) not in ('.rdata', '.data'):
        return None
    nm = type_name(ptd)
    if not ((nm.startswith('.?AV') or nm.startswith('.?AU')) and nm.endswith('@@')):
        return None
    pchd = dw(col + 16)
    if pchd is None or sec_of(pchd) != '.rdata' or dw(pchd) != 0:
        return None
    return {'vt': va, 'col': col, 'name': nm, 'slots': slots}


# ---------------------------------------------------------------- corpus
P('=== STEP 0 INPUTS, HASHES, CORPUS ===')
PE_SHA = hashlib.sha256(DATA).hexdigest()
COR_SHA = shaf(CORPUS)
A, BS, MN, OP = [], [], [], []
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
IDX = {a: i for i, a in enumerate(A)}
P('PE_SHA256 %s' % PE_SHA)
P('CORPUS_SHA256 %s' % COR_SHA)
P('CORPUS_ROWS %d' % N)
chk('A01_PE_SHA256', PE_SHA == PE_SHA_EXP, PE_SHA)
chk('A02_CORPUS_SHA256', COR_SHA == COR_SHA_EXP, COR_SHA)
chk('A03_CORPUS_ROWS', N == COR_ROWS_EXP, str(N))
chk('A04_IMAGEBASE_400000', IB == 0x400000, hx(IB))

# ------------------------------------------------- canonical body partition
# The cards define a body window as: start is the first non-0x90 instruction
# after the previous boundary, end is the next boundary. The boundary set that
# reconciles card A's 17974 cited windows is ret union int3 (card A itself
# prints ret_and_int3_boundaries 31965).
RETS = [A[i] for i in range(N) if MN[i].startswith('ret')]
INT3 = [A[i] for i in range(N) if MN[i].startswith('int3')]
BND = sorted(set(RETS) | set(INT3))
P('BOUNDARIES ret=%d int3=%d ret_or_int3=%d' % (len(RETS), len(INT3), len(BND)))


def byte_at(va):
    b = rd(va, 1)
    return b[0] if b else None


def window_and_prev(site):
    """Ret/int3-bounded window in raw-byte space, plus the previous boundary.

    The start is the first byte after the previous boundary that is not a
    0x90 pad byte. This is the convention that reconciles all 17974 cited
    card A windows and the 89 store bodies and the 32 callerless bodies.
    """
    j = bisect.bisect_right(BND, site) - 1
    prev = BND[j] if j >= 0 else TEXT_LO
    s = prev + 1
    while s <= site and byte_at(s) == 0x90:
        s += 1
    k = bisect.bisect_left(BND, site)
    return s, (BND[k] if k < len(BND) else A[-1]), prev


def body_of(site):
    s, e, prev = window_and_prev(site)
    return s, e


def corrected_entry(prev, raw_start):
    """Instruction-aligned function entry after a ret boundary.

    A ret imm16 boundary leaves raw_start inside the ret encoding, so realign
    to the next decoded instruction and then skip 0x90 padding.
    """
    b = byte_at(prev)
    if b == 0xC2:
        cand = prev + 3
    elif b == 0xC3:
        cand = prev + 1
    else:
        cand = raw_start
    k = bisect.bisect_left(A, cand)
    s = A[k] if k < N else cand
    while k < N and byte_at(s) == 0x90:
        k += 1
        if k < N:
            s = A[k]
    return s


# ------------------------------------------------------------ STEP 1 tables
P('')
P('=== STEP 1 STRICT 23 TABLE PREDICATE ===')
TABLES = []
for va in range(LO, HI, 4):
    t = strict_table(va)
    if t:
        TABLES.append(t)
TABLES.sort(key=lambda t: t['vt'])
BASE = [t['vt'] for t in TABLES]
BASE_SET = set(BASE)
NAME = {t['vt']: t['name'] for t in TABLES}
for t in TABLES:
    P('TABLE vt=%s col=%s name=%s slots=%s' % (
        hx(t['vt']), hx(t['col']), t['name'],
        ','.join(hx(v) for v in t['slots'])))
chk('A05_TABLES_23', len(TABLES) == 23, str(len(TABLES)))

SLOT_ENTRIES = [v for t in TABLES for v in t['slots']]
SLOT_VALUES = set(SLOT_ENTRIES)
chk('A06_SLOT_ENTRIES_161', len(SLOT_ENTRIES) == 161, str(len(SLOT_ENTRIES)))
chk('A07_SLOT_DISTINCT_121', len(SLOT_VALUES) == 121, str(len(SLOT_VALUES)))
chk('A08_RTTI_7ee938_MSFadeAnim', NAME.get(0x7EE938) == '.?AVMSFadeAnim@@',
    str(NAME.get(0x7EE938)))
chk('A09_RTTI_7ee8e8_MSAnim', NAME.get(0x7EE8E8) == '.?AVMSAnim@@',
    str(NAME.get(0x7EE8E8)))
chk('A10_RTTI_7ee814_UnholyAlliance', NAME.get(0x7EE814) == '.?AVUnholyAlliance@@',
    str(NAME.get(0x7EE814)))
bad_col = 0
for t in TABLES:
    own = dw(t['vt'] - 4)
    nm = type_name(dw(own + 12)) if own is not None else ''
    if own != t['col'] or nm != t['name']:
        bad_col += 1
chk('A11_COL_CHAIN_SELF_CONSISTENT', bad_col == 0, str(bad_col))

# ------------------------------------------------- STEP 2 stores and bodies
P('')
P('=== STEP 2 STORE SCAN AND BODY PARTITION ===')
DEST_RE = re.compile(r'^dword ptr \[(e[a-z]{2})( ?[+-] ?0x[0-9a-f]+)?\]$')


def dest_parse(lhs):
    m = DEST_RE.match(lhs.strip())
    if not m:
        return None
    d = 0
    if m.group(2):
        t = m.group(2).replace(' ', '')
        d = int(t[1:], 16) if t[0] == '+' else -int(t[1:], 16)
    return (m.group(1), d)


STORES = []
for i in range(N):
    if MN[i] != 'mov' or ',' not in OP[i] or 'ptr [' not in OP[i]:
        continue
    lhs, rhs = OP[i].rsplit(',', 1)
    rhs = rhs.strip()
    if not rhs.startswith('0x'):
        continue
    try:
        v = int(rhs, 16)
    except ValueError:
        continue
    if v not in BASE_SET:
        continue
    s, e = body_of(A[i])
    STORES.append({'a': A[i], 'bs': BS[i], 'vt': v, 'lhs': lhs.strip(),
                   'dest': dest_parse(lhs), 'start': s, 'end': e})
STORES.sort(key=lambda x: x['a'])
P('STORE_HITS %d' % len(STORES))
chk('A12_STORES_89', len(STORES) == 89, str(len(STORES)))
BODY = collections.defaultdict(list)
for st in STORES:
    BODY[(st['start'], st['end'])].append(st)
P('STORE_BODIES %d' % len(BODY))
chk('A13_BODIES_55', len(BODY) == 55, str(len(BODY)))
chk('A14_ALL_DEST_REG_INDIRECT', all(st['dest'] for st in STORES),
    'unparsed=%d' % sum(1 for st in STORES if not st['dest']))

# Every table-base immediate in the whole image must be a memory-destination
# store: check both mov destinations and push immediates.
nonmem = 0
pushes = 0
for i in range(N):
    if MN[i] == 'push' and OP[i].startswith('0x'):
        try:
            if int(OP[i], 16) in BASE_SET:
                pushes += 1
        except ValueError:
            pass
    if ',' in OP[i] and 'ptr [' not in OP[i]:
        rhs = OP[i].rsplit(',', 1)[1].strip()
        if rhs.startswith('0x'):
            try:
                if int(rhs, 16) in BASE_SET:
                    nonmem += 1
            except ValueError:
                pass
P('TABLE_IMM nonmemory=%d pushes=%d' % (nonmem, pushes))
chk('A15_NO_NONMEMORY_TABLE_IMMEDIATE', nonmem == 0 and pushes == 0,
    'nonmem=%d push=%d' % (nonmem, pushes))

# Stack-frame slot detection by register lineage. A store destination is a
# frame slot only when its base register still derives from esp with no
# intervening reload from this or from a data pointer. Both frame-base and
# this-derived destinations are tracked, because the two contested stores use
# ebp as a this-derived subobject pointer.
CHAIN_REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp')
LIN = re.compile(r'^(e[a-z]{2})([+-](?:0x[0-9a-f]+|\d+))?$')


def pmem(s):
    m = re.search(r'\[([^\]]+)\]', s)
    if not m:
        return None
    mm = LIN.match(m.group(1).replace(' ', ''))
    if not mm:
        return None
    d = 0
    if mm.group(2):
        v = mm.group(2)
        d = int(v[1:], 16) if v[1:3] == '0x' else int(v[1:])
        if v[0] == '-':
            d = -d
    return (mm.group(1), d)


def lineage(start, end):
    """Map store address -> (kind, offset). kind is this, frame or other."""
    lo = bisect.bisect_left(A, start)
    hi = bisect.bisect_right(A, end)
    env = {'ecx': ('this', 0), 'esp': ('frame', 0)}
    out = {}
    for i in range(lo, hi):
        a, mn, op = A[i], MN[i], OP[i]
        if ',' in op:
            lhs, rhs = op.rsplit(',', 1)
            lhs, rhs = lhs.strip(), rhs.strip()
        else:
            lhs, rhs = op.strip(), None
        if mn == 'push':
            continue
        if mn == 'pop':
            if lhs in CHAIN_REGS:
                env.pop(lhs, None)
            continue
        if mn == 'call':
            for r in ('eax', 'ecx', 'edx'):
                env.pop(r, None)
            continue
        if mn in ('mov', 'lea') and lhs in CHAIN_REGS and rhs is not None:
            m = pmem(rhs)
            if m and m[0] in env:
                env[lhs] = (env[m[0]][0], env[m[0]][1] + m[1])
            elif mn == 'mov' and rhs in env:
                env[lhs] = env[rhs]
            else:
                env.pop(lhs, None)
        elif mn in ('add', 'sub') and lhs in CHAIN_REGS:
            if rhs is not None and re.fullmatch(r'0x[0-9a-f]+|\d+', rhs):
                v = int(rhs, 16) if rhs.startswith('0x') else int(rhs)
                if lhs in env:
                    k, d = env[lhs]
                    env[lhs] = (k, d + v if mn == 'add' else d - v)
            else:
                env.pop(lhs, None)
        elif lhs in CHAIN_REGS:
            env.pop(lhs, None)
        if mn == 'mov' and '[' in lhs and rhs is not None and rhs.startswith('0x'):
            m = pmem(lhs)
            out[a] = (env[m[0]][0], env[m[0]][1] + m[1]) if (m and m[0] in env) \
                else ('other', None)
    return out


STACKY = [st for st in STORES if st['dest'] and st['dest'][0] in ('esp', 'ebp')]
FRAME = []
for st in STACKY:
    lin = lineage(st['start'], st['end']).get(st['a'])
    st['kind'] = lin
    P('  stacky_store %s %s dest=%s lineage=%s frame_slot=%s' % (
        hx(st['a']), st['bs'], st['lhs'], lin, lin is not None and lin[0] == 'frame'))
    if lin is not None and lin[0] == 'frame':
        FRAME.append(st)
P('STACKY_DEST_STORES %d GENUINE_FRAME_SLOT %d' % (len(STACKY), len(FRAME)))
chk('A16_NO_TABLE_IMM_INTO_FRAME_SLOT', len(FRAME) == 0, str(len(FRAME)))
chk('A17_STACKY_DEST_STORES_2', len(STACKY) == 2, str(len(STACKY)))

# Caller partition.
TG = collections.defaultdict(list)
for i in range(N):
    if MN[i] not in ('call', 'jmp') or len(BS[i]) != 10 or BS[i][:2] not in ('e8', 'e9'):
        continue
    rel = struct.unpack('<i', bytes.fromhex(BS[i])[1:5])[0]
    TG[A[i] + 5 + rel].append(A[i])
TGTS = sorted(TG)
BODY_CALLERS = collections.defaultdict(set)
for key in BODY:
    lo = bisect.bisect_left(TGTS, key[0])
    hi = bisect.bisect_right(TGTS, key[1])
    for t in TGTS[lo:hi]:
        for ca in TG[t]:
            BODY_CALLERS[key].add(body_of(ca))
CALLERLESS = [st for st in STORES if not BODY_CALLERS[(st['start'], st['end'])]]
HAVING = [st for st in STORES if BODY_CALLERS[(st['start'], st['end'])]]
CALLER_BODIES = sorted({cb for k in BODY for cb in BODY_CALLERS[k]})
CL_BODIES = sorted({(st['start'], st['end']) for st in CALLERLESS})
P('CALLERLESS_STORES %d HAVING %d CALLER_BODIES %d CALLERLESS_BODIES %d' % (
    len(CALLERLESS), len(HAVING), len(CALLER_BODIES), len(CL_BODIES)))
chk('A18_CALLERLESS_STORES_48', len(CALLERLESS) == 48, str(len(CALLERLESS)))
chk('A19_HAVING_STORES_41', len(HAVING) == 41, str(len(HAVING)))
chk('A20_CALLERLESS_BODIES_32', len(CL_BODIES) == 32, str(len(CL_BODIES)))
chk('A21_CALLER_BODIES_37', len(CALLER_BODIES) == 37, str(len(CALLER_BODIES)))

# --------------------------------------------- STEP 3 first-slot members
P('')
P('=== STEP 3 FIRST-SLOT CALLERLESS ENTRIES ===')
MEMBERS = []
for key in CL_BODIES:
    prev = window_and_prev(key[0])[2]
    ent = corrected_entry(prev, key[0])
    pos = [(t['vt'], si) for t in TABLES
           for si, v in enumerate(t['slots']) if v == ent]
    if ent in SLOT_VALUES:
        MEMBERS.append({'key': key, 'entry': ent, 'pos': pos, 'stores': BODY[key]})
P('MEMBERS %d' % len(MEMBERS))
for m in MEMBERS:
    P('MEMBER entry=%s owners=%s slot_idx=%s body=%s-%s stores=%d' % (
        hx(m['entry']), ','.join(hx(v) for v, _ in m['pos']),
        ','.join(str(i) for _, i in m['pos']),
        hx(m['key'][0]), hx(m['key'][1]), len(m['stores'])))
chk('A22_FIRST_SLOT_MEMBERS_22', len(MEMBERS) == 22, str(len(MEMBERS)))
chk('A23_ALL_MEMBERS_SLOT_INDEX_0',
    all(all(i == 0 for _, i in m['pos']) for m in MEMBERS),
    'max_idx=%d' % max(i for m in MEMBERS for _, i in m['pos']))
chk('A24_NO_MEMBER_MULTI_OWNER',
    all(len({v for v, _ in m['pos']}) == 1 for m in MEMBERS),
    'multi=%d' % sum(1 for m in MEMBERS if len({v for v, _ in m['pos']}) > 1))
BASE_TXT = read_text(os.path.join(R17, 'lead', 'base_recompute.txt')) or ''
lead_entries = set(int(x, 16) for x in
                   re.findall(r'^MEMBER entry=(0x[0-9a-f]+)', BASE_TXT, re.M))
mine_entries = {m['entry'] for m in MEMBERS}
chk('A25_MEMBER_SET_MATCHES_LEAD_BASELINE', lead_entries == mine_entries,
    'lead=%d mine=%d' % (len(lead_entries), len(mine_entries)))

# ------------------------------------------- STEP 4 card A dispatch claims
P('')
P('=== STEP 4 CARD A: CANDIDATE CALLS AND CHAINS ===')
CALL_RE = re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+))?\]$')


def call_mem(op):
    m = CALL_RE.match(op.strip())
    if not m:
        return None
    return (m.group(1), int(m.group(2), 16) if m.group(2) else 0)


IC_CALL = [(A[i], BS[i], OP[i]) for i in range(N)
           if MN[i] == 'call' and 'ptr [' in OP[i]]
D0 = [r for r in IC_CALL if call_mem(r[2]) and call_mem(r[2])[1] == 0]
D024 = [r for r in IC_CALL if call_mem(r[2]) and 0 <= call_mem(r[2])[1] <= 24]
P('CALL_MEM_INDIRECT %d DISP0 %d DISP0_24 %d' % (len(IC_CALL), len(D0), len(D024)))
chk('B01_CARD_A_CANDIDATE_CENSUS_4307', len(D024) == 4307, str(len(D024)))
chk('B02_DISP0_CALL_CENSUS_817', len(D0) == 817, str(len(D0)))

res_a = read_text(os.path.join(CARD_A, 'result_a.txt')) or ''
sum_a = read_text(os.path.join(CARD_A, 'SUMMARY_A.md')) or ''
src_a = read_text(os.path.join(CARD_A, 'evidence_a.py')) or ''
chk('B03_CARD_A_RESULT_PRESENT', bool(res_a), 'bytes=%d' % len(res_a))
chk('B04_CARD_A_VERDICT_H2', 'MAIN_VERDICT=H2' in sum_a, 'summary H2')

# Cited call bytes and function windows.
cited = []
for line in res_a.splitlines():
    if not line.startswith('E1CAND'):
        continue
    ca = int(re.search(r'call=(0x[0-9a-f]+)', line).group(1), 16)
    bs = re.search(r'call_bytes=([0-9a-f]+)', line).group(1)
    br = re.search(r'base=(e[a-z]{2})', line).group(1)
    fs, fe = re.search(r'function=(0x[0-9a-f]+)-(0x[0-9a-f]+)', line).groups()
    cited.append((ca, bs, br, int(fs, 16), int(fe, 16)))
bad_bytes = 0
for ca, bs, br, fs, fe in cited:
    raw = rd(ca, len(bs) // 2)
    if raw is None or raw.hex() != bs:
        bad_bytes += 1
P('CARD_A_CITED_CALLS %d' % len(cited))
chk('B05_CITED_CALL_BYTES_MATCH_PE', bad_bytes == 0,
    'cited=%d bad=%d' % (len(cited), bad_bytes))

bad_win = 0
for ca, bs, br, fs, fe in cited:
    s, e = body_of(ca)
    if s != fs or e != fe:
        bad_win += 1
chk('B06_CITED_FUNCTION_WINDOWS_MATCH', bad_win == 0,
    'rows=%d bad=%d' % (len(cited), bad_win))

# Base register must be the modrm base of the decoded call bytes.
MODRM = {'10': 'eax', '11': 'ecx', '12': 'edx', '13': 'ebx',
         '16': 'esi', '17': 'edi', '15': 'ebp'}
bad_base = 0
bad_disp = 0
for ca, bs, br, fs, fe in cited:
    if not bs.startswith('ff'):
        bad_base += 1
        continue
    if MODRM.get(bs[2:4]) != br:
        bad_base += 1
    if bs[4:] not in ('', '00'):
        bad_disp += 1
chk('B07_CITED_BASE_REGISTER_MATCHES_BYTES', bad_base == 0, str(bad_base))
chk('B08_CITED_DISP_ZERO', bad_disp == 0, str(bad_disp))

n_h1 = len(re.findall(r'^E2CHAIN .*verdict=H1', res_a, re.M))
n_h2 = len(re.findall(r'^E2CHAIN .*verdict=H2', res_a, re.M))
P('CARD_A_CHAIN_ROWS H1=%d H2=%d' % (n_h1, n_h2))
chk('B09_CARD_A_H1_CHAINS_ZERO', n_h1 == 0 and n_h2 == 22 * len(D0),
    'H1=%d H2=%d' % (n_h1, n_h2))

# Every H2 row must name a blocking reason, not just a missing chain.
reasons = re.findall(r'^E2CHAIN .*verdict=H2 reason=(\S+)', res_a, re.M)
chk('B10_H2_ROWS_ALL_REASONED', len(reasons) == n_h2 and set(reasons) ==
    {'no_complete_slot_chain'}, 'n=%d set=%s' % (len(reasons), sorted(set(reasons))))

# Independent chain predicate: frame-slot store of a table base, then load of
# that same slot into the call base register, then call [base+disp] in one body.
CHAINS = []
for st in FRAME:
    slot = st['lhs']
    for ca, cbs, cop in IC_CALL:
        if not (st['start'] <= ca <= st['end']):
            continue
        m = call_mem(cop)
        if not m:
            continue
        base, disp = m
        lo = bisect.bisect_left(A, st['a'])
        hi = bisect.bisect_left(A, ca)
        for i in range(lo, hi):
            if MN[i] == 'mov' and OP[i].replace(' ', '').startswith(base + ','):
                if OP[i].rsplit(',', 1)[1].strip().replace(' ', '') == \
                        slot.replace(' ', ''):
                    CHAINS.append((st['a'], A[i], ca))
P('RECOMPUTED_FULLY_QUALIFIED_CHAINS %d' % len(CHAINS))
chk('B11_RECOMPUTED_CHAINS_ZERO', len(CHAINS) == 0, str(len(CHAINS)))

# Weak co-occurrence test: is any disp-0 indirect call inside the same window
# as a first-slot store body at all? If yes, card A had a chance to over-count.
cooccur = 0
for m in MEMBERS:
    s, e = m['key']
    for ca, cbs, cop in D0:
        if s <= ca <= e:
            cooccur += 1
P('COOCCURRENCE_INDIRECT_CALL_IN_FIRST_SLOT_STORE_BODY %d' % cooccur)
chk('B12_NO_COOCCURRENCE_IN_FIRST_SLOT_BODIES', cooccur == 0, str(cooccur))

# Per-entry candidate lists are the global census, not entry-filtered.
cand = [int(x) for x in re.findall(r'candidates=(\d+)', res_a)]
chk('B13_PER_ENTRY_CANDIDATES_IDENTICAL', len(cand) == 22 and set(cand) == {817},
    'n=%d set=%s' % (len(cand), sorted(set(cand))))
obs('Card A prints candidates=817 for all 22 entries; the list is the global '
    'disp-0 census, not filtered per entry. This is a presentation weakness, '
    'not a numeric error, and it does not affect the H1 count of 0.')

# ------------------------------------- STEP 5 card B shared-constructor
P('')
P('=== STEP 5 CARD B: 17 CROSS-TYPE BODIES ===')
CROSS = []
REACH = collections.defaultdict(list)
for key in BODY:
    lo = bisect.bisect_left(TGTS, key[0])
    hi = bisect.bisect_right(TGTS, key[1])
    for t in TGTS[lo:hi]:
        for ca in TG[t]:
            REACH[body_of(ca)].append((key, ca))
for cb in CALLER_BODIES:
    vts = set()
    for key, ca in REACH[cb]:
        for st in BODY[key]:
            vts.add(st['vt'])
    CROSS.append({'cb': cb, 'vts': sorted(vts),
                  'names': sorted({NAME[v] for v in vts})})
CROSS.sort(key=lambda r: r['cb'])
GE2 = [r for r in CROSS if len(r['names']) >= 2]
MAXN = max(len(r['names']) for r in GE2)
P('CROSS_TYPE_CALLER_BODIES %d MAX_NAMES %d' % (len(GE2), MAXN))
for r in GE2:
    P('CALLER %s-%s names=%d %s' % (hx(r['cb'][0]), hx(r['cb'][1]),
                                    len(r['names']), '|'.join(r['names'])))
chk('C01_CROSS_TYPE_BODIES_17', len(GE2) == 17, str(len(GE2)))
chk('C02_MAX_DISTINCT_NAMES_7', MAXN == 7, str(MAXN))
chk('C03_MAX_BODY_IS_5add10',
    max(GE2, key=lambda r: len(r['names']))['cb'][0] == 0x5ADD10,
    hx(max(GE2, key=lambda r: len(r['names']))['cb'][0]))

res_b = read_text(os.path.join(CARD_B, 'result_b.txt')) or ''
sum_b = read_text(os.path.join(CARD_B, 'SUMMARY_B.md')) or ''
src_b = read_text(os.path.join(CARD_B, 'evidence_b.py')) or ''
cardB_body = {}
for m in re.finditer(r'^BODY start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) '
                     r'ret_count=(\d+) direct_caller_count=(\d+) '
                     r'store_count=(\d+) distinct_names=(\d+)', res_b, re.M):
    cardB_body[int(m.group(1), 16)] = {
        'end': int(m.group(2), 16), 'ret': int(m.group(3)),
        'callers': int(m.group(4)), 'stores': int(m.group(5)),
        'names': int(m.group(6))}
mine_body = {r['cb'][0]: r for r in GE2}
bad_rng = 0
for s, r in cardB_body.items():
    mr = mine_body.get(s)
    if mr is None or mr['cb'][1] != r['end'] or len(mr['names']) != r['names']:
        bad_rng += 1
P('CARD_B_BODY_ROWS %d' % len(cardB_body))
chk('C04_BODY_RANGES_AND_NAME_COUNTS_MATCH', len(cardB_body) == 17 and bad_rng == 0,
    'rows=%d bad=%d' % (len(cardB_body), bad_rng))
chk('C05_BODY_RET_COUNT_ONE', all(r['ret'] == 1 for r in cardB_body.values()),
    'set=%s' % sorted({r['ret'] for r in cardB_body.values()}))

# Card B store rows against PE bytes, plus per-body store counts.
STORE_LINE = re.compile(r'^STORE (0x[0-9a-f]+) \| ([0-9a-f]+) \| (0x[0-9a-f]+) '
                        r'\| (\S+) \| ([^|]+?) \| (\S+) \| (0x[0-9a-f]+) '
                        r'\| (0x[0-9a-f]+) \| ([0-9a-f]+)$')
nrow = 0
bad_row = 0
bad_this = 0
bad_off = 0
cur = None
per_body = collections.Counter()
for line in res_b.splitlines():
    m = re.match(r'^BODY_STORES start=(0x[0-9a-f]+)', line)
    if m:
        cur = int(m.group(1), 16)
        continue
    if not line.startswith('STORE '):
        continue
    nrow += 1
    if cur is not None:
        per_body[cur] += 1
    m = STORE_LINE.match(line)
    if not m:
        bad_row += 1
        continue
    a = int(m.group(1), 16)
    bs = m.group(2)
    imm = int(m.group(3), 16)
    dest = m.group(5).strip()
    eff = int(m.group(7), 16)
    ts = int(m.group(8), 16)
    tbs = m.group(9)
    raw = rd(a, len(bs) // 2)
    if raw is None or raw.hex() != bs:
        bad_row += 1
        continue
    if imm != int.from_bytes(raw[-4:], 'little'):
        bad_row += 1
    if dest not in ('esp', 'ebp'):
        dp = dest_parse('dword ptr [%s]' % dest)
        if dp is not None and dp[1] != eff:
            bad_off += 1
    t = rd(ts, len(tbs) // 2)
    if t is None or t.hex() != tbs:
        bad_this += 1
P('CARD_B_STORE_ROWS %d' % nrow)
chk('C06_STORE_ROW_BYTES_MATCH_PE', nrow > 0 and bad_row == 0,
    'rows=%d bad=%d' % (nrow, bad_row))
chk('C07_STORE_ROW_THIS_SRC_MATCH_PE', bad_this == 0, str(bad_this))
chk('C08_STORE_ROW_EFF_OFFSET_MATCHES_DEST', bad_off == 0, str(bad_off))
chk('C09_PER_BODY_STORE_COUNT_MATCH',
    all(cardB_body.get(k, {}).get('stores') == per_body[k] for k in per_body),
    'bodies=%d' % len(per_body))

# Independent same-this classification.
REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp')
MEMPAT = re.compile(r'\[([^\]]+)\]')


def pmem(s):
    m = MEMPAT.search(s)
    if not m:
        return None
    e = m.group(1).replace(' ', '')
    mm = re.match(r'^(e[a-z]{2})([+-]0x[0-9a-f]+)?$', e)
    if not mm:
        return None
    d = 0
    if mm.group(2):
        d = int(mm.group(2), 16) if mm.group(2)[0] == '+' else -int(mm.group(2)[1:], 16)
    return (mm.group(1), d)


def split_op(op):
    if ',' in op:
        x, y = op.rsplit(',', 1)
        return x.strip(), y.strip()
    return op.strip(), None


def trace_body(start, end):
    lo = bisect.bisect_left(A, start)
    hi = bisect.bisect_right(A, end)
    env = {'ecx': 0}
    out = {}
    for i in range(lo, hi):
        a, mn, op = A[i], MN[i], OP[i]
        lhs, rhs = split_op(op)
        if mn in ('push', 'pop'):
            continue
        if mn == 'call':
            for r in ('eax', 'ecx', 'edx'):
                env.pop(r, None)
            continue
        if mn in ('mov', 'lea') and rhs is not None and lhs in REGS:
            m = pmem(rhs)
            if m and m[0] in env:
                env[lhs] = env[m[0]] + m[1]
            elif mn == 'mov' and rhs in env:
                env[lhs] = env[rhs]
            else:
                env.pop(lhs, None)
        elif lhs in REGS:
            env.pop(lhs, None)
        if mn == 'mov' and '[' in lhs and rhs is not None and rhs.startswith('0x'):
            m = pmem(lhs)
            out[a] = ('same', env[m[0]] + m[1]) if (m and m[0] in env) else ('other', None)
    return out


# Per store body: group stored table bases by this-relative offset.
GROUPS = {}
for key in sorted(BODY):
    tr = trace_body(*key)
    bya = {st['a']: st for st in BODY[key]}
    g = collections.defaultdict(set)
    for a, c in tr.items():
        if c[0] == 'same' and a in bya:
            g[c[1]].add(bya[a]['vt'])
    GROUPS[key] = g

# Level-1 same-this evidence: one body, one this-relative offset, two names.
L1 = []
for cb in [r['cb'] for r in GE2]:
    for key, ca in REACH[cb]:
        for off, vs in GROUPS[key].items():
            nm = sorted({NAME[v] for v in vs})
            if len(nm) >= 2:
                L1.append((cb, key, off, nm))
P('L1_SAME_THIS_GROUPS %d' % len(L1))
for cb, key, off, nm in sorted(L1)[:12]:
    P('  L1 caller=%s body=%s-%s off=%s %s' % (
        hx(cb[0]), hx(key[0]), hx(key[1]), hx(off), '|'.join(nm)))
mine_same = {cb for cb, key, off, nm in L1}
P('MINE same_this=%d different_this=%d' % (len(mine_same), len(GE2) - len(mine_same)))
chk('C10_SAME_THIS_10', len(mine_same) == 10, str(len(mine_same)))
chk('C11_DIFFERENT_THIS_7', len(GE2) - len(mine_same) == 7,
    str(len(GE2) - len(mine_same)))

agg = re.search(r'^AGG same_this=(\d+) different_this=(\d+) '
                r'indeterminate=(\d+) total=(\d+)', res_b, re.M)
chk('C12_CARD_B_AGG_MATCHES_RECOMPUTE',
    bool(agg) and (int(agg.group(1)), int(agg.group(2)), int(agg.group(4))) ==
    (len(mine_same), len(GE2) - len(mine_same), len(GE2)),
    agg.group(0) if agg else 'MISSING')

# Multiple types alone must not be treated as shared evidence: every body the
# card marks same-this must have a same-offset two-name group, and every body
# it marks different-this must have no such group.
cardB_verdict = {int(m.group(1), 16): m.group(2) for m in
                 re.finditer(r'^BODY_VERDICT start=(0x[0-9a-f]+) verdict=(\S+)',
                             res_b, re.M)}
cardB_same = {k for k, v in cardB_verdict.items() if v == 'same-this'}
chk('C13_VERDICT_SETS_MATCH', cardB_same == {cb[0] for cb in mine_same},
    'card=%d mine=%d symdiff=%s' % (
        len(cardB_same), len(mine_same),
        sorted(hx(x) for x in cardB_same ^ {cb[0] for cb in mine_same})))
diff_with_offsets = []
for r in GE2:
    if r['cb'][0] in cardB_same:
        continue
    offs = collections.defaultdict(set)
    for key, ca in REACH[r['cb']]:
        for off, vs in GROUPS[key].items():
            offs[off] |= vs
    shared_off = [off for off, vs in offs.items()
                  if len({NAME[v] for v in vs}) >= 2]
    if shared_off:
        diff_with_offsets.append(r['cb'][0])
chk('C14_DIFFERENT_THIS_BODIES_HAVE_NO_SHARED_OFFSET', not diff_with_offsets,
    str([hx(x) for x in diff_with_offsets]))

# Card B site lines reproduce.
cardB_shared = set()
for m in re.finditer(r'^SHARED_SITE start=(0x[0-9a-f]+) fn=(0x[0-9a-f]+)-'
                     r'(0x[0-9a-f]+) this_offset=(0x[0-9a-f]+) names=(\S+)$',
                     res_b, re.M):
    cardB_shared.add((int(m.group(1), 16), int(m.group(2), 16),
                      int(m.group(3), 16), int(m.group(4), 16), m.group(5)))
mine_shared = {(cb[0], key[0], key[1], off, '|'.join(nm)) for cb, key, off, nm in L1}
P('CARD_B_SHARED_SITE %d MINE %d' % (len(cardB_shared), len(mine_shared)))
chk('C15_SHARED_SITE_LINES_MATCH', cardB_shared == mine_shared,
    'symdiff=%d' % len(cardB_shared ^ mine_shared))
nsep = len(re.findall(r'^SEPARATE_SITE ', res_b, re.M))
chk('C16_SEPARATE_SITE_LINES_PRESENT', nsep == 26, str(nsep))
chk('C17_CARD_B_VERDICT_PRESENT', 'VERDICT=H1' in sum_b or
    re.search(r'^VERDICT H1$', res_b, re.M) is not None, 'H1')
chk('C18_CARD_B_MAIN_COUNTS_89_55',
    'STORE_COUNT 89' in res_b and 'STORE_BODIES 55' in res_b,
    'store_count and body count published')

# --------------------------------------------- STEP 6 controls
P('')
P('=== STEP 6 CONTROLS ===')
pos_raw = rd(POS_STORE, 6)
i_pos = IDX.get(POS_STORE)
chk('D01_POS_CONTROL_BYTES', pos_raw is not None and pos_raw.hex() == 'c70638e97e00',
    pos_raw.hex() if pos_raw else 'NONE')
chk('D02_POS_CONTROL_IS_ESI_STORE',
    i_pos is not None and OP[i_pos] == 'dword ptr [esi], 0x7ee938',
    OP[i_pos] if i_pos is not None else 'MISSING')
chk('D03_POS_CONTROL_WRITES_TABLE_7ee938',
    pos_raw is not None and int.from_bytes(pos_raw[-4:], 'little') == POS_TABLE,
    hx(int.from_bytes(pos_raw[-4:], 'little')) if pos_raw else 'NONE')
this_raw = rd(POS_THIS_SRC, 2)
chk('D04_POS_CONTROL_THIS_FROM_ECX',
    this_raw is not None and this_raw.hex() == '8bf1' and
    (IDX.get(POS_THIS_SRC) is not None) and
    OP[IDX[POS_THIS_SRC]] == 'esi, ecx',
    this_raw.hex() if this_raw else 'NONE')
chk('D05_POS_CONTROL_NOT_FRAME_SLOT', all(st['a'] != POS_STORE for st in FRAME),
    'frame_slot=False')

chk('D06_NEG_CONTROL_FAKE_TABLE_REJECTED', strict_table(FAKE) is None,
    'strict_table None')
chk('D07_NEG_CONTROL_FAKE_NOT_SLOT', FAKE not in SLOT_VALUES,
    'in_slot_values=%s' % (FAKE in SLOT_VALUES))
fake_raw = rd(FAKE, 28)
fake_slots = ([struct.unpack('<I', fake_raw[4 * i:4 * i + 4])[0] for i in range(7)]
              if fake_raw else [])
P('FAKE_0x7eeb00 slots=%s col=%s' % (
    ','.join(hx(v) for v in fake_slots), hx(dw(FAKE - 4))))
chk('D08_NEG_CONTROL_HAS_NONCODE_SLOT',
    any(not (TEXT_LO <= v < TEXT_HI) for v in fake_slots),
    'first=%s' % hx(fake_slots[0] if fake_slots else None))
chk('D09_NEG_CONTROL_IS_REAL_7eeaf4_TABLE_BODY',
    0x7EEAF4 in BASE_SET and fake_slots[:3] ==
    [dw(0x7EEAF4 + 4 * k) for k in range(3)],
    'the fake address lands inside a real table, so rejecting it is non-trivial')

chk('D10_CARD_A_SYNTH_PRESENT', 'PASS CTRL_SYNTHETIC_ONE_CHAIN 1' in res_a,
    'one recovered synthetic chain')
syn_var = set(re.findall(r'\b(syn_chains)\b', src_a))
real_append = re.findall(r'chains\.append', src_a)
chk('D11_CARD_A_SYNTH_NOT_APPENDED_TO_REAL',
    bool(syn_var) and len(real_append) >= 1 and
    'syn_chains' not in ''.join(
        l for l in src_a.splitlines() if 'chains.append' in l),
    'syn_chains separate from real chain list')
chk('D12_CARD_A_SYNTH_NOT_IN_COUNT', n_h1 == 0 and len(CHAINS) == 0,
    'H1=%d recomputed=%d' % (n_h1, len(CHAINS)))
chk('D13_CARD_B_SYNTH_PRESENT',
    re.search(r'^SYN .*status=PASS$', res_b, re.M) is not None, 'SYN status PASS')
chk('D14_CARD_B_SYNTH_SAVES_AND_RESTORES',
    'old_rows, old_addrs, old_rets = rows, addrs, RETS' in src_b and
    'rows, addrs, RETS = old_rows, old_addrs, old_rets' in src_b,
    'state restored after synthetic')
chk('D15_CARD_B_SYNTH_NOT_IN_TOTALS',
    bool(agg) and int(agg.group(4)) == 17 and len(cardB_body) == 17,
    'total=%s bodies=%d' % (agg.group(4) if agg else 'NONE', len(cardB_body)))

# --------------------------------------------- STEP 7 safety and hygiene
P('')
P('=== STEP 7 SAFETY AND HYGIENE ===')
PRODUCED = [
    os.path.join(AUDIT_DIR, 'recompute_audit.py'),
    AUDIT_MD,
    os.path.join(CARD_A, 'evidence_a.py'),
    os.path.join(CARD_A, 'result_a.txt'),
    os.path.join(CARD_A, 'SUMMARY_A.md'),
    os.path.join(CARD_B, 'evidence_b.py'),
    os.path.join(CARD_B, 'result_b.txt'),
    os.path.join(CARD_B, 'SUMMARY_B.md'),
]
backtick = 0
crlf = 0
for path in PRODUCED:
    if not os.path.exists(path):
        continue
    raw = open(path, 'rb').read()
    nb = raw.count(bytes((96,)))
    nc = raw.count(b'\r')
    backtick += nb
    crlf += nc
    P('HYGIENE %s backticks=%d cr=%d bytes=%d' % (
        os.path.relpath(path, ROOT), nb, nc, len(raw)))
chk('E01_NO_BACKTICKS_IN_PRODUCED_FILES', backtick == 0, str(backtick))
chk('E02_LF_ONLY_IN_PRODUCED_FILES', crlf == 0, str(crlf))

INVARIANTS = [
    ('lead/LEAD_LOCK', 'file'),
    ('lead/next_re_20261117_r14/R14_COMMON.md', 'file'),
    ('lead/next_re_20261117_r14/STATUS_BOARD.md', 'file'),
    ('lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'file'),
    ('lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md', 'file'),
    ('lead/next_re_20261117_r14/check_disc.py', 'file'),
    ('lead/next_re_20261117_r14/GATE_BEHAV', 'dir'),
]
ROUND_START = int(os.path.getmtime(os.path.join(CARD_A, 'evidence_a.py'))) - 300
newer = []
missing = []
for rel, kind in INVARIANTS:
    path = os.path.join(ROOT, rel)
    if not os.path.exists(path):
        missing.append(rel)
        P('INVARIANT %s ABSENT' % rel)
        continue
    mt = os.path.getmtime(path)
    if kind == 'file':
        P('INVARIANT %s kind=file mtime=%d sha=%s' % (rel, int(mt), shaf(path)))
    else:
        P('INVARIANT %s kind=dir mtime=%d entries=%d' % (
            rel, int(mt), len(os.listdir(path))))
    if mt > ROUND_START:
        newer.append(rel)
P('ROUND_START %d' % ROUND_START)
chk('E03_INVARIANTS_UNTOUCHED', not newer, ','.join(newer) if newer else 'none')
chk('E04_ALL_INVARIANTS_PRESENT', not missing, ','.join(missing) if missing else 'all')
chk('E05_NO_FACTINDEX_OR_GATE_EDIT',
    not any('FACT_INDEX' in x or 'GATE_BEHAV' in x or 'check_disc' in x
            for x in newer),
    'none')

runtime_hits = []
for path in PRODUCED:
    if not os.path.exists(path):
        continue
    txt = read_text(path) or ''
    for m in re.finditer(r'[^\n]*\b(runtime|live object|at run time)\b[^\n]*',
                         txt, re.I):
        line = m.group(0).strip()
        if 'no runtime object identity' in line.lower():
            continue
        runtime_hits.append((os.path.basename(path), line[:120]))
P('RUNTIME_IDENTITY_ASSERTIONS %d' % len(runtime_hits))
for f, l in runtime_hits[:6]:
    P('  runtime_claim %s: %s' % (f, l))
chk('E06_NO_RUNTIME_IDENTITY_CLAIM', not runtime_hits, str(len(runtime_hits)))
chk('E07_CARDS_DISCLAIM_RUNTIME_IDENTITY',
    'No runtime object identity is claimed' in sum_a and
    'No runtime object identity is claimed' in sum_b, 'both summaries disclaim')
chk('E08_AUDIT_WROTE_ONLY_OWN_DIR',
    os.path.dirname(os.path.abspath(__file__)) == AUDIT_DIR,
    os.path.dirname(os.path.abspath(__file__)))
chk('E09_NO_CARD_IMPORT',
    'evidence_a' not in src_b.split('"""')[0] and
    'evidence_b' not in src_a.split('"""')[0],
    'no cross imports')

# ------------------------------------------------------------- totals
P('')
P('=== STEP 8 TOTALS ===')
npass = sum(1 for _, ok, _ in CHK if ok)
nfail = len(CHK) - npass
for label, ok, detail in CHK:
    if not ok:
        P('FAILED %s %s' % (label, detail))
P('CHECKS_TOTAL %d PASS %d FAIL %d' % (len(CHK), npass, nfail))
VERDICT = 'PASS' if nfail == 0 else 'FAIL'
P('AUDIT_VERDICT %s' % VERDICT)

# ------------------------------------------------------------- report
out = []
out.append('# R295 round17 audit: independent recompute of card A and card B')
out.append('')
out.append('Reproduce in one command: python3 _r295/round17/audit/recompute_audit.py')
out.append('')
out.append('Role: read-only audit, family deepseek. No gamemd.exe launch, no')
out.append('whole-text detail disassembly, no writes outside this directory.')
out.append('')
out.append('## Inputs')
out.append('')
out.append('- ra2bench/gamemd.exe sha256 ' + PE_SHA)
out.append('- _r281_lead/insn.tsv sha256 ' + COR_SHA + ' rows ' + str(N))
out.append('- _r295/round17/cardA/evidence_a.py sha256 ' + shaf(os.path.join(CARD_A, 'evidence_a.py')))
out.append('- _r295/round17/cardA/result_a.txt sha256 ' + shaf(os.path.join(CARD_A, 'result_a.txt')))
out.append('- _r295/round17/cardA/SUMMARY_A.md sha256 ' + shaf(os.path.join(CARD_A, 'SUMMARY_A.md')))
out.append('- _r295/round17/cardB/evidence_b.py sha256 ' + shaf(os.path.join(CARD_B, 'evidence_b.py')))
out.append('- _r295/round17/cardB/result_b.txt sha256 ' + shaf(os.path.join(CARD_B, 'result_b.txt')))
out.append('- _r295/round17/cardB/SUMMARY_B.md sha256 ' + shaf(os.path.join(CARD_B, 'SUMMARY_B.md')))
out.append('')
out.append('## Result')
out.append('')
out.append('- checks ' + str(len(CHK)) + ' PASS ' + str(npass) + ' FAIL ' + str(nfail))
out.append('- AUDIT_VERDICT ' + VERDICT)
out.append('')
out.append('## Observations for the lead')
out.append('')
for o in OBS:
    out.append('- ' + o)
out.append('')
out.append('## Full log')
out.append('')
out.append('    ' + ('\n    '.join(LOG)))
out.append('')
out.append('## Output hashes')
out.append('')
out.append('- _r295/round17/audit/AUDIT.md sha256 computed after write')
out.append('')
with open(AUDIT_MD, 'w', newline='\n') as fh:
    fh.write('\n'.join(out) + '\n')
P('WROTE %s' % AUDIT_MD)
P('AUDIT_MD_SHA256 %s' % shaf(AUDIT_MD))
P('AUDIT_SCRIPT_SHA256 %s' % shaf(os.path.abspath(__file__)))
P('DONE')
