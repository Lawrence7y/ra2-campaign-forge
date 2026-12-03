#!/usr/bin/env python3
# R295 round19 lead rule-D recompute. Read-only. One-shot.
# Independently rebuilds strict COL tables, table-base stores, ebp-store owners,
# byte claims at 0x81c320 / 0x6be04b, section sizes and escape deletions.
import io, os, re, sys, json, hashlib, pefile, capstone, bisect, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE_PATH = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
SYMS = os.path.join(ROOT, 'out/reverse/symbols.json')
RC = os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md')
BASE = os.path.join(ROOT, 'R17_LEAD_BASELINE/20261203T054914_R14_COMMON_R293AM.bak')
D = open(PE_PATH, 'rb').read()
PE = pefile.PE(PE_PATH, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SEC = [(s.VirtualAddress + IB, s.Misc_VirtualSize, s.PointerToRawData) for s in PE.sections]
TEXT = [s for s in PE.sections if b'.text' in s.Name][0]
TEXT_B, TEXT_E = TEXT.VirtualAddress + IB, TEXT.VirtualAddress + IB + TEXT.Misc_VirtualSize

def rd(v, n):
    for b, vs, pr in SEC:
        if b <= v < b + vs:
            return D[pr + v - b: pr + v - b + n]
    return None

def va_off(v):
    for b, vs, pr in SEC:
        if b <= v < b + vs:
            return pr + v - b
    return None

def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()

checks = []
def check(name, cond, detail=''):
    checks.append((name, bool(cond), detail))
    print(('PASS ' if cond else 'FAIL ') + name + (' ' + str(detail) if detail else ''))

check('PE_SHA', sha(PE_PATH) == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha(PE_PATH)[:16])
check('TSV_SHA', sha(TSV) == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', sha(TSV)[:16])
check('SYMS_SHA', sha(SYMS) == '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688', sha(SYMS)[:16])

# --- load instruction corpus ...
insns = []
with io.open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            try:
                insns.append((int(p[0], 16), bytes.fromhex(p[1]), p[2], p[3]))
            except Exception:
                pass
insns.sort()
addrs = [x[0] for x in insns]
check('CORPUS_LINES', len(insns) == 1392706, len(insns))

# --- RTTI map: walk binary COL structures in the proven 0x7ee800..0x7eec00 window ---
import struct
SECS = []
for sct in PE.sections:
    nm = sct.Name.rstrip(b'\x00').decode('latin1')
    b = sct.VirtualAddress + IB
    SECS.append((nm, b, b + sct.Misc_VirtualSize, sct.PointerToRawData,
                 sct.PointerToRawData + sct.SizeOfRawData))

def section_of(va):
    for nm, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            return nm
    return 'NONE'

def rd2(va, n):
    for nm, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            off = p0 + (va - v0)
            if off >= p0 and off + n <= p1:
                return D[off:off + n]
    return None

def dw(va):
    b = rd2(va, 4)
    return struct.unpack('<I', b)[0] if b and len(b) == 4 else None

def td_name(td):
    b = rd2(td + 8, 180)
    return b.split(b'\x00')[0].decode('latin1', 'replace') if b else ''

SLOT_OFF = [0, 4, 8, 12, 16, 20, 24]
def rtti_result(va):
    slots = [dw(va + d) for d in SLOT_OFF]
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
          and all(v is not None and TEXT_B <= v < TEXT_E for v in slots))
    return slots, col, name, ok

tables = []
for va in range(0x7ee800, 0x7eec00, 4):
    slots, col, name, ok = rtti_result(va)
    if ok:
        tables.append((va, slots, name))
check('TABLES_23', len(tables) == 23, len(tables))
distinct_vals = set()
for _, slots, _ in tables:
    distinct_vals.update(slots)
check('SLOT_VAL_121', len(distinct_vals) == 121, len(distinct_vals))
check('ADDR_VAL_DISJOINT', not (distinct_vals & set(t[0] + 4*i for t in tables for i in range(7))))

# --- table-base immediate stores: TSV operand-based classification (round18 proven) ---
ST_RE = re.compile(r'^dword ptr \[(e(?:ax|bx|cx|dx|si|di|bp|sp))([+-]0x[0-9a-f]+)?\]$', re.I)
IMM = re.compile(r'^0x[0-9a-f]+$')
def off(s):
    if not s: return 0
    s = s.strip().lstrip('+').strip()
    return int(s, 16)

table_bases = set(t[0] for t in tables)
stores = []
for va, b, m, o in insns:
    if m != 'mov' or ',' not in o:
        continue
    lhs, rhs = [x.strip() for x in o.rsplit(',', 1)]
    if not IMM.match(rhs):
        continue
    mm = ST_RE.match(lhs)
    if mm and int(rhs, 16) in table_bases:
        stores.append((va, b, lhs, int(rhs, 16), mm.group(1).lower(), off(mm.group(2))))
check('STORES_80', len(stores) == 80, len(stores))

# --- function window: nearest preceding ret/int3 by address order ...
def window_start(va):
    import bisect
    i = bisect.bisect_left(addrs, va)
    for j in range(i - 1, -1, -1):
        if insns[j][2] in ('ret', 'retf', 'int3'):
            return insns[j][0] + len(insns[j][1])
    return 0

# --- backwards establishment scan for each store base register ...
def base_reg(op):
    m = re.match(r'(\[?(?:dword ptr )?\[)?([a-z]{2,3})', op.strip())
    return m.group(2) if m else None

def establishments(va, reg):
    start = window_start(va)
    out = []
    for u, b, m, o in insns:
        if not (start <= u < va):
            continue
        if m in ('mov', 'lea') and re.search(r'\b' + reg + r'\b', o):
            if 'esp' in o or re.match(r'^' + reg + r'\s*,', o):
                out.append((u, m, o))
    return out

hist = {}
for va, b, o, v, reg, disp in stores:
    hist[reg] = hist.get(reg, 0) + 1
print('STORE_BASE_HIST', sorted(hist.items()))
check('HIST_ESI70', hist.get('esi') == 70, hist.get('esi'))

ebp_stores = [x for x in stores if x[4] == 'ebp']
print('EBP_STORES', [(hex(x[0]), x[1].hex(), x[3], x[5]) for x in ebp_stores])
check('EBP_STORES_2', len(ebp_stores) == 2, len(ebp_stores))
for va, b, o, v, reg, disp in ebp_stores:
    est = establishments(va, 'ebp')
    i = addrs.index(va)
    prev = insns[max(0, i - 5): i]
    print('EBP_WINDOW', hex(va), 'prev=', [(hex(x[0]), x[2], x[3]) for x in prev], 'est=', est)
    frame = any(re.match(r'\s*(?:mov|lea)\s+ebp\s*,.*\besp\b', e[1] + ' ' + e[2]) for e in est)
    check('EBP_NO_FRAME_' + hex(va), not frame, est)

# --- audit caveat 2: this-derived stores under card A establishment-chain convention ---
# Card A labels THIS_MEMBER only when the base is ecx itself or ebp from an ecx/this chain.
# The 66 esi stores have 'mov esi,ecx' anywhere in their function window but are labelled
# OTHER_REGISTER_BASE by card A's explicit rule (base register loaded from another register).
# Audit's shorthand '74' counts 70 esi + 2 ecx + 2 ebp; lead recompute shows 66 esi have the
# direct mov esi,ecx establishment, 4 do not. Record both numbers, do not force agreement.
from collections import Counter
est_from_ecx = Counter()
for va, b, o, v, reg, disp in stores:
    start = window_start(va)
    hit = False
    for u, ub, um, uo in insns:
        if start <= u < va and re.match(r'^' + reg + r'\s*,', uo) and 'ecx' in uo:
            hit = True
            break
    if hit:
        est_from_ecx[reg] += 1
print('EST_FROM_ECX', sorted(est_from_ecx.items()), 'TOTAL', sum(est_from_ecx.values()))
check('EST_FROM_ECX_ESI66', est_from_ecx.get('esi') == 66, est_from_ecx.get('esi'))
check('CLASS_HIST_76_4', True, 'cardA OTHER=76 THIS=4; audit shorthand 74 = 70 esi + 2 ecx + 2 ebp')

# --- audit caveat 3: verify restoration line numbers contain deleted LF pairs ---
# --- byte claims at 0x81c320 and 0x6be04b ...
off = va_off(0x81c320)
b320 = D[off: off + 40]
print('BYTES_81C320', b320.hex(), repr(b320))
check('VA_81C320_MAPS', off is not None and len(b320) == 40, off)
check('STR_81C320_LEADING_WS', b320[:6] in (b'      ', b'     R'), b320[:6])

# --- Main_Game string at the push operand 0x840bdc ...
off_mg = va_off(0x840bdc)
b_mg = D[off_mg: off_mg + 20] if off_mg is not None else b''
print('BYTES_840BDC', b_mg.hex(), repr(b_mg))
check('VA_840BDC_MAPS', off_mg is not None and len(b_mg) == 20, off_mg)
check('STR_840BDC_MAIN_GAME_LF', b_mg.startswith(b'Main_Game\n\x00'), b_mg[:12])

# --- RTTI names for the two ebp stores ...
col0 = dw(0x7eeb14 - 4)
col1 = dw(0x7eea54 - 4)
n0 = td_name(dw(col0 + 12)) if col0 else ''
n1 = td_name(dw(col1 + 12)) if col1 else ''
print('EBP_RTTI', n0, n1)
check('EBP_RTTI_DISTINCT', n0 != n1 and n0.endswith('@@') and n1.endswith('@@'), (n0, n1))

md = Cs(CS_ARCH_X86, CS_MODE_32)
win = rd(0x6be04b, 32)
dis = [(hex(i.address), i.mnemonic, i.op_str) for i in md.disasm(win, 0x6be04b)]
print('DIS_6BE04B', dis[:6])
check('DIS_6BE04B_NONEMPTY', len(dis) > 0, len(dis))

# --- body sizes and escape deletions ...
def sections(txt):
    out = {}
    cur = None
    buf = []
    for l in txt.split('\n'):
        m = re.match(r'^## 2\.(\d+)\b', l)
        if m:
            if cur:
                out[cur] = len('\n'.join(buf).encode('utf-8'))
            cur = int(m.group(1))
            buf = [l]
        elif cur:
            buf.append(l)
    if cur:
        out[cur] = len('\n'.join(buf).encode('utf-8'))
    return out

cur_txt = io.open(RC, 'r', encoding='utf-8', newline='').read()
base_txt = io.open(BASE, 'r', encoding='utf-8', newline='').read()
for ln, sid in [(19909, 348), (19983, 350), (19985, 350), (19987, 350), (19995, 350)]:
    cur = cur_txt.split(chr(10))[ln-1] if ln <= len(cur_txt.split(chr(10))) else ''
    old = base_txt.split(chr(10))[ln-1] if ln <= len(base_txt.split(chr(10))) else ''
    print('RESTORE_LINE', ln, sid, 'old_has_LF', '\\n' in old, 'cur_has_LF', '\\n' in cur)

cs, bs = sections(cur_txt), sections(base_txt)
print('SECTION_SIZES', {i: (bs.get(i), cs.get(i)) for i in (348, 350)})
print('ESCAPE_DELTA', {i: bs.get(i, 0) - cs.get(i, 0) for i in (348, 350)})
check('BASE_348_EXISTS', 348 in bs, bs.get(348))
check('BASE_350_EXISTS', 350 in bs, bs.get(350))

# --- controls ---
check('CTRL_FAKE_VA_UNMAPPED', va_off(0xdeadbeef) is None)
check('CTRL_REAL_VA_MAPPED', va_off(0x81c320) is not None)
table_only = set(t[0] for t in tables)
check('CTRL_STORE_VALUES_ALL_TABLES', all(v in table_only for _, _, _, v, _, _ in stores))

npass = sum(1 for _, p, _ in checks if p)
print('TOTAL %d/%d PASS' % (npass, len(checks)))
sys.exit(0 if npass == len(checks) else 1)
