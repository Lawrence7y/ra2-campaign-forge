#!/usr/bin/env python3
# R295 round18 lead rule-D independent recompute. Static only, no backticks.
import ast, bisect, collections, hashlib, os, re, struct, sys
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
COR = os.path.join(ROOT, '_r281_lead/insn.tsv')
GATE = os.path.join(ROOT, 'lead/next_re_20261117_r14/check_disc.py')
R14 = os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md')
OUT = os.path.join(ROOT, '_r295/round18/lead/lead_recompute.txt')
PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
GATE_SHA = '5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153'
RES = []
CHK = []
def emit(s=''):
    print(s); RES.append(str(s))
def ck(name, cond, detail=''):
    ok = bool(cond); CHK.append(ok)
    emit(('PASS ' if ok else 'FAIL ') + name + ' ' + str(detail))
def hx(v): return 'NONE' if v is None else '0x%x' % v

emit('=== LEAD RULE D ROUND18 RECOMPUTE ===')
DATA = open(EXE, 'rb').read()
ck('PE_SHA', hashlib.sha256(DATA).hexdigest() == PE_SHA, PE_SHA)
h = hashlib.sha256()
with open(COR, 'rb') as f:
    for b in iter(lambda: f.read(1<<20), b''): h.update(b)
ck('CORPUS_SHA', h.hexdigest() == COR_SHA, COR_SHA)
GATE_B = open(GATE, 'rb').read()
ck('GATE_UNTOUCHED', hashlib.sha256(GATE_B).hexdigest() == GATE_SHA, GATE_SHA)

PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for s in PE.sections:
    nm = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    va = IB + s.VirtualAddress
    SECS.append((nm, va, va+s.Misc_VirtualSize, s.PointerToRawData, s.PointerToRawData+s.SizeOfRawData))
def sec(va):
    for nm, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1: return nm
    return 'NONE'
def rd(va, n):
    for nm, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            o = p0 + (va - v0)
            if o+n <= p1: return DATA[o:o+n]
    return None
def dw(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if b and len(b) == 4 else None
def tdname(td):
    b = rd(td+8, 180)
    return b.split(b'\x00')[0].decode('latin1', 'replace') if b else ''

TEXT_LO, TEXT_HI, LO, HI, FAKE = 0x401000, 0x7e1000, 0x7ee800, 0x7eec00, 0x7eeb00
TABLES = []
for va in range(LO, HI, 4):
    slots = [dw(va+4*i) for i in range(7)]
    col = dw(va-4); sig = dw(col) if col else None
    cd = dw(col+8) if col else None; ptd = dw(col+12) if col else None
    pchd = dw(col+16) if col else None; chd = dw(pchd) if pchd else None
    nm = tdname(ptd) if ptd else ''
    if (sec(col) in ('.rdata', '.data') and sig == 0 and cd == 0
        and sec(ptd) in ('.rdata', '.data') and nm.startswith(('.?AV', '.?AU')) and nm.endswith('@@')
        and sec(pchd) == '.rdata' and chd == 0
        and all(v is not None and TEXT_LO <= v < TEXT_HI for v in slots)):
        TABLES.append((va, col, nm, tuple(slots)))
VTS = {t[0] for t in TABLES}
SLOT_VAL = {t[3][i] for t in TABLES for i in range(7)}
SLOT_ADDR = {t[0]+4*i for t in TABLES for i in range(7)}
ck('TABLES_23', len(TABLES) == 23, str(len(TABLES)))
ck('SLOT_ADDR_161', len(SLOT_ADDR) == 161, str(len(SLOT_ADDR)))
ck('SLOT_VAL_121', len(SLOT_VAL) == 121, str(len(SLOT_VAL)))
ck('ADDR_VAL_DISJOINT', len(SLOT_ADDR & SLOT_VAL) == 0)
ck('FAKE_NO_RTTI', FAKE not in VTS)

ROWS = []
with open(COR, 'r', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            ROWS.append((int(p[0], 16), p[1], p[2], p[3]))
ADDR = sorted(r[0] for r in ROWS)
RETS = [a for a, bs, mn, op in ROWS if mn.startswith('ret')]
ck('CORPUS_LINES', len(ROWS) == 1392706, str(len(ROWS)))

# Independent chain verification: rebuild all three-instruction chains directly
# from corpus text. Store: mov dword ptr [reg/ebp+disp], imm(table base).
# Load: mov reg, dword ptr [same reg/ebp+same disp]. Call: call dword ptr [reg+disp].
stores = collections.defaultdict(list)   # (base_reg, slot_off) -> [(addr, table_base)]
loads = collections.defaultdict(list)    # (base_reg, slot_off) -> [(addr, load_reg)]
calls = []
ST_RE = re.compile(r'^dword ptr \[(e(?:ax|bx|cx|dx|si|di|bp|sp))([+-]0x[0-9a-f]+)?\]$', re.I)
LD_RE = re.compile(r'^(e(?:ax|bx|cx|dx|si|di|bp|sp)), dword ptr \[(e(?:ax|bx|cx|dx|si|di|bp|sp))([+-]0x[0-9a-f]+)?\]$', re.I)
CAL_RE = re.compile(r'^dword ptr \[(e(?:ax|bx|cx|dx|si|di|bp|sp))(\s*[+]?\s*(?:0x)?[0-9a-f]+)?\]$', re.I)
IMM = re.compile(r'^0x[0-9a-f]+$')
def off(s):
    if not s: return 0
    s = s.strip().lstrip('+').strip()
    return int(s, 16)
for a, bs, mn, op in ROWS:
    if mn == 'call':
        m = CAL_RE.match(op)
        if m: calls.append((a, m.group(1).lower(), off(m.group(2))))
    if mn != 'mov' or ',' not in op: continue
    lhs, rhs = [x.strip() for x in op.rsplit(',', 1)]
    if IMM.match(rhs):
        m = ST_RE.match(lhs)
        if m and int(rhs, 16) in VTS:
            stores[(m.group(1).lower(), off(m.group(2)))].append((a, int(rhs, 16)))
    else:
        m = LD_RE.match(op)
        if m:
            loads[(m.group(2).lower(), off(m.group(3)))].append((a, m.group(1).lower()))

def enc(a):
    i = bisect.bisect_right(RETS, a) - 1
    pr = RETS[i] if i >= 0 else TEXT_LO-1
    s = pr+1
    while s <= a and rd(s, 1) and rd(s, 1)[0] == 0x90: s += 1
    j = bisect.bisect_left(RETS, a)
    return s, (RETS[j] if j < len(RETS) else None), pr

chains = []
loads_by_dest = collections.defaultdict(list)   # load_reg -> [(stack_reg, stack_off, addr)]
for (sr, so), lst in loads.items():
    for la, lr in lst: loads_by_dest[lr].append((sr, so, la))
TB_SET = {t[0] for t in TABLES}
for ca, base_reg, disp in calls:
    if disp % 4 or disp > 24: continue
    cp = bisect.bisect_right(RETS, ca) - 1
    if cp < 0: continue
    for stack_reg, stack_off, la in loads_by_dest.get(base_reg, []):
            if la >= ca: continue
            lp = bisect.bisect_right(RETS, la) - 1
            if lp != cp: continue
            for sa, tb in stores.get((stack_reg, stack_off), []):
                if sa >= la: continue
                sp = bisect.bisect_right(RETS, sa) - 1
                if sp != cp: continue
                if tb in TB_SET and dw(tb + disp) is not None:
                    chains.append((ca, sa, la, tb, disp, dw(tb + disp), cp))

emit('STORES_BASE %d LOADS_BASE %d CALLS %d CHAINS %d' % (
    sum(len(v) for v in stores.values()), sum(len(v) for v in loads.values()), len(calls), len(chains)))
for c in sorted(set(chains)):
    emit('LEAD_CHAIN call=0x%x store=0x%x load=0x%x table=0x%x slot=%d owner=0x%x window_prev_ret=0x%x' % c)
ck('CHAIN_VERDICT_H1', len(chains) >= 1, str(len(chains)))
ck('CHAIN_SPECIFIC_5D001C', any(c[0] == 0x5d001c and c[3] == 0x7eeb14 and c[4] == 8 for c in chains),
   'call=0x5d001c table=0x7eeb14 slot=2')
ck('CHAIN_BYTES_STORE', rd(0x5cf987, 7).hex() == 'c7450014eb7e00', rd(0x5cf987, 7).hex())
ck('CHAIN_BYTES_LOAD', rd(0x5d0012, 3).hex() == '8b5500', rd(0x5d0012, 3).hex())
ck('CHAIN_BYTES_CALL', rd(0x5d001c, 3).hex() == 'ff5208', rd(0x5d001c, 3).hex())
ck('CHAIN_VALUE', dw(0x7eeb14+8) == 0x5d0ec0, hx(dw(0x7eeb14+8)))
# negative control: fake table cannot appear in any chain
fake_in = [c for c in chains if c[3] == FAKE or c[5] == FAKE]
ck('CTRL_FAKE_ZERO', not fake_in, str(len(fake_in)))
# positive control: real store 0x5cbd8d c70638e97e00 recovered as a table-base store
pos = [x for v in stores.values() for x in v if x[0] == 0x5cbd8d and x[1] == 0x7ee938]
ck('CTRL_POS_STORE', len(pos) == 1, str(pos))

# Card B independent floor recompute
t = ast.parse(GATE_B.decode('utf-8'))
pins = None; mx = None; freeze = None; gver = None
for node in t.body:
    if isinstance(node, ast.Assign):
        for tgt in node.targets:
            nm = getattr(tgt, 'id', '')
            if nm == 'C16_FLOORS': pins = ast.literal_eval(node.value)
            if nm == 'C16_UNPINNED_MAX': mx = ast.literal_eval(node.value)
            if nm == 'FREEZE_SHA256': freeze = ast.literal_eval(node.value)
            if nm == 'GATE_VER': gver = ast.literal_eval(node.value)
s = open(R14, 'rb').read().decode('utf-8')
secs = {}; cur = None; buf = []
for l in s.split('\n'):
    m = re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None: secs[cur] = '\n'.join(buf)
        cur = int(m.group(1)); buf = [l]
    elif cur is not None: buf.append(l)
if cur is not None: secs[cur] = '\n'.join(buf)
sizes = {k: len(v.encode('utf-8')) for k, v in secs.items()}
unp = sorted(set(secs) - set(pins))
bad = sorted(k for k in secs if sizes[k] < pins.get(k, 0))
ck('GATE_BASELINE_FAIRS', bad == [348, 350] and len(unp) == 48 and mx == 2,
   'bad=%s unpinned=%d max=%d' % (bad, len(unp), mx))
ck('GATE_SIZES_348_350', sizes[348] == 13706 and sizes[350] == 12664,
   '348=%d 350=%d' % (sizes[348], sizes[350]))
newpins = dict(pins)
newpins[348] = sizes[348]
newpins[350] = sizes[350]
for k in unp: newpins[k] = sizes[k]
newnorm = '\n'.join('%d:%d' % (k, newpins[k]) for k in sorted(newpins))
newsha = hashlib.sha256(newnorm.encode()).hexdigest()
ck('GATE_NEWSHA', newsha == '855db998d42e03ac8bf2ffab3ee289c4856b0f7b9da394289cce911fe93e8754', newsha)
ck('GATE_NEW_BAD_ZERO', not [k for k in secs if sizes[k] < newpins.get(k, 0)])
ck('GATE_NEW_UNPINNED_ZERO', not (set(secs) - set(newpins)))
ck('GATE_FREEZE_UNCHANGED', freeze == '5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61')
ck('GATE_VER_UNCHANGED', gver == 'R166')

emit('TOTAL %d/%d PASS' % (sum(CHK), len(CHK)))
open(OUT, 'w').write('\n'.join(RES)+'\n')
sys.exit(0 if all(CHK) else 1)
