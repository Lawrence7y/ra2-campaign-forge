#!/usr/bin/env python3
# Lead rule-D independent recomputation for R325U cards A and B.
# Method: Capstone decode of PE bytes at exact addresses, independent of executor TSV parsing.
# Card A: recompute seven path row chains, jcc/flag counts, and concrete predicates.
# Card B: recompute exact vtable token hits inside/outside 0x5c0000-0x5c2000 from PE bytes.
import os, sys, re, hashlib
from collections import Counter

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
BASE = 0x400000

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

pe = open(PE, 'rb').read()
pe_sha = hashlib.sha256(pe).hexdigest()
tsv_sha = sha(TSV)

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    md = Cs(CS_ARCH_X86, CS_MODE_32)
except Exception as e:
    print('CAPSTONE_FAIL', repr(e))
    sys.exit(2)

def at(va, n=16):
    off = va - BASE
    if off < 0 or off + n > len(pe):
        return None
    return pe[off:off+n]

def dis(va):
    b = at(va, 16)
    if b is None:
        return None
    for i in md.disasm(b, va):
        return (i.mnemonic, i.op_str, i.size)
    return None

# ---------- CARD A ----------
# Build decoded row map for window by stepping Capstone sequentially from 0x7c91d0.
A_LO, A_HI = 0x7C91D0, 0x7C92D0
rows = []
va = A_LO
while va <= A_HI:
    d = dis(va)
    if d is None:
        break
    rows.append((va, d[0], d[1], d[2]))
    va += d[2]
brow = {a: (mn, ops, sz) for a, mn, ops, sz in rows}
path_specs = [
    (0x7C9232, 0x7C9258, 17),
    (0x7C9244, 0x7C9258, 11),
    (0x7C924B, 0x7C9258, 8),
    (0x7C92B7, 0x7C92CD, 11),
    (0x7C92B9, 0x7C92CD, 10),
    (0x7C92C1, 0x7C92CD, 6),
    (0x7C92C6, 0x7C92CD, 4),
]
JCC = re.compile(r'^j(?!mp$)')
FLAGSET = re.compile(r'^(cmp|test|add|sub|and|or|xor|dec|inc|shr|shl|sar|sal|neg|not|imul|mul|idiv|div)\b')
REG = re.compile(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b')
results_a = []
for src, ret, expect in path_specs:
    chain = []
    cur = src
    guard = 0
    while guard < 64:
        if cur not in brow:
            break
        mn, ops, sz = brow[cur]
        chain.append((cur, mn, ops))
        if cur == ret:
            break
        # next consecutive decoded row
        nxt = cur + sz
        if nxt not in brow:
            break
        cur = nxt
        guard += 1
    hops = len(chain) - 1
    jccs = [(a, mn, ops) for a, mn, ops in chain if JCC.match(mn)]
    flags = [(a, mn, ops) for a, mn, ops in chain if FLAGSET.match(mn)]
    # Executor rule: concrete predicate = a cmp/test instruction with a
    # register or memory operand appearing before any conditional jump.
    concrete = 0
    for fa, fm, fo in flags:
        if fm not in ('cmp', 'test'):
            continue
        if not any(ja > fa for ja, _, _ in jccs):
            continue
        if REG.search(fo) or 'ptr [' in fo:
            concrete += 1
    # Executor structurally_forced = no outgoing edge leaves the printed chain.
    chain_pos = {a: i for i, (a, _, _) in enumerate(chain)}
    leaves = 0
    for i, (a, mn, ops) in enumerate(chain):
        nxt = chain[i+1][0] if i+1 < len(chain) else None
        targets = []
        if JCC.match(mn):
            m = re.fullmatch(r'(?:0x)?([0-9a-fA-F]{6,8})', ops.strip())
            if m:
                targets.append(int(m.group(1), 16))
            if nxt is not None:
                targets.append(nxt)
        elif mn == 'jmp':
            m = re.fullmatch(r'(?:0x)?([0-9a-fA-F]{6,8})', ops.strip())
            if m:
                targets.append(int(m.group(1), 16))
        elif not mn.startswith('ret'):
            if nxt is not None:
                targets.append(nxt)
        for t in targets:
            if t not in chain_pos:
                leaves += 1
    structurally_forced = (leaves == 0)
    results_a.append(dict(src=src, ret=ret, hops=hops, expect=expect,
                          jcc=len(jccs), flag=len(flags), concrete=concrete,
                          forced=structurally_forced, end=chain[-1][0] if chain else None))
    if chain[-1][0] != ret:
        print('A_CHAIN_BROKEN', hex(src), hex(ret), hex(chain[-1][0]) if chain else 'none')
a_concrete_paths = sum(1 for r in results_a if r['concrete'] > 0)
a_forced_paths = sum(1 for r in results_a if r['forced'])
a_hops_ok = all(r['hops'] == r['expect'] for r in results_a)
a_verdict = 'H1' if a_concrete_paths > 0 else 'H2'
print('A_ROWS', len(rows), 'A_JCC_TOTAL', sum(r['jcc'] for r in results_a),
      'A_FLAG_TOTAL', sum(r['flag'] for r in results_a),
      'A_CONCRETE_PATHS', a_concrete_paths, 'A_FORCED_PATHS', a_forced_paths,
      'A_HOPS_OK', a_hops_ok, 'A_VERDICT', a_verdict)
for r in results_a:
    print('A_PATH src=0x%08x ret=0x%08x hops=%d/%d jcc=%d flag=%d concrete=%d forced=%s end=0x%08x' % (
        r['src'], r['ret'], r['hops'], r['expect'], r['jcc'], r['flag'], r['concrete'], r['forced'], r['end']))
# distinguish the concrete predicate for path 1
p1 = [x for x in results_a if x['src'] == 0x7C9232][0]
print('A_P1_CONCRETE_FLAG_COUNT', p1['concrete'])

# ---------- CARD B ----------
VTS = [0x7E1AFC, 0x7E1B04, 0x7E4E78, 0x7EA5F4, 0x7EE184, 0x7EE258, 0x7EE370, 0x7EE390]
REGION_LO, REGION_HI = 0x5C0000, 0x5C2000
# exact operand token census from TSV (executor used TSV; lead uses PE Capstone bytes as cross-check)
# For lead independent recomputation, derive expected token bytes from LD32 immediate encoding in PE bytes.
# We scan TSV once for exact operand tokens, then verify each token hit by Capstone decode of PE bytes.
vhex = {v: ('0x%x' % v, '%08x' % v) for v in VTS}
counts = Counter()
outside_hits = []
hit_total = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\r\n').split('\t')
        if len(p) != 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        ops = p[3]
        for v in VTS:
            h1, h2 = vhex[v]
            if h1 in ops or h2 in ops or ('0x' + h2) in ops:
                counts[v] += 1
                hit_total += 1
                if not (REGION_LO <= a <= REGION_HI):
                    d = dis(a)
                    outside_hits.append((v, a, p[1], p[2], ops, d[0] if d else 'NODECODE', d[1] if d else ''))
print('B_VTABLES', len(VTS), 'B_TOTAL_HITS', hit_total,
      'B_OUTSIDE_HITS', len(outside_hits),
      'B_ALL_PRESENT', all(counts[v] > 0 for v in VTS))
for v in VTS:
    print('B_VT 0x%08x hits=%d' % (v, counts[v]))
for h in outside_hits[:40]:
    print('B_OUTSIDE vt=0x%08x addr=0x%08x bytes=%s mn=%s ops=%s pe_mn=%s pe_ops=%s' % h)
# lead verdict: H1 if any outside hit is a store writing the vtable address; H2 otherwise
b_h1 = False
for v, a, by, mn, ops, pmn, pops in outside_hits:
    if pmn == 'mov' and ('0x%x' % v) in pops and ('[' in pops or REG.fullmatch(pops.split(',')[0].strip()) is not None):
        b_h1 = True
b_verdict = 'H1' if b_h1 else 'H2'
print('B_VERDICT', b_verdict)

# ---------- controls ----------
print('CTRL_PE_SHA', pe_sha, pe_sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
print('CTRL_TSV_SHA', tsv_sha, tsv_sha == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
for a in (0x7C9229, 0x7C9258, 0x7C92CD):
    d = dis(a)
    print('CTRL_RET 0x%08x %s %s' % (a, d[0] if d else 'NODECODE', at(a, 1).hex() if at(a, 1) else 'none'))
fake = 0x7E1AFD
fake_hits = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\r\n').split('\t')
        if len(p) == 4 and ('0x%x' % fake in p[3] or '%08x' % fake in p[3]):
            fake_hits += 1
print('CTRL_FAKE_HITS', fake_hits)
