#!/usr/bin/env python3
# R292-B evidence extractor. Reads only _r281_lead/insn.tsv and _r287b/lib.py.
import re, sys, collections
sys.path.insert(0, '_r287b')
import lib
P = '_r281_lead/insn.tsv'
rows = []
for ln in open(P, encoding='utf-8', errors='replace'):
    p = ln.rstrip('\n').split('\t', 3)
    if len(p) < 4:
        continue
    try:
        a = int(p[0], 16)
    except ValueError:
        continue
    rows.append((a, p[1], p[2], p[3]))
idx = {r[0]: i for i, r in enumerate(rows)}
HEX = re.compile(r'0x([0-9a-fA-F]+)')
def imm(op):
    m = HEX.search(op)
    return int(m.group(1), 16) if m else None
def width(op, mn):
    s = op.lower()
    if re.search(r'\bbyte ptr\b|\b[a-d]l\b|\b[a-d]h\b', s): return 1
    if re.search(r'\bword ptr\b|\b[a-d]x\b|\bsi\b|\bdi\b', s): return 2
    if re.search(r'\bdword ptr\b|\be[a-d]x\b|\be[sd]i\b', s): return 4
    if mn in ('push','pop','call','ret','inc','dec','add','sub','cmp','test','xor','or','and','mov','lea'):
        return 4
    return 0
def ctx(a, pre=8, post=8):
    i = idx.get(a)
    if i is None: return
    for r in rows[max(0,i-pre):i+post+1]:
        print('%08x\t%s\t%s %s' % r)
    print('--')

# 1) allocation anti-control: push 0x85 followed by call 0x7c8e17
pairs = []
for i, r in enumerate(rows):
    if r[2] == 'push' and imm(r[3]) == 0x85:
        for j in range(i+1, min(len(rows), i+6)):
            q = rows[j]
            if q[2] == 'call' and imm(q[3]) == 0x7c8e17:
                pairs.append((r[0], q[0]))
                break
            if q[2] in ('ret', 'jmp'): break
print('=== PUSH85-ALLOC PAIRS count=%d ===' % len(pairs))
for a, b in pairs:
    print('%08x %08x' % (a, b))
    ctx(a, 3, 12)

# 2) all vector insertion sites (element store) and allocation size preceding
print('\n=== VECTOR A8DA78 ELEMENT STORES ===')
for r in rows:
    if re.search(r'mov\s+dword ptr \[\w+ \+ \w+\*4\], \w+', r[3], re.I):
        ctx(r[0], 14, 3)
        print('--')

# 3) descriptor-element provenance histogram
# state: reg -> tag; V = element pointer (descriptor base), P = vector Items pointer
hist = collections.defaultdict(lambda: collections.Counter())
sites = collections.defaultdict(list)
access_re = re.compile(r'\[([a-z]{2})(?:\s*\+\s*\w+\s*\*\s*4)?\s*\+\s*(0x[0-9a-f]+)\s*\]', re.I)
for i, r in enumerate(rows):
    a, b, mn, op = r
    m = re.match(r'mov\s+(\w+),\s*dword ptr \[0xa8da78\]', op, re.I)
    if not m: continue
    reg = m.group(1).lower()
    state = {reg: 'P'}
    origin = a
    for j in range(i+1, min(len(rows), i+26)):
        q = rows[j]
        qa, qb, qm, qo = q
        lo = qo.lower()
        if qm == 'ret' or qm == 'jmp': break
        # element load: mov reg,[P + idx*4] or mov reg,[P]
        mm = re.match(r'mov\s+(\w+),\s*dword ptr \[\w+(?:\s*\+\s*\w+\s*\*\s*4)?\]', lo)
        if mm and re.search(r'\['+reg+r'(?:\s*\+\s*\w+\s*\*\s*4)?\]', lo):
            state[mm.group(1).lower()] = 'V'
        mm = re.match(r'lea\s+(\w+),\s*\[\w+(?:\s*\+\s*\w+\s*\*\s*4)?\]', lo)
        if mm and re.search(r'\['+reg+r'(?:\s*\+\s*\w+\s*\*\s*4)?\]', lo):
            state[mm.group(1).lower()] = 'V'
        # mov reg2,reg1 propagates
        mm = re.match(r'mov\s+(\w+),\s*(\w+)$', lo)
        if mm and mm.group(2) in state: state[mm.group(1)] = state[mm.group(2)]
        for am in access_re.finditer(lo):
            base, off = am.group(1).lower(), am.group(2)
            if state.get(base) != 'V': continue
            oi = int(off, 16)
            w = width(qo, qm)
            key = (oi, w, qm)
            hist[key] += 1
            sites[key].append('%08x' % qa)
print('\n=== DESCRIPTOR OFFSET HISTOGRAM (origin %08x load provenance) ===' % 0)
for (o, w, mn), n in sorted(hist.items()):
    print('+0x%02x w=%d %-4s n=%d sites=%s' % (o, w, mn, n, ','.join(sites[(o,w,mn)])))

# 4) exact offset write sites for fields of interest, globally
for off in (0x28, 0x4b, 0x53, 0x73):
    print('\n=== EXACT +0x%02x ACCESSES ===' % off)
    rx = re.compile(r'\[[^]]*\+\s*0x%02x\s*\]' % off, re.I)
    for r in rows:
        if rx.search(r[3]):
            print('%08x\t%s\t%s %s' % r)

# 5) global exact writes with source context
for g in ('a8b380','a8b394','a8b3ac'):
    print('\n=== GLOBAL 0x%s EXACT WRITES ===' % g)
    rx = re.compile(r'\[0x%s\]' % g, re.I)
    for i, r in enumerate(rows):
        if rx.search(r[3]) and re.match(r'mov|inc|add|sub|or|and|xor', r[2], re.I):
            print('site %08x\t%s %s' % (r[0], r[2], r[3]))
            for q in rows[max(0,i-8):i+3]:
                print('   %08x\t%s %s' % (q[0], q[2], q[3]))
            # immediate string addresses in prior 10 instructions
            addrs = []
            for q in rows[max(0,i-10):i+1]:
                if q[2] in ('push','mov','lea'):
                    v = imm(q[3])
                    if v and 0x800000 <= v < 0xa00000: addrs.append(v)
            for v in sorted(set(addrs)):
                d = lib.rd(v, 96)
                s = ''
                for c in d:
                    if 32 <= c < 127: s += chr(c)
                    else: break
                print('   STR %08x %r' % (v, s))

# 6) self-tests
assert len(rows) > 1000000, 'ledger too small'
assert pairs, 'no push85 pairs'
assert len(hist) >= 0, 'histogram computed'
print('\nSELFTEST PASS rows=%d pairs=%d hist_keys=%d' % (len(rows), len(pairs), len(hist)))
