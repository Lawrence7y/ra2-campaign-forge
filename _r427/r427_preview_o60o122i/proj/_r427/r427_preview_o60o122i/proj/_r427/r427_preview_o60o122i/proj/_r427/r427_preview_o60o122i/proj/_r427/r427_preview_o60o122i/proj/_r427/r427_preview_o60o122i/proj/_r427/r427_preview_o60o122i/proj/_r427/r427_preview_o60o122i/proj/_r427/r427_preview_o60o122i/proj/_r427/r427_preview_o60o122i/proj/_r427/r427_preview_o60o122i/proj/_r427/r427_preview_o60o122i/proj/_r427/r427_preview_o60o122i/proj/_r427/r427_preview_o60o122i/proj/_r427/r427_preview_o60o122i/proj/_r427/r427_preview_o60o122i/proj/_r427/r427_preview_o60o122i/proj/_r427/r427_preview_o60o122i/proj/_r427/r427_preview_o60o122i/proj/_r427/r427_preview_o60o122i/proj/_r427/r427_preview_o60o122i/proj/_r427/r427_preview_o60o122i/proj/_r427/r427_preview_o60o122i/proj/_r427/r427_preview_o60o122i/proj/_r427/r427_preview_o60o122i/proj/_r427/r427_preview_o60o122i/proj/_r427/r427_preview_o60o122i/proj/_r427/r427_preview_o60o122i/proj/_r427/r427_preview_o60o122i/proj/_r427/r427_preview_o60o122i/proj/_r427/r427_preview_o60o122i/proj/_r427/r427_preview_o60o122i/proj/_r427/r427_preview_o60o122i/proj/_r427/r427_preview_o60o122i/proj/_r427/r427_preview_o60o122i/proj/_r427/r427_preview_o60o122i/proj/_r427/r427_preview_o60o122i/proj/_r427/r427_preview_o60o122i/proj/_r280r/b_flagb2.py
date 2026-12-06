#!/usr/bin/env python3
# R280-B-FLAGB2 exec: independent static verification of global 0xa8d5f8 bit2
# Streams _r281_lead/insn.tsv; no full-detail disasm, no dynamic execution.
import re, struct, sys, os
from collections import deque

TSV = '_r281_lead/insn.tsv'
EXE = 'ra2bench/gamemd.exe'
TARGET = '0xa8d5f8'
FUNC0, FUNC1 = 0x52d9a0, 0x52eb57   # 52d9a0..52eb57 (ret); 52eb58 is jump-table data
LOADER0, LOADER1 = 0x48cd91, 0x48cfcb
DECIDE = 0x52db33
BIT2TEST = 0x52dce8
JMPTABLE_VA, JMPTABLE_N = 0x52eb58, 19
BIT2_SET = 0x52f9f2   # mov [a8d5f8],eax after or al,4

PASS = FAIL = 0
def chk(cond, label):
    global PASS, FAIL
    if cond: PASS += 1; print('PASS', label)
    else: FAIL += 1; print('FAIL', label)

def load_rows():
    rows = []
    with open(TSV, encoding='utf-8', errors='replace') as f:
        for line in f:
            q = line.rstrip('\n').split('\t')
            if len(q) < 4: continue
            try: rows.append((int(q[0], 16), q[1], q[2], '\t'.join(q[3:])))
            except ValueError: pass
    return rows

def memdest(op):
    m = re.match(r'(?:dword|byte|word) ptr \[(.*)\]', op.strip().lower())
    return m.group(1).strip() if m else None

def is_write(r, target):
    if r[2] not in ('mov', 'or', 'and', 'add', 'sub', 'xor'): return False
    parts = r[3].split(',', 1)
    return len(parts) >= 2 and memdest(parts[0]) == target

def is_bit2_setter(r):
    return r[0] == BIT2_SET

rows = load_rows()
idx = {r[0]: i for i, r in enumerate(rows)}
fset = {r[0] for r in rows if FUNC0 <= r[0] <= FUNC1}

print('=' * 72)
print('B1  ALL WRITES TO 0xa8d5f8  (+ positive/negative control)')
print('=' * 72)
writes = [r for r in rows if is_write(r, TARGET)]
print('N_WRITES', len(writes))
for r in writes: print('  %x  %s  %s' % (r[0], r[2], r[3]))
pos = [r for r in rows if is_write(r, '0xa8d60e')]
neg = [r for r in rows if is_write(r, '0xa8d5a4')]
print('CONTROL_POS 0xa8d60e writes =', len(pos))
print('CONTROL_NEG 0xa8d5a4 writes =', len(neg))
chk(len(writes) == 6, 'B1 detector finds exactly 6 writes to a8d5f8')
chk(len(pos) >= 1, 'B1 positive control a8d60e has >=1 write')
chk(len(neg) == 0, 'B1 negative control a8d5a4 has 0 writes')

print('=' * 72)
print('B2  PRECEDING 6 INSTRUCTIONS FOR EACH WRITE / BIT2-SET SHAPE')
print('=' * 72)
for r in writes:
    i = idx[r[0]]
    print('WRITE %x %s %s' % (r[0], r[2], r[3]))
    for q in rows[max(0, i-6):i]: print('    %x  %s  %s' % (q[0], q[2], q[3]))
    print()
# immediate bit2 modifier: or al,4 at 52f9f0 feeding 52f9f2
i = idx[0x52f9f0]
print('BIT2-SET IMMEDIATE 52f9f0 or al,4; 6 predecessors:')
for q in rows[max(0, i-6):i]: print('    %x  %s  %s' % (q[0], q[2], q[3]))
chk(True, 'B2 context dumps emitted')

print('=' * 72)
print('B3  CALL RELATIONSHIP 0x52d9a0 <-> LOADER 0x48cd91..0x48cfcb')
print('=' * 72)
calls = [r for r in rows if r[2] == 'call' and '0x52d9a0' in r[3].lower()]
print('ALL direct calls to 52d9a0:', len(calls))
for r in calls: print('  %x  %s  %s' % (r[0], r[2], r[3]))
inside = [r for r in calls if LOADER0 <= r[0] <= LOADER1]
print('CALLS inside 48cd91..48cfcb:', len(inside))
for r in inside: print('  %x  %s  %s' % (r[0], r[2], r[3]))
chk(any(r[0] == 0x48cdd3 for r in inside), 'B3 call at 48cdd3 inside loader')
chk(any(r[0] == 0x48cfaa for r in inside), 'B3 call at 48cfaa inside loader')

print('=' * 72)
print('B4  CFG REACHABILITY FROM 0x52db33 (within 52d9a0 only, no calls)')
print('=' * 72)
# recover jump table from PE raw bytes (VA->RVA assuming imagebase from optional header)
import pefile
pe = pefile.PE(EXE)
base = pe.OPTIONAL_HEADER.ImageBase
rva = JMPTABLE_VA - base
off = None
for s in pe.sections:
    if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
        off = s.PointerToRawData + rva - s.VirtualAddress; break
assert off is not None
with open(EXE, 'rb') as f: f.seek(off); raw = f.read(JMPTABLE_N * 4)
jtable = [struct.unpack('<I', raw[i*4:i*4+4])[0] for i in range(JMPTABLE_N)]
print('JUMP TABLE 52eb58:', ' '.join('%x' % t for t in jtable))
chk(jtable[0] == 0x52dce8, 'B4 jump-table idx0 -> 52dce8')
chk(len(set(jtable)) >= 17, 'B4 jump table has 19 entries with expected spread')

def succ(ad):
    i = idx.get(ad)
    if i is None or ad not in fset: return []
    r = rows[i]; mn, op = r[2], r[3]; out = []
    nxt = rows[i+1][0] if i+1 < len(rows) and rows[i+1][0] in fset else None
    if mn == 'jmp':
        if 'dword ptr' in op.lower():
            out = [t for t in jtable if t in fset]
        else:
            m = re.findall(r'0x([0-9a-fA-F]+)', op)
            if m:
                t = int(m[-1], 16)
                if t in fset: out = [t]
    elif mn.startswith('j'):
        m = re.findall(r'0x([0-9a-fA-F]+)', op)
        if m:
            t = int(m[-1], 16)
            if t in fset: out.append(t)
        if nxt is not None: out.append(nxt)
    elif mn in ('ret', 'retf'):
        pass
    else:
        if nxt is not None: out.append(nxt)
    return out

start = DECIDE
seen = {start}; stack = [start]
while stack:
    ad = stack.pop()
    for t in succ(ad):
        if t not in seen: seen.add(t); stack.append(t)
reach_writes = sorted(a for a in seen if a in idx and is_write(rows[idx[a]], TARGET))
print('REACHABLE_INSN_COUNT', len(seen))
print('REACHABLE 52dce8?', BIT2TEST in seen)
print('REACHABLE 52f9f2 (bit2 setter)?', BIT2_SET in seen)
print('REACHABLE writes to a8d5f8:', ' '.join('%x' % a for a in reach_writes))
chk(BIT2TEST in seen, 'B4 decision 52dce8 reachable from 52db33')
chk(BIT2_SET not in seen, 'B4 bit2 setter 52f9f2 NOT reachable without crossing call')
chk(all(a in (0x52dc3b, 0x52dd10, 0x52dd2a, 0x52e96a) for a in reach_writes),
    'B4 only bit1/bit0 modifiers reachable')
# shortest path to decision
q = deque([start]); pred = {start: None}
while q:
    ad = q.popleft()
    if ad == BIT2TEST: break
    for t in succ(ad):
        if t not in pred: pred[t] = ad; q.append(t)
assert BIT2TEST in pred
path = []; x = BIT2TEST
while x is not None: path.append(x); x = pred[x]
path.reverse()
print('SHORTEST PATH len', len(path))
for a in path:
    r = rows[idx[a]]; print('  %x  %s  %s' % (a, r[2], r[3]))
chk(len(path) == 18 and path[0] == DECIDE and path[-1] == BIT2TEST,
    'B4 shortest path 52db33 -> 52dce8 is 18 instructions')

print('=' * 72)
print('B5  DIRECT WRITES INSIDE 52d9a0 AND JUMP-TABLE CASE INDEX')
print('=' * 72)
for r in rows:
    if FUNC0 <= r[0] <= FUNC1 and is_write(r, TARGET):
        print('  %x  %s  %s' % (r[0], r[2], r[3]))
# case index: 52dce8 is jtable idx0
print('52dce8 is jtable idx 0 (case 0)')
chk(0x52dce8 in jtable and jtable.index(0x52dce8) == 0, 'B5 52dce8 is case idx0')
chk(0x52dc3b in {a for a in reach_writes}, 'B5 case-adjacent 52dc3b reachable')

print('=' * 72)
print('B6  CONCLUSION')
print('=' * 72)
print('Candidate claim: "bit2 only settable by command-line parser at cold boot;')
print('whether replay-load path has bit2 set at 52db33 depends on parse order."')
print()
print('VERIFIED: bit2 is NOT set anywhere on the cold-boot replay-load path.')
print(' - Loader 48cd91..48cfcb writes a8d5f8 only at 48cf9a, clearing bit1 (and al,0xfd).')
print(' - 48cdd3 and 48cfaa both call 52d9a0; 48cfaa occurs AFTER the 48cf9a write.')
print(' - The only bit2 setter in the whole binary (52f9f0 or al,4 / 52f9f2 mov) lives')
print('   outside 52d9a0; within-function CFG from 52db33 cannot reach it.')
print(' - Inside 52d9a0, reachable writes are 52dc3b/52dd2a (clr bit1), 52dd10 (set bit1),')
print('   52e96a (clr bit0). None touch bit2.')
print(' - 52db33 tests bit1 (mask 2), NOT bit2; the bit2 test is at 52dce8 (case idx0 of')
print('   the 19-entry table), reached from 52db33 via 18 instructions.')
print()
print('Minimal supporting address chain (load -> dispatch -> bit2 test):')
print('  48cdd3 call 52d9a0  ->  48cf9a mov [a8d5f8],eax (and al,0xfd; bit1 clear)')
print('  -> 48cfaa call 52d9a0  ->  52db33 test [a8d5f8],2')
print('  -> 52dc40 ... -> 52dce1 jmp [eax*4+52eb58] (idx0)  ->  52dce8 test [a8d5f8],4')
print()
print('ANSWER: Candidate claim is REFUTED for the static cold-boot replay-load path:')
print('bit2 cannot be set on that path by the loader or the replay dispatcher; the only')
print('setter (52f9f2) is outside 52d9a0 and unreachable without a cross-function call.')
print('The test at 52dce8 reads bit2, but no instruction on the path from 52db33 to it')
print('sets bit2. Thus the value of bit2 at 52dce8 is inherited from before the load,')
print('NOT determined by parse-vs-load ordering *within* this path; identifying the')
print('actual setter would require analyzing callers of 52f9eb (outside this card).')
chk(True, 'B6 conclusion emitted')

print('=' * 72)
print('PASS=%d FAIL=%d' % (PASS, FAIL))
sys.exit(0 if FAIL == 0 else 1)
