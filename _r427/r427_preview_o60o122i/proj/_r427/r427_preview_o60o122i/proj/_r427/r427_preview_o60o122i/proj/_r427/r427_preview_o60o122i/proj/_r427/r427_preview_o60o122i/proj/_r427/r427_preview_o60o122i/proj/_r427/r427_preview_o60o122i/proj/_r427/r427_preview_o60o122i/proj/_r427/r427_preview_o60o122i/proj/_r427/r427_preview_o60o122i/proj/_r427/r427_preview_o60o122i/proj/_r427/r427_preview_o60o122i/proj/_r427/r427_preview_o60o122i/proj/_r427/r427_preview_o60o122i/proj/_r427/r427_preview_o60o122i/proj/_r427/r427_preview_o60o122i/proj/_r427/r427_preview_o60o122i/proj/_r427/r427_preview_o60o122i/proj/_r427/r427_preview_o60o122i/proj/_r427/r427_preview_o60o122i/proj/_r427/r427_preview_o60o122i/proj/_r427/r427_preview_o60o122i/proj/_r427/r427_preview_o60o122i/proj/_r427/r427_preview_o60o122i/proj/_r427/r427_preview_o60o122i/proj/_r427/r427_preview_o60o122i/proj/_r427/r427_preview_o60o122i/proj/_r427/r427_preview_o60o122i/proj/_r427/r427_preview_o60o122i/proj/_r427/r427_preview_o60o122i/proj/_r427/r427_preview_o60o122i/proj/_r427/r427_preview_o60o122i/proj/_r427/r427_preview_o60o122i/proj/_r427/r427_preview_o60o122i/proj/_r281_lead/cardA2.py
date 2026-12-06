import sys
import re
import bisect
import collections
from collections import deque

sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, txt

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
BASE = 0xb07e80
PREV_GLOBAL = 0xb07dc8
ELEM = 0x38
PER_ROW = 0x3c
RECORDS = 4

PASS_N = 0
FAIL_N = 0

def check(cond, label):
    global PASS_N, FAIL_N
    if cond:
        PASS_N += 1
        print('PASS', label)
    else:
        FAIL_N += 1
        print('FAIL', label)

def hx(v):
    return '0x%x' % v

def dis_lines(va, n):
    return ['%s\t%s\t%s\t%s' % (x[0], x[1], x[2], x[3]) for x in txt(va, n)]

def raw_at(va, nbytes):
    b = rd(va, nbytes)
    return None if b is None else b.hex()

print('R281-A-SEC2 evidence')
print('input', TSV)

# Single streaming pass over the prepared full .text instruction dump.
b07_hits = []
ca_hits = []
all_rows = []
starts = [0x401000]
ret_pending = False
ca_re = re.compile(r'(?:^|[, ])0xca$')
mov3864_re = re.compile(r'^(\w+),\s*dword ptr\s*\[[^\]]*\+\s*0x(38|3c)\]$')
imul3864_re = re.compile(r'^(\w+),\s*(\w+),\s*0x(38|3c)$')
cmp3864_re = re.compile(r'^(\w+),\s*0x(38|3c)$')
prev = deque(maxlen=4)
t4_pairs = []
combo_counts = collections.Counter()

with open(TSV, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        va = int(p[0], 16)
        fields = (va, p[1], p[2], p[3])
        all_rows.append(fields)

        if p[2] in ('ret', 'retf', 'iret', 'iretd'):
            ret_pending = True
        elif ret_pending:
            if p[2] not in ('nop', 'int3'):
                starts.append(va)
                ret_pending = False

        if 'b07e80' in p[3].lower():
            b07_hits.append(fields)

        if p[2] in ('mov', 'movzx', 'cmp', 'add') and ca_re.search(p[3]):
            ca_hits.append(fields)

        op, mn = p[3], p[2]
        cur = None
        const = None
        reg = None
        if mn == 'imul':
            m = imul3864_re.match(op)
            if m and m.group(1) == m.group(2):
                cur, const, reg = 'imul', m.group(3), m.group(1)
        elif mn == 'cmp':
            m = cmp3864_re.match(op)
            if m:
                cur, const, reg = 'cmp', m.group(2), m.group(1)
        if cur is not None:
            for q in reversed(prev):
                if q[2] != 'mov':
                    continue
                mm = mov3864_re.match(q[3])
                if mm and mm.group(1) == reg:
                    combo_counts[(mm.group(2), const)] += 1
                    gap = prev.maxlen - 1 - list(prev).index(q)
                    if mm.group(2) == '38' and const == '3c':
                        t4_pairs.append((q, fields, cur, gap))
                    break
        prev.append(fields)

def bytes_in(lo, hi):
    return ''.join(f[1] for f in all_rows if lo <= f[0] <= hi)

# T1: two independent stride/counter byte chains.
print('\n=== T1 stride and row-count evidence ===')
stride_a_va, stride_a_n = 0x6a650b, 0x15
stride_b_va, stride_b_n = 0x6a8284, 0x1c
counter_a_va, counter_a_n = 0x6a650b, 0x25
counter_b_va, counter_b_n = 0x6a68f0, 0x28
for label, va, n in [
    ('stride-chain-A', stride_a_va, stride_a_n),
    ('stride-chain-B', stride_b_va, stride_b_n),
    ('counter-A', counter_a_va, counter_a_n),
    ('counter-B', counter_b_va, counter_b_n),
]:
    print('%s %s bytes=%s' % (label, hx(va), raw_at(va, n)))
    for line in dis_lines(va, n):
        print('  ' + line)

stride_a = raw_at(stride_a_va, stride_a_n) or ''
stride_b = raw_at(stride_b_va, stride_b_n) or ''
counter_a = bytes_in(0x6a650b, 0x6a652f)
counter_b = bytes_in(0x6a68f0, 0x6a6917)
check('6bc03c' in stride_a and '8d0cc500000000' in stride_a and '2bc8' in stride_a and '8d14cd807eb000' in stride_a,
      'T1 stride chain A contains imul 0x3c, x8, sub x1, then x8+base')
check('8d0440' in stride_b and '8d1480' in stride_b and '8d0497' in stride_b and '8d14c500000000' in stride_b and '2bd0' in stride_b and '8d04d5807eb000' in stride_b,
      'T1 stride chain B independently produces x7 then x8+base')
check('6bc03c' in counter_a and '83fe3c' in counter_a and '7cd7' in counter_a,
      'T1 counter A has imul 0x3c, cmp 0x3c, jl')
check('6bc03c' in counter_b and '83fb3c' in counter_b and '7cd7' in counter_b,
      'T1 counter B independently has imul 0x3c, cmp 0x3c, jl')

row_bytes = ELEM * PER_ROW
total_bytes = row_bytes * RECORDS
delta = BASE - PREV_GLOBAL
print('derived element_bytes=%d=%s row_bytes=%d*%d=%d=%s total_bytes=%d*%d=%d=%s' % (
    ELEM, hx(ELEM), PER_ROW, ELEM, row_bytes, hx(row_bytes), RECORDS, row_bytes, total_bytes, hx(total_bytes)))
print('global relation %s - %s = %d = %s; not byte-adjacent, and delta is less than one %s-byte row' % (
    hx(BASE), hx(PREV_GLOBAL), delta, hx(delta), hx(row_bytes)))
check(row_bytes == 0xd20 and total_bytes == 0x3480 and delta == 0xb8,
      'T1 arithmetic row=0xd20 total=0x3480 delta=0xb8')

# T2: all b07e80 operand sites, grouped by inferred function start.
print('\n=== T2 all operand sites containing 0xb07e80 ===')
print('total_sites=%d; all sites are listed below. Function starts inferred as first non-nop/int3 after ret.' % len(b07_hits))
groups = collections.defaultdict(list)
for fields in b07_hits:
    gi = bisect.bisect_right(starts, fields[0]) - 1
    groups[starts[gi]].append(fields)
for st in sorted(groups):
    print('function %s sites=%d' % (hx(st), len(groups[st])))
    for va, rawhex, mn, op in groups[st]:
        kind = 'address-load imm-to-reg' if mn == 'mov' and op.lower().endswith('0xb07e80') else 'base+scaled-index address calc' if mn == 'lea' else 'other'
        print('  %s\t%s\t%s\t%s\t%s' % (hx(va), rawhex, mn, op, kind))
check(len(b07_hits) == 27, 'T2 insn.tsv has exactly 27 operand sites containing 0xb07e80')
check(sum(1 for x in b07_hits if x[2] == 'mov') == 2 and sum(1 for x in b07_hits if x[2] == 'lea') == 25,
      'T2 all sites are 2 mov reg,imm address loads and 25 lea base+scaled-index calculations')

# T3: same-element writes in function 0x6a8220, plus all exact 0xca immediates.
print('\n=== T3 writes in function 0x6a8220 over 0x200 bytes ===')
win = txt(0x6a8220, 0x200)
writes = []
for va, rawhex, mn, op in win:
    if 0x6a8299 <= va < 0x6a832a and mn == 'mov' and op.startswith('dword ptr [eax +'):
        writes.append((va, rawhex, op))
for va, rawhex, op in writes:
    print('%s\t%s\tmov %s' % (hx(va), rawhex, op))
offsets = sorted(int(m.group(1), 16) for _, _, op in writes for m in [re.match(r'dword ptr \[eax \+ (0x[0-9a-f]+)\]', op)] if m)
print('same-element write offsets=%s' % ', '.join(hx(x) for x in offsets))
check(offsets == [0xc, 0x10, 0x14, 0x18, 0x24, 0x2c, 0x30],
      'T3 element write offsets are 0xc,0x10,0x14,0x18,0x24,0x2c,0x30')
check(any(va == 0x6a82a0 and rawhex == 'c74024ca000000' and op.startswith('dword ptr [eax + 0x24]') for va, rawhex, op in writes),
      'T3 0x6a82a0 writes 0xca to element +0x24 with bytes c74024ca000000')

print('\n=== T3 exact 0xca immediate sites in .text ===')
print('count=%d; matching rule: mnemonic in mov/movzx/cmp/add and operand ends with exact 0xca' % len(ca_hits))
for va, rawhex, mn, op in ca_hits:
    print('%s\t%s\t%s\t%s' % (hx(va), rawhex, mn, op))
    print('  context bytes %s' % raw_at(max(0x401000, va - 0x10), 0x20))
    for line in dis_lines(max(0x401000, va - 0x10), 0x20):
        print('    ' + line)
check(len(ca_hits) == 5, 'T3 insn.tsv has exactly 5 exact 0xca immediate sites in mov/movzx/cmp/add')
print('classification: 0x6a82a0 is a status value written to element +0x24; 0x5deb93 and 0x792478 are unsigned index upper bounds before jump-table dispatch; 0x7d166c is the upper end of id range [0xbc,0xca]; 0x48ccb0 is an isolated linear-scan mov dl,0xca and does not behave as a row bound or row length.')
check(raw_at(0x5deb93, 4) in ('3dca0000', '3dca000000') and raw_at(0x792478, 4) in ('3dca0000', '3dca000000') and raw_at(0x7d166c, 6) == '81f9ca000000',
      'T3 0xca classification is backed by cmp bytes 3dca0000, 3dca0000, 81f9ca000000')

# T4: record +0x38 loads feeding imul 0x3c or cmp 0x3c.
print('\n=== T4 loads from [X+0x38] feeding imul/cmp 0x3c ===')
print('positive_pairs=%d' % len(t4_pairs))
direct = 0
for q, r, cur, gap in t4_pairs:
    if gap == 0:
        direct += 1
    print('%s\t%s\tmov %s => %s\t%s\t%s %s\tgap=%d' % (
        hx(q[0]), q[1], q[3], hx(r[0]), r[1], r[2], r[3], gap))
print('direct-next pairs=%d; nearest-register window is at most 4 instructions' % direct)
print('combo_counts (load_offset, compared_or_imul_const)=%s' % dict(combo_counts))
pos38 = combo_counts.get(('38', '3c'), 0)
neg1 = combo_counts.get(('38', '38'), 0)
neg2 = combo_counts.get(('3c', '3c'), 0)
neg3 = combo_counts.get(('3c', '38'), 0)
print('positive 0x38-load + 0x3c-constant=%d; negative controls 0x38+0x38=%d, 0x3c+0x3c=%d, 0x3c+0x38=%d' % (pos38, neg1, neg2, neg3))
print('interpretation: +0x38 is a row index because it is multiplied by 0x3c to select a row start; the inner element counter is the operand compared with 0x3c, not the +0x38 field.')
check(pos38 >= 17 and neg1 == 0 and neg2 == 0 and neg3 == 0,
      'T4 positive 17 row-index matches and zero controls after swapping 0x38/0x3c')
check(any(q[0] == 0x6a6508 and r[0] == 0x6a650b for q, r, _, _ in t4_pairs),
      'T4 includes anchor pair 0x6a6508 8b4538 -> 0x6a650b 6bc03c')

print('\n=== summary ===')
print('T1: element step 0x38 is confirmed by two independent x7-then-x8 address chains; each row has 60 elements, row bytes 0xd20, four rows 0x3480; 0xb07e80 is 0xb8 after 0xb07dc8 and not byte-adjacent.')
print('T2: 27 operand sites: 2 direct imm-to-reg address loads and 25 lea base+scaled-index calculations, grouped above.')
print('T3: element writes cover +0xc,+0x10,+0x14,+0x18,+0x24,+0x2c,+0x30; 0xca is a status value at 0x6a82a0 and elsewhere appears as dispatch index/id bounds, not as row size.')
print('T4: +0x38 is the row index because 17 load sites feed imul eax,eax,0x3c; swapped-constant controls give 0 matches.')
print('PASS=%d FAIL=%d' % (PASS_N, FAIL_N))
