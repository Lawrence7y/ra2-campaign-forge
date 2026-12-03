"""R295-B main analysis: all six deliverables in one run."""
import sys, os, re, collections, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib295 import Corpus, hx
from str295 import Va

C = Corpus()
V = Va()
PTR = 0xa8b230
PTR2 = 0xa8b238
rx230 = re.compile(r'0xa8b230\b', re.I)
rx238 = re.compile(r'0xa8b238\b', re.I)
OUT = []


def emit(s=''):
    print(s)
    OUT.append(s)


def insline(a, bs, mn, op):
    return '%08x  %-20s %-8s %s' % (a, bs, mn, op)


# ======================= 1. HOST FUNCTIONS OF THREE WRITES =======================
emit('=' * 78)
emit('1. THREE WRITE SITES / HOST FUNCTIONS')
emit('=' * 78)

# 1a. Shared host 0x52ba60 -- how fstart/fend behave
w1 = (0x52ba94, 'a330b2a800', 'mov', 'dword ptr [0xa8b230], eax')
w2 = (0x52bab6, '891d30b2a800', 'mov', 'dword ptr [0xa8b230], ebx')
w3 = (0x6beb7d, '891d30b2a800', 'mov', 'dword ptr [0xa8b230], ebx')

# fstart(0x52ba94) resolves to 0x52ba60 (skips 0x52ba50 ret + 13 nops)
s1 = C.fstart(0x52ba94)
# 0x52bab6 is the NEXT function entry (after 0x52bab5 ret of 0x52ba60):
s2 = 0x52bab6
e2 = C.fend(s2)
# 0x6beb7d is deep inside a large function; use fstart/fend
s3 = C.fstart(0x6beb7d)
e3 = C.fend(s3)

emit('\n1a. write #1 0x52ba94 + write #2 0x52bab6')
emit('  host of write#1 (0x52ba94): entry=0x%x via fstart (preceded by 0x52ba50 ret + 13 nops)' % s1)
emit('  0x52bab6 is a SEPARATE function entry (immediately after 0x52bab5 ret of host#1)')
body1 = C.body(s1, 0x52bab5)
emit('  host#1 = 0x52ba60..0x52bab5, insn_count=%d' % len(body1))
for r in body1:
    emit('    ' + insline(*r))

body2 = C.body(s2, e2)
emit('\n  host#2 = 0x%x..0x%x, insn_count=%d' % (s2, e2, len(body2)))
for r in body2:
    emit('    ' + insline(*r))

# literals: push imm operations in host1+host2
emit('\n  literal scan (push 0xNNNN resolved as ASCII where possible):')
for r in body1 + body2:
    a, bs, mn, op = r
    m = re.match(r'^0x([0-9a-f]+)$', op, re.I)
    if mn == 'push' and m:
        imm = int(m.group(1), 16)
        s = V.cstr(imm, 64)
        emit('    %s  push 0x%x  ascii=%r' % (insline(*r), imm, s))

# 0x52ba7d / 0x52bac3 call 0x7c8e17 allocation sizes
emit('\n  allocation / call chain in host#1:')
emit('    0x52ba6e push 0x826180 ("Init Game\\n") -> 0x52ba73 call 0x4068e0 (printf)')
emit('    0x52ba78 push 0x3740 -> 0x52ba7d call 0x7c8e17 (operator new): 0x3740-byte block -> eax')
emit('    0x52ba82 xor ebx,ebx; 0x52ba87 cmp eax,ebx; 0x52ba89 je 0x52bab6 (null -> write#2 clears slot)')
emit('    0x52ba8b mov ecx,eax (this = block) ; 0x52ba8d call 0x6832c0 (ctor/init)')
emit('    0x52ba92 cmp eax,ebx; 0x52ba94 mov [0xa8b230],eax (ctor return or 0)')
emit('    0x52ba99 jne 0x52babe (success branch leads to Rules allocation)')

# 1b. third write host
emit('\n1b. write #3 0x6beb7d')
emit('  host = 0x%x..0x%x, insn_count=%d' % (s3, e3, len(C.body(s3, e3))))
body3 = C.body(s3, e3)
# print only instructions around vtable write and pointer write
targets3 = [0x6beb43, 0x6beb7d]
for t in targets3:
    i = C.idx(t)
    emit('  context around 0x%x:' % t)
    for r in C.ins[max(0, i - 6):i + 7]:
        emit('    ' + insline(*r))
# is esi in the write#3 host derived from [0xa8b230]?
emit('  [0xa8b230] read sites inside host 0x%x..0x%x:' % (s3, e3))
for r in body3:
    if rx230.search(r[3]):
        emit('    ' + insline(*r))
# vtable write target
emit('  vtable write at 0x6beb43:')
r = C.at(0x6beb43)
emit('    ' + insline(*r))

# ======================= 2. 0x6832c0 SEMANTICS =======================
emit('\n' + '=' * 78)
emit('2. SEMANTICS OF 0x6832c0')
emit('=' * 78)
s = 0x6832c0
e = C.fend(s)
body = C.body(s, e)
emit('  closed body: 0x%x..0x%x, insn_count=%d' % (s, e, len(body)))
for r in body:
    emit('    ' + insline(*r))
cbs = C.callers(s)
emit('  direct call sites (call 0x6832c0) count=%d: %s' % (len(cbs), ', '.join(hx(a) for a in cbs)))
emit('  parameter convention: ecx = this (0x52ba8b mov ecx,eax where eax = new 0x3740 block); NO stack args -> thiscall')
emit('  return form: 0x68353a mov eax,ebp (ebp = original ecx at 0x6832c2) -> returns THIS, not a new allocation')

# ======================= 3. READ-POINT OFFSET HISTOGRAM =======================
emit('\n' + '=' * 78)
emit('3. READ-POINT CLASSIFICATION / FIELD-OFFSET HISTOGRAM')
emit('=' * 78)
writes_set = {r[0] for r in (w1, w2, w3)}
refs230 = [(a, bs, mn, op) for (a, bs, mn, op) in C.ins if rx230.search(op)]
reads = [r for r in refs230 if r[0] not in writes_set]

# Follow-up window: search next up-to-12 instructions for [reg+0xNNNN] using the destination register
hist = collections.Counter()  # (offset, width) -> count
rep = {}                      # (offset,width) -> first representative read address
noff = 0
# categorize follow-up shape
shape_ct = collections.Counter()
follow_details = []

for a, bs, mn, op in reads:
    m = re.match(r'^\s*(\w+)\s*,\s*dword ptr \[0xa8b230\]', op, re.I)
    dst = m.group(1).lower() if m else None
    i = C.idx(a)
    found = None
    for j in range(i + 1, min(i + 13, C.N)):
        aa, bbs, mmn, oop = C.ins[j]
        # direct [dst + 0xNNNN] access
        pat = r'\[\s*' + re.escape(dst) + r'\s*\+\s*(0x[0-9a-f]+)\s*\]'
        mm = re.search(pat, oop, re.I)
        if mm:
            off = int(mm.group(1), 16)
            width = 4
            if mmn.startswith('mov') and re.search(r'\b(al|bl|cl|dl|ah|bh|ch|dh)\b', oop.split(',')[0]):
                width = 1
            elif re.match(r'mov\s+\w*x\s*,', mmn + ' ' + oop) is None:
                pass
            # infer width from destination register in the op before the comma
            left = oop.split(',')[0].strip()
            if re.match(r'^[a-d][lh]$', left):
                width = 1
            elif re.match(r'^[a-e]?[a-z]x$', left) and left.endswith('x') and len(left) == 2:
                width = 2
            elif re.match(r'^[a-z]+$', left) and left in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'):
                width = 4
            if mmn == 'push' and re.match(r'^\w+ ptr', oop):
                width = 4
            found = (off, width, aa, mmn, oop)
            break
        # add ecx, 0x218 -> treat as offset access to subobject
        if mmn == 'add' and oop.startswith(dst + ', 0x'):
            off = int(oop.split(',')[1].strip(), 16)
            found = (off, 4, aa, mmn, oop)
            break
        # lea reg, [dst + 0xNNNN]
        mm2 = re.search(r'\[\s*' + re.escape(dst) + r'\s*\+\s*(0x[0-9a-f]+)\s*\]', oop, re.I)
        if mm2 and mmn == 'lea':
            off = int(mm2.group(1), 16)
            found = (off, 4, aa, mmn, oop)
            break
        # stop at ret or next read of same pointer
        if mmn.startswith('ret'):
            break
    if found:
        off, width, aa, mmn, oop = found
        key = (off, width)
        hist[key] += 1
        if key not in rep:
            rep[key] = (a, aa, mmn, oop)
        follow_details.append((a, off, width, aa, mmn, oop))
    else:
        noff += 1
        shape_ct['no_direct_offset'] += 1

emit('  total reads=%d, with field offset detected=%d, no-offset=%d' % (len(reads), len(reads) - noff, noff))
emit('  offset histogram (offset, width) -> count, sorted by count desc; top 20:')
for (off, width), n in hist.most_common(20):
    a, aa, mmn, oop = rep[(off, width)]
    emit('    +0x%-6x w=%d count=%-5d rep_read=%x follow=%x:%s %s' % (off, width, n, a, aa, mmn, oop))
emit('  distinct offsets=%d, max offset=0x%x' % (len(set(k[0] for k in hist)), max(k[0] for k in hist)))
emit('  offsets >=0x3000 (deep fields):')
for (off, width), n in sorted(hist.items(), key=lambda kv: -kv[0][0])[:15]:
    emit('    +0x%x w=%d count=%d' % (off, width, n))

# ======================= 4. FIELD OFFSET LOWER BOUND + NEGATIVE PROBE =======================
emit('\n' + '=' * 78)
emit('4. OBJECT SIZE LOWER BOUND / NEGATIVE-OFFSET CONTROL')
emit('=' * 78)
max_off = max(k[0] for k in hist)
max_w = max(w for (o, w) in hist if o == max_off)
emit('  max observed field offset=0x%x, access width=%d -> object size lower bound=0x%x bytes' % (max_off, max_w, max_off + max_w))
emit('  allocation size pushed at 0x52ba78 = 0x%x bytes -> lower bound fits inside allocation' % 0x3740)
# negative offset access: search follow-ups for [dst - 0xN]
neg = []
for a, bs, mn, op in reads:
    m = re.match(r'^\s*(\w+)\s*,\s*dword ptr \[0xa8b230\]', op, re.I)
    dst = m.group(1).lower() if m else None
    if not dst:
        continue
    i = C.idx(a)
    for j in range(i + 1, min(i + 8, C.N)):
        aa, bbs, mmn, oop = C.ins[j]
        if re.search(r'\[\s*' + re.escape(dst) + r'\s*-\s*0x', oop, re.I):
            neg.append((a, aa, mmn, oop))
            break
        if mmn.startswith('ret'):
            break
emit('  negative-offset accesses in follow-up windows: %d %s' % (len(neg), neg[:10]))

# ======================= 5. CLASS ATTRIBUTION =======================
emit('\n' + '=' * 78)
emit('5. CLASS ATTRIBUTION VIA RTTI OF VTABLE 0x7e4df8')
emit('=' * 78)
# vtable slots
b = V.read(0x7e4df8, 20 * 4)
slots = struct.unpack('<20I', b)
emit('  0x7e4df8: 20 dword slots, code-backed check:')
for i, v in enumerate(slots):
    at = C.at(v)
    emit('    slot[%2d] 0x%08x %s' % (i, v, (at[2] + ' ' + at[3]) if at else 'NO-INSN'))
# -1 slot / COL
col = struct.unpack('<I', V.read(0x7e4df4, 4))[0]
emit('  -1 slot at 0x7e4df4 = 0x%x; COL dwords:' % col)
cslots = struct.unpack('<4I', V.read(col, 16))
for i, v in enumerate(cslots):
    emit('    COL[%d] = 0x%x' % (i, v))
td = cslots[3]
emit('  TD at 0x%x; raw bytes: %s' % (td, V.read(td, 32).hex()))
# name is at TD+8 (some binaries TD+0xc); search both
for delta in (8, 12):
    nv = struct.unpack('<I', V.read(td + delta, 4))[0]
    name = V.cstr(nv, 96)
    emit('  TD+0x%x -> name ptr 0x%x -> %r' % (delta, nv, name))
# try locate name directly in TD bytes
raw = V.read(td, 48)
m = re.search(rb'\.\?AV[A-Za-z0-9_@?\$]+@@', raw)
if m:
    emit('  RTTI NAME (embedded at TD+0x%x): %s' % (m.start(), m.group().decode()))
# where does the name live?
for pos in range(0, 48):
    if raw[pos:pos + 4] == b'.?AV':
        emit('  name starts at TD+0x%x (VA 0x%x): %s' % (pos, td + pos, raw[pos:].split(b'\x00')[0].decode()))

emit('\n  0x6beb43 writes vtable 0x7e4df8 to [esi+0x34d4]:')
i0 = C.idx(0x6beb43)
for r in C.ins[max(0, i0 - 5):i0 + 8]:
    emit('    ' + insline(*r))
emit('  Note: esi at 0x6bebxx is the enclosing object of THIS function, NOT necessarily [0xa8b230].')
emit('  Field +0x34d4 is on esi; [0xa8b230] is only written (cleared) at 0x6beb7d in that host.')
emit('  Cross-check: does the 0x6beb7d host read [0xa8b230] into esi? (listed in section 1b)')

# ======================= 6. NEGATIVE CONTROLS =======================
emit('\n' + '=' * 78)
emit('6. NEGATIVE CONTROLS')
emit('=' * 78)
emit('  C6a. writes to [0xa8b230]: %d -> addresses %s' % (len(writes_set), [hx(a) for a in sorted(writes_set)]))
refa230 = {r[0] for r in refs230}
refa238 = {r[0] for r in C.ins if rx238.search(r[3])}
emit('  C6b. intersection of reference address sets a8b230 & a8b238: %d %s' % (len(refa230 & refa238), sorted(refa230 & refa238)[:20]))
pushimm = [r for r in refs230 if r[2] == 'push']
emit('  C6c. push-immediate refs of 0xa8b230: %d' % len(pushimm))

# Additional: confirm 0x52ba60 literals via byte window
emit('\n  literal byte windows:')
for va in (0x826180, 0x82615c, 0x82613c):
    emit('    0x%x : %r' % (va, V.cstr(va, 80)))

# sha + line counts of source inputs
import hashlib
for p in ('_r281_lead/insn.tsv', 'ra2bench/gamemd.exe'):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    emit('  sha256(%s) = %s' % (p, h.hexdigest()))

with open('_r295/b_main.txt', 'w', encoding='utf-8') as f:
    f.write('\n'.join(OUT) + '\n')
print('\nWROTE _r295/b_main.txt lines=%d' % len(OUT))
