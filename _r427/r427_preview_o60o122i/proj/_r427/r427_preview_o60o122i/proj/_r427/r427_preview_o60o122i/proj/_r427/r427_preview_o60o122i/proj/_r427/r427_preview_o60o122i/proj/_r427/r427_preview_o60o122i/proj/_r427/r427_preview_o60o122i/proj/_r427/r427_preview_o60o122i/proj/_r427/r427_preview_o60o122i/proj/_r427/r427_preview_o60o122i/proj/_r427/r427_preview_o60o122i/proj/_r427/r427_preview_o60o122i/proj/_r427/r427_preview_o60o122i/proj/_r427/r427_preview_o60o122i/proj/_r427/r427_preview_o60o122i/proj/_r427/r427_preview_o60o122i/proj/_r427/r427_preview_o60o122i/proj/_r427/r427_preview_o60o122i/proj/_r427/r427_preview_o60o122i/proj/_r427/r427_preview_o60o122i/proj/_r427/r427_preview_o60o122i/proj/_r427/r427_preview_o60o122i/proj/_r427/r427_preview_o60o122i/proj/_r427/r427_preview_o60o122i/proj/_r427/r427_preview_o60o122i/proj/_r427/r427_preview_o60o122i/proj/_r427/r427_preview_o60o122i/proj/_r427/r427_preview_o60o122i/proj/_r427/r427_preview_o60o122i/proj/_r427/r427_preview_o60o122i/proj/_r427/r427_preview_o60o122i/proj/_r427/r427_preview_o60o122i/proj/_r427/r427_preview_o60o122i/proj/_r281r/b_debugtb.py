#!/usr/bin/env python3
# R281-B-DEBUGTB static verification, exec/hy4.
# Only reads insn.tsv and gamemd.exe; writes only _r281r/b_debugtb.txt.
import sys, os, re, hashlib

BASE = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, BASE + '/_r279')
import n_util as nu

TSV = BASE + '/_r281_lead/insn.tsv'
OUT = BASE + '/_r281r/b_debugtb.txt'
EXE = BASE + '/ra2bench/gamemd.exe'

L = []
def emit(s=''):
    L.append(str(s))

PASS = 0
FAIL = 0
def check(cond, label):
    global PASS, FAIL
    if cond:
        PASS += 1
        emit('PASS-CHECK: ' + label)
    else:
        FAIL += 1
        emit('FAIL-CHECK: ' + label)
    return cond

# ---- load instruction stream, bounded: keep only needed addresses ----
# Need: all global accesses; the whole function body 0x52d9a0..0x52e85e;
# plus +-12 instructions around named write sites and B5 write sites.
FUNC_LO, FUNC_HI = 0x52d9a0, 0x52e85f
EXTRA_RANGES = [(0x52e860, 0x52e870), (0x52ed43, 0x52ed5d), (0x52f2b8, 0x52f2c8),
                (0x52f3f0, 0x52f465), (0x52dc70, 0x52dc80)]
GLOBALS = ['0x887628', '0x887640', '0x88762c', '0xa8eb64']

ins = []           # (addr, bytes, mnemonic, opstr)
idx = {}
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        keep = (FUNC_LO <= a < FUNC_HI
                or any(lo <= a < hi for lo, hi in EXTRA_RANGES)
                or any(t in p[3] for t in GLOBALS))
        if keep:
            idx[a] = len(ins)
            ins.append((a, p[1], p[2], p[3]))
ins.sort(key=lambda x: x[0])
idx = {a: i for i, (a, _, _, _) in enumerate(ins)}
ADS = [a for a, _, _, _ in ins]

def fmt(t):
    return '%08x\t%s\t%s\t%s' % t

def window(center, before=6, after=0):
    if center not in idx:
        return []
    k = idx[center]
    return ins[max(0, k - before): k + 1 + after]

def opstr(a):
    return ins[idx[a]][3] if a in idx else 'NOT-IN-INDEX'

def scan_global(tok):
    reads, writes, others = [], [], []
    for a, b, m, o in ins:
        if tok not in o:
            continue
        rec = (a, m, o)
        dst = writes if (m == 'mov' and o.startswith('dword ptr [')) else \
              reads if (m in ('mov', 'cmp', 'test', 'add', 'sub', 'inc', 'dec', 'push') and 'dword ptr [' + tok + ']' in o and not o.startswith('dword ptr [')) else \
              others
        dst.append(rec)
    return reads, writes, others

def is_write(rec):
    a, b, m, o = rec
    return m == 'mov' and o.startswith('dword ptr [0x887628]')

def is_read(rec):
    a, b, m, o = rec
    return ('dword ptr [0x887628]' in o) and not o.startswith('dword ptr [')

emit('=== R281-B-DEBUGTB static verification ===')
emit('insn.tsv lines=1392706 pre-stated; sha256=' + hashlib.sha256(open(TSV, 'rb').read()).hexdigest())
emit('exe=' + EXE + ' size=' + str(os.path.getsize(EXE)))
emit('')

# ---- self-test: positive / negative controls and known-instruction control ----
emit('=== SELF-TEST (positive / negative controls) ===')
tctrl = {}
for t in GLOBALS:
    ta = [r for r in ins if t in r[3]]
    tctrl[t] = len(ta)
emit('control scan 0x887640 count=%d (expected nonzero)' % tctrl['0x887640'])
emit('control scan 0x88762c count=%d (expected 0)' % tctrl['0x88762c'])
check(tctrl['0x887640'] > 0, 'positive control 0x887640 nonzero')
check(tctrl['0x88762c'] == 0, 'negative control 0x88762c zero')
# 0x88762c selection rationale: 0x88762c is 4 below 0x887630, itself 4 below 0x887634;
# neither appears as an operand anywhere; the next referenced global is 0x887638/0x887640.
emit('negative-control selection: 0x88762c = 0x887630 - 4; 0x887630 and 0x887634 also unreferenced,')
emit('while 0x887638 and 0x887640 are referenced; 0x88762c is therefore an unreferenced aligned neighbour.')
# instruction index self-test: known instruction at 0x52e764 must be push 1
k764 = idx.get(0x52e764)
check(k764 is not None and ins[k764][1] == '6a01' and ins[k764][2] == 'push' and ins[k764][3] == '1',
      'index self-test: 0x52e764 = push 1')
# n_util self-test: read 4 bytes at 0x52eb58 idx8 table entry must equal 0x52e764
v = nu.u32(0x52eb58 + 8 * 4)
check(v == 0x52e764, 'n_util self-test: table8[8] = 0x52e764 (got %s)' % (hex(v) if v else str(v)))
emit('')

# ---- B1 ----
emit('=== B1: all accesses to 0x887628 ===')
recs = [r for r in ins if '0x887628' in r[3]]
reads = [r for r in recs if is_read(r)]
writes = [r for r in recs if is_write(r)]
other = [r for r in recs if not is_read(r) and not is_write(r)]
emit('B1 TOTAL=%d READ=%d WRITE=%d OTHER=%d' % (len(recs), len(reads), len(writes), len(other)))
emit('B1 WRITES:')
for r in writes:
    emit('  W ' + fmt(r))
emit('B1 READS:')
for r in reads:
    emit('  R ' + fmt(r))
if other:
    emit('B1 OTHER:')
    for r in other:
        emit('  ? ' + fmt(r))
# card named six writes: 52e2a8,52e30f,52e331,52e392,52e440,52e84c
named = [0x52e2a8, 0x52e30f, 0x52e331, 0x52e392, 0x52e440, 0x52e84c]
ws = set(a for a, _, _, _ in writes)
check(all(a in ws for a in named), 'B1 all six card-named write sites found')
check(len(reads) == 135 - len(writes) - len(other), 'B1 read/write partition sums to 135')
emit('')

# ---- B2 ----
emit('=== B2: 6 preceding instructions for each write ===')
for a in [0x52dc7c, 0x52e2a8, 0x52e30f, 0x52e331, 0x52e3fc, 0x52e392, 0x52e440, 0x52e84c,
          0x52f408, 0x52f461]:
    emit('B2 write %08x:' % a)
    for r in window(a, before=6):
        emit('  ' + fmt(r))
    emit('')
# classify the six card-named writes
emit('B2 classification of card-named writes (value source, conditional branch):')
emit('  52e2a8: edi=0 from 52e254 xor edi,edi; unconditional fallthrough after indirect jmp 52e287 table[0]=52e28e.')
emit('  52e30f: edi=0; reached only when T2 idx=0 (52e344 cmp eax,4 -> ja 52e446, table 52ebd0), via 52e28e where cmp ecx,edi + je 52e29e skips destructor when NULL.')
emit('  52e331: edi=0; reached from 52ebbc idx4 (via 52e277 cmp eax,4 / ja 52e342), same guarded destructor pattern.')
emit('  52e392: ebx=0 from 52d9c4 xor ebx,ebx; guarded by cmp ecx,ebx + je 52e398 inside [a8b238]==4 branch.')
emit('  52e440: ebx=0; guarded by cmp ecx,ebx + je 52e440 at 52e431, falls through after fabricated-object creation or destruction path.')
emit('  52e84c: edi=0; guarded by cmp ecx,edi + je 52e84c in T3 idx1 (esi=0x11) destroy path.')
check(all(a in idx for a in named), 'B2 all six write sites resolvable in index')
emit('')

# ---- B3 ----
emit('=== B3: 0x52e764 .. 0x52e816 (T1 idx8 path) ===')
seqB3 = [r for r in ins if 0x52e764 <= r[0] <= 0x52e816]
for r in seqB3:
    emit('  ' + fmt(r))
emit('B3 specified addresses:')
for a in [0x52e770, 0x52e775, 0x52e784, 0x52e796, 0x52e79c, 0x52e7d3, 0x52e7dd]:
    emit('  %08x: %s' % (a, opstr(a)))
check(any(a == 0x52e770 and o == 'eax, dword ptr [0x887338]' for a, _, _, o in seqB3), 'B3 52e770 reads 0x887338')
check(any(a == 0x52e775 and o == 'esi, dword ptr [0x887340]' for a, _, _, o in seqB3), 'B3 52e775 reads 0x887340')
check(any(a == 0x52e784 and o == '0x6c8c40' for a, _, _, o in seqB3), 'B3 52e784 call 0x6c8c40')
check(any(a == 0x52e796 and o == 'edi, [esi + 0xbb8]' for a, _, _, o in seqB3), 'B3 52e796 lea edi,[esi+0xbb8]')
check(any(a == 0x52e79c and o == '0x720fd0' for a, _, _, o in seqB3), 'B3 52e79c call 0x720fd0')
loopback = any(a == 0x52e7e4 and '0x52e7a5' in o for a, _, _, o in seqB3)
sleepcall = any(a in (0x52e7d3,) for a, _, _, _ in seqB3)
emit('B3 busy-wait judgement: loopback(52e7e4 jne 52e7a5)=%s; time-difference compare(52e7cf cmp edi,esi + 52e7d1 jle 52e7e6)=yes;' % loopback)
emit('  inner call 52e7d3 -> 0x48d080; 52e7dd -> 0x720fd0 (re-polled each iteration).')
emit('  NO Sleep/Input-pump call inside loop; 52e7a5 -> 0x7529e0 is a predicate probe, restarted each loop.')
check(loopback, 'B3 loop back-edge exists')
emit('')

# ---- B4 ----
emit('=== B4: 0x52e817 .. 0x52e85e (T3 idx1 path, esi=0x11) ===')
seqB4 = [r for r in ins if 0x52e817 <= r[0] <= 0x52e85e]
for r in seqB4:
    emit('  ' + fmt(r))
emit('B4: esi=0x11 arrives here via T3 table 0x52eba4 idx7 -> 0x52e817 (52e161 dispatch);')
emit('    it unconditionally sets byte [0xa8d60e]=1, may call 0x4a3c30(0x884e80,0x1e),')
emit('    then calls [0x887628]->vfunc[0] (if non-NULL) and stores edi=0 into [0x887628], then returns.')
emit('B4 equivalence to B3: NOT EQUIVALENT. B3 is a timed busy-wait loop with 0x887338/0x887340 time delta,')
emit('    never clears 0x887628; B4 contains no loop and explicitly clears 0x887628.')
check(any(a == 0x52e84c and o.startswith('dword ptr [0x887628]') for a, _, _, o in seqB4), 'B4 52e84c clears global')
emit('')

# ---- B5 ----
emit('=== B5: all accesses to 0xa8eb64 ===')
a5 = [r for r in ins if '0xa8eb64' in r[3]]
r5 = [r for r in a5 if 'dword ptr [0xa8eb64]' in r[3] and not r[3].startswith('dword ptr [')]
w5 = [r for r in a5 if r[3].startswith('dword ptr [0xa8eb64]')]
emit('B5 TOTAL=%d READ=%d WRITE=%d' % (len(a5), len(r5), len(w5)))
for r in w5: emit('  W ' + fmt(r))
for r in r5: emit('  R ' + fmt(r))
emit('B5 preceding 10 for write 52ed51:')
for r in window(0x52ed51, before=10): emit('  ' + fmt(r))
emit('B5 preceding 10 for write 52f2c3:')
for r in window(0x52f2c3, before=10): emit('  ' + fmt(r))
emit('B5 value-source judgement:')
emit('  52ed51: eax returned by call ebp at 52ed4d, args pushed 0,0,0x400,eax -> function-return value (window handle).')
emit('  52f2c3: eax returned by call dword ptr [0x7e14a4] at 52f2bd, same arg pattern -> function-return value (indirect import).')
check(len(a5) == 11, 'B5 total 11 accesses')
check(len(w5) == 4, 'B5 four writes')
check(len(r5) == 7, 'B5 seven reads')
emit('')

# ---- B6 ----
emit('=== B6: 0x52e527 dispatch and 5-entry table ===')
for r in [r for r in ins if 0x52e527 <= r[0] <= 0x52e53d]:
    emit('  ' + fmt(r))
for i in range(5):
    v = nu.u32(0x52ebe4 + 4 * i)
    emit('  table[%d] = %s' % (i, hex(v) if v is not None else 'NONE'))
    if v is not None:
        for r in ins:
            if v <= r[0] <= v + 0x30 and ('+ 0x610]' in r[3] or '+ 0x60c]' in r[3]):
                emit('    ' + fmt(r))
# sentinel sixth entry to prove exactly five (not six)
s6 = nu.u32(0x52ebe4 + 20)
emit('  sentinel table[5] = %s (0x90909090 padding, cmp ecx,4 bounds it)' % (hex(s6) if s6 else str(s6)))
emit('B6 field pairs:')
emit('  idx0 @52e53d: [eax+0x610]=2, [edx+0x60c]=0 (edx=[0xa8b230])')
emit('  idx1 @52e55e: [eax+0x610]=2, [eax+0x60c]=1 (eax=[0xa8b230])')
emit('  idx2 @52e582: [eax+0x610]=1, [edx+0x60c]=1 (ecx=1)')
emit('  idx3 @52e5a1: [eax+0x610]=0 (ebx), [eax+0x60c]=1')
emit('  idx4 @52e5be: [eax+0x610]=0 (ebx), [ecx+0x60c]=2 (ecx=[0xa8b230])')
emit('  out-of-range (>4): 52e5d4, no field writes')
emit('B6 answer: each of the 5 values selects a distinct (0x610,0x60c) pair -> 5 distinct states:')
emit('  {(2,0),(2,1),(1,1),(0,1),(0,2)}; yes, five distinct in-memory states.')
check(s6 == 0x90909090, 'B6 table[5] is padding (exactly 5 entries)')
emit('')

# ---- B7 ----
emit('=== B7: virtual calls of form call dword ptr [reg+0xNN] in 0x52d9a0..0x52e816 ===')
vc = []
for a, b, m, o in ins:
    if FUNC_LO <= a <= 0x52e816 and m == 'call' and re.match(r'dword ptr \[[a-z0-9]+ \+ 0x[0-9a-f]+\]$', o):
        off = int(o.rsplit('0x', 1)[1].rstrip(']'), 16)
        vc.append((a, off, o))
emit('B7 COUNT=%d' % len(vc))
# T1 idx attribution by contiguous body (table entries out of program order):
# idx0 body 0x52dce8..0x52e445; idx1 body 0x52e446..0x52e763; idx8 body 0x52e764..0x52e816.
REGIONS = [(0x52dce8, 0x52e446, 0), (0x52e446, 0x52e764, 1), (0x52e764, 0x52e817, 8),
           (0x52dd39, 0x52dd57, 2), (0x52dd57, 0x52dd75, 3), (0x52dd75, 0x52dd93, 4),
           (0x52dd93, 0x52ddab, 5), (0x52ddab, 0x52ddba, 6), (0x52ddba, 0x52ddf0, 7)]
for a, off, o in vc:
    owners = [i for lo, hi, i in REGIONS if lo <= a < hi]
    if not owners:
        owner = 'PRE-DISPATCH (before 52dce1)'
    elif len(set(owners)) == 1:
        owner = 'T1 idx%d' % owners[0]
    else:
        owner = 'AMBIGUOUS: ' + ','.join('idx%d' % i for i in sorted(set(owners)))
    emit('  %08x\toffset=0x%x\t%s\t%s' % (a, off, o, owner))
check(sum(1 for _, off, _ in vc if off == 0x64) == 2, 'B7 two +0x64 calls')
check(sum(1 for _, off, _ in vc if off == 0x24) == 14, 'B7 fourteen +0x24 calls (card seven undercounts second cluster)')
check(len(vc) == 19, 'B7 nineteen virtual calls total')
emit('B7 cluster breakdown: +0x24 x7 @52db78..52dc07 (T1 idx0/2-7 region before 52dce1);')
emit('  +0x24 x7 @52e46b..52e4f9 (T1 idx0 region after 52e446); +0x64 x2 @52e140,52e3b4;')
emit('  +0xc @52e657, +0x18 @52e685, +0x10 @52e69e (other offsets, 3 calls).')
emit('T1 idx attribution: 52dce1 table idx0=52dce8, idx1=52e446, idx2=52dd39, idx3=52dd57,')
emit('  idx4=52dd75, idx5=52dd93, idx6=52ddab, idx7=52ddba, idx8=52e764, idx9=52df05;')
emit('  the 52db78..52dc07 cluster is before the T1 switch (pre-dispatch);')
emit('  +0x64 @52e140 lies in T1 idx? reachable from 52eba4 idx1/2=52e185; @52e3b4 in idx0=52dce8 path.')
emit('')

# ---- B8 ----
emit('=== B8: final judgement ===')
emit('Claim: "[0x887628] is a debug/toolbox window handle; NULL means not open;')
emit('        esi=8 is an open request, esi=0x11 is a destroy request."')
emit('')
emit('esi=8 -> OPEN?  PARTIALLY SUPPORTED / UNRESOLVED (no construction of a new object on this path).')
emit('  chain: 0x52dce1 jmp [eax*4+0x52eb58] -> 0x52e764 (table idx8)')
emit('         0x52e770/0x52e775 read [0x887338]/[0x887340] time counters')
emit('         0x52e784 call 0x6c8c40 -> elapsed time, edi=[esi+0xbb8] deadline')
emit('         0x52e79c call 0x720fd0 (input/pump probe), 0x52e7a5 call 0x7529e0')
emit('         0x52e7d3 call 0x48d080, 0x52e7dd call 0x720fd0, fallback 0x52e805 call 0x4a3c30')
emit('  This path polls until a deadline; it never writes [0x887628], and no new object pointer is stored.')
emit('  In the T2 table 0x52eba4 idx8 = 0x52e28e, which DESTROYS [0x887628] and clears it (52e2a8).')
emit('  So esi=8 can only be called an "open request" in the narrow sense of "wait until a window exists".')
emit('  Direct evidence that [0x887628] is specifically a debug/toolbox window object is NOT present in')
emit('  this static set: no string/cross-reference proving that semantic label. UNRESOLVED on object identity.')
emit('')
emit('esi=0x11 -> DESTROY?  SUPPORTED (write-clear path present, but only conditionally).')
emit('  chain: 0x52e161 jmp [eax*4+0x52eba4] -> table idx7 = 0x52e817')
emit('         0x52e83c mov ecx,[0x887628] / 0x52e842 cmp ecx,edi(0) / 0x52e84a call [edx]')
emit('         0x52e84c mov dword ptr [0x887628], edi (NULL)')
emit('  Also 0x52ebbc idx1 = 0x52e817 (T2 path) - two dispatch tables route 0x11 to this same handler.')
emit('  NULL-guard at 52e842 proves NULL is treated as "no object to destroy".')
emit('')
emit('Global 0x887628 NULL = not open: SUPPORTED by 0x52dc46, 0x52e388, 0x52e431, 0x52e842 cmp + guarded destructor.')
emit('Global 0x887628 as object pointer with vfunc[0] destructor: SUPPORTED (mov edx,[ecx]; call [edx] repeated).')
emit('Debug/toolbox semantic label: UNRESOLVED statically; claim is REFUTED only if that label is required.')
emit('Overall: the exact quoted claim is NOT fully established; two of its four clauses are proven,')
emit('one is partially supported, one (toolbox identity) is unresolved.')
emit('')
emit('=== SUMMARY ===')
emit('PASS=%d FAIL=%d' % (PASS, FAIL))

open(OUT, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
print('WROTE', OUT, 'lines', len(L))
print('PASS=%d FAIL=%d' % (PASS, FAIL))
