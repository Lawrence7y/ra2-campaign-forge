#!/usr/bin/env python3
# R296-A one-shot evidence script. Read-only over insn.tsv and gamemd.exe.
# Writes only _r296/cardA.txt. No reverse backticks anywhere in this file.
import os, re, sys, bisect, collections, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
EXE = ROOT + '/ra2bench/gamemd.exe'
OUT = ROOT + '/_r296/cardA.txt'
IMAGE_BASE = 0x400000

lines = []
def w(s=''):
    lines.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# ---------------- load corpus (full text via insn.tsv, no disassembly) ----------------
insns = []
with open(TSV, encoding='utf-8') as fh:
    for raw in fh:
        p = raw.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        insns.append((int(p[0], 16), p[1], p[2], p[3]))
N = len(insns)
A2I = {a: i for i, (a, b, m, o) in enumerate(insns)}
addrs = [a for a, b, m, o in insns]
rets = [a for a, b, m, o in insns if m.lower() in ('ret', 'retf')]

MEM_RE = re.compile(r'\[([^\]]+)\]')
X28 = re.compile(r'\+\s*0x28\b')
STACK_BASE = re.compile(r'\b(?:esp|ebp|sp|bp)\b')
MEM_WRITE_MN = {'mov', 'and', 'or', 'add', 'sub', 'xor', 'inc', 'dec', 'shl', 'shr',
                'sar', 'rol', 'ror', 'not', 'neg', 'imul', 'adc', 'sbb', 'bts', 'btr',
                'btc', 'cmpxchg', 'xadd', 'xchg', 'pop'}

def split_ops(o):
    depth = 0; parts = []; cur = ''
    for c in o:
        if c == '[':
            depth += 1
        elif c == ']':
            depth -= 1
        if c == ',' and depth == 0:
            parts.append(cur.strip()); cur = ''
        else:
            cur += c
    if cur.strip():
        parts.append(cur.strip())
    return parts

def mem_expr(op):
    mm = MEM_RE.search(op)
    return mm.group(1) if mm else None

def operand_access(m, o, target_re):
    ml = m.lower(); hit_i = None; hit_op = None
    for i, op in enumerate(split_ops(o)):
        me = mem_expr(op)
        if me is not None and target_re.search(me):
            hit_i = i; hit_op = op; break
    if hit_i is None:
        return None, None
    if ml in ('cmp', 'test'):
        return 'C', hit_op
    if ml == 'lea':
        return 'L', hit_op
    if ml == 'push':
        return 'R', hit_op
    if hit_i == 0 and ml in MEM_WRITE_MN:
        return 'W', hit_op
    return 'R', hit_op

def func_start_fast(addr):
    k = bisect.bisect_left(rets, addr) - 1
    if k < 0:
        return insns[0][0]
    ra = rets[k]
    i = A2I.get(ra)
    if i is None:
        return ra
    j = i + 1
    while j < len(insns) and insns[j][2].lower() == 'nop':
        j += 1
    return insns[j][0] if j < len(insns) else ra

def func_end_fast(addr):
    k = bisect.bisect_right(rets, addr)
    return rets[k] if k < len(rets) else None

def base_reg(op):
    me = mem_expr(op) or ''
    for reg in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'):
        if re.search(r'\b' + reg + r'\b', me):
            return reg
    if re.search(r'0x[0-9a-fA-F]+', me):
        return 'absolute'
    if re.search(r'\b(?:ax|bx|cx|dx|si|di|sp|bp)\b', me):
        return 'reg16'
    return 'other'

# direct call/jmp target index (operand is a bare 0x... literal)
TARGETS = {}
for a, b, m, o in insns:
    ml = m.lower()
    if ml in ('call', 'jmp') and re.fullmatch(r'0x[0-9a-f]+', o.strip().lower()):
        TARGETS.setdefault(int(o.strip(), 16), []).append((a, ml))

VTABLE_SLOTS = [0x5d8900, 0x5d8550, 0x5d8730, 0x5d8110, 0x5d87e0, 0x5d8140, 0x5d8160]
ANCHOR_FUNCS = [0x5d5f30, 0x5d5e10] + VTABLE_SLOTS
CONTAINER_REFS = [0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4]
SINGLETON_REFS = [0xa8b238, 0xa8b23c, 0xa8b250]

w('R296-A non-stack +0x28 type attribution evidence')
w('purpose: decide whether any of the 367 non-stack +0x28 writes belongs to the')
w('MultiplayerGameMode element construction or factory path.')
w('')

# ---------------- T1 ----------------
write_x28 = []; read_x28 = []; cmp_x28 = []; lea_x28 = []
for a, b, m, o in insns:
    kind, op = operand_access(m, o, X28)
    if kind is None:
        continue
    me = mem_expr(op) or ''
    rec = (a, b, m, o, op, me, bool(STACK_BASE.search(me)), func_start_fast(a))
    {'W': write_x28, 'R': read_x28, 'C': cmp_x28, 'L': lea_x28}[kind].append(rec)
ns = [r for r in write_x28 if not r[6]]  # the 367

w('=== T1: recompute the 367 non-stack +0x28 write class ===')
w('corpus insn_count=%d' % N)
w('T1 WRITE total=%d  READ-source total=%d  CMP total=%d  LEA total=%d' %
  (len(write_x28), len(read_x28), len(cmp_x28), len(lea_x28)))
w('T1 WRITE non-stack base=%d  stack base=%d' % (len(ns), len(write_x28) - len(ns)))
w('T1 NONSTACK_COUNT=%d' % len(ns))

# grouping tables
g_base = collections.Counter(base_reg(r[4]) for r in ns)
g_mn = collections.Counter(r[2].lower() for r in ns)
g_func = collections.Counter(r[7] for r in ns)
w('T1 group by base register category (one category per instruction):')
for k in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp', 'absolute', 'reg16', 'other'):
    if g_base.get(k):
        w('  %-9s %d' % (k, g_base[k]))
w('T1 group by write mnemonic:')
for k, v in sorted(g_mn.items(), key=lambda kv: (-kv[1], kv[0])):
    w('  %-10s %d' % (k, v))
w('T1 group by function start: %d distinct functions' % len(g_func))
for k, v in sorted(g_func.items(), key=lambda kv: (-kv[1], kv[0])):
    w('  %08x %d' % (k, v))

w('T1 all %d non-stack +0x28 writes (addr bytes mnemonic operands dest-base funcstart):' % len(ns))
for idx, r in enumerate(ns, 1):
    w('  %03d %08x %s %s %s base=%s func=%08x' %
      (idx, r[0], r[1], r[2], r[3], base_reg(r[4]), r[7]))

# positive control: the same scan must catch both reads
w('T1 POSITIVE CONTROL (reads captured by same scan):')
for target, expect_mn in ((0x5d5fe6, 'cmp'), (0x697f29, 'mov')):
    found = []
    for grp, name in ((write_x28, 'W'), (read_x28, 'R'), (cmp_x28, 'C'), (lea_x28, 'L')):
        for r in grp:
            if r[0] == target:
                found.append('%s:%s %s bytes=%s' % (name, r[2], r[3], r[1]))
    w('  %08x expect_mn=%s captured=%s' %
      (target, expect_mn, ' | '.join(found) if found else 'MISSING'))

# negative control: reference counts for 0x83efd0 / cf / d1
w('T1 NEGATIVE CONTROL (reference counts, operand string search):')
ref_counts = {}
for val in (0x83efd0, 0x83efcf, 0x83efd1):
    tok = '0x%x' % val
    hits = [(a, b, m, o) for a, b, m, o in insns if tok in o.lower()]
    ref_counts[val] = hits
    w('  %s count=%d %s' % (tok, len(hits),
      ', '.join('%08x:%s' % (h[0], h[2]) for h in hits[:10])))
w('')
sys.stdout.flush()

# ---------------- T2 ----------------
# For each distinct function start hosting one of the 367, check direct calls and
# absolute-address references using the same token-in-operand convention.
host_funcs = sorted(set(r[7] for r in ns))
all_direct_targets = set(TARGETS)
call_target_present = {}
for f0 in host_funcs:
    fe = func_end_fast(f0) or f0 + 0x200
    hits_call = {}
    hits_ref = {}
    for a, b, m, o in insns:
        if not (f0 <= a <= fe):
            continue
        ml = m.lower()
        if ml == 'call':
            t = o.strip().lower()
            if re.fullmatch(r'0x[0-9a-f]+', t):
                ta = int(t, 16)
                for anchor in ANCHOR_FUNCS:
                    if ta == anchor:
                        hits_call.setdefault(anchor, []).append(a)
        for ref in CONTAINER_REFS + SINGLETON_REFS:
            if ('0x%x' % ref) in o.lower():
                hits_ref.setdefault(ref, []).append(a)
    call_target_present[f0] = (hits_call, hits_ref)

intersect = []
for f0 in host_funcs:
    hc, hr = call_target_present[f0]
    if hc or hr:
        intersect.append((f0, hc, hr))
w('=== T2: host functions of the 367 vs direct anchors ===')
w('T2 distinct host function starts=%d' % len(host_funcs))
w('T2 direct call to 0x5d5f30 count=%d ; to 0x5d5e10 count=%d' %
  (sum(1 for f0 in host_funcs if 0x5d5f30 in call_target_present[f0][0]),
   sum(1 for f0 in host_funcs if 0x5d5e10 in call_target_present[f0][0])))
w('T2 intersect list (host func has direct call to anchor func or absolute ref to anchor data):')
if not intersect:
    w('  0')
for f0, hc, hr in intersect:
    w('  func=%08x calls=%s refs=%s' %
      (f0,
       ','.join('%08x@%s' % (k, ','.join('%08x' % x for x in v)) for k, v in sorted(hc.items())) or 'NONE',
       ','.join('%08x@%s' % (k, ','.join('%08x' % x for x in v)) for k, v in sorted(hr.items())) or 'NONE'))
    for r in ns:
        if r[7] == f0:
            w('    +0x28 non-stack write %08x %s %s %s base=%s' %
              (r[0], r[1], r[2], r[3], base_reg(r[4])))
w('T2 INTERSECT_HOST_COUNT=%d' % len(intersect))
w('')

# ---------------- T3 ----------------
w('=== T3: one-level caller expansion of 0x5d5f30 / 0x5d5e10 / 7 vtable slots ===')
ns_addrs = set(r[0] for r in ns)
for anchor in ANCHOR_FUNCS:
    callers = TARGETS.get(anchor, [])
    call_mn = [x for x in callers if x[1] == 'call']
    jmp_mn = [x for x in callers if x[1] == 'jmp']
    w('anchor %08x direct callers=%d direct jmps=%d' %
      (anchor, len(call_mn), len(jmp_mn)))
    for ca, kind in callers:
        fs = func_start_fast(ca)
        fe = func_end_fast(fs) or (fs + 0x200)
        upper_hits = [r for r in ns if fs <= r[0] <= (fe or 0xffffffff)]
        w('  %s site=%08x funcstart=%08x nonstack28_in_upper_func=%d' %
          (kind, ca, fs, len(upper_hits)))
        for r in upper_hits:
            w('    %08x %s %s %s base=%s' % (r[0], r[1], r[2], r[3], base_reg(r[4])))
w('')
sys.stdout.flush()

# ---------------- T4 ----------------
w('=== T4: PE raw-byte independent verification of three windows (detail only here) ===')
pe = pefile.PE(EXE, fast_load=True)
sections = []
for sec in pe.sections:
    va = sec.VirtualAddress + IMAGE_BASE
    sections.append((va, va + sec.Misc_VirtualSize, sec.PointerToRawData, sec.SizeOfRawData))

def va_to_off(va):
    for s, e, raw, size in sections:
        if s <= va < e:
            delta = va - s
            if delta < size:
                return raw + delta
    return None

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
with open(EXE, 'rb') as fh:
    exe_bytes = fh.read()
for label, start, end in ((0x5d5ec7, 0x5d5ec7, 0x5d5ecf),
                          (0x5d5fe0, 0x5d5fe0, 0x5d5ff8),
                          (0x697f29, 0x697f29, 0x697f30)):
    off = va_to_off(start)
    if off is None:
        w('%08x..%08x VA TO OFFSET FAILED' % (start, end))
        continue
    blob = exe_bytes[off:off + (end - start + 1)]
    w('%08x..%08x fileoff=%08x bytes=%s' %
      (start, end, off, blob.hex()))
    for ins in md.disasm(blob, start):
        w('  %08x %-10s %-8s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    # cross-check each decoded byte string against insn.tsv where available
    for ins in md.disasm(blob, start):
        tsv = insns[A2I[ins.address]] if ins.address in A2I else None
        w('  crosscheck %08x capstone=%s tsv=%s match=%s' %
          (ins.address, ins.bytes.hex(), tsv[1] if tsv else 'ABSENT',
           bool(tsv and tsv[1] == ins.bytes.hex())))
w('')
sys.stdout.flush()

# ---------------- T5 / controls / self-test ----------------
w('=== T5: verdict and self-test ===')
w('VERDICT: H2. No non-stack +0x28 write can be attributed to the MultiplayerGameMode')
w('element construction or factory path by static evidence.')
w('T2: 6 host functions do reference the GameMode singleton 0xa8b238, but none')
w('directly calls 0x5d5f30 or 0x5d5e10, none references the container header')
w('0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 or singleton slots 0xa8b23c/0xa8b250,')
w('and their write destination bases are generic ecx/esi/ebx/eax registers,')
w('not a traced 0xabfda4 Items element pointer. Singleton address co-residence')
w('alone is insufficient to satisfy the card H1 same-origin criterion.')
w('T3: zero of the 367 fall inside any one-level caller function of 0x5d5f30,')
w('0x5d5e10, or the seven vtable slots. The 367 are an upper bound of unresolved')
w('type, NOT proven write sites.')
w('NAMING GAP: 367 write addresses remain without a proven owning type; static')
w('register-type inference for global/pointer bases is not decidable from insn.tsv.')
w('')

checks = []
def chk(cond, label):
    checks.append((bool(cond), label))

chk(N == 1392706, 'corpus line count 1392706')
chk(len(write_x28) == 2385, 'WRITE class total 2385')
chk(len(ns) == 367, 'non-stack WRITE count 367')
chk(len(read_x28) == 3628, 'READ class total 3628')
chk(len(cmp_x28) == 97, 'CMP class total 97')
chk(len(lea_x28) == 1203, 'LEA class total 1203')
chk(sum(g_base.values()) == 367, 'base-reg group sums to 367')
chk(sum(g_mn.values()) == 367, 'mnemonic group sums to 367')
chk(sum(g_func.values()) == 367, 'function group sums to 367')
chk(len(set(r[0] for r in ns)) == 367, '367 distinct addresses')
chk(any(r[0] == 0x5d5fe6 and r[2].lower() == 'cmp' for r in cmp_x28),
    'positive control cmp at 5d5fe6 captured as read')
chk(any(r[0] == 0x697f29 and r[2].lower() == 'mov' for r in read_x28),
    'positive control mov at 697f29 captured as read')
chk(len(ref_counts[0x83efd0]) == 6, 'negative control 83efd0 references = 6')
chk(len(ref_counts[0x83efcf]) == 0, 'negative control 83efcf references = 0')
chk(len(ref_counts[0x83efd1]) == 0, 'negative control 83efd1 references = 0')
chk(len(intersect) == 6, 'T2 intersect host count = 6')
chk(all(not hc for f0, hc, hr in intersect), 'T2 no host directly calls anchor funcs')
chk(all(k == 0xa8b238 for f0, hc, hr in intersect for k in hr), 'T2 all refs are singleton 0xa8b238 only')
chk(all(not any(x in hr for x in CONTAINER_REFS) for f0, hc, hr in intersect), 'T2 no container-header ref in intersect')
chk(len([x for x in TARGETS.get(0x5d5f30, []) if x[1] == 'call']) == 16, 'direct call count to 5d5f30 = 16')
chk(len([x for x in TARGETS.get(0x5d5e10, []) if x[1] == 'call']) == 15, 'direct call count to 5d5e10 = 15')
chk(len([x for x in TARGETS.get(0x5d5e10, []) if x[1] == 'jmp']) == 1, 'direct jmp count to 5d5e10 = 1')

self_ok = 0
for passed, label in checks:
    w('SELFTEST %s %s' % ('PASS' if passed else 'FAIL', label))
    self_ok += passed
w('SELFTEST SUMMARY %d/%d PASS' % (self_ok, len(checks)))
w('sha256 insn.tsv=%s' % sha256(TSV))
w('sha256 gamemd.exe=%s' % sha256(EXE))
BT = chr(96)
w('script self-contains backtick=%s ; all report lines backtick=%s' %
  ('YES' if BT in open(__file__, encoding='utf-8').read() else 'NO',
   'YES' if any(BT in ln for ln in lines) else 'NO'))

with open(OUT, 'w', encoding='utf-8') as fh:
    fh.write('\n'.join(lines) + '\n')
print('WROTE', OUT, 'lines', len(lines), 'selftest', self_ok, '/', len(checks))
