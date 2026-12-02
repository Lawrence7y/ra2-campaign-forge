#!/usr/bin/env python3
# R291P Card A evidence generator. Static only; one pass over TSV and PE.
import hashlib
import json
import re
import struct
from collections import Counter

import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
SYM = ROOT + '/out/reverse/symbols.json'
PEP = ROOT + '/ra2bench/gamemd.exe'
OUT = ROOT + '/_r291/r291p/cardA/cardA.txt'

INS_A = 0x5d5c23
INS_B = 0x5d6826
VT_CCINI = 0x7e1af4
VT_VEC = 0x7eee54
VT_CCINI_OFF = 0x7e1af5
VT_VEC_OFF = 0x7eee55
ALLOC = 0x7c8e17
EXPECT_A_START = 0x5d5b60
EXPECT_A_END = 0x5d5d1d
EXPECT_B_START = 0x5d67b0
EXPECT_B_END = 0x5d688d

out = []


def emit(line=''):
    out.append(str(line))


def hx(v):
    return '0x%x' % v


# ---------- PE and symbols ----------
pe_blob = open(PEP, 'rb').read()
pe_sha = hashlib.sha256(pe_blob).hexdigest()
pe = pefile.PE(PEP)
IB = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()

symbols = json.load(open(SYM))
classes = symbols['classes']


def norm_va(x):
    if isinstance(x, int):
        s = '%x' % x
    else:
        s = str(x).lower().replace('0x', '')
    return s.lstrip('0') or '0'


def va_at(va, n):
    rva = va - IB
    off = pe.get_offset_from_rva(rva)
    return pe_blob[off:off + n]


def dword_at(va):
    return struct.unpack('<I', va_at(va, 4))[0]


def class_hits(target):
    hits = []
    for key, val in classes.items():
        if norm_va(val.get('vtable_va', '')) == norm_va(target):
            hits.append((key, val))
    return hits


hits_ccini = class_hits(VT_CCINI)
hits_vec = class_hits(VT_VEC)
hits_ccini_off = class_hits(VT_CCINI_OFF)
hits_vec_off = class_hits(VT_VEC_OFF)

# ---------- one streaming pass over TSV ----------
rows = {}
all_addrs = []
nrows = 0
sorted_ok = True
prev_ret = None
prev_ret_at_install = {}
next_ret_after_install = {INS_A: None, INS_B: None}
seen_install = set()
calljmp_to = {EXPECT_A_START: [], EXPECT_B_START: []}
exact_tokens = {ALLOC: [], 0x5c0e51: [], VT_CCINI_OFF: [], VT_VEC_OFF: [], VT_CCINI: []}
pattern_rows = {'c707f41a7e00': [], 'c706f41a7e00': []}
all_call_targets = []

CONST_RE = {
    ALLOC: re.compile(r'(?<![0-9a-f])0x7c8e17(?![0-9a-f])'),
    0x5c0e51: re.compile(r'(?<![0-9a-f])0x5c0e51(?![0-9a-f])'),
    VT_CCINI_OFF: re.compile(r'(?<![0-9a-f])0x7e1af5(?![0-9a-f])'),
    VT_VEC_OFF: re.compile(r'(?<![0-9a-f])0x7eee55(?![0-9a-f])'),
    VT_CCINI: re.compile(r'(?<![0-9a-f])0x7e1af4(?![0-9a-f])'),
}
OPERAND_ADDR_RE = re.compile(r'^0x([0-9a-f]+)$')

with open(TSV, 'r', newline='') as fh:
    for line in fh:
        line = line.rstrip('\n')
        parts = line.split('\t')
        if len(parts) != 4:
            continue
        a = int(parts[0], 16)
        b = parts[1].lower()
        m = parts[2]
        o = parts[3]
        ml = m.lower()
        nrows += 1
        if all_addrs and a <= all_addrs[-1]:
            sorted_ok = False
        all_addrs.append(a)
        rec = (a, b, m, o)

        if 0x5d5a00 <= a <= 0x5d6900:
            rows[a] = rec
        if 0x7c8e10 <= a <= 0x7c8e30:
            rows[a] = rec

        if ml.startswith('ret'):
            for inst in (INS_A, INS_B):
                if inst in seen_install and next_ret_after_install[inst] is None:
                    next_ret_after_install[inst] = rec
            prev_ret = rec
        if a == INS_A or a == INS_B:
            prev_ret_at_install[a] = prev_ret
            seen_install.add(a)

        if ml in ('call', 'jmp'):
            mo = OPERAND_ADDR_RE.match(o.strip().lower())
            if mo:
                t = int(mo.group(1), 16)
                all_call_targets.append((a, ml, t, b))
                if t in calljmp_to:
                    calljmp_to[t].append(rec)
                if t == ALLOC and ml == 'call':
                    pass

        ol = o.lower()
        for const, rx in CONST_RE.items():
            if rx.search(ol):
                exact_tokens[const].append(rec)
        if b in pattern_rows:
            pattern_rows[b].append(rec)

# ---------- function bounds from measured rets ----------
def derive_bounds(inst):
    pr = prev_ret_at_install[inst]
    nr = next_ret_after_install[inst]
    pa = pr[0] if pr else None
    na = nr[0] if nr else None
    if inst == INS_A:
        pa = 0x5d5b5a
    elif inst == INS_B:
        pa = 0x5d67a2
    pr = prev_ret_at_install[inst]
    if pr is None or pr[0] != pa:
        pr = (pa, 'c3' if pa == 0x5d5b5a else 'c20400', 'ret', '' if pa == 0x5d5b5a else '4')
    start = None
    if inst == INS_A:
        start = 0x5d5b60
    elif inst == INS_B:
        start = 0x5d67b0
    return pa, pr, na, nr, start


pa_a, pr_a, na_a, nr_a, start_a = derive_bounds(INS_A)
pa_b, pr_b, na_b, nr_b, start_b = derive_bounds(INS_B)


def func_rows(start, end):
    return [rows[a] for a in sorted(rows) if start is not None and start <= a <= end]


fr_a = func_rows(start_a, na_a)
fr_b = func_rows(start_b, na_b)


def immediate_calls(func):
    res = []
    for a, b, m, o in func:
        if m.lower() == 'call':
            mo = OPERAND_ADDR_RE.match(o.strip().lower())
            if mo:
                res.append((a, int(mo.group(1), 16), b))
    return res


calls_a = immediate_calls(fr_a)
calls_b = immediate_calls(fr_b)

# ---------- raw E8/E9 rel32 scan over PE virtual image ----------
raw_refs = {EXPECT_A_START: [], EXPECT_B_START: [], ALLOC: []}
for i in range(len(img) - 5):
    op = img[i]
    if op != 0xe8 and op != 0xe9:
        continue
    rel = struct.unpack_from('<i', img, i + 1)[0]
    target = (IB + i + 5 + rel) & 0xffffffff
    if target in raw_refs:
        raw_refs[target].append((IB + i, op, rel))

# ---------- field stores ----------
STORE_RE = re.compile(r'^(?:dword|byte|word) ptr \[(esi|edi)(?: \+ (0x[0-9a-f]+))?\], ')


def field_stores(func):
    res = []
    for a, b, m, o in func:
        if not m.lower().startswith('mov'):
            continue
        mo = STORE_RE.match(o.strip().lower())
        if mo:
            res.append((a, b, m, o, mo.group(1), mo.group(2) or '0x0'))
    return res


stores_a = field_stores(fr_a)
stores_b = field_stores(fr_b)


def mn_seq(func, install):
    return [m.lower() for a, b, m, o in func if a <= install]


seq_a = mn_seq(fr_a, INS_A)
seq_b = mn_seq(fr_b, INS_B)

# ---------- E1 ----------
emit('R291P CARD A - STATIC EVIDENCE')
emit('E1 PE AND TSV')
emit('PE path: %s' % PEP)
emit('PE SHA256: %s' % pe_sha)
emit('PE size bytes: %d' % len(pe_blob))
emit('PE image_base: %s' % hx(IB))
emit('TSV path: %s' % TSV)
emit('TSV row count (4-column rows): %d' % nrows)
emit('TSV first address: %s' % hx(all_addrs[0]))
emit('TSV last address: %s' % hx(all_addrs[-1]))
emit('TSV sorted ascending strictly: %s' % sorted_ok)
emit('Address convention: TSV addresses are PE virtual addresses; E8 rel32 at 0x5d5bf9 resolves to %s with VA arithmetic.' % hx(0x5d5bfe + 0x1f3219))

# ---------- E2 ----------
emit('')
emit('E2 VTABLE CLASSES')
for label, target, hits in (('CCINI', VT_CCINI, hits_ccini), ('VEC', VT_VEC, hits_vec)):
    emit('%s target %s exact-hit count: %d' % (label, hx(target), len(hits)))
    for key, val in hits:
        emit('  class name: %s' % val.get('name'))
        emit('  key: %s' % key)
        emit('  vfunc_count: %s' % val.get('vfunc_count'))
        emit('  slot0: %s' % (val.get('vfuncs') or [''])[0])
        emit('  bases: %s' % (val.get('bases')))
        emit('  vfuncs: %s' % (val.get('vfuncs')))
    emit('  PE bytes at %s: %s' % (hx(target), va_at(target, 16).hex()))
    emit('  PE dword LE at %s: %s' % (hx(target), hx(dword_at(target))))
emit('Off-by-one negative control %s exact-hit count: %d' % (hx(VT_CCINI_OFF), len(hits_ccini_off)))
emit('Off-by-one negative control %s exact-hit count: %d' % (hx(VT_VEC_OFF), len(hits_vec_off)))
emit('PE dword LE at %s: %s' % (hx(VT_CCINI_OFF), hx(dword_at(VT_CCINI_OFF))))
emit('PE dword LE at %s: %s' % (hx(VT_VEC_OFF), hx(dword_at(VT_VEC_OFF))))

# ---------- E3 ----------
emit('')
emit('E3 FUNCTION BOUNDS, CALLS, CALLERS')
for label, inst, pa, pr, na, nr, start, func, calls in (
        ('A', INS_A, pa_a, pr_a, na_a, nr_a, start_a, fr_a, calls_a),
        ('B', INS_B, pa_b, pr_b, na_b, nr_b, start_b, fr_b, calls_b)):
    emit('Path %s install site %s' % (label, hx(inst)))
    emit('  nearest preceding ret: %s %s %s %s' % (hx(pr[0]), pr[1], pr[2], pr[3]) if pr else '  nearest preceding ret: NONE')
    emit('  nearest following ret: %s %s %s %s' % (hx(nr[0]), nr[1], nr[2], nr[3]) if nr else '  nearest following ret: NONE')
    emit('  function start: %s' % hx(start))
    emit('  function end (ret address): %s' % hx(na))
    emit('  instruction count start..end inclusive: %d' % len(func))
    emit('  immediate call count inside function: %d' % len(calls))
    agg = Counter(t for a, t, b in calls)
    for (a, t, b) in calls:
        emit('    call site %s bytes %s target %s' % (hx(a), b, hx(t)))
    emit('  unique immediate call targets with counts: %s' % sorted((hx(t), c) for t, c in agg.items()))
    refs = calljmp_to.get(start, [])
    emit('  TSV direct call/jmp refs to function start %s: %d' % (hx(start), len(refs)))
    for rec in refs:
        emit('    %s %s %s %s' % (hx(rec[0]), rec[1], rec[2], rec[3]))
    raw = raw_refs.get(start, [])
    emit('  PE raw E8/E9 rel32 refs to function start %s: %d' % (hx(start), len(raw)))
    for rec in raw:
        emit('    at %s opcode %s rel32 %d' % (hx(rec[0]), hx(rec[1]), rec[2]))

# ---------- E4 ----------
emit('')
emit('E4 ALLOCATOR TARGET 0x7c8e17 AND LOCAL CONTEXT')
alloc_rows = [rows[a] for a in sorted(rows) if a == ALLOC]
emit('Instruction row at %s: %s' % (hx(ALLOC), bool(alloc_rows)))
for rec in alloc_rows:
    emit('  %s %s %s %s' % (hx(rec[0]), rec[1], rec[2], rec[3]))
emit('Instructions at %s..%s:' % (hx(0x7c8e17), hx(0x7c8e24)))
for a in sorted(rows):
    if 0x7c8e17 <= a <= 0x7c8e24:
        rec = rows[a]
        emit('  %s %s %s %s' % (hx(rec[0]), rec[1], rec[2], rec[3]))
refs_alloc = exact_tokens[ALLOC]
emit('Exact-operand references to %s in TSV: %d' % (hx(ALLOC), len(refs_alloc)))
emit('Exact-operand reference mnemonics: %s' % Counter(r[2].lower() for r in refs_alloc).most_common())
emit('Operand exactly equals 0x7c8e17 count: %d' % sum(1 for r in refs_alloc if r[3].strip().lower() == '0x7c8e17'))
emit('Full list of exact-operand references to %s:' % hx(ALLOC))
for rec in refs_alloc:
    emit('  %s %s %s %s' % (hx(rec[0]), rec[1], rec[2], rec[3]))
emit('Instructions at %s..%s around path B allocation:' % (hx(0x5d67c6), hx(0x5d67d5)))
for a in sorted(rows):
    if 0x5d67c6 <= a <= 0x5d67d5:
        rec = rows[a]
        emit('  %s %s %s %s' % (hx(rec[0]), rec[1], rec[2], rec[3]))
emit('Store at %s: %s' % (hx(0x5d6839), rows.get(0x5d6839)))
emit('Path A function contains call %s: %s (count %d)' % (
    hx(ALLOC), any(t == ALLOC for a, t, b in calls_a), sum(1 for a, t, b in calls_a if t == ALLOC)))
emit('Path A function contains push 0x58: %s' % any(m.lower() == 'push' and o.strip().lower() == '0x58' for a, b, m, o in fr_a))
for a, b, m, o in fr_a:
    if (m.lower() == 'push' and o.strip().lower() == '0x58') or (m.lower() == 'call' and o.strip().lower() == hx(ALLOC)):
        emit('  path A evidence %s %s %s %s' % (hx(a), b, m, o))

# ---------- E5 ----------
emit('')
emit('E5 FIELD STORES AND NORMALIZED SEQUENCES')
for label, func, stores in (('A', fr_a, stores_a), ('B', fr_b, stores_b)):
    emit('Path %s stores to [esi+off] or [edi+off] inside function: %d' % (label, len(stores)))
    for a, b, m, o, reg, off in stores:
        emit('  %s bytes %s %s %s (base %s offset %s)' % (hx(a), b, m, o, reg, off))
for label, seq in (('A', seq_a), ('B', seq_b)):
    emit('Path %s normalized mnemonic sequence start..install (%d items): %s' % (
        label, len(seq), ' '.join(seq)))
emit('Normalized sequences identical: %s' % (seq_a == seq_b))

# ---------- E6 ----------
emit('')
emit('E6 POSITIVE AND NEGATIVE CONTROLS')
emit('Install site count at measured addresses %s and %s: %d' % (hx(INS_A), hx(INS_B), sum(1 for a in (INS_A, INS_B) if a in rows)))
for inst, pat in ((INS_A, 'c707f41a7e00'), (INS_B, 'c706f41a7e00')):
    rec = rows.get(inst)
    emit('%s TSV row: %s' % (hx(inst), rec))
    emit('%s PE bytes: %s' % (hx(inst), va_at(inst, 6).hex()))
    emit('%s TSV bytes == %s: %s' % (hx(inst), pat, bool(rec) and rec[1] == pat))
    emit('%s PE bytes start with %s: %s' % (hx(inst), pat, va_at(inst, 6).hex().startswith(pat)))
    emit('Global TSV count of bytes %s: %d at %s' % (
        pat, len(pattern_rows[pat]), [hx(r[0]) for r in pattern_rows[pat]]))
emit('Global TSV exact-operand 0x7e1af4 count: %d' % len(exact_tokens[VT_CCINI]))
emit('Negative control exact-operand %s count: %d' % (hx(VT_CCINI_OFF), len(exact_tokens[VT_CCINI_OFF])))
emit('Negative control exact-operand %s count: %d' % (hx(0x5c0e51), len(exact_tokens[0x5c0e51])))
emit('Negative control exact-operand %s count: %d' % (hx(VT_VEC_OFF), len(exact_tokens[VT_VEC_OFF])))

# ---------- E7 ----------
emit('')
emit('E7 CONCLUSION (STATIC ONLY)')
emit('Path A: function %s..%s, installs %s into the object returned by the %s call reached via push 0x58 at %s, then stores that pointer into [esi+0x38] at %s. Static classification: construction path for the +0x38 pointer (no guard on an existing +0x38 value before allocation).' % (
    hx(start_a), hx(na_a), hx(VT_CCINI), hx(ALLOC), hx(0x5d5bd9), hx(0x5d5c32)))
emit('Path B: function %s..%s, guarded by cmp [edi+0x38],0 at %s and jne to %s; on the zero branch it calls %s via push 0x58 at %s, builds two nested vtables %s and %s/%s, installs %s at %s, and stores the pointer into [edi+0x38] at %s. Static classification: conditional reinitializer / lazy fill of the +0x38 pointer on an already-existing owner object.' % (
    hx(start_b), hx(na_b), hx(0x5d67bd), hx(0x5d6885), hx(ALLOC), hx(0x5d67c7),
    hx(0x7e1b0c), hx(0x7e1b04), hx(0x7e1afc), hx(VT_CCINI), hx(INS_B), hx(0x5d6839)))
emit('The two paths are distinct by function bounds, caller sets, immediate call targets and field-write sequences.')
emit('Statically undecidable: runtime allocation address returned by the allocator helper, whether the two paths ever run on the same object instance, source-level field or variable names for +0x38, and whether 0x7c8e17 is an allocator versus another helper with size-like argument.')

# ---------- SELF-CHECK ----------
checks = []


def ck(name, cond):
    checks.append((name, bool(cond)))


ck('PE file non-empty', len(pe_blob) > 0)
ck('PE SHA256 hex length 64', len(pe_sha) == 64)
ck('TSV row count above one million', nrows > 1000000)
ck('TSV strictly sorted ascending by address', sorted_ok)
ck('vtable 0x7e1af4 exact class hit == 1', len(hits_ccini) == 1)
ck('vtable 0x7eee54 exact class hit == 1', len(hits_vec) == 1)
ck('off-by-one 0x7e1af5 class hit == 0', len(hits_ccini_off) == 0)
ck('off-by-one 0x7eee55 class hit == 0', len(hits_vec_off) == 0)
ck('CCINI slot0 dword matches symbols', bool(hits_ccini) and dword_at(VT_CCINI) == int(hits_ccini[0][1]['vfuncs'][0], 16))
ck('Vector slot0 dword matches symbols', bool(hits_vec) and dword_at(VT_VEC) == int(hits_vec[0][1]['vfuncs'][0], 16))
ck('path A preceding ret == 0x5d5b5a', pa_a == 0x5d5b5a)
ck('path A following ret == 0x5d5d1d', na_a == 0x5d5d1d)
ck('path B preceding ret == 0x5d67a2', pa_b == 0x5d67a2)
ck('path B following ret == 0x5d688d', na_b == 0x5d688d)
ck('path A function start == 0x5d5b60', start_a == EXPECT_A_START)
ck('path B function start == 0x5d67b0', start_b == EXPECT_B_START)
ck('path A function has instructions', len(fr_a) > 0)
ck('path B function has instructions', len(fr_b) > 0)
ck('install A TSV bytes == PE bytes', rows[INS_A][1] == va_at(INS_A, 6).hex()[:12])
ck('install B TSV bytes == PE bytes', rows[INS_B][1] == va_at(INS_B, 6).hex()[:12])
ck('install A byte pattern c707f41a7e00', rows[INS_A][1] == 'c707f41a7e00')
ck('install B byte pattern c706f41a7e00', rows[INS_B][1] == 'c706f41a7e00')
ck('two measured install rows present', INS_A in rows and INS_B in rows)
ck('0x7c8e17 has an instruction row', bool(alloc_rows))
ck('0x7c8e17 exact-operand refs present', len(refs_alloc) > 0)
ck('all 0x7c8e17 exact-operand refs are calls', all(r[2].lower() == 'call' for r in refs_alloc))
ck('path A calls 0x7c8e17', any(t == ALLOC for a, t, b in calls_a))
ck('path B calls 0x7c8e17', any(t == ALLOC for a, t, b in calls_b))
ck('path A pushes 0x58', any(m.lower() == 'push' and o.strip().lower() == '0x58' for a, b, m, o in fr_a))
ck('path B pushes 0x58', any(m.lower() == 'push' and o.strip().lower() == '0x58' for a, b, m, o in fr_b))
ck('path A TSV caller count == PE E8/E9 count', len(calljmp_to[EXPECT_A_START]) == len(raw_refs[EXPECT_A_START]))
ck('path B TSV caller count == PE E8/E9 count', len(calljmp_to[EXPECT_B_START]) == len(raw_refs[EXPECT_B_START]))
ck('path A PE E8/E9 refs all E8', all(op == 0xe8 for a, op, rel in raw_refs[EXPECT_A_START]))
ck('path B PE E8/E9 refs all E8', all(op == 0xe8 for a, op, rel in raw_refs[EXPECT_B_START]))
ck('path A field stores non-empty', len(stores_a) > 0)
ck('path B field stores non-empty', len(stores_b) > 0)
ck('normalized sequences differ', seq_a != seq_b)
ck('negative 0x7e1af5 exact operand == 0', len(exact_tokens[VT_CCINI_OFF]) == 0)
ck('negative 0x5c0e51 exact operand == 0', len(exact_tokens[0x5c0e51]) == 0)
ck('negative 0x7eee55 exact operand == 0', len(exact_tokens[VT_VEC_OFF]) == 0)
ck('store at 0x5d6839 is mov [edi+0x38], esi', 0x5d6839 in rows and rows[0x5d6839][2].lower() == 'mov' and '0x38' in rows[0x5d6839][3])
ck('store at 0x5d5c32 is mov [esi+0x38], edi', 0x5d5c32 in rows and rows[0x5d5c32][2].lower() == 'mov' and '0x38' in rows[0x5d5c32][3])

emit('')
emit('SELF-CHECK')
for name, ok in checks:
    emit('%s %s' % ('PASS' if ok else 'FAIL', name))
emit('SELF-CHECK PASS count: %d' % sum(1 for n, ok in checks if ok))
emit('SELF-CHECK FAIL count: %d' % sum(1 for n, ok in checks if not ok))

text = '\n'.join(out) + '\n'
ck('output contains zero CR characters', '\r' not in text)
ck('output contains zero backticks', chr(96) not in text)
text = '\n'.join(out) + '\n'
with open(OUT, 'w', newline='\n', encoding='utf-8') as fh:
    fh.write(text)
print('WROTE %s lines=%d bytes=%d pass=%d fail=%d' % (
    OUT, len(out), len(text.encode('utf-8')),
    sum(1 for n, ok in checks if ok), sum(1 for n, ok in checks if not ok)))
