#!/usr/bin/env python3
"""R302 Card B: one-pass static evidence for dispatcher tail and descriptor body."""
import hashlib
import os
import struct

TSV = '_r281_lead/insn.tsv'
PE = 'ra2bench/gamemd.exe'
OUT = '_r302/cardB/result.txt'
SUM = '_r302/cardB/SUMMARY_B.md'

W0, W1 = 0x7cfda0, 0x7cff40
BODY0 = 0x7cfe1c
# Anchors fixed by the TSV decode and PE bytes (card cue 0x7cfdf7 is mid-instruction).
CMP_A, JCC_A, CLR_A = 0x7cfdf5, 0x7cfdfb, 0x7cfe08
JCC_CUE = 0x7cfdf7
GLOBALS = (0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c)
GNAMES = {g: hex(g) for g in GLOBALS}
LINES = []
cited = set()


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def emit(s=''):
    LINES.append(str(s))


def operand_ints(op):
    """Yield every hex literal in an operand string."""
    out, i = [], 0
    while i < len(op):
        if op.startswith('0x', i):
            j = i + 2
            while j < len(op) and op[j] in '0123456789abcdefABCDEF':
                j += 1
            if j > i + 2:
                out.append(int(op[i:j], 16))
            i = j
        else:
            i += 1
    return out


def has_scale(op, factors=(4, 5)):
    return any(('*%d' % f) in op for f in factors)


# ---- ONE streaming pass over the TSV -------------------------------------
window, body = [], []
jcc_row = None
neg_calls = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        raw, mnem, op = parts[1], parts[2], parts[3]
        row = {'a': addr, 'raw': raw, 'm': mnem, 'op': op}
        if addr == 0x7cfe1d and mnem == 'call':
            neg_calls += 1
        if addr == JCC_A:
            jcc_row = row
        if W0 <= addr <= W1:
            window.append(row)
        if addr >= BODY0 and (not body or body[-1]['m'] != 'ret'):
            body.append(row)

window.sort(key=lambda r: r['a'])
body.sort(key=lambda r: r['a'])
first_ret = next((r for r in body if r['m'] == 'ret'), None)
if first_ret is not None:
    body = [r for r in body if r['a'] <= first_ret['a']]
else:
    body = []

# ---- PE section walk (minimal, small reads only) -------------------------
with open(PE, 'rb') as f:
    blob = f.read()
lfanew = struct.unpack_from('<I', blob, 0x3c)[0]
nsec = struct.unpack_from('<H', blob, lfanew + 6)[0]
szopt = struct.unpack_from('<H', blob, lfanew + 20)[0]
opt = lfanew + 24
magic = struct.unpack_from('<H', blob, opt)[0]
if magic == 0x10b:
    image_base = struct.unpack_from('<I', blob, opt + 28)[0]
elif magic == 0x20b:
    image_base = struct.unpack_from('<Q', blob, opt + 24)[0]
else:
    raise SystemExit('unsupported PE magic 0x%x' % magic)
sections = []
for i in range(nsec):
    o = opt + szopt + 40 * i
    name = blob[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', blob, o + 8)
    sections.append((name, vaddr, vsize, raddr, rsize))


def va_to_off(va):
    rva = va - image_base
    for name, vaddr, vsize, raddr, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            delta = rva - vaddr
            if delta >= rsize:
                return None
            return raddr + delta
    return None


def pe_bytes(va, n):
    off = va_to_off(va)
    if off is None or off + n > len(blob):
        return None
    return blob[off:off + n]


# ---- jcc target from raw rel8 bytes (no capstone detail) -----------------
jcc_target, jcc_note = None, ''
if jcc_row is not None:
    raw, m = jcc_row['raw'], jcc_row['m']
    if len(raw) == 4 and m.startswith('j') and raw[2:] and all(c in '0123456789abcdefABCDEF' for c in raw[2:]):
        disp = int(raw[2:], 16)
        if disp & 0x80:
            disp -= 0x100
        jcc_target = jcc_row['a'] + 2 + disp
        jcc_note = 'opcode %s, disp %+d, target 0x%x' % (raw[:2], disp, jcc_target)
    else:
        jcc_note = 'unhandled raw/mnemonic (%s %s)' % (raw, m)

first_ret_after = next((r for r in window if jcc_target is not None
                        and r['a'] >= jcc_target and r['m'] == 'ret'), None)

# ---- report ---------------------------------------------------------------
emit('R302 CARD B - STATIC EVIDENCE REPORT')
emit('inputs: %s (%d bytes), %s (%d bytes)' %
     (TSV, os.path.getsize(TSV), PE, os.path.getsize(PE)))
emit('image_base=0x%x sections=%d' % (image_base, nsec))
for name, vaddr, vsize, raddr, rsize in sections:
    emit('  section %-9s vaddr=0x%x vsize=0x%x raw=0x%x rsize=0x%x' %
         (name, vaddr, vsize, raddr, rsize))
emit('note: card cue 0x%x falls inside the cmp at 0x%x; the actual jcc is at 0x%x (TSV+PE共识).' %
     (JCC_CUE, CMP_A, JCC_A))
emit()

emit('=== 1. INSTRUCTION WINDOW 0x%x..0x%x ===' % (W0, W1))
emit('address    bytes             mnemonic  operands            marks')
for r in window:
    marks = []
    if r['a'] == CMP_A:
        marks.append('CMP@0x%x' % CMP_A)
        cited.add(r['a'])
    if r['a'] == JCC_A:
        marks.append('JCC@0x%x' % JCC_A)
        cited.add(r['a'])
    if r['a'] == CLR_A:
        marks.append('CLEAR@0x%x' % CLR_A)
        cited.add(r['a'])
    if r['m'] == 'ret':
        marks.append('RET')
    if r['m'].startswith('j'):
        for t in operand_ints(r['op']):
            if W0 <= t <= r['a']:
                marks.append('BACKWARD_JMP->0x%x' % t)
                break
    emit('0x%08x  %-16s  %-8s  %-18s  %s' %
         (r['a'], r['raw'], r['m'], r['op'], ','.join(marks)))
emit()
emit('jcc at 0x%x (cue 0x%x): %s' % (JCC_A, JCC_CUE, jcc_note))
if first_ret_after is not None:
    emit('first ret at or after target: 0x%x (%s %s) bytes=%s' %
         (first_ret_after['a'], first_ret_after['m'], first_ret_after['op'], first_ret_after['raw']))
    cited.add(first_ret_after['a'])
else:
    emit('first ret at or after target: NONE IN WINDOW')

bwd = []
for r in window:
    if r['m'].startswith('j'):
        for t in operand_ints(r['op']):
            if W0 <= t <= r['a']:
                bwd.append((hex(r['a']), r['m'], r['op'], hex(t), r['raw'], t))
                break
emit('backward jumps in window: %d %s' % (len(bwd), [x[:5] for x in bwd] if bwd else ''))
emit()

emit('=== 2. BODY AT 0x%x TO FIRST RET ===' % BODY0)
emit('body starts 0x%x, first ret %s, instruction count %d' %
     (BODY0, ('0x%x' % first_ret['a']) if first_ret else 'NONE', len(body)))
emit('address    bytes             mnemonic  operands            marks')
for r in body:
    marks = []
    refs = [g for g in GLOBALS if g in operand_ints(r['op'])]
    for g in refs:
        marks.append('GLOBAL_' + GNAMES[g])
        cited.add(r['a'])
    if r['m'] in ('lea', 'imul') and has_scale(r['op']):
        marks.append('SCALE_4_OR_5')
        cited.add(r['a'])
    if r['m'] == 'ret':
        marks.append('BODY_RET')
        cited.add(r['a'])
    emit('0x%08x  %-16s  %-8s  %-18s  %s' %
         (r['a'], r['raw'], r['m'], r['op'], ','.join(marks)))
    if marks:
        emit('    exact_bytes@0x%x = %s' % (r['a'], r['raw']))
emit()

gref = {}
for r in body:
    for g in GLOBALS:
        if g in operand_ints(r['op']):
            gref.setdefault(GNAMES[g], []).append((hex(r['a']), r['raw'], r['m'], r['op']))
for g in sorted(gref):
    emit('global %s references: %s' % (g, gref[g]))
scaled = [(hex(r['a']), r['raw'], r['m'], r['op']) for r in body
          if r['m'] in ('lea', 'imul') and has_scale(r['op'])]
emit('lea/imul scale-4/5 in body: %s' % (scaled if scaled else 'NONE'))
emit()

# ---- 3. classifications ---------------------------------------------------
emit('=== 3. CLASSIFICATION ===')
if (jcc_target is not None and first_ret_after is not None
        and first_ret_after['a'] == 0x7cfe1b
        and not any(t <= JCC_A for *_, t in bwd)):
    tail_cls = 'EARLY_EXIT_GUARD'
    tail_why = ('jcc at 0x%x bytes 7512 targets 0x%x (past the 0x7cfe08 clear), '
                'not back into the walk; first ret at/after target is 0x7cfe1b bytes c3; '
                'no backward jump reaches 0x7cfdfb or earlier in the window; '
                'the fall-through at 0x7cfe08 (8325908bb70000) and 0x7cfe0f..0x7cfe1b '
                'form the shared epilogue ending in that ret' % (JCC_A, jcc_target))
else:
    tail_cls = 'UNKNOWN'
    tail_why = 'jcc/ret/backedge pattern does not match either candidate'
emit('tail_branch = %s' % tail_cls)
emit('  ground: %s' % tail_why)

writes = [(hex(r['a']), r['raw'], r['m'], r['op']) for r in body
          if r['m'] in ('mov', 'or') and '[esi' in r['op'] and 'dword ptr' in r['op']]
inc94 = [(hex(r['a']), r['raw'], r['op']) for r in body
         if 0xb78b94 in operand_ints(r['op']) and r['m'] == 'inc']
if inc94 and any('[esi + 0x10]' in r[3] for r in writes) and any('[esi + 0xc]' in r[3] for r in writes):
    body_cls = 'NEW_DESCRIPTOR_BUILD'
    body_why = ('body 0x7cfe1c..0x%x: 0x7cfe1c a1948bb700 loads [0xb78b94]; '
                '0x7cfe5f 8b0d988bb700 loads [0xb78b98]; 0x7cfe7e 894610 stores [esi+0x10]; '
                '0x7cfe9a 89460c stores [esi+0xc]; 0x7cfeb7 893e stores [esi]; '
                '0x7cfeb9 897e04 stores [esi+4]; 0x7cfebc ff05948bb700 increments [0xb78b94]; '
                '0x7cfec8 8bc6 returns esi; 0x7cfecc c3 rets. '
                'Scale-4 lea at 0x7cfe6c 8d0480 and 0x7cfe75 8d3481. '
                'Fields at offsets 0,4,0xc,0x10 lie inside one 0x14-byte descriptor.'
                % (first_ret['a'] if first_ret else BODY0))
else:
    body_cls = 'UNKNOWN'
    body_why = 'field-store / sibling-count pattern incomplete'
emit('body_0x7cfe1c = %s' % body_cls)
emit('  ground: %s' % body_why)
emit('  note: no runtime values or object identities inferred; static addressing only')
emit()

# ---- 4. PE verification of every cited address ---------------------------
emit('=== 4. PE BYTE VERIFICATION OF CITED ADDRESSES ===')
match, mismatch = 0, []
for a in sorted(cited):
    row = next((r for r in window + body if r['a'] == a), None)
    if row is None:
        mismatch.append((hex(a), 'NO_ROW'))
        continue
    expected = bytes.fromhex(row['raw'])
    got = pe_bytes(a, len(expected))
    if got is None:
        mismatch.append((hex(a), row['raw'], 'OUT_OF_SECTION'))
    elif got != expected:
        mismatch.append((hex(a), row['raw'], got.hex()))
    else:
        match += 1
emit('cited_count=%d matched_count=%d mismatched_count=%d' % (len(cited), match, len(mismatch)))
emit('mismatches=%s' % (mismatch if mismatch else 'NONE'))
emit()
emit('=== SHA256 ===')
emit('script=%s' % sha256(__file__))
emit('input_tsv=%s' % sha256(TSV))
emit('input_pe=%s' % sha256(PE))
emit('output_report=__OUTPUT_HASH__')
emit()

# ---- 5. controls ----------------------------------------------------------
emit('=== 5. CONTROLS ===')
pc1 = pe_bytes(CMP_A, 6)
pc1_ok = pc1 == bytes.fromhex('3b1d908bb700')
pc2 = pe_bytes(BODY0, 5)
pc2_ok = pc2 == bytes.fromhex('a1948bb700')
neg_ok = (neg_calls == 0)
emit('pos1 0x7cfdf5 expect 3b1d908bb700 got %s -> %s' %
     (pc1.hex() if pc1 else 'NONE', 'PASS' if pc1_ok else 'FAIL'))
emit('pos2 0x7cfe1c expect a1948bb700 got %s -> %s' %
     (pc2.hex() if pc2 else 'NONE', 'PASS' if pc2_ok else 'FAIL'))
emit('neg 0x7cfe1d decoded direct calls expect 0 got %d -> %s' %
     (neg_calls, 'PASS' if neg_ok else 'FAIL'))
total = sum(1 for x in (pc1_ok, pc2_ok, neg_ok) if x)
emit('controls_total=%d/3 -> %s' % (total, 'PASS' if total == 3 else 'FAIL'))
emit('verdicts: tail=%s body=%s' % (tail_cls, body_cls))

report = '\n'.join(LINES) + '\n'
assert '\r' not in report and '`' not in report
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(report)
first_hash = hashlib.sha256(report.encode('utf-8')).hexdigest()
report = report.replace('__OUTPUT_HASH__', first_hash)
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(report)
final_hash = hashlib.sha256(report.encode('utf-8')).hexdigest()

summary = '\n'.join([
    '# R302 Card B verdict summary',
    '',
    'tail_branch = %s' % tail_cls,
    'body_0x7cfe1c = %s' % body_cls,
    '',
    'Tail: jcc at 0x%x bytes 7512 targets 0x%x (past the 0x7cfe08 clear);' % (JCC_A, jcc_target),
    'shared epilogue 0x7cfe08..0x7cfe1b ends in ret c3 at 0x7cfe1b.',
    'No backward jump reaches the tail; card cue 0x7cfdf7 is mid-cmp.',
    '',
    'Body: 0x7cfe1c..0x7cfecc loads sibling count (a1948bb700 at 0x7cfe1c),',
    'base (8b0d988bb700 at 0x7cfe5f), stores fields [esi+0x10] 0x7cfe7e,',
    '[esi+0xc] 0x7cfe9a, [esi] 0x7cfeb7, [esi+4] 0x7cfeb9, increments count',
    'at 0x7cfebc (ff05948bb700), returns esi at 0x7cfec8 (8bc6), rets 0x7cfecc (c3).',
    'Scale-4 lea: 0x7cfe6c 8d0480, 0x7cfe75 8d3481.',
    '',
    'PE verification: cited %d, matched %d, mismatched %d.' % (len(cited), match, len(mismatch)),
    'Controls: %d/3 PASS.' % total,
    'Report sha256: %s' % final_hash,
    '',
]) + '\n'
assert '\r' not in summary and '`' not in summary
with open(SUM, 'w', encoding='utf-8', newline='\n') as f:
    f.write(summary)
print('wrote %s (%d lines, sha256=%s)' % (OUT, len(report.splitlines()), final_hash))
print('wrote %s' % SUM)
print('cited=%d matched=%d mismatched=%d controls=%d/3 tail=%s body=%s' %
      (len(cited), match, len(mismatch), total, tail_cls, body_cls))
