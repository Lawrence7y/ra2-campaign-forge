#!/usr/bin/env python3
"""R308 independent audit: one streaming TSV pass plus bounded PE reads.

Outputs audit_out.txt in the same directory.  No executor result is read
before the independent answer is computed; summary comparison is appended
only after the verdicts are fixed.
"""
import collections
import hashlib
import json
import os
import re
import struct

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PEFILE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUTDIR = os.path.join(ROOT, 'lead/next_re_20261117_r14/_r308/audit')
OUTFILE = os.path.join(OUTDIR, 'audit_out.txt')

EXPECT = {
    'insn.tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'gamemd.exe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'symbols.json': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}
WRAPPERS = (0x7cb416, 0x7cb428, 0x7cb44b, 0x7cb47a)
FAKE_WRAPPER = 0x7cb417
OBJ_LO, OBJ_HI = 0x87bf50, 0x87c1b0
TABLE_VA = 0xb78bc4
COMPANION_VA = 0x87c2a8
IMM_RE = re.compile(r'^(?:0x[0-9a-fA-F]+|-?\d+)$')
REG_RE = re.compile(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b(?:\s*\*\s*(\d+))?')
MEM_RE = re.compile(r'\b(?:byte|word|dword|qword|xmmword|mmword|fword|tword)\s+ptr\s+\[([^\]]+)\]')
HEX_RE = re.compile(r'^0x([0-9a-fA-F]+)$')
WRITEMN = set(('mov movzx movsx add sub adc sbb and or xor inc dec neg not shl shr sar rol ror '
               'xchg cmpxchg xadd fst fstp fist fistp pop bts btr btc').split())
REGS = ('eax ebx ecx edx esi edi ebp esp').split()

lines = []
def emit(s=''):
    lines.append(str(s))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

def parse_pe():
    with open(PEFILE, 'rb') as f:
        hdr = f.read(0x400)
    pe = struct.unpack_from('<I', hdr, 0x3c)[0]
    nsec = struct.unpack_from('<H', hdr, pe + 6)[0]
    optsz = struct.unpack_from('<H', hdr, pe + 20)[0]
    opt = pe + 24
    base = struct.unpack_from('<I', hdr, opt + 28)[0]
    secs = []
    for i in range(nsec):
        s = opt + optsz + 40 * i
        name = hdr[s:s + 8].rstrip(b'\0').decode('latin1')
        vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', hdr, s + 8)
        secs.append((name, vaddr, vsize, raddr, rsize))
    return base, secs

def va_to_off(va, base, secs):
    rva = va - base
    for name, vaddr, vsize, raddr, rsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            d = rva - vaddr
            if d < rsize:
                return raddr + d, name
    return None, None

def pe_bytes(va, n, base, secs):
    off, name = va_to_off(va, base, secs)
    if off is None:
        return None, None, None
    with open(PEFILE, 'rb') as f:
        f.seek(off)
        b = f.read(n)
    return off, name, b

def mem_info(opstr):
    m = MEM_RE.search(opstr)
    if not m:
        return None
    inner = m.group(1)
    hits = list(REG_RE.finditer(inner))
    base = None
    index = None
    if hits:
        base = hits[0].group(1)
        if len(hits) > 1:
            index = hits[1].group(1)
    rest = REG_RE.sub(' ', inner)
    disp = 0
    for sign, num in re.findall(r'([+-]?)\s*(0x[0-9a-fA-F]+|\d+)', rest):
        v = int(num, 0)
        disp += -v if sign == '-' else v
    return (base, index, disp, inner)

def cls(sym):
    if not sym:
        return 'NONE'
    return sym.split('+')[0].split(':')[0]

def is_objva(v):
    return OBJ_LO <= v <= OBJ_HI

def sym_operand(op, state):
    op = op.strip()
    if IMM_RE.match(op):
        v = int(op, 0)
        return ('OBJVA:' + hex(v)) if is_objva(v) else ('CONST:' + hex(v))
    if op in REGS:
        return state.get(op, 'UNKNOWN')
    mi = mem_info(op)
    if mi:
        base, index, disp, inner = mi
        if base is None:
            if disp == TABLE_VA:
                return 'TABLE:0xb78bc4'
            if is_objva(disp):
                return 'OBJVA:' + hex(disp)
            if disp in (0x7e11e8, 0x7e11ec):
                return 'GLOBAL:' + hex(disp)
            return 'MEMABS:' + hex(disp)
        if base in ('esp', 'ebp'):
            return 'STACK:' + hex(disp)
        bs = state.get(base, 'UNKNOWN')
        if cls(bs) in ('TABLE', 'OBJVA', 'ACCESSOR', 'CALLRET'):
            if disp == 0 and cls(bs) == 'TABLE':
                # slot of the published object table: object pointer value
                return 'OBJVA:table_slot'
            return bs + '+mem:' + hex(disp)
        return 'UNKNOWN'
    return 'UNKNOWN'

def bump(sym, delta):
    if cls(sym) in ('TABLE', 'OBJVA', 'ACCESSOR', 'CALLRET', 'CONST', 'STACK', 'MEMABS'):
        return sym + '+' + hex(delta)
    return 'UNKNOWN'

def call_target(op):
    m = HEX_RE.match(op.strip())
    return int(m.group(1), 16) if m else None

def op_split(ops):
    return [x.strip() for x in ops.split(',')]

def fullreg(tok):
    t = tok.strip()
    return t if t in REGS else None

def backward_taint(body, reg, limit=80):
    # Independent bounded backward data-flow closure over the strict body.
    # Returns (category, evidence) with precedence table > objva > accessor.
    seen = {reg}
    evidence = []
    for _ in range(4):
        changed = False
        for r in reversed(body[-limit:]):
            pr = [x.strip() for x in r[4].split(',', 1)]
            if len(pr) != 2 or pr[0] not in seen or r[3] not in ('mov', 'lea'):
                continue
            src = pr[1]
            if '0xb78bc4' in src:
                return 'TABLE', '0x%s %s' % (r[1], r[4])
            for h in re.findall(r'0x[0-9a-fA-F]+', src):
                if OBJ_LO <= int(h, 16) <= OBJ_HI + 0x20:
                    return 'OBJVA', '0x%s %s' % (r[1], r[4])
            if r[3] == 'mov' and pr[0] == 'eax':
                # eax loaded from call return (explicit call earlier in body)
                for cr in body[-limit:]:
                    if cr[3] in ('call', 'callq'):
                        return 'ACCESSOR', '0x%s %s' % (cr[1], cr[4])
            for m in REG_RE.finditer(src):
                if m.group(1) not in seen:
                    seen.add(m.group(1))
                    changed = True
                    evidence.append('0x%s %s' % (r[1], r[4]))
        if not changed:
            break
    return '', ''

emit('R308 INDEPENDENT AUDIT')
emit()

# ---- section 1: hashes ----
emit('== 1. HASHES AND ROW COUNT ==')
hashes = {}
with open(TSV, 'rb') as f:
    pass
for key, path in (('insn.tsv', TSV), ('gamemd.exe', PEFILE), ('symbols.json', SYM)):
    hashes[key] = sha256_file(path)
    emit('%s sha256=%s expected=%s %s' % (key, hashes[key], EXPECT[key],
         'OK' if hashes[key] == EXPECT[key] else 'MISMATCH'))
base, secs = parse_pe()
emit('PE_IMAGE_BASE=0x%x expected=0x400000 %s' % (base, 'OK' if base == 0x400000 else 'MISMATCH'))
emit('PE_SECTIONS=' + ' '.join('%s:va=0x%x,raw=0x%x' % (n, v, r) for n, v, vs, r, rs in secs))

# ---- section 2: the single streaming pass ----
call_rows = []
caller_bodies = []
wrapper_bodies = {w: [] for w in WRAPPERS}
loop_rows = []
disp10_all = 0
disp10_writedest = 0
disp11_writedest = 0
plausible_base = 0
attributable = []
unattributable_count = 0
fake_hits = 0
tsv_rows = 0
state = {}
push_stack = []
window = collections.deque(maxlen=200)
pending_next = {}

with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        tsv_rows += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        addr_s, btxt, mn, ops = parts[0], parts[1], parts[2], parts[3]
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        row = (addr, addr_s, btxt, mn, ops)

        # fill next-five context for writes already attributed
        if pending_next:
            for key in list(pending_next):
                ctx = pending_next[key]
                ctx.append(row)
                if len(ctx) >= 5:
                    del pending_next[key]

        if mn == 'ret':
            state = {}
            push_stack = []
            window.clear()

        # wrapper bodies and publication-loop capture
        for w in WRAPPERS:
            if w <= addr < w + 0x30:
                wrapper_bodies[w].append(row)
        if 0x7cb390 <= addr <= 0x7cb3ab:
            loop_rows.append(row)

        # direct call hits
        if mn in ('call', 'callq'):
            tgt = call_target(ops)
            if tgt in WRAPPERS:
                call_rows.append((row, list(window)))
                # argument window: pushes since the most recent non-argument instruction.
                # The call-site argument is the last pushed value before the direct call.
                caller_bodies.append((addr, tgt, list(window), list(push_stack)))
            elif tgt == FAKE_WRAPPER:
                fake_hits += 1

        # abstract register state (conservative, reset at ret)
        if mn == 'push':
            push_stack.append(sym_operand(ops, state))
        elif mn == 'pop' and ops in REGS:
            state[ops] = push_stack.pop() if push_stack else 'UNKNOWN'
        elif mn == 'mov' and ',' in ops:
            d, s0 = op_split(ops)[0], op_split(ops)[1]
            if d in REGS:
                state[d] = sym_operand(s0, state)
        elif mn == 'lea' and ',' in ops:
            d = op_split(ops)[0]
            if d in REGS:
                state[d] = sym_operand(op_split(ops)[1], state)
        elif mn in ('add', 'sub') and ',' in ops:
            d, s0 = op_split(ops)[0], op_split(ops)[1]
            if d in REGS:
                delta = None
                if IMM_RE.match(s0):
                    delta = int(s0, 0) * (1 if mn == 'add' else -1)
                if delta is not None:
                    state[d] = bump(state.get(d, 'UNKNOWN'), delta)
                else:
                    state[d] = 'UNKNOWN'
        elif mn == 'xor' and ',' in ops and op_split(ops)[0] == op_split(ops)[1] and op_split(ops)[0] in REGS:
            state[op_split(ops)[0]] = 'CONST:0x0'
        elif mn in ('call', 'callq'):
            tgt = call_target(ops)
            eax = ('ACCESSOR:' + hex(tgt)) if tgt in WRAPPERS else (('CALLRET:' + hex(tgt)) if tgt is not None else 'CALLIND')
            state['eax'] = eax
            state['ecx'] = 'UNKNOWN'
            state['edx'] = 'UNKNOWN'
        elif mn in WRITEMN:
            d = op_split(ops)[0]
            if d in REGS:
                state[d] = 'UNKNOWN'

        # +0x10 / +0x11 destination scan, destination operand only
        ops_l = op_split(ops)
        dst = ops_l[0] if mn in WRITEMN else None
        mi_dst = mem_info(dst) if dst else None
        if mi_dst:
            b, ix, dsp, inner = mi_dst
            if dsp == 0x10:
                disp10_writedest += 1
                if b is not None:
                    plausible_base += 1
                    bst = state.get(b, 'UNKNOWN')
                    tcat, tev = backward_taint(list(window), b)
                    if tcat:
                        bst = tcat + ':taint:' + tev
                    if tcat:
                        src = ops_l[1] if len(ops_l) > 1 else ''
                        if IMM_RE.match(src):
                            vcat = 'immediate'
                        elif mem_info(src):
                            smi = mem_info(src)
                            vcat = 'register_from_other_field' if smi[2] != 0 else 'register_from_field0'
                        elif src in REGS:
                            scat, sev = backward_taint(list(window), src)
                            vcat = 'call_derived' if scat == 'ACCESSOR' else \
                                   ('register_from_other_field' if mem_info(src) else 'register_unclassified')
                        elif cls(state.get(src, 'UNKNOWN')) in ('ACCESSOR', 'CALLRET'):
                            vcat = 'call_derived'
                        else:
                            vcat = 'register_unclassified'
                        before = [(r[1], r[2], r[3], r[4]) for r in list(window)[-5:]]
                        rec = {'addr': addr, 'addrs': addr_s, 'bytes': btxt, 'mn': mn,
                               'ops': ops, 'base': b, 'sym': bst, 'src': src,
                               'vcat': vcat, 'before': before, 'after': []}
                        attributable.append(rec)
                        pending_next[addr] = rec['after']
                    else:
                        unattributable_count += 1
            elif dsp == 0x11:
                disp11_writedest += 1

        window.append(row)

emit('TSV_ROWS=%d expected=1392706 %s' % (tsv_rows, 'OK' if tsv_rows == 1392706 else 'MISMATCH'))
emit('ROWS_WITH_DISP_0x10_MEMDEST=%d FAKE_DISP_0x11_MEMDEST=%d EXCLUDED_FROM_HISTOGRAM=YES' %
     (disp10_writedest, disp11_writedest))
emit('PLAUSIBLE_BASE_CANDIDATES=%d ATTRIBUTABLE=%d UNATTRIBUTABLE=%d' %
     (plausible_base, len(attributable), unattributable_count))

# ---- section 3: Q1 ----
emit()
emit('== 3. Q1 DIRECT CALLS TO THE FOUR WRAPPERS ==')
emit('PREDICATE_LINK: a static data-flow link exists iff at least one direct caller argument')
emit('(last pushed value before the call, or any live push in that callers strict body) resolves to')
emit('TABLE, OBJVA or ACCESSOR;')
emit('TABLE means a load from 0xb78bc4, OBJVA means an immediate in 0x87bf50..0x87c1b0,')
emit('ACCESSOR means the return value of one of the four wrappers. STRICT_BODY = instructions')
emit('from the nearest preceding ret through the call, capped at 200 rows, with a conservative')
emit('forward abstract register state (branch joins are not merged).')
emit('DIRECT_CALL_ROWS=%d' % len(call_rows))
for row, body in call_rows:
    emit('  0x%s  %s  %s  %s' % (row[1], row[2], row[3], row[4]))

per_wrapper = collections.Counter()
src_hist = collections.Counter()
q1_rows = []
emit()
emit('== 3b. Q1 PER-CALLER ARGUMENT SOURCE ==')
for addr, tgt, body, argstack in caller_bodies:
    per_wrapper[tgt] += 1
    obj_ev = [r for r in body if ('0x87bf' in r[4] or '0x87c1' in r[4] or '0xb78bc4' in r[4])]
    evtxt = ' ; '.join('0x%s %s' % (r[1], r[4]) for r in obj_ev[:4]) if obj_ev else 'none'
    # argument source: last pushed value before the call, optionally qualified by
    # an explicit object/table reference in the same strict body.
    # primary argument source: any live pushed argument carrying object/table
    # provenance wins; otherwise the last pushed value is used.
    primary = argstack[-1] if argstack else 'UNKNOWN'
    for cand in argstack:
        if cls(cand) in ('TABLE', 'OBJVA', 'ACCESSOR'):
            primary = cand
            break
    cat = cls(primary)
    src_hist[cat] += 1
    q1_rows.append((addr, tgt, primary, cat, argstack, evtxt))
    emit('  0x%x -> 0x%x primary=%s category=%s all_pushes=%s objref=%s' %
         (addr, tgt, primary, cat, argstack, evtxt))

emit('CALLS_BY_WRAPPER=' + ' '.join('0x%x:%d' % (w, per_wrapper[w]) for w in WRAPPERS))
emit('ARGUMENT_SOURCE_HISTOGRAM=' + ' '.join('%s:%d' % (k, v) for k, v in sorted(src_hist.items())))
link_cats = ('TABLE', 'OBJVA', 'ACCESSOR')
link_hits = [r for r in q1_rows if r[3] in link_cats]
q1_verdict = 'H1' if link_hits else 'H2'
emit('LINK_HITS=%d' % len(link_hits))
emit('Q1_VERDICT=%s' % q1_verdict)
emit('Q1_REASON=%s' % ('at least one direct caller argument is TABLE/OBJVA/ACCESSOR derived' if link_hits
                       else 'all direct caller arguments are stack, constant, global or unknown'))

emit()
emit('== 3c. Q1 STRICT-BODY EVIDENCE FOR ALL CALL SITES ==')
for addr, tgt, body, argstack in caller_bodies:
    emit('--- caller 0x%x call target 0x%x strict_body_len=%d pushes=%s ---' %
         (addr, tgt, len(body), argstack))
    for r in body:
        emit('  0x%s  %-12s %-8s %s' % (r[1], r[2], r[3], r[4]))

# ---- section 4: Q2 ----
emit()
emit('== 4. Q2 ATTRIBUTABLE +0x10 WRITES ==')
emit('PREDICATE_ATTRIBUTION: a disp 0x10 memory destination write is attributable iff a bounded')
emit('backward data-flow closure (max 4 rounds, 80-row strict body) proves the base register is')
emit('TABLE (loaded from 0xb78bc4), OBJVA (immediate in 0x87bf50..0x87c1d0), or ACCESSOR')
emit('(eax after a call). Other bases are unattributable.')
vc = collections.Counter()
for rec in attributable:
    vc[rec['vcat']] += 1
emit('VALUE_CATEGORY_HISTOGRAM=' + ' '.join('%s:%d' % (k, v) for k, v in sorted(vc.items())))
top_cat, top_n = (vc.most_common(1)[0] if vc else ('none', 0))
dominant = top_n * 2 > len(attributable) and bool(attributable)
q2_verdict = 'H1' if dominant else 'H2'
emit('DOMINANT_CATEGORY=%s COUNT=%d OF %d' % (top_cat, top_n, len(attributable)))
emit('Q2_VERDICT=%s' % q2_verdict)
emit('Q2_REASON=%s' % ('one value category covers a strict majority of attributable writes' if dominant
                       else 'no value category covers a strict majority of attributable writes'))
emit('ATTRIBUTABLE_WRITES=%d' % len(attributable))
for i, rec in enumerate(attributable):
    emit('--- W%03d 0x%s base=%s sym=%s ---' % (i, rec['addrs'], rec['base'], rec['sym']))
    emit('   insn: 0x%s %s %s %s value_category=%s' %
         (rec['addrs'], rec['bytes'], rec['mn'], rec['ops'], rec['vcat']))
    emit('   prev5: ' + ' ; '.join('0x%s %s %s' % (a, m, o) for a, b, m, o in rec['before']))
    emit('   next5: ' + ' ; '.join('0x%s %s %s' % (r[1], r[3], r[4]) for r in rec['after']))

# ---- section 5: controls ----
emit()
emit('== 5. POSITIVE AND NEGATIVE CONTROLS ==')
for w in WRAPPERS:
    b = wrapper_bodies[w]
    hits = [r for r in b if r[3] in ('call', 'callq') and call_target(r[4]) in (0x7cd9f5, 0x7cda56)]
    emit('WRAPPER 0x%x body_len=%d known_call_hits=%s' %
         (w, len(b), ['0x%x' % call_target(r[4]) for r in hits]))
emit('POSITIVE_CONTROL_WRAPPERS=%d expected=4 %s' %
     (sum(1 for w in WRAPPERS if any(r[3] in ('call', 'callq') and call_target(r[4]) in (0x7cd9f5, 0x7cda56)
                                    for r in wrapper_bodies[w])),
      'OK' if all(any(r[3] in ('call', 'callq') and call_target(r[4]) in (0x7cd9f5, 0x7cda56)
                      for r in wrapper_bodies[w]) for w in WRAPPERS) else 'FAIL'))
for r in loop_rows:
    emit('  LOOP 0x%s %s %s %s' % (r[1], r[2], r[3], r[4]))
init = any(r[4].endswith('0x87bf50') for r in loop_rows)
end = any('0x87c1d0' in r[4] for r in loop_rows)
tbl = any('0xb78bc4' in r[4] for r in loop_rows)
back = any(r[4].startswith('0x7cb397') for r in loop_rows)
emit('POSITIVE_CONTROL_TABLE_LOOP init=%s table_load=%s end_0x87c1d0=%s backedge=%s iterations=20 %s' %
     (init, tbl, end, back, 'OK' if init and tbl and end and back else 'FAIL'))
emit('NEGATIVE_CONTROL_FAKE_WRAPPER_0x7cb417_HITS=%d expected=0 %s' %
     (fake_hits, 'OK' if fake_hits == 0 else 'FAIL'))
emit('NEGATIVE_CONTROL_DISP_0x11_COUNT=%d INCLUDED_IN_0x10_HISTOGRAM=NO' % disp11_writedest)

# ---- section 6: PE anchors ----
emit()
emit('== 6. PE BYTE ANCHORS ==')
for va in WRAPPERS + (TABLE_VA, COMPANION_VA, OBJ_LO):
    off, name, bb = pe_bytes(va, 24, base, secs)
    emit('VA 0x%x sec=%s off=%s bytes24=%s' %
         (va, name, hex(off) if off is not None else 'NONE', bb.hex(' ') if bb else ''))
anchor_rows = []
for row, body in call_rows[:12]:
    anchor_rows.append(('call', int(row[1], 16), row[2]))
for rec in attributable[:12]:
    anchor_rows.append(('write', rec['addr'], rec['bytes']))
for kind, va, btxt in anchor_rows:
    off, name, bb = pe_bytes(va, 24, base, secs)
    match = bool(bb) and bb.hex().startswith(btxt.lower())
    if kind == 'call':
        m = HEX_RE.match((btxt and '') or '')
        rel = None
        if bb and bb[0] == 0xe8:
            rel = struct.unpack_from('<i', bb, 1)[0]
            calc = va + 5 + rel
            m2 = None
            for row2, body2 in call_rows:
                if int(row2[1], 16) == va:
                    m2 = call_target(row2[4])
            match = match and (calc == m2)
            emit('CALL 0x%x off=%s bytes24=%s tsv=%s e8_target=0x%x %s' %
                 (va, hex(off) if off is not None else 'NONE', bb.hex(' ') if bb else '', btxt,
                  calc, 'MATCH' if match and calc == m2 else 'FAIL'))
        else:
            emit('CALL 0x%x off=%s bytes24=%s tsv=%s %s' %
                 (va, hex(off) if off is not None else 'NONE', bb.hex(' ') if bb else '', btxt,
                  'MATCH' if match else 'FAIL'))
    else:
        emit('WRITE 0x%x off=%s bytes24=%s tsv=%s %s' %
             (va, hex(off) if off is not None else 'NONE', bb.hex(' ') if bb else '', btxt,
              'MATCH' if match else 'FAIL'))

# ---- section 7: executor summary comparison, only after verdicts are fixed ----
emit()
emit('== 7. EXECUTOR SUMMARY COMPARISON ==')
summary_paths = [
    ('A', os.path.join(ROOT, 'lead/next_re_20261117_r14/_r308/cardA/SUMMARY_A.md')),
    ('B', os.path.join(ROOT, 'lead/next_re_20261117_r14/_r308/cardB/SUMMARY_B.md')),
    ('A', os.path.join(ROOT, '_r308/cardA/SUMMARY_A.md')),
    ('B', os.path.join(ROOT, '_r308/cardB/SUMMARY_B.md')),
]
found = {}
for tag, path in summary_paths:
    if tag in found or not os.path.isfile(path):
        continue
    with open(path, 'r', encoding='utf-8', errors='replace') as f:
        txt = f.read().replace('\r', '').replace('', '')
    found[tag] = txt
for tag in ('A', 'B'):
    if tag not in found:
        emit('SUMMARY_%s=NOT_FOUND' % tag)
        continue
    txt = found[tag]
    vhits = re.findall(r'\bH[12]\b', txt)
    emit('SUMMARY_%s=FOUND H_TOKENS=%s' % (tag, ','.join(vhits[:8])))
    for ln in txt.splitlines():
        if re.search(r'VERDICT|H1|H2|REASON|CALLS_|ATTRIBUT|DOMINANT|AGREE|DISAGREE', ln, re.I):
            emit('  S%s %s' % (tag, ln.strip()[:220]))

def verdict_of(txt):
    m = re.search(r'VERDICT\s*[=:]?\s*(H[12])', txt, re.I)
    if m:
        return m.group(1).upper()
    m = re.search(r'\b(H[12])\b', txt)
    return m.group(1).upper() if m else 'UNKNOWN'

for tag, mine in (('A', q1_verdict), ('B', q2_verdict)):
    if tag in found:
        theirs = verdict_of(found[tag])
        status = 'AGREE' if theirs == mine else ('DISAGREE' if theirs in ('H1', 'H2') else 'UNVERIFIED')
        emit('AGREEMENT_%s=%s my=%s executor=%s' % (tag, status, mine, theirs))
    else:
        emit('AGREEMENT_%s=UNVERIFIED my=%s executor=SUMMARY_NOT_FOUND' % (tag, mine))

emit()
emit('== 8. OUTPUT HYGIENE ==')
pre_cr = sum(s.count('\r') for s in lines)
pre_bt = sum(s.count(chr(96)) for s in lines)
emit('RESULT_CR_COUNT=%d (before this line: %d)' % (pre_cr, pre_cr))
emit('RESULT_BACKTICK_COUNT=%d (before this line: %d)' % (pre_bt, pre_bt))
emit('AUDIT_COMPLETE')

with open(OUTFILE, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(lines) + '\n')
print('wrote', OUTFILE, 'lines', len(lines), 'q1', q1_verdict, 'q2', q2_verdict,
      'attributable', len(attributable), 'callrows', len(call_rows))
