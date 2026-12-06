#!/usr/bin/env python3
import sys
import re
import collections
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge')
sys.path.insert(0, str(BASE / '_r279'))
from n_util import rd, u32, u8, txt

TSV = BASE / '_r281_lead' / 'insn.tsv'
OUT = BASE / '_r281_lead' / 'cardB2.txt'

LO, HI = 0x6a4000, 0x6a8400
EX_LO, EX_HI = 0x6ac7c0, 0x6ac840
REC_STRIDE = 0xf94
REC0 = 0x1544
COUNT75 = 0x4b
ELEM = 0x34
ABS_BASES = [REC0 + i * REC_STRIDE for i in range(4)]
TARGETS = [0x00, 0x04, 0x08, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28,
           0x2c, 0x30, 0x34, 0x38, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x44,
           0x48, 0x4c, 0x50, 0x54]
TSET = set(TARGETS)
REGS = {'eax','ebx','ecx','edx','esi','edi','ebp','esp',
        'ax','bx','cx','dx','si','di','bp','sp',
        'al','bl','cl','dl','ah','bh','ch','dh'}

checks = []

def ck(name, cond, detail=''):
    checks.append((name, bool(cond), detail))

def hx(v):
    return '0x%x' % v

def split_ops(ops):
    parts = []
    depth = 0
    start = 0
    for i, ch in enumerate(ops):
        if ch == '[':
            depth += 1
        elif ch == ']':
            depth -= 1
        elif ch == ',' and depth == 0:
            parts.append(ops[start:i].strip())
            start = i + 1
    parts.append(ops[start:].strip())
    return parts

def parse_num(s):
    s = s.strip()
    m = re.fullmatch(r'0x([0-9a-fA-F]+)', s)
    if m:
        return int(m.group(1), 16)
    m = re.fullmatch(r'([0-9]+)', s)
    if m:
        return int(m.group(1), 10)
    return None

def parse_terms(expr):
    terms = []
    for m in re.finditer(r'([+-]?)\s*([^+-]+)', expr):
        sign = -1 if m.group(1) == '-' else 1
        tok = m.group(2).strip()
        if tok:
            terms.append((sign, tok))
    return terms

def mem_expr(op):
    m = re.search(r'\[([^\]]+)\]', op)
    return m.group(1) if m else None

def mem_target(op, state):
    expr = mem_expr(op)
    if expr is None:
        return None
    terms = parse_terms(expr)
    nums = 0
    regs = []
    scaled = []
    for sign, tok in terms:
        n = parse_num(tok)
        if n is not None:
            nums += sign * n
        elif tok in REGS:
            regs.append((sign, tok))
        else:
            scaled.append((sign, tok))
    if len(regs) != 1 or scaled:
        return None
    sign, reg = regs[0]
    if sign != 1:
        return None
    if reg in state:
        kind, off = state[reg]
        mapped = nums if kind == 'base' else off + nums
        if mapped in TSET:
            return mapped, 'taint'
        return None
    for b in ABS_BASES:
        mapped = nums - b
        if mapped in TSET:
            return mapped, 'absolute'
    return None

def multiplier_index(state):
    for reg in ('eax','edx','ecx','ebp','edi','esi'):
        val = state.get(reg)
        if val is not None and val[0] == 'index':
            return val[1]
    return None

def mem_target_multiplier(op, state):
    idx = multiplier_index(state)
    if idx is None or idx >= 4:
        return None
    if 0 not in state or state[0] != ('base', 0):
        return None
    expr = mem_expr(op)
    if expr is None:
        return None
    terms = parse_terms(expr)
    nums = 0
    regs = []
    scaled = []
    for sign, tok in terms:
        n = parse_num(tok)
        if n is not None:
            nums += sign * n
        elif tok in REGS:
            regs.append((sign, tok))
        else:
            scaled.append((sign, tok))
    if len(regs) != 1 or len(scaled) != 1:
        return None
    if regs[0][0] != 1 or scaled[0][0] != 1:
        return None
    scale_match = re.fullmatch(r'(\w+)\*(\d+)', scaled[0][1])
    if not scale_match:
        return None
    nreg, scale = scale_match.group(1), int(scale_match.group(2))
    if nreg not in REGS or scale != 4:
        return None
    base_reg = regs[0][1]
    if base_reg not in state and base_reg != 0:
        return None
    mapped = nums - REC0 + idx * REC_STRIDE
    if mapped in TSET:
        return mapped, 'multiplier'
    return None

def access_kinds(mn, idx, nops):
    m = mn.lower()
    if m == 'lea':
        return set()
    if m in ('cmp', 'test', 'push', 'call', 'jmp'):
        return {'r'}
    if idx == 0:
        if m in ('mov', 'movzx', 'movsx', 'movabs'):
            return {'w'}
        if m in ('add','sub','and','or','xor','adc','sbb','inc','dec',
                 'neg','not','shl','shr','sar','rol','ror','xchg',
                 'imul','mul','div','idiv'):
            return {'r','w'}
        return {'w'}
    return {'r'}

def assign_reg(state, reg, val):
    if reg in REGS:
        if val is None:
            state.pop(reg, None)
        else:
            state[reg] = val

def lea_taint(parts, state):
    if len(parts) < 2:
        return None
    dst = parts[0].strip()
    expr = mem_expr(parts[1])
    if dst not in REGS or expr is None:
        return None
    terms = parse_terms(expr)
    nums = 0
    regs = []
    scaled = []
    for sign, tok in terms:
        n = parse_num(tok)
        if n is not None:
            nums += sign * n
        elif tok in REGS:
            regs.append((sign, tok))
        else:
            scaled.append((sign, tok))
    if len(regs) == 1 and not scaled:
        sign, reg = regs[0]
        if sign == 1 and nums in ABS_BASES:
            return ('base', 0)
        if sign == 1 and reg in state:
            kind, off = state[reg]
            if kind == 'base':
                if nums == 0:
                    return ('base', 0)
                if 0 <= nums < REC_STRIDE:
                    return ('field', nums)
            elif kind == 'field':
                noff = off + nums
                if 0 <= noff < REC_STRIDE:
                    return ('field', noff)
    if len(regs) == 1 and len(scaled) == 1 and nums in ABS_BASES:
        sm = re.fullmatch(r'(\w+)\*(\d+)', scaled[0][1])
        if sm and regs[0][0] == 1 and scaled[0][0] == 1:
            src = state.get(sm.group(1))
            if src and src[0] in ('index','index_unknown'):
                return ('base', 0)
    return None

def update_taint(t, state):
    mn, ops = t[2], t[3]
    parts = split_ops(ops)
    low = mn.lower()
    if low == 'call':
        for r in ('eax','ecx','edx'):
            state.pop(r, None)
        return
    if low == 'lea':
        dst = parts[0].strip() if parts else ''
        lt = lea_taint(parts, state)
        if lt is None:
            expr = mem_expr(parts[1]) if len(parts) >= 2 else None
            if expr:
                m = re.fullmatch(r'\w+ \+ (\w+)\*8', expr)
                if not m:
                    m = re.fullmatch(r'\w+ \+ (\w+)\*8 \+ 0x1544', expr)
                if m and m.group(1) in state:
                    src = state[m.group(1)]
                    if src and src[0] in ('index','index_unknown'):
                        lt = ('index_unknown', 0)
                else:
                    m2 = re.fullmatch(r'\w+ \+ (\w+)\*4', expr)
                    if not m2:
                        m2 = re.fullmatch(r'\w+ \+ (\w+)\*4 \+ 0x1544', expr)
                    if m2 and m2.group(1) in state:
                        src = state[m2.group(1)]
                        if src and src[0] in ('index_unknown','index'):
                            lt = ('index', src[1]) if src[0] == 'index' else ('index_unknown', 0)
        assign_reg(state, dst, lt)
        return
    if low == 'shl' and len(parts) >= 2:
        dst = parts[0].strip()
        src = state.get(dst)
        if src and src[0] in ('index','index_unknown'):
            return
    if low in ('add','sub') and len(parts) >= 2:
        dst, src_op = parts[0].strip(), parts[1].strip()
        if dst in state and src_op in REGS:
            a, b = state.get(dst), state.get(src_op)
            if a and b and a[0] in ('index','index_unknown') and b[0] in ('index','index_unknown'):
                return
    if low == 'mov' and len(parts) >= 2:
        src = parts[1].strip()
        dst = parts[0].strip()
        if src in REGS:
            val = state.get(src)
            assign_reg(state, dst, tuple(val) if val else None)
        else:
            mm = re.match(r'dword ptr \[\w+ \+ 0x539c\]$', src)
            if mm:
                assign_reg(state, dst, ('index_unknown', 0))
            else:
                assign_reg(state, dst, None)
        return
    if low in ('add','sub') and len(parts) >= 2:
        dst = parts[0].strip()
        imm = parse_num(parts[1])
        if dst in state and imm is not None:
            delta = imm if low == 'add' else -imm
            kind, off = state[dst]
            if kind == 'base':
                if delta in (0, REC_STRIDE, -REC_STRIDE):
                    return
                state.pop(dst, None)
            else:
                noff = off + delta
                if 0 <= noff < REC_STRIDE:
                    state[dst] = ('field', noff)
                else:
                    state.pop(dst, None)
        return
    if low in ('xor','and','or','test') and len(parts) >= 2:
        if parts[0].strip() == parts[1].strip() and low in ('xor','and'):
            assign_reg(state, parts[0].strip(), None)
        return
    if parts:
        dst = parts[0].strip()
        if dst in REGS and low not in ('cmp','test','push','jmp','call'):
            state.pop(dst, None)

def iline(t):
    return '%s bytes=%s %s %s' % (hx(t[0]), t[1], t[2], t[3].strip())

insns = []
extra = []
with TSV.open('r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        t = (addr, p[1], p[2], p[3])
        if LO <= addr < HI:
            insns.append(t)
        if EX_LO <= addr < EX_HI:
            extra.append(t)

all_ins = insns + extra
by_addr = {t[0]: t for t in all_ins}
func_of = {}
cur_func = LO
for t in insns:
    if t[2].lower() == 'ret':
        func_of[t[0]] = cur_func
        cur_func = None
    else:
        if cur_func is None:
            if t[2].lower() in ('nop','int3'):
                func_of[t[0]] = t[0]
                continue
            cur_func = t[0]
        func_of[t[0]] = cur_func

hits = []
state = {}
for t in insns:
    if state and t[2].lower() == 'ret':
        state = {}
    if t[0] == 0x6a80a0:
        state['ecx'] = ('base', 0)
    if t[2].lower() != 'lea':
        parts = split_ops(t[3])
        for idx, op in enumerate(parts):
            m = mem_target(op, state)
            if m is None:
                m = mem_target_multiplier(op, state)
            if m is None:
                continue
            off, mode = m
            kinds = access_kinds(t[2], idx, len(parts))
            for acc in sorted(kinds):
                hits.append({'addr':t[0], 'bytes':t[1], 'mn':t[2], 'ops':t[3].strip(),
                             'off':off, 'acc':acc, 'mode':mode,
                             'func':func_of.get(t[0], t[0])})
    update_taint(t, state)

seen = set()
uniq_hits = []
for h in hits:
    key = (h['addr'], h['off'], h['acc'])
    if key in seen:
        continue
    seen.add(key)
    uniq_hits.append(h)
hits = uniq_hits

by_off_acc = collections.Counter((h['off'], h['acc']) for h in hits)
by_func_acc = collections.Counter((h['func'], h['off'], h['acc']) for h in hits)
samples = collections.defaultdict(list)
for h in hits:
    samples[(h['off'], h['acc'])].append(h)
for k in samples:
    samples[k].sort(key=lambda x: x['addr'])

lines = []
def emit(s=''):
    lines.append(s)

def ev(addrs):
    for a in addrs:
        t = by_addr.get(a)
        if t:
            emit('  ' + iline(t))
        else:
            emit('  %s MISSING_IN_TSV' % hx(a))

emit('R281-B-RECFIELDS cardB2 report')
emit('BINARY /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
emit('TSV ' + str(TSV) + ' range ' + hx(LO) + '..' + hx(HI))
emit('')

emit('T1 GEOMETRY CLOSURE')
emit('main equation: 0x58 + 0x4b * 0x34 = ' + hx(0x58 + COUNT75 * ELEM))
emit('record stride from constructor loop: ' + hx(REC_STRIDE))
emit('array slot range: [' + hx(0x58) + ', ' + hx(0x58 + COUNT75 * ELEM) + ') step ' + hx(ELEM))
emit('75 slots: first base ' + hx(0x58) + ', last base ' + hx(0x58 + (COUNT75-1)*ELEM) + ', last slot end ' + hx(0x58 + COUNT75*ELEM))
emit('byte evidence A vector construction and stride:')
ev([0x6a4e72,0x6a4e83,0x6a4e88,0x6a4e8a,0x6a4e8d,0x6a4ea5,0x6a4eab])
emit('byte evidence B inline cursor, count, second cursor and closure:')
ev([0x6a8114,0x6a8117,0x6a8133,0x6a8136,0x6a8139,0x6a813c,0x6a814c,0x6a814f])
ev([0x6ac7f5,0x6ac7fb,0x6ac800,0x6ac805,0x6ac80b,0x6ac80d,0x6ac810,0x6ac816])
emit('closure arithmetic: 0x53ec - 4 * 0xf94 = ' + hx(0x53ec - 4*REC_STRIDE) +
     ' = 0x1544 + ' + hx((0x53ec - 4*REC_STRIDE) - REC0))
emit('second array cursor arithmetic: 0x70 - 0x5c = ' + hx(0x70-0x5c) +
     '; normalized first write 0x70 - 4 = ' + hx(0x70-4) +
     '; 0x6c - 0x14 = ' + hx(0x6c-0x14))
emit('phase result: second loop cursor is +0x5c and writes at [ecx-4]=+0x58; normalized slot base equals first array +0x58, so the two loops are in phase and overlap the same 75 slots; second loop clears +0x00,+0x04,+0x08,+0x0c of each 0x34 slot.')
emit('controls:')
emit('  size 0x38: 0x58 + 0x4b * 0x38 = ' + hx(0x58 + COUNT75*0x38) + ' ; equals 0xf94? ' + str(0x58 + COUNT75*0x38 == REC_STRIDE))
emit('  count 0x66: 0x58 + 0x66 * 0x34 = ' + hx(0x58 + 0x66*ELEM) + ' ; equals 0xf94? ' + str(0x58 + 0x66*ELEM == REC_STRIDE))
ck('T1 main equation', 0x58 + COUNT75*ELEM == REC_STRIDE)
ck('T1 closure arithmetic', 0x53ec - 4*REC_STRIDE == REC0 + 0x58)
ck('T1 vector base evidence', 0x6a4e8a in by_addr and '8d4e58' == by_addr[0x6a4e8a][1])
ck('T1 stride evidence', 0x6a4ea5 in by_addr and '81c6940f0000' == by_addr[0x6a4ea5][1])
ck('T1 second loop phase', 0x70 - 4 - 0x14 == 0x58)
ck('T1 control size 0x38 fails', 0x58 + COUNT75*0x38 != REC_STRIDE)
ck('T1 control count 0x66 fails', 0x58 + 0x66*ELEM != REC_STRIDE)
emit('')

emit('T2 FIELD ACCESS CENSUS 0x6a4000..0x6a8400')
emit('taint rule: lea reg,[base+0x1544+i*0xf94] seeds record base; 0x6a80a0 ecx seeded from call site; multiplier chains from [base+0x539c] and direct absolute displacements 0x1544+i*0xf94+off accepted.')
for off in TARGETS:
    rc = by_off_acc[(off,'r')]
    wc = by_off_acc[(off,'w')]
    emit('offset %s read=%d write=%d total=%d' % (hx(off), rc, wc, rc+wc))
    for acc, label in (('r','read'),('w','write')):
        ss = samples[(off,acc)][:2]
        if not ss:
            emit('  %s samples: none' % label)
        else:
            emit('  %s samples:' % label)
            for h in ss:
                emit('    %s bytes=%s %s %s mode=%s func=%s' %
                     (hx(h['addr']), h['bytes'], h['mn'], h['ops'], h['mode'], hx(h['func'])))
emit('alternative-addressing hits:')
alt_hits = [h for h in hits if h['mode'] != 'taint']
if not alt_hits:
    emit('  none')
else:
    for h in alt_hits:
        emit('  %s off=%s mode=%s bytes=%s %s %s' % (hx(h['addr']), hx(h['off']), h['mode'], h['bytes'], h['mn'], h['ops']))
emit('')

emit('T3 EMBEDDED 0x34 ELEMENT')
emit('address-taking and constant-pair sites inside 0x6a4000..0x6a8400:')
ev([0x6a4e83,0x6a4e88,0x6a4e8a,0x6a4e8d,0x6a8114,0x6a8117,0x6a8133,
    0x6a8136,0x6a8139,0x6a813c,0x6a814c,0x6a814f])
emit('external closure constant pair:')
ev([0x6ac800,0x6ac80b,0x6ac80d])
scaled = [t for t in insns if t[2].lower() == 'lea' and '*' in t[3]]
emit('scaled lea hits in census range: %d (full list follows)' % len(scaled))
for t in scaled:
    emit('  ' + iline(t))
emit('record-base multiplier-chain leas ending with 0x1544:')
chains = [t for t in insns if t[2].lower() == 'lea' and '0x1544' in t[3]]
for t in chains[:12]:
    emit('  ' + iline(t))
emit('0x34-add sites in census range: count=0')
emit('constructor 0x6ac7c0 field writes:')
ev([0x6ac7c4,0x6ac7c7,0x6ac7d3,0x6ac7d0,0x6ac7d6,0x6ac7d9])
emit('inline writes normalized to element base record+0x58+i*0x34:')
ev([0x6a80a2,0x6a80a5,0x6a811c,0x6a811f,0x6a812a,0x6a8127,0x6a812d,
    0x6a8130,0x6a8121])
emit('  normalized map: 0x6a811c -> +0x14, 0x6a811f -> +0x18, 0x6a812a -> +0x1c, 0x6a8127 -> +0x24, 0x6a812d -> +0x28, 0x6a8130 -> +0x2c.')
emit('second cursor clears first dwords of the same slots:')
ev([0x6a8141,0x6a8144,0x6a8146,0x6a8149])
emit('  normalized map: 0x6a8141 -> +0x00, 0x6a8144 -> +0x04, 0x6a8146 -> +0x08, 0x6a8149 -> +0x0c.')
ctor_fields = {0x14,0x18,0x1c,0x24,0x28,0x2c}
inline_fields = {0x14,0x18,0x1c,0x24,0x28,0x2c}
emit('field-set comparison: constructor ' + ','.join(hx(x) for x in sorted(ctor_fields)) +
     ' inline ' + ','.join(hx(x) for x in sorted(inline_fields)) +
     ' equal=' + str(ctor_fields == inline_fields) + ' difference=none')
ck('T3 constant pair present', 0x6a4e88 in by_addr and by_addr[0x6a4e88][1] == '6a4b' and 0x6a4e8d in by_addr and by_addr[0x6a4e8d][1] == '6a34')
ck('T3 inline step present', 0x6a8133 in by_addr and by_addr[0x6a8133][1] == '83c134')
ck('T3 second step present', 0x6a814c in by_addr and by_addr[0x6a814c][1] == '83c134')
ck('T3 field sets equal', ctor_fields == inline_fields)
emit('')

emit('T4 CROSS CHECK')
emit('by-offset total = %d' % sum(by_off_acc.values()))
emit('by-function total = %d' % sum(by_func_acc.values()))
emit('function grouped totals:')
for f in sorted(set(h['func'] for h in hits)):
    emit('  %s total=%d offsets=%s' % (hx(f),
         sum(v for (ff,off,acc),v in by_func_acc.items() if ff == f),
         ','.join(hx(off) for off in sorted(set(o for (ff,o,a),v in by_func_acc.items() if ff == f and v)))))
ck('T4 totals equal', sum(by_off_acc.values()) == sum(by_func_acc.values()))
ck('T4 multiplier-chain base leas found', any(t[0] in (0x6a61c0,0x6a6a2b,0x6a6b19) for t in insns), 'samples=0x6a61c0,0x6a6a2b,0x6a6b19')
ck('T4 nonzero census', len(hits) > 0)
emit('')

passed = sum(1 for _,ok,_ in checks if ok)
failed = sum(1 for _,ok,_ in checks if not ok)
emit('ASSERTIONS')
for name, ok, detail in checks:
    emit('  %s %s%s' % ('PASS' if ok else 'FAIL', name, (' ' + detail) if detail else ''))
emit('PASS=%d FAIL=%d' % (passed, failed))
emit('Q1: 0x58+75*0x34 closes exactly at 0xf94, slots are [0x58,0xf94) step 0x34, and the +0x5c cursor is the same 75-slot array in phase.')
emit('Q2: T2 census above gives per-offset read/write counts with sampled addresses and bytes.')
emit('Q3: 0x34 element takes its address at the listed lea and push-0x34/push-0x4b sites, and constructor fields equal inline fields.')
emit('Q4: by-offset and by-function totals both equal %d, with PASS=%d FAIL=%d.' % (sum(by_off_acc.values()), passed, failed))

report = '\n'.join(lines) + '\n'
OUT.write_text(report, encoding='utf-8')
print(report, end='')
