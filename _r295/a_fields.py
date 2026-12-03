"""R295-A: jump-closed method bodies, alias-tracked this-field census, 0x69b600 semantics.
Read-only over _r281_lead/insn.tsv (+ PE byte windows only when explicitly needed)."""
import re, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib295 import Corpus, hx

C = Corpus()
OUT = os.path.dirname(os.path.abspath(__file__))
METHODS = [0x6970A0,0x6977C0,0x697AD0,0x697B70,0x697E70,0x6980C0,0x6990A0,0x699450,
           0x69A1F0,0x69A300,0x69A310,0x69AE70,0x69AE90,0x69B170,0x69B600,0x69B700,
           0x69B720,0x69B760,0x69B7E0,0x69B8C0,0x69BAB0,0x69BB40,0x69BBE0,0x69BBF0,
           0x69BC20,0x69BC60,0x69BD60]
LO, HI = C.ins[0][0], C.ins[-1][0]
DIRECT = re.compile(r'^0x([0-9a-f]+)$')
MEM = re.compile(r'\[([a-z]{2,4})(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\s*\]')
DEF = re.compile(r'^([a-z]{2,4})\s*,')
CALLEE_SAVED = ('ebx','ebp','esi','edi')


def tgt(op):
    m = DIRECT.match(op.strip())
    return int(m.group(1), 16) if m else None


def line(ins):
    a, bs, mn, op = ins
    return '%06x  %-14s %-7s %s' % (a, bs, mn, op)


def naive_end(entry):
    """Classic naive boundary: first ret (or int3) on linear fall-through."""
    i = C.a2i[entry]
    j = i
    while j < C.N:
        mn = C.ins[j][2]
        if mn.startswith('ret') or mn == 'int3':
            return C.ins[j][0]
        j += 1
    return C.ins[-1][0]


def closure(entry):
    """Jump-target closure: BFS over direct jcc/jmp targets plus fall-through,
    bounded to the corpus section. Returns (end, reachable index set, jcc targets, jmp targets)."""
    i0 = C.a2i[entry]
    stack = [i0]
    seen = set()
    jt, jmpt = set(), set()
    far = []
    while stack:
        i = stack.pop()
        if i in seen or i < 0 or i >= C.N:
            continue
        seen.add(i)
        a, bs, mn, op = C.ins[i]
        t = tgt(op)
        is_jcc = mn.startswith('j') and mn != 'jmp'
        if mn == 'jmp' or is_jcc:
            if t is not None:
                if abs(t - entry) > 0x2000:
                    far.append((a, t, mn))
                if LO <= t <= HI and t in C.a2i:
                    (jmpt if mn == 'jmp' else jt).add(t)
                    stack.append(C.a2i[t])
            if mn == 'jmp':
                continue  # unconditional: no fall-through
        if mn.startswith('ret') or mn in ('int3', 'hlt'):
            continue
        stack.append(i + 1)
    idxs = sorted(seen)
    rets = [i for i in idxs if C.ins[i][2].startswith('ret')]
    end = C.ins[max(rets)][0] if rets else C.ins[max(idxs)][0]
    return end, idxs, jt, jmpt, far


def width_of(mn, op):
    m = re.search(r'\b(dword|word|byte) ptr\b', op)
    if m:
        return {'dword': 4, 'word': 2, 'byte': 1}[m.group(1)]
    parts = [p.strip() for p in op.split(',')]
    for p in parts:
        if p in ('eax','ecx','edx','ebx','esi','edi','ebp','esp'):
            return 4
        if p in ('ax','cx','dx','bx','si','di','bp','sp'):
            return 2
        if p in ('al','cl','dl','bl','ah','ch','dh','bh'):
            return 1
    return 0


def direction(mn, op, mem_hit_first):
    if mn in ('cmp', 'test', 'push'):
        return 'R'
    if mn.startswith('lea'):
        return '-'  # address computation, not a memory access
    return 'W' if mem_hit_first else 'R'


def alias_fields(idxs):
    """Track this in ecx. mov reg,alias -> alias; redefinition drops it;
    after call only ebx/ebp/esi/edi survive. push/pop of aliases tracked."""
    aliases = {'ecx'}
    stk = []
    recs = []
    for i in idxs:
        a, bs, mn, op = C.ins[i]
        parts = [p.strip() for p in op.split(',')]
        # memory accesses through a live alias
        if mn.startswith('lea'):
            pass
        for mt in MEM.finditer(op):
            r, sign, num = mt.group(1), mt.group(2), mt.group(3)
            if r not in aliases:
                continue
            d = int(num, 16) if num and num.startswith('0x') else (int(num) if num else 0)
            if sign == '-':
                d = -d
            first = bool(parts) and mt.start() < len(parts[0]) + op[:mt.start()].count(',')
            # simpler: mem operand belongs to first operand iff no comma before its '['
            first = op[:mt.start()].count(',') == 0
            recs.append(dict(addr=a, bs=bs, mn=mn, op=op, disp=d,
                             w=width_of(mn, op), d=direction(mn, op, first)))
        # stack effects
        if mn == 'push' and op in aliases:
            stk.append(op)
            continue
        if mn == 'pop':
            if op in aliases:
                aliases.discard(op)
            if stk:
                aliases.add(stk.pop())
            continue
        # explicit definitions
        md = DEF.match(op)
        if md:
            dst = md.group(1)
            src = op.split(',', 1)[1].strip()
            if mn == 'mov' and src in aliases:
                aliases.add(dst)
            elif dst in aliases:
                aliases.discard(dst)
        if mn.startswith('call') or mn.startswith('ret'):
            aliases = {r for r in aliases if r in CALLEE_SAVED}
    return recs


# ---------- 1. boundaries ----------
f_b = open(os.path.join(OUT, 'a_bounds.txt'), 'w')
brows = []
for m in METHODS:
    ne = naive_end(m)
    ce, idxs, jt, jmpt, far = closure(m)
    nn = C.a2i[ne] - C.a2i[m] + 1
    cn = len(idxs)
    brows.append((m, ne, ce, nn, cn, len(jt), len(jmpt), far))
    f_b.write('%06x naive_end=%06x naive_n=%4d | closed_end=%06x closed_n=%4d jcc_tgt=%d jmp_tgt=%d far=%d\n'
              % (m, ne, nn, ce, cn, len(jt), len(jmpt), len(far)))
    if far:
        f_b.write('   FAR: %s\n' % '; '.join('%06x->%06x %s' % x for x in far[:8]))
diff = [r for r in brows if r[3] != r[4]]
f_b.write('\n== methods where naive_n != closed_n (%d) ==\n' % len(diff))
for m, ne, ce, nn, cn, nj, njm, far in diff:
    f_b.write('%06x naive=%d(%06x) closed=%d(%06x) delta=%+d jcc=%d jmp=%d\n'
              % (m, nn, ne, cn, ce, cn - nn, nj, njm))
f_b.write('\n== callers of each entry ==\n')
for m in METHODS:
    f_b.write('%06x callers=%s\n' % (m, ','.join('%06x' % x for x in C.callers(m))))
f_b.close()

# ---------- 2. fields ----------
f_f = open(os.path.join(OUT, 'a_fields.txt'), 'w')
per_method = {}
union = {}
for m in METHODS:
    ce, idxs, jt, jmpt, far = closure(m)
    recs = alias_fields(idxs)
    by = collections.defaultdict(list)
    for r in recs:
        by[r['disp']].append(r)
    per_method[m] = by
    f_f.write('\n== %06x [%06x..%06x] n=%d jcc=%d ==\n' % (m, m, ce, len(idxs), len(jt)))
    for d in sorted(by):
        rs = by[d]
        forms = ','.join('%s:%d%s@%06x' % (r['mn'], r['w'], r['d'], r['addr']) for r in rs)
        f_f.write('  %s  x%d  %s\n' % (hx(d), len(rs), forms))
        union.setdefault(d, []).extend(rs)
f_f.write('\n== UNION (%d offsets) ==\n' % len(union))
for d in sorted(union):
    ws = sorted({r['w'] for r in union[d]})
    ds = sorted({r['d'] for r in union[d]})
    f_f.write('%s widths=%s dirs=%s accesses=%d\n' % (hx(d), ws, ds, len(union[d])))
neg = [d for d in union if d < 0]
f_f.write('\nnegative offsets: %s\n' % [hx(d) for d in neg])
f_f.write('offset0 forms: %s\n' % '; '.join('%06x:%s:%s' % (r['addr'], r['mn'], r['op']) for r in union.get(0, [])))
f_f.close()

# ---------- 3. 0x69b600 full closed body & callers ----------
f6 = open(os.path.join(OUT, 'a_69b600.txt'), 'w')
ce, idxs, jt, jmpt, far = closure(0x69B600)
f6.write('== 0x69b600 closed body: end=%06x n=%d jcc targets=%s jmp targets=%s ==\n'
         % (ce, len(idxs), ','.join('%06x' % x for x in sorted(jt)), ','.join('%06x' % x for x in sorted(jmpt))))
for i in idxs:
    f6.write(line(C.ins[i]) + '\n')
f6.write('\n== callers ==\n')
for a in C.callers(0x69B600):
    i = C.a2i[a]
    f6.write(line(C.ins[i]) + '\n')
    for k in range(max(0, i - 4), min(C.N, i + 5)):
        f6.write('   ctx ' + line(C.ins[k]) + '\n')
f6.close()

# ---------- 4. +0x84 array hunt ----------
f8 = open(os.path.join(OUT, 'a_84slots.txt'), 'w')
f8.write('== all accesses to +0x84 / +0x88 within 27 closed bodies ==\n')
for m in METHODS:
    for d in (0x84, 0x88, 0x8c, 0x90, 0x94, 0x98, 0x9c, 0xa0):
        for r in per_method[m].get(d, []):
            f8.write('%06x disp=%s %s\n' % (m, hx(d), line((r['addr'], r['bs'], r['mn'], r['op']))))
f8.write('\n== corpus-wide add reg,0x84 (raw) ==\n')
adds = []
for ins in C.ins:
    if ins[2] == 'add' and re.search(r'\b0x84$', ins[3].strip()):
        adds.append(ins)
        f8.write(line(ins) + '\n')
f8.write('count=%d\n' % len(adds))
f8.write('\n== corpus-wide memory operands containing 0x84 and scaled index (*4) ==\n')
cnt = 0
for ins in C.ins:
    if '*4' in ins[3] and '0x84' in ins[3]:
        f8.write(line(ins) + '\n'); cnt += 1
f8.write('count=%d\n' % cnt)
f8.write('\n== context windows around each add reg,0x84 (first 60) ==\n')
for ins in adds[:60]:
    i = C.a2i[ins[0]]
    f8.write('\n--- ctx %06x ---\n' % ins[0])
    for k in range(max(0, i - 3), min(C.N, i + 12)):
        f8.write(line(C.ins[k]) + '\n')
f8.close()

# ---------- 5. vector object ----------
fv = open(os.path.join(OUT, 'a_vector.txt'), 'w')
fv.write('== +0x2840 / +0x284c accesses within 27 closed bodies ==\n')
for m in METHODS:
    for d in (0x2840, 0x284c):
        for r in per_method[m].get(d, []):
            fv.write('%06x disp=%s %s\n' % (m, hx(d), line((r['addr'], r['bs'], r['mn'], r['op']))))
gv = {}
for ins in C.ins:
    for g in (0xa8da78, 0xa8da84):
        if re.search(r'\[0x%x\]' % g, ins[3]):
            gv.setdefault(g, []).append(ins)
for g in (0xa8da78, 0xa8da84):
    fv.write('\n== global 0x%x refs: %d ==\n' % (g, len(gv.get(g, []))))
    for ins in gv.get(g, [])[:40]:
        fv.write(line(ins) + '\n')
# writes to globals and counterpart writes to this+0x2840/+0x284c
fv.write('\n== writes to globals 0xa8da78/0xa8da84 ==\n')
for g in (0xa8da78, 0xa8da84):
    for ins in gv.get(g, []):
        if op[:op.find('[')].strip() == '' and ins[3].strip().startswith('['):
            fv.write(line(ins) + '\n')
fv.write('\n== corpus instructions with BOTH 0x2840/0x284c and a8da7x nearby (±40 insns) ==\n')
pat2840 = [i for i, ins in enumerate(C.ins) if re.search(r'\+ 0x284[0-9a-c]', ins[3])]
gidx = {}
for g in (0xa8da78, 0xa8da84):
    gidx[g] = [C.a2i[x[0]] for x in gv.get(g, [])]
for i in pat2840:
    near = []
    for g in (0xa8da78, 0xa8da84):
        if any(abs(i - j) <= 40 for j in gidx[g]):
            near.append('%06x' % g)
    if near:
        fv.write(line(C.ins[i]) + '  near=' + ','.join(near) + '\n')
fv.close()

# ---------- 6. negative controls ----------
fc = open(os.path.join(OUT, 'a_controls.txt'), 'w')
fc.write('== 30 write sites to 0xa8b238 (corpus scan, any operand reference) ==\n')
ws = []
for ins in C.ins:
    if '0xa8b238' in ins[3]:
        op = ins[3].strip()
        # write = global is destination (before first comma)
        if op.startswith('[') and op.find(',') > op.find(']'):
            ws.append(ins)
for ins in ws:
    fc.write(line(ins) + '\n')
fc.write('count=%d\n' % len(ws))
bad = [ins for ins in ws if re.search(r'0x7e[0-9a-f]{4}\b', ins[3])]
fc.write('sites writing a 0x7exxxx constant: %s\n' % '; '.join(line(x) for x in bad))
fc.write('\n== negative displacement check ==\n')
fc.write('negative offsets in 27 bodies: %s\n' % [hx(d) for d in union if d < 0])
fc.write('\n== field 0x00 access forms ==\n')
for r in union.get(0, []):
    fc.write('%06x %s w=%d dir=%s\n' % (r['addr'], line((r['addr'], r['bs'], r['mn'], r['op'])), r['w'], r['d']))
nonmov = [r for r in union.get(0, []) if r['mn'] not in ('mov', 'cmp') or r['w'] != 4]
fc.write('non mov/cmp-dword accesses at 0x00: %d\n' % len(nonmov))
for r in nonmov:
    fc.write('  ' + line((r['addr'], r['bs'], r['mn'], r['op'])) + '\n')
fc.close()

print('== SUMMARY ==')
print('methods=%d  naive!=closed=%d: %s' % (len(METHODS), len(diff), ','.join('%06x' % r[0] for r in diff)))
for m, ne, ce, nn, cn, nj, njm, far in brows:
    print('%06x naive=%d closed=%d end=%06x jcc=%d' % (m, nn, cn, ce, nj))
print('union offsets=%d negative=%d' % (len(union), len(neg)))
print('0x69b600 callers=%s' % ','.join('%06x' % a for a in C.callers(0x69B600)))
print('write sites=%d  vptr-writes=%d  0x00 nonmovdword=%d' % (len(ws), len(bad), len(nonmov)))
print('add reg,0x84 corpus count=%d' % len(adds))
print('files written: a_bounds.txt a_fields.txt a_69b600.txt a_84slots.txt a_vector.txt a_controls.txt')
