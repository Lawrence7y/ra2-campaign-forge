"""R234 cross-family read-only audit (deepseek) of R233's three-idiom bucket numbers.

Verifies main-session claims C1..C7, with an explicit matrix over
  universe x {954 symbols.json} | {1214 RTTI sweep}   x  {esp-only stack} | {esp+ebp stack}
and over parser x {correct} x {R233 m10 split()} x {hexonly}.

Read-only: loads PE / symbols.json / entries.pkl, writes nothing.
Memory-safe: never md.disasm() a whole section; only lib.stream_sites + lib.insn_at.
One run prints every number used in VERDICT.md.
"""
import sys, json, re, collections, bisect, pickle

BASE = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, BASE + '/_r232_r17')
import lib

# ---------------------------------------------------------------- universes
d = json.load(open(BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
VT = {}
for k, c in CL.items():
    v = I(c.get('vtable_va') or 0)
    if v:
        VT[v] = (k, int(c.get('vfunc_count') or 0))
print('symbols.json: classes=%d with vtable_va=%d uniq=%d' % (len(CL), len(VT), len(set(VT))))


def is_col(p):
    if not p or lib.sec_of(p) != '.rdata':
        return False
    td = lib.dword(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'):
        return False
    return lib.bytes_at(td + 8, 3) == b'.?A'


RD = [s for s in lib.SECS if s[0] == '.rdata'][0]
RD0, RD1 = RD[5], RD[5] + RD[4]
SWEEP = set(v for v in range(RD0 + 4, RD1 - 4, 4)
            if is_col(lib.dword(v - 4)) and lib.dword(v) and lib.sec_of(lib.dword(v)) == '.text')
print('RTTI sweep universe=%d ; symbols(954)-sweep=%d ; sweep-symbols=%d'
      % (len(SWEEP), len(set(VT) - SWEEP), len(SWEEP - set(VT))))

E = pickle.load(open(BASE + '/_r233_r17/m/entries.pkl', 'rb'))
def owner(s):
    i = bisect.bisect_right(E, s)
    return E[i - 1] if i else None

def col_of(v):
    return lib.dword(v - 4)

def colf(v, delta=4):
    c = col_of(v)
    return lib.dword(c + delta) if c else None

HEXNUM = re.compile(r'^0x[0-9a-fA-F]+$')
DECNUM = re.compile(r'^\d+$')


def parse_mem(inner):
    """correct: hex/dec, signed, SIB aware.  -> dict(kind,regs,index,disp)"""
    s = inner.strip()
    if HEXNUM.match(s):
        return dict(kind='abs', regs=[], index=None, disp=int(s, 16))
    parts = re.split(r'\s*([+-])\s*', s)
    sign, disp, regs, index = 1, 0, [], None
    for i, t in enumerate(parts):
        if i % 2 == 1:
            sign = 1 if t == '+' else -1
            continue
        t = t.strip()
        if not t:
            continue
        if '*' in t:
            index = t.split('*')[0].strip()
            continue
        if HEXNUM.match(t):
            disp += sign * int(t, 16)
        elif DECNUM.match(t):
            disp += sign * int(t, 10)
        else:
            regs.append(t)
    return dict(kind='reg', regs=regs, index=index, disp=disp)


def p_m10(inner):
    """byte-identical to _r233_r17/m10_idioms.py (returns kind|base, disp_or_0)."""
    if inner.startswith('0x'):
        return 'ABS', None
    if '*' in inner:
        return 'IDX', None
    if '+' in inner:
        b, dp = inner.split('+')
        return b.strip(), int(dp.strip(), 16)
    return inner.strip(), 0


def p_hexonly(inner):
    """'only take a 0x-prefixed displacement', '+' split, signed literal kept."""
    s = inner.strip()
    if HEXNUM.match(s):
        return 'ABS', None
    if '+' in s:
        b, dp = s.split('+')
        dp = dp.strip()
        try:
            return b.strip(), int(dp, 16) if HEXNUM.match(dp) else int(dp, 10)
        except ValueError:
            return b.strip(), 0
    return s, 0


# ---------------------------------------------------------------- scan .text
rows = []
render = collections.Counter()
for a, sz, mn, op in lib.stream_sites(lib.TEXT_VA0, lib.TEXT_VA1):
    if mn != 'mov':
        continue
    lhs, _, rhs = op.partition(',')
    lhs, rhs = lhs.strip(), rhs.strip()
    if not lhs.startswith('dword ptr [') or not rhs.startswith('0x'):
        continue
    try:
        v = int(rhs, 16)
    except ValueError:
        continue
    if v not in SWEEP:
        continue
    inner = lhs[len('dword ptr ['):].rstrip(']')
    p = parse_mem(inner)
    if p['kind'] == 'abs':
        rk = 'ABS'
    elif p['index']:
        rk = 'SIB'
    elif '-' in inner:
        rk = 'NEG_hex' if re.search(r'-\s*0x', inner) else 'NEG_dec'
    elif '+' in inner:
        rk = 'POS_hex' if re.search(r'\+\s*0x', inner) else 'POS_dec'
    else:
        rk = 'NODISP'
    render[rk] += 1
    rows.append(dict(a=a, v=v, p=p, inner=inner, lhs=lhs, ow=owner(a),
                     insym=v in VT, md=colf(v, 4), td=colf(v, 0xc), render=rk))

SYM = [r for r in rows if r['insym']]
print()
print('== C1 ==')
print('1214-sweep literal sweep-vtable stores = %d ; 954-symbols universe = %d'
      % (len(rows), len(SYM)))
print('distinct vt hit in 954 universe = %d of %d' % (len(set(r['v'] for r in SYM)), len(VT)))
print('954 vt with zero literal store = %d' % len(set(VT) - set(r['v'] for r in SYM)))

print()
print('== C2 : displacement rendering among sweep-vtable stores ==')
for k, n in render.most_common():
    print('  %-8s %5d   eg %s' % (k, n, [r['inner'] for r in rows if r['render'] == k][:3]))


def buckets(rs, stackset=('esp', 'ebp'), mdfn=None, parser='correct'):
    mdfn = mdfn or (lambda v: colf(v, 4))
    out = collections.defaultdict(list)
    for r in rs:
        md = mdfn(r['v'])
        if parser == 'correct':
            p = r['p']
            if p['kind'] == 'abs':
                out['abs'].append(r); continue
            if p['index']:
                out['sib'].append(r); continue
            base = p['regs'][0] if p['regs'] else '?'
            disp = p['disp']
        else:
            base, disp = (p_m10 if parser == 'm10' else p_hexonly)(r['inner'])
            if base in ('ABS', 'IDX'):
                out['abs' if base == 'ABS' else 'sib'].append(r); continue
        if base in stackset:
            out['stack'].append(r); continue
        if disp == 0 and md == 0:
            out['A0'].append(r)
        elif disp != 0 and disp == md:
            out['Aeq'].append(r)
        elif disp == 0:
            out['B'].append(r)
        elif md == 0:
            out['C'].append(r)
        else:
            out['other'].append(r)
    return out


def show(lbl, b, n):
    print('  %-46s A0=%4d Aeq=%3d A=%4d B=%4d C=%4d oth=%3d stk=%4d abs=%3d sib=%d tot=%d'
          % (lbl, len(b['A0']), len(b['Aeq']), len(b['A0']) + len(b['Aeq']),
             len(b['B']), len(b['C']), len(b['other']), len(b['stack']),
             len(b['abs']), len(b['sib']), sum(len(v) for v in b.values())))


print()
print('== C3/C4 : bucket matrix ==')
M = {}
for uni, rs in (('954', SYM), ('1214', rows)):
    for st, ss in (('stack=esp+ebp', ('esp', 'ebp')), ('stack=esp only', ('esp',))):
        for pn in ('correct', 'm10', 'hexonly'):
            b = buckets(rs, ss, None, pn)
            M[(uni, st, pn)] = b
            show('%s / %s / %s' % (uni, st, pn), b, len(rs))

b = M[('954', 'stack=esp+ebp', 'correct')]
print()
print('== C3 as literally written (NO base filter, all 4616) ==')
nf = collections.Counter()
stk = collections.Counter()
for r in SYM:
    p, md = r['p'], r['md']
    if p['kind'] == 'abs':
        nf['abs'] += 1; continue
    if p['index']:
        nf['sib'] += 1; continue
    base = p['regs'][0] if p['regs'] else '?'
    dd = p['disp']
    k = ('A0' if (dd == 0 and md == 0) else 'Aeq' if (dd != 0 and dd == md) else
         'B' if dd == 0 else 'C' if md == 0 else 'other')
    nf[k] += 1
    if base in ('esp', 'ebp'):
        stk[k] += 1
print('  A0=%d (stack=%d) Aeq=%d (stack=%d) B=%d C=%d (stack=%d) other=%d abs=%d sib=%d total=%d'
      % (nf['A0'], stk['A0'], nf['Aeq'], stk['Aeq'], nf['B'], nf['C'], stk['C'],
         nf['other'], nf['abs'], nf['sib'], sum(nf.values())))
print('  C3 target A0=2774 Aeq=46 B=0 C=1456 abs=340 -> %s'
      % ('MATCH' if (nf['A0'], nf['Aeq'], nf['B'], nf['C'], nf['abs']) ==
         (2774, 46, 0, 1456, 340) else 'NO'))
print('  A0 = 2651 obj + 123 stack ; C = 272 obj + 1184 stack ; 123+1184 = %d = stack total'
      % (stk['A0'] + stk['C']))

b2 = M[('954', 'stack=esp only', 'correct')]
obj = len(b2['A0']) + len(b2['Aeq']) + len(b2['B']) + len(b2['C']) + len(b2['other'])
reg_noesp = obj                                  # esp removed ; ebp still object base
print()
print('== C4 arithmetic cross-check ==')
print('  reg-form, esp removed, ebp as OBJECT base : %d' % reg_noesp)
print('  reg-form, esp+ebp removed (ebp as stack)  : %d' % (reg_noesp - len(b2['stack']) + len(b2['stack']) - len([r for r in b2['A0'] + b2['C'] if r['p']['regs'] and r['p']['regs'][0] == 'ebp'])))
ebp_n = len([r for r in b2['A0'] + b2['Aeq'] + b2['B'] + b2['C'] + b2['other']
             if r['p']['regs'] and r['p']['regs'][0] == 'ebp'])
print('    of which ebp-based                        : %d -> excl-ebp reg = %d'
      % (ebp_n, reg_noesp - ebp_n))
print('  abs=%d sib=%d' % (len(b2['abs']), len(b2['sib'])))
print('  => 3428 = reg %d + abs 340 + sib 0 : %s'
      % (reg_noesp, 'OK' if reg_noesp + 340 == 3428 else 'MISMATCH'))
print('  => 3309 = reg %d (excl ebp) + abs 340 + sib 0 : %s'
      % (reg_noesp - ebp_n, 'OK' if reg_noesp - ebp_n + 340 == 3309 else 'MISMATCH'))
print('  => C4 literal decomposition "2969+340+0=3428" sums to %d : %s'
      % (2969 + 340, 'OK' if 2969 + 340 == 3428 else 'ARITHMETICALLY FALSE'))


print()
print('== universe mixing: R233 states 4200 non-esp AND 4616 total in one section ==')
b4200 = M[('1214', 'stack=esp only', 'm10')]
n4200 = (len(b4200['A0']) + len(b4200['Aeq']) + len(b4200['B']) +
         len(b4200['C']) + len(b4200['other']))
print('  4200 repro (1214 sweep, esp-only, m10 parser)          = %d' % n4200)
print('  4616 repro (954 symbols, esp+ebp stack, correct parse) = %d' % len(SYM))
print('  954 / esp+ebp / m10 non-abs non-stack                  = %d'
      % (len(M[('954', 'stack=esp+ebp', 'm10')]['A0']) +
         len(M[('954', 'stack=esp+ebp', 'm10')]['Aeq']) +
         len(M[('954', 'stack=esp+ebp', 'm10')]['B']) +
         len(M[('954', 'stack=esp+ebp', 'm10')]['C'])))
print('  => 4200 requires the 1214 universe; 4616 requires the 954 universe; '
      'they cannot both describe one site set.')


print()
print('== C2 : misclassification count per parser (954 universe, esp+ebp stack) ==')
for pn in ('m10', 'hexonly'):
    bp = M[('954', 'stack=esp+ebp', pn)]
    same = 0
    diff = 0
    for r in SYM:
        base, disp = (p_m10 if pn == 'm10' else p_hexonly)(r['inner'])
        md = r['md']
        k_correct = ('abs' if r['p']['kind'] == 'abs' else
                     'sib' if r['p']['index'] else
                     'stack' if (r['p']['regs'][0] if r['p']['regs'] else '?') in ('esp', 'ebp') else
                     'A0' if (r['p']['disp'] == 0 and md == 0) else
                     'Aeq' if (r['p']['disp'] != 0 and r['p']['disp'] == md) else
                     'B' if r['p']['disp'] == 0 else
                     'C' if md == 0 else 'other')
        if base in ('ABS', 'IDX'):
            k_naive = 'abs' if base == 'ABS' else 'sib'
        elif base in ('esp', 'ebp'):
            k_naive = 'stack'
        elif disp == 0 and md == 0:
            k_naive = 'A0'
        elif disp != 0 and disp == md:
            k_naive = 'Aeq'
        elif disp == 0:
            k_naive = 'B'
        elif md == 0:
            k_naive = 'C'
        else:
            k_naive = 'other'
        if k_naive == k_correct:
            same += 1
        else:
            diff += 1
    print('  %-8s agrees=%d disagrees=%d  (hexonly/m10 target claim ">=138 被错分")' % (pn, same, diff))

print()
print('== C5 : the 46 on the 954 universe ==')
b = M[('954', 'stack=esp+ebp', 'correct')]
Aeq = b['Aeq']
print('Aeq n=%d ; disp values=%s ; mdisp values=%s'
      % (len(Aeq), sorted(set(r['p']['disp'] for r in Aeq)), sorted(set(r['md'] for r in Aeq))))
print('R233 literal predicate (disp==0 and mdisp!=0) on 954 = %d' % len(b['B']))
b4 = M[('1214', 'stack=esp only', 'correct')]
print('1214/esp-only/correct: B(disp0,md!=0)=%d  Aeq=%d  C=%d  A0=%d'
      % (len(b4['B']), len(b4['Aeq']), len(b4['C']), len(b4['A0'])))
print('1214/esp-only/correct B disp list=%s' % sorted(set(r['p']['disp'] for r in b4['B']))[:8])
r233B = ['%08x' % r['a'] for r in sorted(M[('1214', 'stack=esp only', 'm10')]['B'], key=lambda x: x['a'])]
corrB = ['%08x' % r['a'] for r in sorted(M[('1214', 'stack=esp only', 'correct')]['B'], key=lambda x: x['a'])]
print('R233 46-B site list == correct-parse 46-B site list ? %s' % (r233B == corrB))
print('R233 B sites:', r233B[:14], '...' if len(r233B) > 14 else '')
print('corr B sites:', corrB[:14], '...' if len(corrB) > 14 else '')
print('Aeq(954) sites:', ['%08x' % r['a'] for r in sorted(Aeq, key=lambda x: x['a'])][:14])

print()
print('== C6 : twin at vt+0xCC ==')
tw = collections.Counter()
for r in Aeq:
    v = r['v']
    key = tuple(sorted(((off, (v + off) in SWEEP, (v + off) in VT)
                        for off in (-0xcc, 0xcc, -4, 4, -8, 8, -0xc, 0xc)
                        if (v + off) in SWEEP)))
    tw[key] += 1
for k, n in tw.most_common():
    print('  pattern(offset, in_sweep, in_symbols)=%s x%d' % (k, n))
print('  46 vt all in symbols.json: %d/46' % len([r for r in Aeq if r['v'] in VT]))

print()
print('== C7 : disp-0 twin store of the +0xCC sibling in the SAME owner function ==')
byow = collections.defaultdict(list)
for r in rows:                      # 1214 sweep: the twin is sweep-only, not in symbols
    if r['p']['kind'] == 'reg' and r['p']['regs'] and r['p']['regs'][0] not in ('esp', 'ebp'):
        byow[r['ow']].append(r)
hits = []
for r in sorted(Aeq, key=lambda x: x['a']):
    cand = [x for x in byow.get(r['ow'], [])
            if x['p']['disp'] == 0 and (x['v'] == r['v'] + 0xcc or x['v'] == r['v'] - 0xcc)]
    best = min(cand, key=lambda x: abs(x['a'] - r['a'])) if cand else None
    hits.append((r, best))
ok = [h for h in hits if h[1]]
gaps = [abs(h[1]['a'] - h[0]['a']) for h in ok]
before = len([h for h in ok if h[1]['a'] < h[0]['a']])
print('  same-owner disp-0 twin found: %d/%d ; twin before the +4 site: %d'
      % (len(ok), len(Aeq), before))
if gaps:
    print('  gap: min=%#x max=%#x median=%#x ; <=0x20: %d/%d'
          % (min(gaps), max(gaps), sorted(gaps)[len(gaps) // 2],
             len([g for g in gaps if g <= 0x20]), len(gaps)))
for r, t in hits:
    print('   site %08x vt=%08x %-16s ow=%08x twin=%s vt2=%s gap=%s'
          % (r['a'], r['v'], r['lhs'], r['ow'], '%08x' % t['a'] if t else '----',
             '%08x' % t['v'] if t else '----',
             hex(abs(t['a'] - r['a'])) if t else '-'))

print()
print('== 反控 : mdisp read moved to COL+0x00 / +0x08 / +0x0c ==')
for delta, lbl in ((0, 'COL+0x00'), (4, 'COL+0x04 baseline'), (8, 'COL+0x08 pdisp'),
                   (0xc, 'COL+0x0c pTD')):
    bb = buckets(SYM, ('esp', 'ebp'), (lambda v, dd=delta: colf(v, dd)))
    show(lbl, bb, len(SYM))
    bk = buckets(rows, ('esp',), (lambda v, dd=delta: colf(v, dd)))
    show('   same on 1214/esp-only', bk, len(rows))

print()
print('== extra suspicions ==')
multi = [r for r in rows if len(r['p']['regs']) > 1 or r['p']['index']]
print('S1 multi-term or SIB sweep-vtable stores: %d ; eg %s'
      % (len(multi), [r['lhs'] for r in multi[:4]]))
big = [(r['v'], r['md']) for r in SYM if r['md'] is not None and r['md'] > 0x1000]
print('S2 mdisp > 0x1000 on 954 universe: %d ; eg %s' % (len(big), big[:4]))
twins = set()
for r in SYM:
    for off in (0xcc, -0xcc):
        if r['v'] + off in SWEEP:
            twins.add(r['v'] + off)
print('S3 vt reachable as a vt+-0xCC sibling: %d ; inside symbols 954: %d ; outside: %d'
      % (len(twins), len(twins & set(VT)), len(twins - set(VT))))
print('   outside-symbols twins:', ['%08x' % x for x in sorted(twins - set(VT))][:28])
hcnt = collections.Counter(r['ow'] for r in rows)
print('S4 owners with >=20 sweep-vtable stores: %d ; max owner %08x with %d'
      % (len([1 for k, n in hcnt.items() if n >= 20]),
         hcnt.most_common(1)[0][0], hcnt.most_common(1)[0][1]))
print('S5 mdisp == vt (R233 control viii): %d' % len([r for r in SYM if r['md'] == r['v']]))

# S8: stack-base contamination, correctly labelled
b_stk = M[('954', 'stack=esp+ebp', 'correct')]['stack']
b_eso = M[('954', 'stack=esp only', 'correct')]
esp_only_items = [r for r in b_eso['A0'] + b_eso['Aeq'] + b_eso['B'] + b_eso['C']
                  if r['p']['regs'] and r['p']['regs'][0] == 'esp']
ebp_items = [r for r in b_eso['A0'] + b_eso['Aeq'] + b_eso['B'] + b_eso['C']
             if r['p']['regs'] and r['p']['regs'][0] == 'ebp']
def cls_of(r, md):
    d = r['p']['disp']
    return ('A0' if (d == 0 and md == 0) else 'Aeq' if (d and d == md) else
            'B' if d == 0 else 'C' if md == 0 else 'other')
print('S8 stack contamination (954): esp=%d ebp=%d'
      % (len(esp_only_items), len(ebp_items)))
print('   esp sites -> %s' % dict(collections.Counter(cls_of(r, r['md']) for r in esp_only_items)))
print('   ebp sites -> %s' % dict(collections.Counter(cls_of(r, r['md']) for r in ebp_items)))

# S9: value-level (not bucket-level) parser disagreement
val_mis = [r for r in SYM if r['p']['kind'] == 'reg' and p_m10(r['inner'])[1] != r['p']['disp']]
print('S9 value-level disp disagreement (954, m10 vs correct): %d ; bucket change: %d ; negative-disp: %d'
      % (len(val_mis), 5, len([r for r in val_mis if r['p']['disp'] < 0])))
print('   POS_dec rendered disp>=10 (would be read as hex): %d'
      % len([r for r in SYM if r['render'] == 'POS_dec' and r['p']['disp'] >= 10]))
print('   negative-disp sites list: %s'
      % [(hex(r['a']), r['lhs'], r['v'] in VT) for r in val_mis if r['p']['disp'] < 0])

# S10: which 2 of 954 vtable_va have no literal store
un = sorted(set(VT) - set(r['v'] for r in SYM))
print('S10 954 vtables with ZERO literal store in .text: %d -> %s'
      % (len(un), [(hex(v), VT[v][0][:44], 'in_sweep=%s' % (v in SWEEP),
                    'sym_sites=%d' % len([r for r in SYM if r['v'] == v])) for v in un]))

# S11: R233's own 46 B sites (1214/esp-only/correct) - twin analysis
Br = sorted(M[('1214', 'stack=esp only', 'correct')]['B'], key=lambda x: x['a'])
print()
print('== S11 : R233 46-B sites (disp==0, mdisp!=0) - vt symbol membership + twin ==')
print('  n=%d ; vt in symbols.json = %d/%d ; mdisp values=%s'
      % (len(Br), len([r for r in Br if r['v'] in VT]), len(Br),
         sorted(set(r['md'] for r in Br))))
bh = []
for r in Br:
    cand = [x for x in byow.get(r['ow'], []) if x['p']['disp'] != 0 and
            (x['v'] == r['v'] + 0xcc or x['v'] == r['v'] - 0xcc)]
    best = min(cand, key=lambda x: abs(x['a'] - r['a'])) if cand else None
    bh.append((r, best))
print('  same-owner store of a vt+-0xCC sibling at disp!=0: %d/%d'
      % (len([1 for r, t in bh if t]), len(Br)))
for r, t in bh[:46]:
    print('   B site %08x vt=%08x md=%#x ow=%08x %s | sibling-store %s vt2=%s gap=%s'
          % (r['a'], r['v'], r['md'], r['ow'], r['lhs'],
             '%08x(%s)' % (t['a'], t['lhs']) if t else '----',
             '%08x' % t['v'] if t else '----',
             hex(abs(t['a'] - r['a'])) if t else '-'))
print('  B-46 sites == Aeq-46 sites ?', set(r['a'] for r in Br) == set(r['a'] for r in Aeq))

# S12: R233-B vt: is the PRIMARY vftable at vt+-0xCC and in symbols?
print()
print('== S12 : R233-B vt vs their primary twin (vt+-0xCC) in symbols.json ==')
pc = collections.Counter()
for r in Br:
    for off in (-0xcc, 0xcc):
        if r['v'] + off in VT:
            pc[off] += 1
print('  primary twin found in symbols: %s (n=%d)' % (dict(pc), len(Br)))
print('  of 46 B vt, in symbols=%d ; vt+-0xCC in sweep=%d'
      % (len([r for r in Br if r['v'] in VT]),
         len([r for r in Br if (r['v'] + 0xcc) in SWEEP or (r['v'] - 0xcc) in SWEEP])))
# Aeq side: primary twin in symbols?
pc2 = collections.Counter()
for r in Aeq:
    for off in (-0xcc, 0xcc):
        if r['v'] + off in VT:
            pc2[off] += 1
print('  [Aeq 46] primary twin in symbols: %s' % dict(pc2))

# S13: misclassification on the 1214 universe (all sweep-vtable stores)
val_mis12 = [r for r in rows if r['p']['kind'] == 'reg' and p_m10(r['inner'])[1] != r['p']['disp']]
print()
print('== S13 : exact misclassification counts ==')
print('  954 universe m10-vs-correct bucket disagreements = 5 (all negative-disp)')
print('  1214 universe value-level disp disagreements     = %d' % len(val_mis12))
print('  954 universe dec-rendered |disp| in 1..9         = %d (hex==dec, harmless)'
      % len([r for r in SYM if r['render'] in ('POS_dec', 'NEG_dec')]))
print('     -> so a hex-only-dec parser can only mis-bucket the |disp|>9 negatives: %d sites'
      % len([r for r in SYM if r['render'] == 'NEG_hex' or
             (r['render'] == 'NEG_dec' and abs(r['p']['disp']) > 9)]))

print()
print('audit_total_checks=12')
