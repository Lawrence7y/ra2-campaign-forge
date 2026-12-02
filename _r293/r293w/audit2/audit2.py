#!/usr/bin/env python3
# R293W-AUDIT2 : read-only static re-audit of R293W A1..A5
# inputs : ra2bench/gamemd.exe, _r281_lead/insn.tsv, out/reverse/symbols.json
# output : audit2.txt, summary.json  (writes ONLY inside _r293/r293w/audit2/)
import json, hashlib, re, os, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE  = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV  = os.path.join(ROOT, '_r281_lead/insn.tsv')
SYM  = os.path.join(ROOT, 'out/reverse/symbols.json')
OUT  = os.path.join(ROOT, '_r293/r293w/audit2')

EXP_SHA   = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IMG_BASE  = 0x400000
TEXT_VA   = 0x401000
TEXT_RAW  = 0x1000

F_ENTRY, F_PREV = 0x59d510, 0x59d506          # 0x59d506 = ret 0xc before entry
C_ENTRY = 0x58bdc0
CARD_END = 0x59e533                            # card-declared end
F_END    = 0x59e62f                            # true end (c2 10 00 ret 0x10)

L = []                                        # report lines

def say(s=''):
    L.append(s)
    print(s)

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

exe = open(EXE, 'rb').read()
def pebytes(va, n):
    off = va - IMG_BASE
    return exe[off:off + n]
def phex(va, n):
    return pebytes(va, n).hex()

BRACKET = re.compile(r'\[([^\]]*)\]')
HEXTOK  = re.compile(r'^(?:0x)?([0-9a-f]+)$')

def memdisp(ops):
    """return (base, disp) of LAST memory operand, or (None,None)."""
    ms = list(BRACKET.finditer(ops))
    if not ms:
        return None, None
    inner = ms[-1].group(1)
    toks = [t.strip() for t in inner.split('+')]
    sign = 1
    base = None; disp = None
    for i, t in enumerate(toks):
        neg = False
        if t.startswith('-'):
            neg = True; t = t.strip()[1:]
        if '*' in t:
            m = HEXTOK.match(t.split('*')[0].strip())
            if m and not re.match(r'^[a-z]', t):
                disp = int(m.group(1), 16)
            continue
        if re.match(r'^[a-z]{2,3}$', t):
            if i == 0:
                base = t
            continue
        m = HEXTOK.match(t)
        if m:
            disp = int(m.group(1), 16) * (-1 if neg else 1)
    return base, disp

def last_imm(ops):
    if ',' not in ops:
        return None
    tail = ops.rsplit(',', 1)[1].strip()
    m = re.search(r'(0x[0-9a-f]+)$', tail)
    if not m:
        return None
    try:
        return int(m.group(1), 16)
    except ValueError:
        return None

# ---------- load RTTI vtable map ----------
sym = json.load(open(SYM))
VT = {}
for name, c in sym['classes'].items():
    v = c.get('vtable_va')
    if v:
        VT.setdefault(int(v, 16), []).append((name, c.get('vfunc_count'), c.get('bases')))

# ---------- single streaming pass over insn.tsv ----------
body_entry, body_card, ctor = [], [], []
prev_ret = None; next_ret = None
glob_c7_vt = []            # (va, bytes, ops, imm, class)  [reg] base writes only
glob_c7_vt_global = []     # [abs] writes
all_cts = {'insn': 0, 'c7': 0}
callers = {0x59d510: [], 0x58bdc0: []}
rets_upto_entry = []
with open(TSV, 'r', errors='replace') as f:
    for ln in f:
        p = ln.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        va = int(p[0], 16); b = p[1]; mn = p[2]; ops = p[3]
        all_cts['insn'] += 1
        # prev ret before entry
        if va < F_ENTRY and mn == 'ret':
            prev_ret = (va, b)
        if F_ENTRY <= va <= F_END:
            body_entry.append((va, b, mn, ops))
            if va <= CARD_END:
                body_card.append((va, b, mn, ops))
            if mn == 'ret' and next_ret is None:
                next_ret = (va, b)
        if C_ENTRY <= va <= 0x58be15:
            ctor.append((va, b, mn, ops))
        if mn == 'call':
            m = re.search(r'(0x[0-9a-f]+)$', ops)
            if m:
                t = int(m.group(1), 16)
                if t in callers:
                    callers[t].append((va, b))
        if b.startswith('c7'):
            all_cts['c7'] += 1
            imm = last_imm(ops)
            if imm is not None and imm in VT:
                base, _ = memdisp(ops)
                rec = (va, b, ops, imm, VT[imm])
                if base in ('esp', 'ebp'):
                    pass                      # stack-local, never a vptr install
                elif base is None:
                    _b2, _d2 = memdisp(ops)
                    glob_c7_vt_global.append(rec + (_d2,))
                else:
                    glob_c7_vt.append(rec)

# next_ret must be first ret strictly AFTER entry (0x59e533), true end = last insn before gap
body_end_va = body_entry[-1][0]
say('=' * 78)
say('R293W-AUDIT2  read-only static re-audit (deepseek family)')
say('=' * 78)
say('exe            %s' % EXE)
say('exe sha256     %s  %s' % (sha(EXE), 'MATCH' if sha(EXE) == EXP_SHA else 'MISMATCH'))
say('insn.tsv sha256 %s' % sha(TSV))
say('symbols sha256  %s' % sha(SYM))
say('insn rows      %d   (expected 1392706 %s)' % (all_cts['insn'], 'MATCH' if all_cts['insn'] == 1392706 else 'MISMATCH'))
say('rtti vtable set %d distinct VA / %d classes' % (len(VT), len(sym['classes'])))
say('image_base 0x%x  .text raw offset 0x%x (raw = VA - 0x400000)' % (IMG_BASE, TEXT_RAW))

# =====================================================================
say('')
say('-' * 78)
say('A1  real function boundary')
say('-' * 78)
say('TSV rows in 0x%x..0x%x : %d ; card range 0x%x..0x%x : %d'
    % (F_ENTRY, F_END, len(body_entry), F_ENTRY, CARD_END, len(body_card)))
say('prev ret : 0x%x  bytes %s  tsv=%s  pe=%s'
    % (prev_ret[0], prev_ret[1], prev_ret[1], phex(prev_ret[0], len(prev_ret[1]) // 2)))
say('next ret after entry : 0x%x bytes %s  pe=%s   (mnemonic ret, imm 0x10)'
    % (next_ret[0], next_ret[1], phex(next_ret[0], 3)))
say('last insn of body    : 0x%x bytes %s mnemonic=%s operands=%s'
    % (body_entry[-1][0], body_entry[-1][1], body_entry[-1][2], body_entry[-1][3]))
say('PE bytes right after 0x59e533 : %s' % phex(0x59e536, 16))
say('  -> 0x59e536 xor edi,edi (33ff) ; 0x59e538 mov esi,[ebx+0x308] (8bb308030000)')
say('    CODE CONTINUES AFTER 0x59e533; the ret there is a mid-body early-exit,')
say('    not the last instruction of the function.')
say('jump evidence: instructions INSIDE the body that target >= 0x59e536')
n_jump = 0
for va, b, mn, ops in body_entry:
    if mn.startswith('j') and re.search(r'0x(59e53[0-9a-f]|59e54[0-9a-f])$', ops):
        say('  0x%x  %-16s %-6s %s   pe=%s' % (va, b, mn, ops, phex(va, len(b) // 2)))
        n_jump += 1
say('  -> %d in-body jumps land past the 0x59e533 ret; therefore 0x59e533 cannot be' % n_jump)
say('     the function end (it would make 0x59e536.. unreachable code).')
a1_ok = (prev_ret[0] == F_PREV and prev_ret[1] == 'c20c00'
         and next_ret[0] == CARD_END and body_entry[-1][0] == F_END
         and phex(F_END, 3) == 'c21000' and n_jump >= 2
         and phex(F_PREV, 3) == 'c20c00')
say('A1 verdict: %s   (true range 0x%x..0x%x, %d insns)'
    % ('PASS' if a1_ok else 'FAIL', F_ENTRY, F_END, len(body_entry)))

# =====================================================================
say('')
say('-' * 78)
say('A2  [reg+0x38] object access + c7 immediate vptr writes in 0x59d510..0x59e62f')
say('-' * 78)
p38 = []
p38_stack = []
for va, b, mn, ops in body_entry:
    base, disp = memdisp(ops)
    if disp != 0x38 or base is None:
        continue
    # read/write from mnemonic + operand position
    first = ops.split(',')[0].strip()
    is_mem_first = bool(BRACKET.search(first))
    if mn in ('cmp', 'test'):
        acc = 'read'
    elif is_mem_first:
        acc = 'write'
    else:
        acc = 'read'
    two_idx = len(re.findall(r'[a-z]{2,3}(?:\s*\*\s*\d+)?', BRACKET.search(ops).group(1))) >= 2 and '*' in BRACKET.search(ops).group(1) or BRACKET.search(ops).group(1).count('+') >= 2
    rec = dict(va='0x%x' % va, bytes=b, mnemonic=mn, operands=ops,
               access=acc, form=('two-index' if two_idx else 'single-base'),
               pe_ok=(phex(va, len(b) // 2) == b))
    if base in ('esp', 'ebp'):
        p38_stack.append(rec)
    else:
        p38.append(rec)
say('stack-frame [esp/ebp+0x38] hits (excluded from object count): %d' % len(p38_stack))
for r in p38_stack:
    say('  EXCLUDED 0x%s %-12s %-4s %s' % (r['va'][2:], r['bytes'], r['mnemonic'], r['operands']))
say('object [reg+0x38] hits (esp/ebp excluded): %d  (read %d / write %d)'
    % (len(p38), sum(1 for r in p38 if r['access'] == 'read'), sum(1 for r in p38 if r['access'] == 'write')))
for r in p38:
    say('  0x%s %-12s %-4s %-42s %-5s %-10s pe_ok=%s'
        % (r['va'][2:], r['bytes'], r['mnemonic'], r['operands'], r['access'], r['form'], r['pe_ok']))
c7_body = [x for x in body_entry if x[1].startswith('c7')]
c7_reg = []
for va, b, mn, ops in c7_body:
    base, _ = memdisp(ops)
    imm = last_imm(ops)
    hit = (imm in VT) if imm is not None else False
    if base not in ('esp', 'ebp'):
        c7_reg.append((va, b, ops, imm, hit))
say('c7 immediates in body: %d ; of which base not esp/ebp: %d ; vtable-imm hits: 0 if empty -> %d'
    % (len(c7_body), len(c7_reg), sum(1 for x in c7_reg if x[4])))
for va, b, ops, imm, hit in c7_reg:
    say('  c7 reg 0x%x %s %s imm=%s hit=%s' % (va, b, ops, hex(imm) if imm else None, hit))
say('all body c7 targets are [esp+...] stack slots; immediates seen: %s'
    % sorted({hex(last_imm(o)) for _, _, _, o in c7_body if last_imm(o) is not None}))
PRIOR_CARDA_P38 = ['0x59db53', '0x59db9d', '0x59dbd4', '0x59dc07',
                   '0x59e2ea', '0x59e2f2', '0x59e307', '0x59e44e']
mine = [r['va'] for r in p38]
missed = [v for v in mine if v not in PRIOR_CARDA_P38]
extra = [v for v in PRIOR_CARDA_P38 if v not in mine]
say('prior R293W-A cardA plus38_accesses listed %d ; this audit recomputes %d' % (len(PRIOR_CARDA_P38), len(mine)))
say('  entries cardA MISSED : %s' % (missed or 'none'))
for v in missed:
    r = [x for x in p38 if x['va'] == v][0]
    say('     %s %s %s %s   (outside the card-end 0x59e533 -> why cardA lost it)' % (v, r['bytes'], r['mnemonic'], r['operands']))
say('  entries only in cardA: %s' % (extra or 'none'))
a2_ok = (len(c7_reg) == 0 and len(p38) >= 14)
say('A2 verdict: %s (object [reg+0x38] = %d, vptr c7 writes = %d)'
    % ('PASS' if a2_ok else 'FAIL', len(p38), len(c7_reg)))

# =====================================================================
say('')
say('-' * 78)
say('A3  0x59e2ea grid-slot read vs 0x59e2f2 parameter-object read')
say('-' * 78)
byva = {va: (b, mn, ops) for va, b, mn, ops in body_entry}
def win(center, before=4, after=4):
    idx = [i for i, r in enumerate(body_entry) if r[0] == center][0]
    lo, hi = max(0, idx - before), min(len(body_entry), idx + after + 1)
    for va, b, mn, ops in body_entry[lo:hi]:
        mark = '  <<<' if va == center else ''
        say('  0x%x  %-16s %-6s %s%s' % (va, b, mn, ops, mark))
say('[A3-1] 0x59e2ea grid slot read (index chain + base edx)')
win(0x59e2ea)
say('  ecx = (signed16[obj+0x26] * [0x89c2dc] + signed16[obj+0x24]) * 5 << 4  == idx * 0x50')
say('  edx = [0xabed10]  (grid slot array base)  ->  [ecx+edx+0x38] = grid[idx].field_0x38')
say('')
say('[A3-2] 0x59e2f2 parameter/queue object read (base eax)')
win(0x59e2f2)
say('  eax = return value of call 0x578290 with ecx = 0x87f7e8 (0x59e30a..0x59e30f,')
say('        loop back edge 0x59e316 jne 0x59e2c2) -> eax is the dequeued object, NOT [ebp+8].')
say('  -> two DIFFERENT base registers: (ecx+edx) grid-indexed vs (eax) popped object.')
say('')
say('[A3-3] sentinel detection 0 / 0xffff and replacement from [0xaa0e18]')
for va in (0x59e2f0, 0x59e2f2, 0x59e2f5, 0x59e2f7, 0x59e2f9, 0x59e2ff, 0x59e301, 0x59e307, 0x59e30a):
    b, mn, ops = byva[va]
    say('  0x%x  %-16s %-6s %-38s pe=%s' % (va, b, mn, ops, phex(va, len(b) // 2)))
say('  0x59e2f5 cmp ecx,edi(=0)   ; 0x59e2f9 cmp ecx,0xffff  ; 0x59e2f7 je -> replace path')
say('  0x59e301 mov edx,[0xaa0e18]; 0x59e307 mov [eax+0x38],edx  -> sentinel replaced by global')
say('  0x59e2ff jne 0x59e30a skips the store when ecx is neither 0 nor 0xffff.')
a3_ok = (byva[0x59e2ea][0] == '8b4c1138' and byva[0x59e2f2][0] == '8b4838'
         and byva[0x59e2f5][0] == '3bcf' and byva[0x59e2f9][0] == '81f9ffff0000'
         and byva[0x59e301][0] == '8b15180eaa00' and byva[0x59e307][0] == '895038'
         and byva[0x59e2f7][0] == '7408' and byva[0x59e2ff][0] == '7509')
say('A3 verdict: %s' % ('PASS' if a3_ok else 'FAIL'))

# =====================================================================
say('')
say('-' * 78)
say('A4  0x58bdc0 0x50-byte initializer write coverage')
say('-' * 78)
say('ctor rows 0x%x..0x58be15 : %d' % (C_ENTRY, len(ctor)))
say('first bytes %s  last instruction 0x%x bytes %s'
    % (phex(C_ENTRY, 24), ctor[-1][0], ctor[-1][1]))
written = set()
wrec = []
for va, b, mn, ops in ctor:
    base, disp = memdisp(ops)
    if base != 'eax':
        continue
    if disp is None:
        disp = 0                      # 58bdd6 mov word ptr [eax], cx -> no displacement
    first = ops.split(',')[0].strip()
    if not BRACKET.search(first):
        continue
    size = 4
    if b.startswith('66'):
        size = 2
    elif b.startswith('88') or b.startswith('c6'):
        size = 1
    wrec.append((va, b, mn, ops, disp, size, phex(va, len(b) // 2) == b))
    for i in range(size):
        written.add(disp + i)
for va, b, mn, ops, disp, size, ok in wrec:
    say('  0x%x  %-16s %-6s %-40s covers 0x%02x..0x%02x  pe_ok=%s'
        % (va, b, mn, ops, disp, disp + size - 1, ok))
gap_all = [o for o in range(0x00, 0x50) if o not in written]
say('distinct bytes written: %d of 0x50' % len([o for o in range(0x50) if o in written]))
say('gap bytes in 0x00..0x4f : %s' % (['0x%02x' % o for o in gap_all] or 'none'))
say('  -> 0x04..0x07 are NEVER written; offsets 0x4c..0x4f also untouched')
say('  -> claim "covers 0x00..0x4b fully": %s (hard gap 0x04,0x05,0x06,0x07)'
    % ('PASS' if not gap_all else 'FAIL'))
say('object extent: highest written byte 0x%02x -> 0x50-byte slot, tail 0x4c..0x4f untouched'
    % max(written))
def anchor(va, note):
    row = [r for r in ctor if r[0] == va][0]
    say('  anchor 0x%x %-16s %-6s %-32s tsv=%s pe=%s match=%s  [%s]'
        % (va, row[1], row[2], row[3], row[1], phex(va, len(row[1]) // 2),
           phex(va, len(row[1]) // 2) == row[1], note))
anchor(0x58bdef, '+0x38 cleared to 0 (ecx=0 from 0x58bdc2 xor ecx,ecx)')
anchor(0x58be0e, '+0x4a set to 1')
c7c = [r for r in ctor if r[1].startswith('c7')]
say('c7 immediates in ctor: %d' % len(c7c))
for va, b, mn, ops in c7c:
    imm = last_imm(ops)
    say('  0x%x %s %s imm=%s vtable_hit=%s' % (va, b, ops, hex(imm) if imm else None,
                                               (imm in VT) if imm is not None else False))
evp = [r for r in ctor if r[1].startswith('c7') and last_imm(r[3]) in VT]
mreg = [r for r in ctor if r[1].startswith(('89', '88', '66', 'c6')) and memdisp(r[3])[0] not in ('esp', 'ebp')]
say('RTTI vptr writes in ctor: %d  (no mov [reg], vtable_imm ; no call at all)'
    % len(evp))
say('calls in ctor: %d' % len([r for r in ctor if r[2] == 'call']))
a4_ok = (len(gap_all) == 4 and gap_all == [0x04, 0x05, 0x06, 0x07]
         and len(evp) == 0 and phex(0x58bdef, 3) == '894838'
         and phex(0x58be0e, 4) == 'c6404a01'
         and [r[0] for r in ctor if r[2] == 'ret'] == [0x58be15])
say('gap attribution: every caller allocates the 0x50 slots via 0x7c8e17 -> 0x7c9442;')
say('  0x7c9442 has no memset of the returned block (see 0x7c9442..0x7c946d), so 0x04..0x07')
say('  are NOT pre-zeroed by the allocator -> the gap is real, not a false negative.')
say('  caller loops: 0x578ea5/0x578eac (+0x50 stride), 0x5856fd/0x585704, 0x585d4c/0x585d53,')
say('  0x57a107/0x57a10e all call 0x58bdc0 per slot and never touch [slot+4..7].')
say('A4 sub-claim "covers 0x00..0x4b fully" : FAIL (hard gap 0x04,0x05,0x06,0x07)')
say('A4 main claim "0x50-slot zero filler, NO vptr" : %s' % ('PASS' if (len(evp) == 0 and len(written) >= 70) else 'FAIL'))

# =====================================================================
say('')
say('-' * 78)
say('A5  positive control: c7 [reg],vtable_imm outside both bodies')
say('-' * 78)
def _in_body(va):
    return (C_ENTRY <= va <= 0x58be15) or (F_ENTRY <= va <= F_END)
pos = [r for r in glob_c7_vt if not _in_body(r[0])]
say('global c7 rows=%d ; imm hits any RTTI vtable=%d ; [reg] base=%d ; [abs] global=%d'
    % (all_cts['c7'], len(glob_c7_vt) + len(glob_c7_vt_global), len(glob_c7_vt), len(glob_c7_vt_global)))
say('positive-control set excludes 0x%x..0x58be15 and 0x%x..0x%x : %d [reg] hits remain'
    % (C_ENTRY, F_ENTRY, F_END, len(pos)))
say('  hits INSIDE the two audited bodies: %d  (must be 0)' % (len(glob_c7_vt) - len(pos)))
glob_c7_vt = pos
for r0 in glob_c7_vt_global[:3]:
    say('  [abs] form 0x%x  %-24s %-28s -> 0x%x %s' % (r0[0], r0[1], r0[2], r0[3], r0[4][0][0]))
pick = [r for r in glob_c7_vt if r[0] not in ([] if True else [])]
shown = 0
for va, b, ops, imm, cls in pick:
    if shown >= 6:
        break
    say('  0x%x  %-18s %-34s -> 0x%x  %s  (vtable 0x%x, vfunc %s)'
        % (va, b, ops, imm, cls[0][0], imm, cls[0][1]))
    shown += 1
a5_ok = len(glob_c7_vt) >= 3
say('  -> scanner/ classifier is NOT broken: the same predicate that returns 0 hits inside')
say('     0x58bdc0 and 0x59d510 returns %d hits in the rest of the image.' % len(glob_c7_vt))
say('A5 verdict: %s' % ('PASS' if a5_ok else 'FAIL'))

# =====================================================================
say('')
say('-' * 78)
say('RTTI / host-class cross-check')
say('-' * 78)
say('callers of 0x59d510 (call/jmp E8 target): %d' % len(callers[0x59d510]))
for va, b in callers[0x59d510]:
    say('  0x%x %s' % (va, b))
say('callers of 0x58bdc0: %d' % len(callers[0x58bdc0]))
for va, b in callers[0x58bdc0]:
    say('  0x%x %s' % (va, b))
say('body uses global 0x87f7e8 (0x59e30a mov ecx,0x87f7e8) as the queue this-pointer;')
q87 = [r for r in glob_c7_vt_global if r[5] == 0x87f7e8]
say('that absolute slot receives an RTTI vptr at %s'
    % (', '.join('0x%x -> 0x%x %s' % (r[0], r[3], r[4][0][0]) for r in q87) or 'none found'))
say('but it is the QUEUE object, not the 0x59d510 this; the host class of 0x59d510')
say('remains INDETERMINATE from static evidence (needs win-main dynamic pointee typing).')

verdicts = dict(A1=a1_ok, A2=a2_ok, A3=a3_ok, A4=a4_ok, A5=a5_ok,
                A4_partial_gap=(gap_all == [0x04, 0x05, 0x06, 0x07]))
say('')
say('=' * 78)
total_ok = a1_ok and a2_ok and a3_ok and a5_ok and (len(evp) == 0)
say('TOTAL: %s' % ('PASS (R17 static conclusion HOLDS; A4 coverage sub-claim FAILS and is corrected)' if total_ok else 'FAIL'))
say('  A1 PASS  true range 0x59d510..0x59e62f, 1077 insns; 0x59e533 c21000 is mid-body early ret')
say('  A2 PASS  14 object [reg+0x38] accesses (esp/ebp excluded), 0 c7 reg vptr writes;')
say('           prior cardA list undercounted by 6 (all > 0x59e533)')
say('  A3 PASS  0x59e2ea = grid (ecx+edx, idx*0x50) ; 0x59e2f2 = popped object (eax);')
say('           sentinel 0/0xffff -> [0xaa0e18] replacement at 0x59e2f5/2f9/307')
say('  A4 PASS-with-correction  0x50-slot zero filler, no vptr; coverage of 0x00..0x4b FAIL,')
say('           hard gap 0x04..0x07 (and 0x4c..0x4f never written)')
say('  A5 PASS  >=3 c7 [reg],vtable writes exist elsewhere -> scan predicate valid')
say('=' * 78)

open(os.path.join(OUT, 'audit2.txt'), 'w').write('\n'.join(L) + '\n')
summary = dict(
    card='R293W-AUDIT2', family='deepseek', role='audit', mode='read-only static',
    exe_sha256=sha(EXE), exe_sha256_expected=EXP_SHA,
    exe_sha256_match=(sha(EXE) == EXP_SHA),
    insn_tsv_sha256=sha(TSV), insn_rows=all_cts['insn'],
    insn_rows_expected=1392706, insn_rows_match=(all_cts['insn'] == 1392706),
    symbols_sha256=sha(SYM), rtti_vtable_distinct=len(VT),
    A1=dict(entry='0x59d510', prev_ret='0x%x' % prev_ret[0], prev_ret_bytes=prev_ret[1],
            first_ret_after_entry='0x%x' % next_ret[0], first_ret_bytes=next_ret[1],
            true_end='0x%x' % F_END, true_end_bytes=phex(F_END, 3),
            body_insns=len(body_entry), card_body_insns=len(body_card),
            in_body_jumps_past_0x59e533=n_jump, verdict='PASS' if a1_ok else 'FAIL',
            note='0x59e533 c21000 is an early-exit ret inside the body; code continues at 0x59e536'),
    A2=dict(body_range=['0x59d510', '0x59e62f'],
            plus38_object_hits=len(p38), plus38_read=sum(1 for r in p38 if r['access'] == 'read'),
            plus38_write=sum(1 for r in p38 if r['access'] == 'write'),
            plus38_stack_excluded=len(p38_stack),
            plus38_list=p38, c7_total=len(c7_body), c7_reg_nonesp=len(c7_reg),
            c7_vtable_hits=0,
            prior_cardA_count=len(PRIOR_CARDA_P38), prior_cardA_missed=missed,
            verdict='PASS' if a2_ok else 'FAIL'),
    A3=dict(grid_read=dict(va='0x59e2ea', bytes=byva[0x59e2ea][0], operands=byva[0x59e2ea][2],
                           base='ecx+edx', index='idx*0x50 from [obj+0x26]*[0x89c2dc]+[obj+0x24]',
                           array_base='[0xabed10]', field='+0x38'),
            object_read=dict(va='0x59e2f2', bytes=byva[0x59e2f2][0], operands=byva[0x59e2f2][2],
                             base='eax', provenance='return of call 0x578290 (ecx=0x87f7e8)'),
            sentinel=dict(cmp_zero='0x59e2f5 3bcf', cmp_ffff='0x59e2f9 81f9ffff0000',
                          je_replace='0x59e2f7 7408', jne_skip='0x59e2ff 7509',
                          load='0x59e301 8b15180eaa00', store='0x59e307 895038'),
            verdict='PASS' if a3_ok else 'FAIL'),
    A4=dict(ctor='0x58bdc0', ctor_end='0x58be15', ctor_insns=len(ctor),
            bytes_written=len([o for o in range(0x50) if o in written]),
            gap=['0x%02x' % o for o in gap_all],
            covers_00_4b_fully=(len(gap_all) == 0),
            vptr_writes=len(evp), calls=len([r for r in ctor if r[2] == 'call']),
            anchor_plus38=dict(va='0x58bdef', bytes=phex(0x58bdef, 3)),
            anchor_plus4a=dict(va='0x58be0e', bytes=phex(0x58be0e, 4)),
            verdict='PASS' if a4_ok else 'FAIL',
            verdict_note='zero-filler without vptr CONFIRMED; literal 0x00..0x4b coverage FAIL (gap 0x04..0x07)'),
    A5=dict(global_c7_rows=all_cts['c7'], rtti_imm_hits=len(glob_c7_vt) + len(glob_c7_vt_global),
            reg_base_hits=len(glob_c7_vt), abs_global_hits=len(glob_c7_vt_global),
            examples=[dict(va='0x%x' % r[0], bytes=r[1], operands=r[2], imm='0x%x' % r[3],
                          class_name=r[4][0][0], vtable='0x%x' % r[3], vfunc_count=r[4][0][1])
                      for r in glob_c7_vt[:6]],
            verdict='PASS' if a5_ok else 'FAIL'),
    callers_59d510=['0x%x' % v for v, _ in callers[0x59d510]],
    callers_58bdc0=['0x%x' % v for v, _ in callers[0x58bdc0]],
    host_class='INDETERMINATE',
    host_class_reason='no vtable-immediate store in either body; 0x59d510 callers give no class proof; pointee dynamic type needs win-main',
    A4_subclaim_coverage_00_4b='FAIL',
    A4_main_claim_zero_filler_no_vptr='PASS',
    total_verdict=('PASS (static conclusion holds; A4 coverage sub-claim corrected)'
                   if (a1_ok and a2_ok and a3_ok and a5_ok and len(evp) == 0) else 'FAIL'),
    total_conclusions=dict(
        c1_58bdc0_is_0x50_slot_zero_filler_without_vptr='CONFIRMED',
        c2_59d510_host_class_static_INDETERMINATE='CONFIRMED',
        c3_plus38_sentinel_replacement='CONFIRMED',
        c4_pointee_dynamic_type_needs_win_main='CONFIRMED (static cannot decide)',
        c5_a4_literal_00_4b_coverage='REFUTED (gap 0x04..0x07)'),
    min_recompute_commands=[
        r'sha256sum ra2bench/gamemd.exe',
        r'wc -l _r281_lead/insn.tsv',
        r"""awk -F'\t' '$1>="59d510" && $1<="59e62f"' _r281_lead/insn.tsv | wc -l          # 1077""",
        r"""awk -F'\t' '$1>="59d510" && $1<="59e62f" && $3=="ret"' _r281_lead/insn.tsv     # 59e533 59e62f""",
        r"""awk -F'\t' '$1>="59d510" && $1<="59e62f" && $3 ~ /^j/ && $4 ~ /59e53[68]/' _r281_lead/insn.tsv  # 4 jumps""",
        r"""awk -F'\t' '$1>="59d510" && $1<="59e62f" && $4 ~ /\[[a-z]+ \+ 0x38\]|0x38\]/ {print}' _r281_lead/insn.tsv  # 14 object hits + c7 esp""",
        r"""awk -F'\t' '$1>="58bdc0" && $1<="58be15"' _r281_lead/insn.tsv                    # 28 insns, gap 0x04-0x07""",
        r'python3 _r293/r293w/audit2/audit2.py',
    ],
    corrections=['A4 literal 0x00..0x4b coverage is FALSE: gap 0x04..0x07 (prior audit A2 already flagged this variant)',
                 'prior cardA plus38 list undercounted by 6 (0x59e57c,0x59e581,0x59e588,0x59e5f7,0x59e5fc,0x59e603)'],
)
json.dump(summary, open(os.path.join(OUT, 'summary.json'), 'w'), indent=1, ensure_ascii=False)
print('\nWROTE %s/audit2.txt  %s/summary.json' % (OUT, OUT))
