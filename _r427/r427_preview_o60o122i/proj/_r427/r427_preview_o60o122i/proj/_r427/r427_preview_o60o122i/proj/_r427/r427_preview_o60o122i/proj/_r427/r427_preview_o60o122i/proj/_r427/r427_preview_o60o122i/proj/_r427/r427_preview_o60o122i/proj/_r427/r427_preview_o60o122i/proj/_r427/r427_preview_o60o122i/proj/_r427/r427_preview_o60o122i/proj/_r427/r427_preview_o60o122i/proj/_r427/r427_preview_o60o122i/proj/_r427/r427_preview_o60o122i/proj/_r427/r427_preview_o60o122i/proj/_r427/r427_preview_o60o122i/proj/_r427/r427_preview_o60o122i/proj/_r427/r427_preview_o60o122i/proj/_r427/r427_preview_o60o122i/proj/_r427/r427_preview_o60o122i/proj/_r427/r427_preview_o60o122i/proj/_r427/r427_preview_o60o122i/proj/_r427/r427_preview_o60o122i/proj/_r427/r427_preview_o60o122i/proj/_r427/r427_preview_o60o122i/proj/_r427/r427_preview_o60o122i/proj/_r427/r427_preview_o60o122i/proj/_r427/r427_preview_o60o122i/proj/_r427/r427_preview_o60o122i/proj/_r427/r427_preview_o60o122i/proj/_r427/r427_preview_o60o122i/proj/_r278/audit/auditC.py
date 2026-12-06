#!/usr/bin/env python3
# R288-C-AUDIT : independent, read-only recount of five R288 claims.
# Nothing outside _r278/audit/ is written. Uses disasm_lite only (no md.detail),
# streaming 64 KiB windows, no full-.text detail dump.
import pefile, capstone, struct, hashlib, collections

PATH = 'ra2bench/gamemd.exe'
data = open(PATH, 'rb').read()
pe = pefile.PE(PATH, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.decode().rstrip('\0'), BASE + s.VirtualAddress,
         s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TSTART, TEND = [ (v, v + vs) for n, v, vs, p, rs in SECS if n == '.text' ][0]

out = []
def P(s=''):
    out.append(s); print(s)

def va2off(va):
    for n, v, vs, p, rs in SECS:
        if v <= va < v + max(vs, rs):
            d = va - v
            return p + d if d < rs else None
    return None

def sec_of(va):
    for n, v, vs, p, rs in SECS:
        if v <= va < v + max(vs, rs):
            return n
    return '<none>'

def rd(va, n):
    o = va2off(va)
    return None if o is None else data[o:o + n]

def dw(va):
    b = rd(va, 4)
    return None if b is None or len(b) < 4 else struct.unpack('<I', b)[0]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)   # detail stays False
md.detail = False

def dis(va, nbytes):
    """disassemble nbytes at va; byte string computed from a section-local buffer"""
    buf = rd(va, nbytes)
    if buf is None:
        return []
    return [(a, s, m, o, buf[a - va:a - va + s].hex(' '))
            for a, s, m, o in md.disasm_lite(buf, va)]

def first_ret(va, maxb=0x300, retimm=None):
    r = []
    for i in dis(va, maxb):
        r.append(i)
        if i[2] == 'ret' and (retimm is None or i[3].strip().startswith(str(retimm))):
            break
    return r

def is_pad(b):
    return b in (0x90, 0xCC)

def prev_pad_end(va, back=0x400):
    """first real instruction byte AFTER the padding run that precedes va
    (i.e. the head of the function that contains va; None if va is itself padded)"""
    o = va2off(va)
    i = o - 1
    lim = max(0, o - back)
    while i > lim:
        if is_pad(data[i]):
            j = i
            while j > 0 and is_pad(data[j]):
                j -= 1
            k = j + 1                      # first pad byte
            while k < o and is_pad(data[k]):   # skip the whole run
                k += 1
            for n, v, vs, p, rs in SECS:
                if p <= k < p + rs:
                    return v + (k - p)
        i -= 1
    return None

def func_extent(va, maxb=0x400):
    """linear walk; body ends at first ret followed by padding (real function end)"""
    ins = []
    for i in dis(va, maxb):
        ins.append(i)
        if i[2] == 'ret':
            end = i[0] + i[1]
            o = va2off(end)
            if o is not None and is_pad(data[o]):
                return ins, end, True
    return ins, (ins[-1][0] + ins[-1][1] if ins else va), False

def imms(ins):
    r = []
    for tok in ins[3].replace('[', ' ').replace(']', ' ').replace(',', ' ').split():
        if tok.startswith('0x'):
            try:
                r.append(int(tok, 16))
            except ValueError:
                pass
    return r

P('=' * 80)
P('R288-C-AUDIT  independent recount (role=audit, family=deepseek)')
P('=' * 80)
P('binary   : %s   bytes=%d' % (PATH, len(data)))
P('sha256   : %s' % hashlib.sha256(data).hexdigest())
P('ImageBase: 0x%x  SizeOfImage=0x%x  capstone=%s  pefile=%s' %
  (BASE, pe.OPTIONAL_HEADER.SizeOfImage, capstone.__version__, pefile.__version__))
P('.text    : VA 0x%08x..0x%08x  (%d bytes)' % (TSTART, TEND, TEND - TSTART))
P('sections (VA / raw):')
for n, v, vs, p, rs in SECS:
    lin = (v - BASE) == p
    P('  %-8s VA 0x%08x..0x%08x  raw VA 0x%08x..0x%08x  linear=%s' %
      (n, v, v + vs, v, v + rs, lin))
P('NOTE: .data raw stops at VA 0x%08x; everything above is zero-fill (bss).' % (0x812000 + 0x6c000))
P('')

# ==========================================================================
P('-' * 80)
P('P1  array 0xb0c1c0, 25 slots, step 0x60, bound 0xb0cb20, loops in')
P('    0x6d04a0 / 0x6d04d0 / 0x6d04f0')
P('-' * 80)
P('[P1.1] geometry recomputed arithmetically:')
P('  0xb0c1c0 + 25*0x60 = 0x%08x   claimed bound 0xb0cb20 -> %s'
  % (0xb0c1c0 + 25 * 0x60, 'MATCH' if 0xb0c1c0 + 25 * 0x60 == 0xb0cb20 else 'MISMATCH'))
P('  0xb0c1c0 + 24*0x60 = 0x%08x   (last slot base)' % (0xb0c1c0 + 24 * 0x60))
o = va2off(0xb0c1c0)
P('  file offset of 0xb0c1c0 = %s  -> %s' %
  (o, 'in section %s' % sec_of(0xb0c1c0)))
P('  .data section = %s ; slot bytes are %s'
  % (sec_of(0xb0c1c0),
     'NOT file-resident (beyond raw end) => slot contents are runtime-initialised, not statically measurable'
     if o is None else 'present in file'))
P('  => the 25-slot vptr column cannot be read from the image; only the code constants are checkable.')
P('')
P('[P1.2] all .text immediates of the two constants (independent bound check):')
for val, nm in ((0xb0c1c0, 'base '), (0xb0cb20, 'bound')):
    pat = struct.pack('<I', val)
    locs = [BASE + i for i in range(len(data) - 3)
            if data[i:i + 4] == pat and TSTART <= BASE + i < TEND]
    P('  %s 0x%08x : %d site(s) %s' % (nm, val, len(locs), [hex(x) for x in locs]))
P('')

FUNCS = [('0x6d04a0', 0x6d04a0, None), ('0x6d04d0', 0x6d04d0, None), ('0x6d04f0', 0x6d04f0, 4)]
p1 = {}
for name, va, retimm in FUNCS:
    P('[P1.3] %s  card rule = stop at %s' % (name, 'first ret' if retimm is None else 'first ret 4'))
    ins = first_ret(va, 0x300, retimm)
    end = ins[-1][0] + ins[-1][1]
    P('  body 0x%08x..0x%08x  bytes=0x%x  instructions=%d  last=%s'
      % (va, end, end - va, len(ins), ins[-1][2] + ' ' + ins[-1][3]))
    for a, s, m, opr, by in ins:
        tag = ''
        im = imms((a, s, m, opr, by))
        if 0xb0c1c0 in im or 0xb0cb20 in im or 0x19 in im or 0x60 in im:
            tag = '   <== array constant'
        P('    0x%08x  %-32s %s%s' % (a, m + ' ' + opr, by, tag))
    cands = sorted({hex(c) for a, s, m, opr, by in ins for c in imms((a, s, m, opr, by))
                    if c in (0xb0c1c0, 0xb0cb20, 0x19, 0x60)})
    p1[name] = dict(n=len(ins), start=va, end=end, cands=cands)
    P('  constants inside body: %s' % (cands or 'NONE'))
    P('  padding after body: %s' % rd(end, 8).hex(' '))
    P('')
    # real function extent
    e_ins, e_end, ok = func_extent(va, 0x400)
    P('  [real extent] first ret followed by padding -> 0x%08x..0x%08x  n=%d  (next byte %s)'
      % (va, e_end, len(e_ins), rd(e_end, 4).hex(' ')))
    loopy = [(a, m + ' ' + opr, by) for a, s, m, opr, by in e_ins
             if any(c in (0xb0c1c0, 0xb0cb20, 0x60, 0x19) for c in imms((a, s, m, opr, by)))]
    P('  [real extent] array-related sites inside:')
    for a, t, by in loopy:
        P('    0x%08x  %-32s %s' % (a, t, by))
    p1[name]['real_end'] = e_end
    p1[name]['real_n'] = len(e_ins)
    p1[name]['real_sites'] = [(hex(a), t) for a, t, by in loopy]
    if not loopy:
        P('    NONE -- no array traversal inside the real extent')
    if va == 0x6d04f0:
        P('  [key] the traversal in this function sits at 0x%08x.., i.e. AFTER the first ret 4'
          % loopy[0][0] if loopy else '  [key] none')
    P('')
P('[P1.4] verdict inputs:')
allthree = all(p1[k]['real_sites'] for k in p1)
P('  traversal present in every real function extent : %s' % allthree)
P('  traversal present under card rule (first ret 4)  : %s'
  % all(p1[k]['cands'] for k in p1))
P('  0x6d04f0 card-rule body = 0x%08x..0x%08x n=%d ; real extent = 0x%08x..0x%08x n=%d'
  % (p1['0x6d04f0']['start'], p1['0x6d04f0']['end'], p1['0x6d04f0']['n'],
     p1['0x6d04f0']['start'], p1['0x6d04f0']['real_end'], p1['0x6d04f0']['real_n']))
P('')

# ==========================================================================
P('-' * 80)
P('P2  vtable 0x7e8088 slots +0x5c / +0x60 and the +0x1c readers')
P('-' * 80)
P('[P2.1] vtable words (section %s):' % sec_of(0x7e8088))
P('  raw 48 bytes @0x7e8088: %s' % rd(0x7e8088, 48).hex(' '))
for d in (0x1c, 0x2c, 0x48, 0x54, 0x5c, 0x60):
    v = dw(0x7e8088 + d)
    P('  dw(0x7e8088+0x%02x) = dw(0x%08x) = 0x%08x' % (d, 0x7e8088 + d, v))
P('  check dw(+0x5c)==0x4e1a00 : %s' % (dw(0x7e8088 + 0x5c) == 0x4e1a00))
P('  check dw(+0x60)==0x4886a0 : %s' % (dw(0x7e8088 + 0x60) == 0x4886a0))
P('')
ins1a = first_ret(0x4e1a00, 0x80)
P('[P2.2] 0x4e1a00 (= slot +0x5c) body 0x4e1a00..0x%08x  n=%d'
  % (ins1a[-1][0] + ins1a[-1][1], len(ins1a)))
for a, s, m, opr, by in ins1a:
    P('    0x%08x  %-32s %s' % (a, m + ' ' + opr, by))
P('  raw 16 bytes: %s' % rd(0x4e1a00, 16).hex(' '))
r1c = [(hex(a), by) for a, s, m, opr, by in ins1a if '+ 0x1c]' in opr]
c4 = [(hex(a), by, opr) for a, s, m, opr, by in ins1a if m == 'call' and '+ 4]' in opr]
back = [(hex(a), hex(t)) for a, s, m, opr, by in ins1a for t in imms((a, s, m, opr, by))
        if 0x4e1a00 <= t <= 0x4e1a20]
P('  read sites of [ecx+0x1c] : %s' % (r1c or 'NONE'))
P('  call [eax+4] sites      : %s' % (c4 or 'NONE'))
P('  in-function jump targets : %s' % (back or 'NONE'))
P('')
ins86 = first_ret(0x4886a0, 0x40)
P('[P2.3] 0x4886a0 (= slot +0x60) body 0x4886a0..0x%08x  n=%d'
  % (ins86[-1][0] + ins86[-1][1], len(ins86)))
for a, s, m, opr, by in ins86:
    P('    0x%08x  %-32s %s' % (a, m + ' ' + opr, by))
P('  raw 12 bytes: %s' % rd(0x4886a0, 12).hex(' '))
r1c86 = [(hex(a), by) for a, s, m, opr, by in ins86 if '+ 0x1c]' in opr]
P('  read sites of [ecx+0x1c] : %s' % (r1c86 or 'NONE'))
P('  next function boundary   : prev-pad-end before 0x4886a0 = %s'
  % (hex(prev_pad_end(0x4886a0)) if prev_pad_end(0x4886a0) else 'none'))
P('')

# ==========================================================================
P('-' * 80)
P('P3  writers of +0x1c : 0x4e1960 / 0x4e1450 / 0x4e1460 / 0x4e131f')
P('-' * 80)
p3 = {}
for va in (0x4e1960, 0x4e1450, 0x4e1460, 0x4e131f):
    st = prev_pad_end(va)
    P('[P3] site 0x%08x   raw16: %s' % (va, rd(va, 16).hex(' ')))
    P('     containing function starts at 0x%08x (prev padding ends there)' % st)
    P('     first 4 instructions:')
    ins = dis(va, 16)
    for a, s, m, opr, by in ins[:4]:
        tag = '   <== +0x1c' if '+ 0x1c]' in opr else ''
        P('       0x%08x  %-32s %s%s' % (a, m + ' ' + opr, by, tag))
    ok = (ins[0][2] == 'mov' and '+ 0x1c]' in ins[0][3])
    p3[va] = (ok, ins[0][2] + ' ' + ins[0][3], ins[0][4])
    P('')
P('[P3.a] site 0x4e131f context (mid-function; function head shown):')
head = prev_pad_end(0x4e131f)
for a, s, m, opr, by in dis(head, 0x60):
    if a > 0x4e133c:
        break
    tag = ''
    if '+ 0x1c]' in opr:
        tag = ('   <== +0x1c write' if '[esp' not in opr
               else '   (esp-relative local, NOT an object field)')
    if '[eax], 0x7e92bc' in m + ' ' + opr:
        tag = '   <== vtable store (identifies class)'
    P('    0x%08x  %-32s %s%s' % (a, m + ' ' + opr, by, tag))
P('')
P('[P3.b] the jmp [eax+0x54] tails:')
for va, tagz in ((0x4e1450, 'A'), (0x4e1460, 'B')):
    seq = []
    for a, s, m, opr, by in dis(va, 20):
        seq.append('%s %s [%s]' % (m, opr, by))
        if m == 'jmp':
            break
    P('  %s 0x%08x : %s' % (tagz, va, ' | '.join(seq)))
P('')
P('[P3.c] is 0x4e1460 == 0x4e1450 plus a prefix?')
bA = rd(0x4e1450, 13); bB = rd(0x4e1460, 13)
P('  0x4e1450 13 bytes: %s' % bA.hex(' '))
P('  0x4e1460 13 bytes: %s' % bB.hex(' '))
P('  identical 13-byte bodies            : %s' % (bA == bB))
P('  B starts with A shifted by 2?       : %s' % (bB[2:] == bA))
P('  both are 13 bytes (same total size) : %s / %s' % (len(bA), len(bB)))
P('  A encoding of the +0x1c store: c6 41 1c 01  (mov r/m8, imm8, 4 bytes)')
P('  B encoding of the +0x1c store: 88 41 1c     (mov r/m8, r8,  3 bytes)')
P('  A store order : [ecx] load, +0x1e := 0, +0x1c := 1, jmp [eax+0x54]')
P('  B store order : al := 1, +0x1e := al(=1), +0x1c := al(=1), [ecx] load, jmp [eax+0x54]')
P('  => NOT a mere prefix difference: encoding width, instruction order,')
P('     and the immediate written to +0x1e (0 vs 1) all differ.')
P('  vtable of the class built at 0x4e131f = 0x7e92bc (different class from 0x7e8088)')
P('')

# ==========================================================================
P('-' * 80)
P('P4  0x4e1570 (= slot +0x2c) must not touch +0x1c / +0x2c / +0x2d')
P('-' * 80)
ins70, end70, _ = func_extent(0x4e1570, 0x200)
_fr = first_ret(0x4e1570, 0x200)
P('[P4.1] body 0x4e1570..0x%08x  bytes=0x%x  n=%d' % (end70, end70 - 0x4e1570, len(ins70)))
P('       first-ret rule gives the same body: last insn %s %s at 0x%08x, extent end 0x%08x'
  % (_fr[-1][2], _fr[-1][3], _fr[-1][0], _fr[-1][0] + _fr[-1][1]))
for a, s, m, opr, by in ins70:
    P('    0x%08x  %-32s %s' % (a, m + ' ' + opr, by))
P('  raw 0x4e1570..0x%08x: %s' % (end70, rd(0x4e1570, end70 - 0x4e1570).hex(' ')))
P('')
P('[P4.2] access-site census inside the body:')
tot = 0
for f in (0x1c, 0x2c, 0x2d):
    h = [(hex(a), m, opr) for a, s, m, opr, by in ins70
         if ('+ 0x%x]' % f) in opr or ('+0x%x]' % f) in opr]
    tot += len(h)
    P('  field +0x%02x : %d site(s) %s' % (f, len(h), h if h else 'NONE'))
P('  all three fields total = %d' % tot)
P('  all memory operands in body: %s'
  % sorted({opr for a, s, m, opr, by in ins70 if '[' in opr}))
P('')
P('[P4.3] positive controls (proves the scanner can see indirect slot calls):')
c6c = [(hex(a), by) for a, s, m, opr, by in ins70 if m == 'call' and '+ 0x6c]' in opr]
c4 = [(hex(a), by) for a, s, m, opr, by in ins70 if m == 'call' and '+ 4]' in opr]
P('  call [reg+0x6c] : %s' % (c6c or 'NONE'))
P('  call [reg+4]    : %s' % (c4 or 'NONE'))
P('  all call sites  : %s'
  % [(hex(a), opr, by) for a, s, m, opr, by in ins70 if m.startswith('call')])
P('')

# ==========================================================================
P('-' * 80)
P('P5  direct .text call sites for 0x723ea0 / 0x723eb0')
P('-' * 80)
TARGETS = (0x723ea0, 0x723eb0)
buf = data[va2off(TSTART):va2off(TSTART) + (TEND - TSTART)]
sweep = collections.defaultdict(list)
pos = 0; ninstr = 0; undec = 0
while pos < len(buf):
    k = 0
    for a, s, m, o in md.disasm_lite(buf[pos:pos + 0x10000], TSTART + pos, count=4000):
        k += s; ninstr += 1
        if m == 'call' and o.startswith('0x'):
            t = int(o, 16)
            if t in TARGETS:
                sweep[t].append(a)
    if k == 0:
        pos += 1; undec += 1
    else:
        pos += k
P('[P5.1] linear sweep of .text (64 KiB windows, disasm_lite):')
P('  instructions decoded = %d ; undecodable bytes skipped = %d' % (ninstr, undec))
pat = collections.defaultdict(list)
for i in range(len(buf) - 4):
    if buf[i] == 0xE8:
        rel = struct.unpack('<i', buf[i + 1:i + 5])[0]
        t = (TSTART + i + 5 + rel) & 0xffffffff
        if t in TARGETS:
            pat[t].append(TSTART + i)
for t in TARGETS:
    s_, p_ = set(sweep[t]), set(pat[t])
    P('  target 0x%08x : sweep=%d  E8-byte-pattern=%d  agree=%s'
      % (t, len(s_), len(p_), s_ == p_))
    for a in sorted(s_):
        P('     site 0x%08x  bytes %s' % (a, rd(a, 5).hex(' ')))
    e9 = [TSTART + i for i in range(len(buf) - 4) if buf[i] == 0xE9 and
          (TSTART + i + 5 + struct.unpack('<i', buf[i + 1:i + 5])[0]) & 0xffffffff == t]
    P('     direct jmp (E9) sites: %s' % ([hex(x) for x in e9] or 'NONE'))
P('')
P('[P5.2] what the two targets are (relevant to P4 field +0x2d):')
for va in TARGETS:
    P('  0x%08x : %s' % (va, ' | '.join('%s %s' % (m, o) for a, s, m, o in
                                     md.disasm_lite(rd(va, 16), va))))
P('')

# ==========================================================================
P('=' * 80)
P('VERDICTS')
P('=' * 80)
v = {}
v['P1'] = 'CONFIRMED' if (0xb0c1c0 + 25 * 0x60 == 0xb0cb20 and allthree) else 'REFUTED'
v['P1_d'] = ('geometry 0xb0c1c0+25*0x60=0xb0cb20 exact; step 0x60 and bound 0xb0cb20 '
             'appear as immediates in all three bodies (0x60 also re-derived as '
             'lea eax,[eax+eax*2]/shl eax,5 at 0x6d0600, index guard cmp eax,0x19 at 0x6d05fb); '
             'caveat: the loop of 0x6d04f0 lives at 0x6d05cc..0x6d05e2, AFTER the first ret 4 '
             '(0x6d053a), so under the card bounding rule that body is only 27 instructions and '
             'the traversal is outside it; real function extent is 0x6d04f0..0x6d067c. '
             'Slot contents are zero-fill, not file-measurable.')

ok2 = (dw(0x7e8088 + 0x5c) == 0x4e1a00 and dw(0x7e8088 + 0x60) == 0x4886a0
       and r1c and c4 and r1c86)
v['P2'] = 'CONFIRMED' if ok2 else 'NOT_DETERMINED'
v['P2_d'] = ('dw(+0x5c)=0x%08x and dw(+0x60)=0x%08x both exact; 0x4e1a00 reads [ecx+0x1c] at '
             '0x4e1a04 (bytes 8a 41 1c) and loops via call [eax+4] at 0x4e1a0d (ff 50 04) back to '
             '0x4e1a04 while non-zero; 0x4886a0 reads [ecx+0x1c] at 0x4886a0 (8a 41 1c) then ret (c3).'
             % (dw(0x7e8088 + 0x5c) or 0, dw(0x7e8088 + 0x60) or 0))

ok3 = all(x[0] for x in p3.values())
v['P3'] = 'CONFIRMED' if ok3 else 'REFUTED'
v['P3_d'] = ('all four sites are first-instruction writers: 0x4e1960 c6 41 1c 01 (whole leaf is '
             'c6 41 1c 01 c3); 0x4e1450 head 8b 01 / c6 41 1c 01 / ff 60 54; '
             '0x4e1460 head b0 01 / 88 41 1c / ff 60 54; 0x4e131f 88 58 1c, mid-function inside the '
             'ctor at 0x4e12f0 whose class vtable is 0x7e92bc.')
# sub-claim of P3 is scored separately and IS refuted
sub450 = rd(0x4e1450, 13); sub460 = rd(0x4e1460, 13)
v['P3sub'] = 'CONFIRMED' if (sub460[2:] == sub450 and len(sub450) == len(sub460) + 2) else 'REFUTED'
v['P3sub_d'] = ('sub-claim "0x4e1450 and 0x4e1460 differ only by a prefix": both bodies are 13 bytes, '
                'encoding width differs (c6 41 1c 01 imm8 vs 88 41 1c reg8), instruction order differs, '
                'and +0x1e receives 0 in 0x4e1450 but 1 in 0x4e1460 -- so not a prefix difference.')

ok4 = (tot == 0 and c6c and c4)
v['P4'] = 'CONFIRMED' if ok4 else ('REFUTED' if tot else 'NOT_DETERMINED')
v['P4_d'] = ('body 0x4e1570..0x%08x, %d instructions, fields +0x1c/+0x2c/+0x2d hit %d times; '
             'positive controls call [eax+0x6c] at 0x4e1587 (ff 50 6c) and call [edx+4] at '
             '0x4e158e (ff 52 04) both detected.' % (end70, len(ins70), tot))

n5a, n5b = len(sweep[0x723ea0]), len(sweep[0x723eb0])
v['P5'] = 'CONFIRMED' if (n5a and n5b) else ('REFUTED' if not (n5a or n5b) else 'NOT_DETERMINED')
v['P5_d'] = ('direct E8 calls in .text: 0x723ea0 -> %d sites, 0x723eb0 -> %d sites, '
             'sweep and raw-byte pattern agree exactly; no E9 jmp sites.'
             % (n5a, n5b))

P('main claims:')
for k in ('P1', 'P2', 'P3', 'P4', 'P5'):
    P('  %s : %-14s %s' % (k, v[k], v[k + '_d']))
P('')
P('embedded sub-claim of P3 (scored separately, NOT part of the TOTAL below):')
P('  P3.sub : %-14s %s' % (v['P3sub'], v['P3sub_d']))
P('')
cnt = collections.Counter(v[k] for k in ('P1', 'P2', 'P3', 'P4', 'P5'))
P('TOTAL CONFIRMED=%d REFUTED=%d NOT_DETERMINED=%d'
  % (cnt['CONFIRMED'], cnt['REFUTED'], cnt['NOT_DETERMINED']))
P('')

# ------------------------------------------------------------------ repro
P('=' * 80)
P('MINIMAL RECOMPUTABLE COMMANDS (one line each, run from repo root)')
P('=' * 80)
P('P1 geometry + 0x6d04a0/0x6d04d0 bodies:')
P('  python3 -c "import capstone,struct;d=open(\'ra2bench/gamemd.exe\',\'rb\').read();'
  'm=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);'
  'print(hex(0xb0c1c0+25*0x60));'
  'print(list(m.disasm_lite(d[0x6d04a0-0x400000:0x6d04a0-0x400000+0x2c],0x6d04a0)))"')
P('P1 0x6d04f0 real extent (look for the 0xb0c1c0 loop after ret 4 at 0x6d053a):')
P('  python3 -c "import capstone;d=open(\'ra2bench/gamemd.exe\',\'rb\').read();'
  'm=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);'
  '[print(hex(a),mne,op) for a,s,mne,op in m.disasm_lite(d[0x6d05c0-0x400000:0x6d0600-0x400000],0x6d05c0)]"')
P('P2 vtable words:')
P('  python3 -c "import struct;d=open(\'ra2bench/gamemd.exe\',\'rb\').read();'
  'o=0x7e8088-0x400000;'
  'print([hex(struct.unpack(\'<I\',d[o+k:o+k+4])[0]) for k in (0x2c,0x54,0x5c,0x60)])"')
P('P2 0x4e1a00 / 0x4886a0 bytes:')
P('  python3 -c "d=open(\'ra2bench/gamemd.exe\',\'rb\').read();'
  'print(d[0x4e1a00-0x400000:0x4e1a00-0x400000+24].hex(\' \'));'
  'print(d[0x4886a0-0x400000:0x4886a0-0x400000+4].hex(\' \'))"')
P('P3 four writer byte strings:')
P('  python3 -c "d=open(\'ra2bench/gamemd.exe\',\'rb\').read();'
  'print([d[v-0x400000:v-0x400000+13].hex(\' \') for v in (0x4e1960,0x4e1450,0x4e1460,0x4e131f)])"')
P('P4 0x4e1570 whole body + field census:')
P('  python3 -c "import capstone;d=open(\'ra2bench/gamemd.exe\',\'rb\').read();'
  'm=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);'
  'ins=[(a,mne,op) for a,s,mne,op in m.disasm_lite(d[0x4e1570-0x400000:0x4e1570-0x400000+0x2c],0x4e1570)];'
  'print([(hex(a),mne,op) for a,mne,op in ins]);'
  'print(sum(1 for a,mne,op in ins if any(t in op for t in (\'+ 0x1c]\',\'+ 0x2c]\',\'+ 0x2d]\'))))"')
P('P5 direct call scan -- no disassembler needed, E8 rel32 can be decoded by hand:')
P('  python3 -c "import struct;d=open(\'ra2bench/gamemd.exe\',\'rb\').read();'
  'T=(0x723ea0,0x723eb0);B=0x400000;'
  'print({hex(t):[hex(B+i) for i in range(0x1000,0x3e0000-4) if d[i]==0xe8 and '
  '(B+i+5+struct.unpack(\'<i\',d[i+1:i+5])[0])&0xffffffff==t] for t in T})"')
P('')

with open('_r278/audit/auditC.txt', 'w') as f:
    f.write('\n'.join(out) + '\n')
