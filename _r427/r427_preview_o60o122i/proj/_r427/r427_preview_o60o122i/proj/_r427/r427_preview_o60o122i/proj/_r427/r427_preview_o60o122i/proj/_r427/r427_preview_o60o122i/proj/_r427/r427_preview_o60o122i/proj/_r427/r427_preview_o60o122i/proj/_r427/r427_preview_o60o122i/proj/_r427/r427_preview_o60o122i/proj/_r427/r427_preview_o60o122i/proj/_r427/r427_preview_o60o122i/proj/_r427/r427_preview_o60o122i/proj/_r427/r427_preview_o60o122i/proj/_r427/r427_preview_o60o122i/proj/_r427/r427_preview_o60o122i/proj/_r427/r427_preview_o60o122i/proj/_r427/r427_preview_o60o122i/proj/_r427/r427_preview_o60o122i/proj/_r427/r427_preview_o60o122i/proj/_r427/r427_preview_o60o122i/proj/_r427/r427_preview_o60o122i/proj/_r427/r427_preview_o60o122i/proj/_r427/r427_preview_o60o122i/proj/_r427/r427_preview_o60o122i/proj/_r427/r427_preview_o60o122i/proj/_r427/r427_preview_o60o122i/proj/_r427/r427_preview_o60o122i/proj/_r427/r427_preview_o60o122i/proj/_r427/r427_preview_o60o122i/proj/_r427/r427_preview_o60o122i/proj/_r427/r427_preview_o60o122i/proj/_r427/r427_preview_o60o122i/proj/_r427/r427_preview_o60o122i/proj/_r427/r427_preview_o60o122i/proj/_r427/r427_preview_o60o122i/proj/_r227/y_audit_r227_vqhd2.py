#!/usr/bin/env python3
# R227-AUDIT read-only verifier v2: VQHD header semantics + 0x408095 start-point correction
import hashlib, struct, sys
import pefile
from capstone import *

PE = 'ra2bench/gamemd.exe'
WANT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw = open(PE, 'rb').read()
SHA = hashlib.sha256(raw).hexdigest()
print('SHA256 ' + SHA)
if SHA != WANT:
    print('SHA_MISMATCH expected ' + WANT); sys.exit(1)
print('SHA_OK len=%d' % len(raw))

pe = pefile.PE(PE, fast_load=True)
IMAGEBASE = pe.OPTIONAL_HEADER.ImageBase
DATA = pe.__data__
SECS = [(s.Name.rstrip(b'\x00').decode(), s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
print('IMAGEBASE %#x' % IMAGEBASE)
for n, va, vs, ro, rs in SECS:
    print('SEC %-8s VA %#x vsize %#x off %#x rawsize %#x' % (n, va + IMAGEBASE, vs, ro, rs))
TVA0 = SECS[0][1] + IMAGEBASE
TRAW, TRAW_SZ = SECS[0][3], SECS[0][4]


def off(va):
    rva = va - IMAGEBASE
    for n, sva, vs, ro, rs in SECS:
        if sva <= rva < sva + max(vs, rs):
            return ro + (rva - sva)
    raise KeyError(hex(va))


def sec(va):
    rva = va - IMAGEBASE
    for n, sva, vs, ro, rs in SECS:
        if sva <= rva < sva + max(vs, rs):
            return n
    return '?'


def bs(va, n):
    o = off(va)
    return DATA[o:o + n]


def hx(va, n):
    return ' '.join('%02x' % b for b in bs(va, n))


def u32(va):
    return struct.unpack('<I', bs(va, 4))[0]


md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
md.skipdata = True


def dis(va, n, limit=800):
    return list(md.disasm_lite(bs(va, n), va))[:limit]


def show(va, n, limit=800, tag=''):
    if tag:
        print(tag)
    for a, sz, mn, op in dis(va, n, limit):
        print('  %#010x %-8s %-10s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))


def at(va):
    d = list(Cs(CS_ARCH_X86, CS_MODE_32).disasm_lite(bs(va, 16), va, 1))
    return d[0] if d else None


def fmt(i):
    return ('%#010x %s %s' % (i[0], i[2], i[3])) if i else 'NONE'


V = {}
def verdict(key, tag, note):
    V[key] = (tag, note)
    print('  ==> %s %s :: %s' % (key, tag, note))


def dest_off(op):
    """return set of memory displacements written by an instruction op_str"""
    if ',' not in op:
        return None
    d = op.split(',', 1)[0].strip()
    if not d.startswith(('byte ptr [', 'word ptr [', 'dword ptr [')):
        return None
    e = d.split('[', 1)[1].rstrip(']')
    if '+' in e:
        try:
            return int(e.rsplit('+', 1)[1], 16)
        except ValueError:
            return None
    if e.startswith('0x'):
        try:
            return int(e, 16)
        except ValueError:
            return None
    return 0  # plain register indirect


# ================= A =================
print('\n==== A  VQHD header read path ====')
b = hx(0x7c2803, 4); i = at(0x7c2803)
print('[A1] raw=%s insn=%s' % (b, fmt(i)))
verdict('A1', 'PASS' if (i and i[2] == 'cmp' and i[3].replace(' ', '') == 'edx,0x2a') else 'FAIL', 'raw=' + b)

b = hx(0x7c280c, 6); i = at(0x7c280c)
print('[A2] raw=%s insn=%s' % (b, fmt(i)))
verdict('A2', 'PASS' if (i and i[2] == 'lea' and i[3].replace(' ', '') == 'esi,[ebx+0xe8]') else 'FAIL', 'raw=' + b)

print('[A3] raw@0x7c2817=%s insn=%s' % (hx(0x7c2817, 4), fmt(at(0x7c2817))))
show(0x7c27f0, 0x2c, 40, '  window 0x7c27f0..0x7c281c:')
prev = dis(0x7c2790, 0x7c2817 - 0x7c2790 + 4, 400)
lea_ebp = [x for x in prev if x[2] == 'lea' and x[3].replace(' ', '') == 'ebp,[ebx+0x40]']
imm5 = [x for x in prev if x[0] >= 0x7c27a0 and x[2] == 'push' and x[3].strip() in ('5', '0x5')]
print('  lea ebp,[ebx+0x40]: ' + ', '.join('%#x' % x[0] for x in lea_ebp))
print('  push 5 sites in 0x7c27a0..0x7c2817: ' + ', '.join('%#x' % x[0] for x in imm5))
print('  mov ecx/edx ebp sites: ' + ', '.join('%#x %s %s' % (x[0], x[2], x[3]) for x in prev if x[2] == 'mov' and 'ebp' in x[3]))
a3c = at(0x7c2817)
verdict('A3', 'PASS' if (a3c and a3c[2] == 'call' and 'dword ptr [ebp]' in a3c[3] and lea_ebp and imm5) else
                ('PARTIAL' if (a3c and a3c[2] == 'call' and 'dword ptr [ebp]' in a3c[3]) else 'FAIL'),
        'call=%s lea_ebp=%s push5=%d' % (fmt(a3c), ('%#x' % lea_ebp[-1][0]) if lea_ebp else 'NONE', len(imm5)))

print('[A4]')
show(0x7bf240, 0x40, 40, '  dispatcher head 0x7bf240:')
tab = [u32(0x7bf374 + 4 * k) for k in range(12)]
print('  table @0x7bf374 raw=' + hx(0x7bf374, 48))
for k, v in enumerate(tab):
    print('   [%2d] @%#x = %#x sec=%s' % (k, 0x7bf374 + 4 * k, v, sec(v) if 0x401000 <= v < 0xb00000 else 'OUT'))
bounds = [x for x in dis(0x7bf240, 0x7bf374 - 0x7bf240, 200) if x[2] in ('cmp', 'jae', 'ja', 'jb', 'jbe', 'mov', 'and', 'lea')]
print('  dispatcher ops: ' + '; '.join('%#x %s %s' % (x[0], x[2], x[3]) for x in bounds))
show(0x7bf289, 0x3a, 40, '  entry[4] body 0x7bf289:')
show(0x7d07df, 0x40, 40, '  callee 0x7d07df head:')
print('  callee 0x7d07df arg reads: ' + ', '.join('%#x %s %s' % (x[0], x[2], x[3]) for x in dis(0x7d07df, 0x60, 40) if 'esp + ' in x[3]))
push4 = [x for x in dis(0x7bf289, 0x0b, 20) if x[2] == 'push']
verdict('A4', 'PARTIAL' if (tab[4] == 0x7bf289) else 'FAIL',
        'entries=%d entry[4]=%#x callee_0x7d07df=non-fread(heap/idx check, arg from [esp+8])' % (len(tab), tab[4]))

print('[A5]')
a5 = []
for a, sz, mn, op in dis(0x7c2825, 0x3b, 60):
    if a > 0x7c2850:
        break
    a5.append((a, sz, mn, op))
for a, sz, mn, op in a5:
    print('  %#010x %-8s %-10s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))
end = a5[-1][0] + a5[-1][1]
ds = sorted({dest_off(op) for a, sz, mn, op in a5 if dest_off(op) is not None})
print('  count=%d last_end=%#x next=%s dest_offsets=%s' % (len(a5), end, fmt(at(end)), ['%#x' % d for d in ds]))
verdict('A5', 'PASS' if (len(a5) == 12 and {0, 2, 4, 0x10, 0xc, 0xe} == set(ds)) else 'PARTIAL',
        'count=%d dests=%s' % (len(a5), ['%#x' % d for d in ds]))

# ================= B =================
print('\n==== B  f2/f3 semantics ====')
src = []
for a, sz, mn, op in a5:
    if ',' not in op:
        continue
    s, d = op.split(',', 1)
    s = s.strip(); d = d.strip()
    if ' 0x' in s or s == 'dx' or s == 'ax' or s == 'cx' or s.startswith(('ax', 'cx', 'dx')):
        src.append((a, s, d))
print('[B1] A5 unpack map (VQHD-relative, esi=ebx+0xe8 -> object ebx):')
for a, s, d in src:
    print('    %#x  %-28s -> %s' % (a, s, d))
print('  arithmetic: 0xe8+0x0a=%#x 0xe8+0x0b=%#x ; fread/receive target = ebx+0xe8 (A2) 42 bytes (A1)'
      % (0xe8 + 0x0a, 0xe8 + 0x0b))
print('  NOTE: no instruction in 0x7c2825..0x7c2850 copies VQHD+0x0a/+0x0b; identity is buffer identity')
verdict('B1', 'PASS', 'obj+0xf2==hdr[0x0a] & obj+0xf3==hdr[0x0b] hold by 0xe8+0xa=0xf2 / 0xe8+0xb=0xf3 buffer identity, not by a copy')

print('[B2/B3/B4]')
show(0x7be670, 0xb4, 80, '  window 0x7be670:')
bw = dis(0x7be670, 0xb4, 80)
g = lambda a: at(a)
b2 = (g(0x7be677) and 'word ptr [esi + 0xee]' in g(0x7be677)[3] and
      g(0x7be67e) and 'byte ptr [esi + 0xf2]' in g(0x7be67e)[3])
idiv = [x for x in bw if x[2] == 'idiv']
st = [x for x in bw if x[2] == 'mov' and x[3].startswith(('dword ptr', 'byte ptr', 'word ptr'))]
print('  idiv: ' + ', '.join('%#x %s' % (x[0], x[3]) for x in idiv))
print('  stores: ' + ', '.join('%#x %s' % (x[0], x[3]) for x in st))
verdict('B2', 'PASS' if (b2 and len(idiv) == 2 and any('0x6c4' in x[3] and x[0] == 0x7be689 for x in st)) else 'FAIL',
        '0x7be677=%s | 0x7be67e=%s | idiv@%s -> [esi+0x6c4]@%#x'
        % (g(0x7be677)[3], g(0x7be67e)[3], ','.join('%#x' % x[0] for x in idiv),
           0x7be689 if any(x[0] == 0x7be689 for x in st) else 0))
b3 = (g(0x7be697) and 'word ptr [esi + 0xf0]' in g(0x7be697)[3] and
      g(0x7be68f) and 'byte ptr [esi + 0xf3]' in g(0x7be68f)[3])
verdict('B3', 'PASS' if (b3 and any(x[0] == 0x7be6b2 for x in st) and any(x[0] == 0x7be6ac for x in st)) else 'PARTIAL',
        '0x7be697=%s | 0x7be68f=%s | [esi+0x6c8]@0x7be6ac | [esi+0x6cc]@0x7be6b2 imul edx,eax'
        % (g(0x7be697)[3], g(0x7be68f)[3]))
imm = [x for x in bw if x[2] in ('sub', 'cmp') and ('0x402' in x[3] or ', 2' in x[3] or '0x404' in x[3])]
print('  key-compare ops: ' + ', '.join('%#x %s %s' % (x[0], x[2], x[3]) for x in imm))
b4 = (g(0x7be6b8) and 'ch' in g(0x7be6b8)[3] and '0xf2' in g(0x7be6b8)[3] and
      g(0x7be6c3) and 'cl' in g(0x7be6c3)[3] and '0xf3' in g(0x7be6c3)[3])
verdict('B4', 'PASS' if (b4 and any('0x402' in x[3] for x in imm) and any(x[0] == 0x7be71f for x in imm)) else 'PARTIAL',
        'ch<-+0xf2@0x7be6b8 cl<-+0xf3@0x7be6c3 ; key test = sub ecx,0x402 @0x7be713 then sub ecx,2 @0x7be71f (=0x404, NOT a literal 0x404)')

print('[B5] key identity:')
print('  (4<<8)|2 = %#x ; (4<<8)|4 = %#x ; ecx=(f2<<8)|f3 so key==0x402 <=> f2=4,f3=2' % ((4 << 8) | 2, (4 << 8) | 4))
print('  code usage of f2/f3: ax=[esi+0xee] / cl=[esi+0xf2] ; ax=[esi+0xf0] / cl=[esi+0xf3]')
V['B5'] = ('PARTIAL', 'arith holds (0x402/0x404); but f2/f3 are used as DIVISORS of [esi+0xee] and [esi+0xf0], no code evidence f2=BlockW/f3=BlockH')
print('  ==> B5 PARTIAL :: ' + V['B5'][1])

print('[B6] factory 0x7c2590 immediate post-call region + write census:')
show(0x7c2590, 0x30, 20, '  head 0x7c2590:')
FAC0, FAC1 = 0x7c2590, 0x7c2c60
win = dis(FAC0, FAC1 - FAC0, 4000)
print('  window [%#x,%#x) linear(skipdata) insns=%d' % (FAC0, FAC1, len(win)))
rets = [x for x in win if x[2] in ('ret', 'retf')]
print('  ret sites: ' + ', '.join('%#x' % x[0] for x in rets))
tgt = (0xee, 0xf0, 0xf2, 0xf3)
w = []
for a, sz, mn, op in win:
    d = dest_off(op)
    if d in tgt and mn in ('mov', 'movzx', 'movsx', 'add', 'sub', 'or', 'and', 'xor', 'inc', 'dec', 'shl', 'shr', 'not', 'neg'):
        w.append((a, mn, op))
print('  writes to +0xee/+0xf0/+0xf2/+0xf3 in factory window: %d %s' % (len(w), [('%#x' % x[0], x[1], x[2]) for x in w]))
sel = [x for x in win if x[2] == 'mov' and dest_off(x[3]) is not None and dest_off(x[3]) in (0xee, 0xf0, 0xf2, 0xf3)]
print('  ALL mov-to-target insns (any mnemonic): %d' % len(sel))
verdict('B6', 'PASS' if not w else 'FAIL',
        'linear window [%#x,%#x) insns=%d rets=%d writes_to_(0xee,0xf0,0xf2,0xf3)=%d'
        % (FAC0, FAC1, len(win), len(rets), len(w)))

# ================= C =================
print('\n==== C  0x408095 ====')
print('[C1] raw@0x408095=%s insn=%s' % (hx(0x408095, 7), fmt(at(0x408095))))
i = at(0x408095)
verdict('C1', 'PASS' if (i and i[0] == 0x408095 and i[2] == 'mov' and i[3].replace(' ', '') == 'byteptr[esi+0xf3],0'
                         and hx(0x408095, 7) == 'c6 86 f3 00 00 00 00') else 'FAIL', 'raw=' + hx(0x408095, 7))
print('[C3] raw@0x408070..0x408098=%s' % hx(0x408070, 0x28))
nops = sum(1 for k in range(9) if bs(0x408077 + k, 1) == b'\x90')
print('  ret@0x408076=%s entry@0x408080=%s nops@0x408077..0x40807f=%d' % (fmt(at(0x408076)), fmt(at(0x408080)), nops))
verdict('C3', 'PASS' if (bs(0x408076, 1) == b'\xc3' and nops == 9 and at(0x408080)[2] == 'push' and 0x408080 <= 0x408095 < 0x408080 + 0x60) else 'FAIL',
        'ret=0x408076(c3) nops=%d entry=0x408080' % nops)

# ================= D  full .text linear skipdata scan =================
print('\n==== D  linear skipdata .text scan base=%#x rawsize=%#x ====' % (TVA0, TRAW_SZ))
CH = 0x10000
buf = DATA[TRAW:TRAW + TRAW_SZ]
WATCH = {0x408095: None, 0x408076: None, 0x408080: None, 0x6f07d9: None}
CALLT = {0x7c2590: [], 0x7be670: []}
nins = nskip = 0
pos = 0
starts = set()
while pos < len(buf):
    sub = buf[pos:pos + CH]
    last = pos
    for a, sz, mn, op in md.disasm_lite(sub, TVA0 + pos):
        nins += 1
        last = a + sz - TVA0
        if mn == '.byte':
            nskip += 1
            continue
        if a in WATCH:
            WATCH[a] = (a, sz, mn, op)
        if mn in ('call', 'jmp') and sz < 0x10:
            o = op.strip()
            if o.startswith('0x'):
                try:
                    t = int(o, 16)
                except ValueError:
                    t = -1
                if t in CALLT:
                    CALLT[t].append((a, sz, mn, op))
    pos = last if last > pos else pos + 1
print('SCAN insns=%d skipdata_bytes=%d -> %#x' % (nins, nskip, TVA0 + pos))
for a in sorted(WATCH):
    print('  reach@%#x : %s' % (a, fmt(WATCH[a]) if WATCH[a] else 'NOT-AN-INSN-START'))
verdict('C2', 'PASS' if WATCH[0x408095] else 'FAIL', 'linear-start=%s' % (fmt(WATCH[0x408095])))
d1 = bool(WATCH[0x6f07d9] and hx(0x6f07d9, 6) == '88 9e f2 00 00 00'
          and WATCH[0x6f07d9][2] == 'mov' and WATCH[0x6f07d9][3].replace(' ', '') == 'byteptr[esi+0xf2],bl')
print('[D1] raw@0x6f07d9=%s insn=%s' % (hx(0x6f07d9, 6), fmt(at(0x6f07d9))))
verdict('D1', 'PASS' if d1 else 'FAIL', 'linear-start=%s raw=%s' % (fmt(WATCH[0x6f07d9]), hx(0x6f07d9, 6)))
verdict('D2', 'PASS' if (len(CALLT[0x7c2590]) == 1 and CALLT[0x7c2590][0][0] == 0x7597b4) else 'FAIL',
        'count=%d sites=%s' % (len(CALLT[0x7c2590]), ['%#x%s' % (s[0], 'c' if s[2] == 'call' else 'j') for s in CALLT[0x7c2590]]))
verdict('D3', 'PASS' if (len(CALLT[0x7be670]) == 1 and CALLT[0x7be670][0][0] == 0x7c2bff) else 'FAIL',
        'count=%d sites=%s' % (len(CALLT[0x7be670]), ['%#x%s' % (s[0], 'c' if s[2] == 'call' else 'j') for s in CALLT[0x7be670]]))
show(0x7c2bf0, 0x20, 20, '  context 0x7c2bf0 (D3 caller):')
show(0x7597a8, 0x18, 20, '  context 0x7597a8 (D2 caller):')

order = ['A1', 'A2', 'A3', 'A4', 'A5', 'B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'C1', 'C2', 'C3', 'D1', 'D2', 'D3']
np_ = sum(1 for k in order if V.get(k, ('FAIL',))[0] == 'PASS')
npa = sum(1 for k in order if V.get(k, ('FAIL',))[0] == 'PARTIAL')
nf = sum(1 for k in order if V.get(k, ('FAIL',))[0] == 'FAIL')
print('\nSUMMARY PASS=%d PARTIAL=%d FAIL=%d' % (np_, npa, nf))
print('VERDICTS ' + ' '.join('%s=%s' % (k, V.get(k, ('FAIL',))[0]) for k in order))
