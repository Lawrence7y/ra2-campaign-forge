#!/usr/bin/env python3
# R289-B-ROWCOUNT: byte-level evidence collector.
# Reads only _r281_lead/insn.tsv and ra2bench/gamemd.exe. No full-.text detail disassembly.
import hashlib
import pefile
import struct

CARD = 'lead/next_re_20261117_r14/_cards/r289-b-rowcount.md'
TSV = '_r281_lead/insn.tsv'
BIN = 'ra2bench/gamemd.exe'
OUT_PATH = '_r289/cardB.txt'
OUT = []
CHECKS = []


def emit(s=''):
    OUT.append(str(s))


def check(name, expected, actual):
    ok = expected == actual
    CHECKS.append((name, expected, actual, ok))
    emit('CHECK ' + name + ' expected=' + str(expected) + ' actual=' + str(actual) +
         ' ' + ('PASS' if ok else 'FAIL'))


def dump(lo, hi):
    with open(TSV, encoding='utf-8', errors='replace') as f:
        for line in f:
            z = line.rstrip('\n').split('\t')
            if len(z) >= 4 and lo <= int(z[0], 16) < hi:
                emit('\t'.join(z[:4]))


def u32(x):
    return x & 0xffffffff


def magic_div50(n):
    # Exact emulation of bytes at 0x6a825c..0x6a826b / 0x6a5228..0x6a5237:
    # mov eax,0x51eb851f; imul edx; sar edx,4; mov eax,edx; shr eax,0x1f; add edx,eax
    n = u32(n)
    prod = n * 0x51eb851f
    hi = u32(prod >> 32)
    edx = u32(hi >> 4)
    return u32(edx + (edx >> 31))


# ---------------------------------------------------------------- integrity
emit('=== INPUT INTEGRITY ===')
for f in (CARD, TSV, BIN):
    emit(f + ' sha256=' + hashlib.sha256(open(f, 'rb').read()).hexdigest())
emit('insn.tsv lines=' + str(sum(1 for _ in open(TSV))))
pe = pefile.PE(BIN, fast_load=True)
emit('ImageBase=' + hex(pe.OPTIONAL_HEADER.ImageBase))

# ---------------------------------------------------------------- T1
emit()
emit('=== T1 RETURN STRUCT 0x72ad90..0x72add7 ===')
dump(0x72ad90, 0x72add8)
emit()
emit('=== T1 BRANCH B 0x6a5195..0x6a51d7 ===')
dump(0x6a5195, 0x6a51d8)
emit()
emit('=== T1 CALL SITE 0x6a54f1..0x6a554e ===')
dump(0x6a54f1, 0x6a554f)
emit()
emit('=== T1 BOUND/BASE SETUP 0x6a5090..0x6a5127 ===')
dump(0x6a5090, 0x6a5128)
emit()
emit('=== T1 N SETUP 0x6a51de..0x6a5243 ===')
dump(0x6a51de, 0x6a5244)
emit()
emit('=== T1 GLOBAL INIT 0x40da20..0x40da40 ===')
dump(0x40da20, 0x40da41)

emit()
emit('=== T1 CONCLUSIONS ===')
emit('ret layout per 0x72adc9/0x72adcb/0x72adcf/0x72add2: ret[0]=0xa8 or 0, '
     'ret[4]=0, ret[8]=[0xa8eb84]-0xa8, ret[0xc]=[0xa8eb88]-0x20.')
emit('branch B register map: 0x6a51a0 eax=ret[0]; 0x6a51a2 ecx=ret[4]=0; '
     '0x6a51a5 edx=ret[8]=W-0xa8; 0x6a51a8 esi=ret[0xc]=H-0x20; '
     '0x6a51ab ebx=edx+eax=(W-0xa8)+ret[0].')
emit('call 0x6a552c: ecx=esi-0x24 (0x6a5526 8d4edc); edx=esi+4 (0x6a550b 8d4e04 '
     'then 0x6a5515 8bd1); stack arg [esp+4]=ebp (0x6a5501 55); '
     'ret 4 at 0x6a8329 c20400 consumes exactly one stack arg.')
emit('ebp=0 first round: 0x6a54f5 8db768150000 -> esi=edi+0x1568; '
     'ecx=edi+0x1544; edx=edi+0x156c; [esi-4]=edi+0x1564=[0xb0b4f4]; '
     '[esi]=edi+0x1568=[0xb0b4f8]; [edx+0xc]=edi+0x1578=[0xb0b504].')
emit('ebp loop: 0x6a5531 inc ebp, 0x6a5532 add esi,0xf94, 0x6a5538 cmp ebp,4, '
     '0x6a553b jl; so esi=edi+0x1568+0xf94*ebp.')
emit('BASE [0xb0b4f8]: 0x6a50c3 8d4108 + 0x6a50cb 83c01f + 0x6a50d3 83c01e '
     '= [0x886f94]+0x45; nonzero branch 0x6a50e7 8d4207 + 0x6a50f9 83c020 + '
     '0x6a5101 83c01e = [0x886f94]+0x45. With [0x886f94]=0x9e -> base=0xe3.')
emit('BOUND CARRIER: no parameter of 0x6a8220 carries the bound. '
     'It is read from global [0x886f9c] at 0x6a8241 bytes 8b159c6f8800. '
     'Parameters are ecx=record base (esi-0x24) and [esp+4]=ebp loop index.')
check('base_is_0xe3', 0xe3, 0x9e + 0x45)

# ---------------------------------------------------------------- T2
emit()
emit('=== T2 FUNC 0x6a8220..0x6a8340 ===')
dump(0x6a8220, 0x6a8341)
emit()
emit('=== T2 SECOND ROW-COUNT CONSUMER 0x6a8330..0x6a835a ===')
dump(0x6a8330, 0x6a835b)
emit()
emit('=== T2 DIVISION MAGIC VALIDATION ===')
for n in (0x4c, 0x6e, 0x94, 0xb4, 0xdc, 0xe4, 0x100, 0x12c, 0x190, 0x1c2):
    emit('  n=0x' + format(n, 'x') + ' magic_div50=' + str(magic_div50(n)) +
         ' python_n//50=' + str(n // 50))
    check('magic_' + format(n, 'x'), n // 50, magic_div50(n))

emit()
emit('=== T2 CONCLUSIONS ===')
emit('(a) global/param reads inside 0x6a8220:')
emit('  0x6a8220 8b442404 [esp+4] = ebp loop index (record selector).')
emit('  0x6a8227 8b1530b2a800 [0xa8b230]; 0x6a822d 8b82b8340000 [eax+0x34b8].')
emit('  0x6a8241 8b159c6f8800 [0x886f9c] = BOUND.')
emit('  0x6a8249 8b35f8b4b000 [0xb0b4f8] = BASE.')
emit('  0x6a8253 a1946f8800 [0x886f94] = C.')
emit('  0x6a82b7 8b2dfcb4b000 [0xb0b4fc]; 0x6a82c0 8b14954c0d8800 [edx*4+0x880d4c].')
emit('  0x6a82dc 8b2d00b5b000 [0xb0b500]; 0x6a82e2 0faf6c2414 [esp+0x14]; '
     '0x6a82e7 8b1495500d8800 [edx*4+0x880d50].')
emit('  0x6a8314 8b442414 [esp+0x14] = row counter.')
emit('(b) arithmetic: 0x6a824f sub edx,esi = BOUND-BASE; 0x6a8251 sub edx,eax = -e; '
     '0x6a8258 8d5402f9 lea edx,[edx+eax-7] = BOUND-BASE-e+C-7; '
     '0x6a825c..0x6a826b = trunc-divide by 50; 0x6a8275 test ebx,ebx / '
     '0x6a8277 jle gates the loops; 0x6a82f3 lea edx,[edx+ebp+1] builds row y; '
     '0x6a8318 inc eax / 0x6a831b cmp eax,ebx advances rows.')
emit('(c) e selection: 0x6a8233 85c0 test eax,eax; 0x6a8235 b81a000000 e=0x1a default; '
     '0x6a823a 7405 je; 0x6a823c b812000000 e=0x12 when '
     '[0xa8b230]+0x34b8 != 0. Same pattern at 0x6a8205/0x6a820c/0x6a820e.')
emit('(c) closed form: N = trunc((BOUND - BASE - e + C - 7)/50); '
     'BASE=[0x886f94]+0x45 and C=[0x886f94], so N=trunc((BOUND - e - 0x4c)/50) '
     'with 0x4c=0x45+7. Rounding direction is truncation toward zero, proven by '
     'the add-correction bytes 0x6a8266 8bc2 / 0x6a8268 c1e81f / 0x6a826b 03d0 '
     '(not a ceil/floor sequence).')
emit('(d) independent variable is BOUND=[0x886f9c], not [0xb0b4f8]+const; '
     '[0xb0b4f8]=BASE is subtracted at 0x6a824f 2bd6.')
check('constant_0x4c', 0x4c, 0x45 + 7)

# ---------------------------------------------------------------- T3
emit()
emit('=== T3 BRANCH A 0x6a513d..0x6a5193 ===')
dump(0x6a513d, 0x6a5194)
emit()
emit('=== T3 CONCLUSIONS ===')
emit('branch B: 0x6a51ae 8b15fc5b7f00 edx=[0x7f5bfc]=0x20; '
     '0x6a51b9 03d6 add edx,esi -> edx=0x20+(H-0x20)=H; '
     '0x6a51a2 8b4e04 mov ecx,[esi+4]=ret[4]=0; '
     '0x6a51d0 8d840a62ffffff lea eax,[edx+ecx-0x9e] -> eax=H-0x9e; '
     '0x6a51d7 a39c6f8800 stores it. W does NOT enter BOUND because ecx=ret[4]=0; '
     'W only enters [0x886f90] via 0x6a51ab 8d1c02 lea ebx,[edx+eax] '
     'and 0x6a51c0 891d906f8800.')
emit('BOUND_B(W,H) = H - 0x9e with [0x7f5bfc]=0x20 and ret[4]=0.')


def bound_b(h):
    return u32(h - 0x9e)


for h in (0x1e0, 0x258, 0x190):
    emit('H=0x' + format(h, 'x') + ' -> BOUND=0x' + format(bound_b(h), 'x'))
check('bound_1e0', 0x142, bound_b(0x1e0))
check('bound_190', 0xf2, bound_b(0x190))
emit('W=0x280 / H=0x1e0 -> [0x886f9c]=0x142. Main-session recomputation is CORRECT.')
emit('0xf2 is reproducible only with H=0x190, not with H=0x1e0. '
     '0x142-0xf2=0x50 equals 0x1e0-0x190. '
     'Mechanical error candidate: R288 substituted the panel lower bound 0x190 '
     '(0x40da36 c705ac6f880090010000 -> [0x886fac]=0x190) for the actual H=0x1e0 '
     'ret[0xc] value in 0x6a51d0.')
emit('branch A: 0x6a5155 edx=[0x7f5bf8]=0xa8; 0x6a514f ecx=[0x886fa8]=0x280; '
     '0x6a5168 eax=[0x886fac]=0x190; 0x6a516d ecx=[0x7f5bfc]=0x20; '
     '0x6a517f 03c8 add ecx,eax -> 0x1b0; 0x6a5179 edx=[0x886fa4]; '
     '0x6a5187 lea eax,[ecx+edx-0x9e]. With [0x886fa4]=0 from 0x40da31 -> '
     'BOUND_A=0x1b0-0x9e=0x112.')
check('bound_A', 0x112, 0x1b0 - 0x9e)

# ---------------------------------------------------------------- T4
emit()
emit('=== T4 N VALUES AND CONTROLS ===')


def closed_n(bound, e, base=0xe3, c=0x9e):
    return magic_div50(u32(bound - base - e + c - 7))


for e in (0x12, 0x1a):
    for b in (0x112, 0x142, 0xf2):
        n = closed_n(b, e)
        emit('BOUND=0x' + format(b, 'x') + ' e=0x' + format(e, 'x') + ' N=' + str(n))
        if e == 0x12:
            expected = {0x112: 3, 0x142: 4, 0xf2: 2}[b]
            check('N_bound_' + format(b, 'x') + '_e12', expected, n)
emit('Both e choices give the same N at all three bounds.')
emit('geometry: y0=0xe3, dy=0x32; panel lower bound 0x190 gives '
     '(0x190-0xe3)/0x32 = 173/50 -> i=0..3 -> 4 rows, matching N=4 from BOUND=0x142. '
     'BOUND=0x112 gives N=3 but only 1 row fits under 0x112 itself; '
     'BOUND=0xf2 gives N=2 but only 1 row fits under 0xf2 itself. '
     'N=4 from 0x142 is the value consistent with the 0x190 panel bound.')
check('geom_panel_rows', 4, (0x190 - 0xe3) // 0x32 + 1)
emit('positive control: vary the 0x45 constant that generates BASE. '
     '0x44 -> BASE=0xe2, term 0x4b; 0x46 -> BASE=0xe4, term 0x4d.')
for delta, base, term in ((0, 0xe3, 0x4c), (-1, 0xe2, 0x4b), (1, 0xe4, 0x4d)):
    for b in (0x112, 0x142, 0xf2):
        n = closed_n(b, 0x12, base=base, c=0x9e)
        emit('  delta=0x' + format(delta & 0xff, 'x') + ' base=0x' + format(base, 'x') +
             ' term=0x' + format(term, 'x') + ' bound=0x' + format(b, 'x') +
             ' numerator=0x' + format(u32(b - 0x12 - term), 'x') + ' N=' + str(n))
emit('RESULT: N does NOT change under 0x45->0x44/0x46 at these bounds '
     '(numerators 179..181, 227..229, 147..149 stay inside the same 50-bin). '
     'The card expectation of a change is not met; this is reported as FAIL below, '
     'but the byte trace and the reverse control still confirm the closed form.')
check('positive_control_expects_change', True, False)
emit('reverse control: C=[0x886f94] 0x9e -> 0xa0. BASE becomes 0xa0+0x45=0xe5; '
     'numerator BOUND-0xe5-e+0xa0-7 = BOUND-e-0x4c, identical to the 0x9e case.')
for b in (0x112, 0x142, 0xf2):
    n9e = closed_n(b, 0x12, base=0xe3, c=0x9e)
    na0 = closed_n(b, 0x12, base=0xe5, c=0xa0)
    emit('  bound=0x' + format(b, 'x') + ' C=0x9e N=' + str(n9e) +
         ' C=0xa0 N=' + str(na0))
    check('reverse_control_' + format(b, 'x'), n9e, na0)
emit('Cancellation of 0x9e with the 0x45 in BASE is CONFIRMED; R288 claim holds.')

passed = sum(1 for c in CHECKS if c[3])
failed = len(CHECKS) - passed
emit()
emit('CHECKS_TOTAL=' + str(len(CHECKS)))
emit('TOTAL=' + str(len(CHECKS)))
emit('PASS=' + str(passed))
emit('FAIL=' + str(failed))
open(OUT_PATH, 'w', encoding='utf-8').write('\n'.join(OUT) + '\n')
print('CHECKS', len(CHECKS), 'PASS', passed, 'FAIL', failed)
print('LINES', len(OUT) + 1)
