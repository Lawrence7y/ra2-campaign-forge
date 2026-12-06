#!/usr/bin/env python3
# R227-AUDIT read-only verifier: VQHD header semantics + 0x408095 start-point correction
import hashlib, struct, sys
import pefile
from capstone import *

PE = 'ra2bench/gamemd.exe'
WANT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw = open(PE, 'rb').read()
SHA = hashlib.sha256(raw).hexdigest()
print('SHA256 ' + SHA)
if SHA != WANT:
    print('SHA_MISMATCH expected ' + WANT)
    sys.exit(1)
print('SHA_OK')

pe = pefile.PE(PE, fast_load=True)
IMAGEBASE = pe.OPTIONAL_HEADER.ImageBase
DATA = pe.__data__
SECS = [(s.Name.rstrip(b'\x00').decode(), s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
print('IMAGEBASE %#x' % IMAGEBASE)
for n, va, vs, ro, rs in SECS:
    print('SEC %-8s VA %#x vsize %#x off %#x rawsize %#x' % (n, va + IMAGEBASE, vs, ro, rs))

TEXT = SECS[0]
TVA0 = TEXT[1] + IMAGEBASE
TRAW = TEXT[3]
TRAW_SZ = TEXT[4]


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


def dis(va, n, limit=400):
    out = []
    for a, sz, mn, op in md.disasm_lite(bs(va, n), va):
        out.append((a, sz, mn, op))
        if len(out) >= limit:
            break
    return out


def show(va, n, limit=400):
    for a, sz, mn, op in dis(va, n, limit):
        print('  %#010x %-8s %-10s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))


def at(va):
    d = dis(va, 16, 1)
    return d[0] if d else None


def fmt(i):
    return ('%#010x %s %s' % (i[0], i[2], i[3])) if i else 'NONE'


V = {}
def verdict(key, tag, note):
    V[key] = (tag, note)
    print('  -> %s %s :: %s' % (key, tag, note))


# ---------------- imports (for fread identification) ----------------
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IMP = {}
try:
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        for im in e.imports:
            if im.name:
                IMP[im.address] = im.name.decode()
except Exception as ex:
    print('IMPORT_ERR ' + str(ex))
print('IMPORTS %d' % len(IMP))

# ================= A =================
print('\n==== A  VQHD header read path ====')
print('[A1] bytes@0x7c2803 ' + hx(0x7c2803, 4) + ' | ' + fmt(at(0x7c2803)))
i = at(0x7c2803)
a1 = bool(i and i[2] == 'cmp' and i[3].replace(' ', '') == 'edx,0x2a' and i[1] == 3)
verdict('A1', 'PASS' if a1 else 'FAIL', 'insn=' + fmt(i) + ' size=' + str(i[1] if i else -1))

print('[A2] bytes@0x7c280c ' + hx(0x7c280c, 6) + ' | ' + fmt(at(0x7c280c)))
i = at(0x7c280c)
a2 = bool(i and i[2] == 'lea' and i[3].replace(' ', '') == 'esi,[ebx+0xe8]')
verdict('A2', 'PASS' if a2 else 'FAIL', 'insn=' + fmt(i))

print('[A3] bytes@0x7c2817 ' + hx(0x7c2817, 4) + ' | ' + fmt(at(0x7c2817)))
i = at(0x7c2817)
a3_call = bool(i and i[2] == 'call' and 'dword ptr [ebp]' in i[3])
# locate nearest preceding lea ebp,[ebx+0x40] and the selector immediate
prev = [x for x in dis(0x7c2590, 0x7c2817 - 0x7c2590 + 8) if x[0] < 0x7c2817]
lea_ebp = [x for x in prev if x[2] == 'lea' and x[3].replace(' ', '') == 'ebp,[ebx+0x40]']
last_lea = lea_ebp[-1] if lea_ebp else None
# selector: pushes / imm 5 in the window just before the call
sel = [x for x in prev if x[0] >= 0x7c27c0 and (x[2].startswith('push') or x[2] == 'mov') and x[3].strip().endswith('5')]
print('  lea ebp,[ebx+0x40] sites: ' + ', '.join('%#x' % x[0] for x in lea_ebp))
print('  imm-5 sites in 0x7c27c0..call: ' + ', '.join('%#x %s %s' % (x[0], x[2], x[3]) for x in sel))
print('  window 0x7c27f0..0x7c2820:')
show(0x7c27f0, 0x30, 60)
a3 = a3_call and bool(last_lea)
verdict('A3', 'PASS' if (a3 and sel) else ('PARTIAL' if a3_call else 'FAIL'),
        'call=%s last_lea_ebp=%s imm5=%d' % (fmt(at(0x7c2817)), ('%#x' % last_lea[0]) if last_lea else 'NONE', len(sel)))

print('[A4] table@0x7bf374:')
tab = [u32(0x7bf374 + 4 * k) for k in range(12)]
for k, v in enumerate(tab):
    print('  [%2d] @%#x = %#x  sec=%s' % (k, 0x7bf374 + 4 * k, v, sec(v) if 0x401000 <= v < 0x800000 else '-'))
print('  dispatcher window 0x7bf240..0x7bf2a0:')
show(0x7bf240, 0x60, 40)
tbl_ref = [x for x in dis(0x7bf240, 0x7bf374 - 0x7bf240) if '0x7bf374' in x[3]]
print('  refs to 0x7bf374 in 0x7bf240..0x7bf374: ' + ', '.join('%#x %s %s' % (x[0], x[2], x[3]) for x in tbl_ref))
print('  entry[4]=0x7bf289 body 0x7bf289..0x7bf2c0:')
show(0x7bf289, 0x37, 40)
c4 = [x for x in dis(0x7bf289, 0x37) if x[2] in ('call', 'jmp')]
print('  calls/jmps in entry[4]: ' + ', '.join('%#x %s %s' % (x[0], x[2], x[3]) for x in c4))
tgt = None
for x in c4:
    try:
        if int(x[3], 16) == 0x7d07df:
            tgt = x
    except Exception:
        pass
print('  0x7d07df target body:')
show(0x7d07df, 0x14, 8)
fread_iat = None
for x in dis(0x7d07df, 0x10, 4):
    if 'dword ptr [0x' in x[3]:
        try:
            a = int(x[3].split('[0x')[1].rstrip(']'), 16)
            fread_iat = (a, IMP.get(a, '?'))
        except Exception:
            pass
print('  iat ref in 0x7d07df: %s' % (fread_iat,))
nargs = [x for x in dis(0x7bf289, 0x37) if x[2].startswith('push')]
a4 = bool(len(tab) >= 9 and tab[4] == 0x7bf289 and tgt and tbl_ref)
verdict('A4', 'PASS' if (a4 and fread_iat and 'fread' in str(fread_iat[1])) else ('PARTIAL' if a4 else 'FAIL'),
        'entry[4]=%#x call=%s pushes_before=%d iat=%s' % (tab[4], fmt(tgt), len(nargs), fread_iat))

print('[A5] window 0x7c2825..0x7c2860:')
a5i = []
for a, sz, mn, op in dis(0x7c2825, 0x3b):
    if a > 0x7c2850:
        break
    a5i.append((a, sz, mn, op))
for a, sz, mn, op in a5i:
    print('  %#010x %-8s %-10s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))
end12 = a5i[-1][0] + a5i[-1][1] if a5i else 0
print('  count=%d last_end=%#x next_insn=%s' % (len(a5i), end12, fmt(at(end12))))
a5_dest = set()
for a, sz, mn, op in a5i:
    if op.startswith(('byte ptr [', 'word ptr [', 'dword ptr [')):
        try:
            d = op.split('[')[1].split(']')[0]
            if '+' in d:
                a5_dest.add(int(d.split('+')[1], 16))
            elif d.startswith('0x'):
                a5_dest.add(int(d, 16))
        except Exception:
            pass
print('  dest offsets: ' + ', '.join(sorted('%#x' % v for v in a5_dest)))
want5 = {0x0, 0x2, 0x4, 0x10, 0xc, 0xe}
a5 = (len(a5i) == 12 and want5.issubset(a5_dest))
verdict('A5', 'PASS' if a5 else 'PARTIAL',
        'count=%d dests=%s' % (len(a5i), sorted(a5_dest)))

# ================= B =================
print('\n==== B  f2/f3 semantics ====')
print('  object +0xe8..+0xf6 (42-byte VQHD) mapping is proved by A5 sources; dump A5 src offsets:')
for a, sz, mn, op in a5i:
    srcs = [p for p in op.split(',') if 'ptr [' in p]
    print('    %#x %s %s' % (a, mn, op))

print('[B1] copy sources with disp 0x0a/0x0b -> dests:')
srcmap = []
for a, sz, mn, op in a5i:
    if ',' in op:
        s, d = op.split(',', 1)
        if 'esi + ' in s or 'esi + ' in d:
            srcmap.append((a, s.strip(), d.strip()))
for t in srcmap:
    print('    %#x  %-24s -> %s' % t)
b1 = any('esi + 0xa' in s for a, s, d in srcmap)
verdict('B1', 'PASS' if b1 else 'FAIL', 'e8+0xa=%#x e8+0xb=%#x' % (0xe8 + 0xa, 0xe8 + 0xb))

print('[B2/B3/B4] window 0x7be670..0x7be760:')
show(0x7be670, 0xf0, 120)
bwin = dis(0x7be670, 0xf0, 120)
def has(addr, mn, frag):
    i = at(addr)
    return bool(i and i[2] == mn and frag in i[3].replace(' ', ''))
pairs = [
    ('B2', 0x7be677, 'word ptr [esi + 0xee]'), ('B2', 0x7be67e, 'byte ptr [esi + 0xf2]'),
    ('B3', 0x7be697, 'word ptr [esi + 0xf0]'), ('B3', 0x7be68f, 'byte ptr [esi + 0xf3]'),
    ('B4', 0x7be6b8, '0xf2'), ('B4', 0x7be6c3, '0xf3'),
]
for k, addr, frag in pairs:
    print('  [%s] %#x %s' % (k, addr, fmt(at(addr))))
b2 = has(0x7be677, 'movzx', 'wordptr[esi+0xee]') or has(0x7be677, 'mov', 'wordptr[esi+0xee]')
i = at(0x7be677)
b2 = bool(i and 'word ptr [esi + 0xee]' in i[3])
j = at(0x7be67e)
b2 = b2 and bool(j and 'byte ptr [esi + 0xf2]' in j[3])
idt = [x for x in bwin if x[2] == 'idiv']
stores = [x for x in bwin if x[2] == 'mov' and x[3].startswith(('dword ptr', 'byte ptr', 'word ptr'))]
print('  idiv sites: ' + ', '.join('%#x %s' % (x[0], x[3]) for x in idt))
print('  mem-store sites: ' + ', '.join('%#x %s' % (x[0], x[3]) for x in stores))
c4 = [x for x in bwin if '0x6c4' in x[3] or '0x6c8' in x[3] or '0x6cc' in x[3]]
print('  stores to 0x6c4/0x6c8/0x6cc: ' + ', '.join('%#x %s %s' % (x[0], x[2], x[3]) for x in c4))
b3 = bool(has(0x7be697, 'movzx', 'wordptr[esi+0xf0]') or (at(0x7be697) and 'word ptr [esi + 0xf0]' in at(0x7be697)[3]))
b3 = b3 and bool(at(0x7be68f) and 'byte ptr [esi + 0xf3]' in at(0x7be68f)[3])
b4 = bool(at(0x7be6b8) and '0xf2' in at(0x7be6b8)[3]) and bool(at(0x7be6c3) and '0xf3' in at(0x7be6c3)[3])
key = [x for x in bwin if '0x402' in x[3] or '0x404' in x[3]]
print('  0x402/0x404 sites: ' + ', '.join('%#x %s %s' % (x[0], x[2], x[3]) for x in key))
verdict('B2', 'PASS' if (b2 and idt and any('0x6c4' in x[3] for x in stores)) else 'FAIL',
        'op1=%s op2=%s idiv=%d' % (fmt(at(0x7be677)), fmt(at(0x7be67e)), len(idt)))
verdict('B3', 'PASS' if (b3 and any('0x6c8' in x[3] for x in stores) and any('0x6cc' in x[3] for x in stores)) else 'PARTIAL',
        'op1=%s op2=%s' % (fmt(at(0x7be697)), fmt(at(0x7be68f))))
verdict('B4', 'PASS' if (b4 and len(key) >= 2) else 'PARTIAL',
        'k1=%s k2=%s key_sites=%d' % (fmt(at(0x7be6b8)), fmt(at(0x7be6c3)), len(key)))

# B5: arithmetic consequence check
print('[B5] key window 0x7be6a8..0x7be730:')
show(0x7be6a8, 0x88, 60)
V['B5'] = ('PASS' if (len(key) >= 2) else 'PARTIAL',
           '(4<<8)|2=%#x (4<<8)|4=%#x' % ((4 << 8) | 2, (4 << 8) | 4))
print('  -> B5 %s :: %s' % V['B5'])

print('[B6] factory 0x7c2590 body:')
fac = []
for a, sz, mn, op in dis(0x7c2590, 0xC00):
    fac.append((a, sz, mn, op))
    if mn in ('ret', 'retf', 'iret', 'iretd'):
        break
fac_end = fac[-1][0] + fac[-1][1] if fac else 0
print('  first 14 insns:')
for a, sz, mn, op in fac[:14]:
    print('    %#010x %-8s %-10s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))
print('  linear decode 0x7c2590..first ret = %#x, insns=%d' % (fac_end, len(fac)))
WR_MN = ('mov', 'add', 'sub', 'or', 'and', 'xor', 'inc', 'dec', 'neg', 'not', 'movzx', 'movsx', 'shl', 'shr')
writes = []
for a, sz, mn, op in fac:
    if mn not in WR_MN:
        continue
    if ',' not in op:
        continue
    d = op.split(',', 1)[0].strip()
    if not d.startswith(('byte ptr [', 'word ptr [', 'dword ptr [')):
        continue
    for t in (0xee, 0xf0, 0xf2, 0xf3):
        if ('+ %#x' % t) in d:
            writes.append((a, mn, op))
print('  writes to +0xee/+0xf0/+0xf2/+0xf3 inside factory: %d %s' % (len(writes), [('%#x' % w[0], w[2]) for w in writes]))
verdict('B6', 'PASS' if (not writes and fac_end > 0x7c2825) else ('PARTIAL' if not writes else 'FAIL'),
        'func=[0x7c2590,%#x) insns=%d writes=%d' % (fac_end, len(fac), len(writes)))

# ================= C =================
print('\n==== C  0x408095 correction ====')
print('[C1] bytes@0x408095 ' + hx(0x408095, 7) + ' | ' + fmt(at(0x408095)))
i = at(0x408095)
c1 = bool(i and i[0] == 0x408095 and i[2] == 'mov' and i[3].replace(' ', '') == 'byteptr[esi+0xf3],0'
          and hx(0x408095, 7) == 'c6 86 f3 00 00 00 00')
verdict('C1', 'PASS' if c1 else 'FAIL', 'raw=' + hx(0x408095, 7))
print('[C3] bytes@0x408070..0x408098 ' + hx(0x408070, 0x28))
print('  ret@0x408076: ' + fmt(at(0x408076)) + '  |  entry@0x408080: ' + fmt(at(0x408080)))
nop_run = 0
for k in range(9):
    if bs(0x408077 + k, 1) == b'\x90':
        nop_run += 1
print('  0x90 count at 0x408077..0x40807f: %d' % nop_run)
c3 = (bs(0x408076, 1) == b'\xc3' and nop_run == 9 and at(0x408076)[2] == 'ret')
verdict('C3', 'PASS' if c3 else 'FAIL', 'ret=%s nops=%d entry=%s' % (fmt(at(0x408076)), nop_run, fmt(at(0x408080))))

# ================= D  full .text linear scan =================
print('\n==== D  linear .text scan (base %#x, rawsize %#x) ====' % (TVA0, TRAW_SZ))
CHUNK = 0x10000
WATCH = {0x408095: None, 0x408076: None, 0x408080: None, 0x6f07d9: None,
         0x7c2590: None, 0x7be670: None, 0x7c2bff: None}
CALL = {0x7c2590: [], 0x7be670: []}
nins = 0
nskip = 0
pos = 0
buf = DATA[TRAW:TRAW + TRAW_SZ]
nb = len(buf)
md.sc.syntax = CS_OPT_SYNTAX_INTEL
while pos < nb:
    sub = buf[pos:pos + CHUNK]
    last = pos
    for a, sz, mn, op in md.disasm_lite(sub, TVA0 + pos):
        nins += 1
        if mn == '.byte':
            nskip += 1
        last = a + sz - TVA0
        if a in WATCH:
            WATCH[a] = (a, sz, mn, op)
        if mn in ('call', 'jmp') and sz < 0x10:
            o = op.strip()
            if o.startswith('0x'):
                try:
                    t = int(o, 16)
                except Exception:
                    t = -1
                if t in CALL:
                    CALL[t].append((a, sz, mn, op))
    if last <= pos:
        pos += 1
    else:
        pos = last
print('SCAN insns=%d skipdata(.byte)=%d' % (nins, nskip))
for a in sorted(WATCH):
    print('  reach@%#x : %s' % (a, fmt(WATCH[a]) if WATCH[a] else 'NOT AN INSTRUCTION START'))
print('[C2] 0x408095 reached by linear skipdata scan: %s' % ('YES' if WATCH[0x408095] else 'NO'))
verdict('C2', 'PASS' if WATCH[0x408095] else 'FAIL', 'linear-start=%s' % (fmt(WATCH[0x408095])))
print('[D1] 0x6f07d9: ' + (fmt(WATCH[0x6f07d9]) if WATCH[0x6f07d9] else 'NOT FOUND') + ' bytes=' + hx(0x6f07d9, 6))
d1 = bool(WATCH[0x6f07d9] and hx(0x6f07d9, 6) == '88 9e f2 00 00 00' and WATCH[0x6f07d9][2] == 'mov'
          and WATCH[0x6f07d9][3].replace(' ', '') == 'byteptr[esi+0xf2],bl')
verdict('D1', 'PASS' if d1 else 'FAIL', 'raw=' + hx(0x6f07d9, 6))
print('[D2] call/jmp sites -> 0x7c2590 : %d %s' % (len(CALL[0x7c2590]), [('%#x' % s[0], s[2]) for s in CALL[0x7c2590]]))
verdict('D2', 'PASS' if (len(CALL[0x7c2590]) == 1 and CALL[0x7c2590][0][0] == 0x7597b4) else 'FAIL',
        'count=%d addrs=%s' % (len(CALL[0x7c2590]), ['%#x' % s[0] for s in CALL[0x7c2590]]))
print('[D3] call/jmp sites -> 0x7be670 : %d %s' % (len(CALL[0x7be670]), [('%#x' % s[0], s[2]) for s in CALL[0x7be670]]))
verdict('D3', 'PASS' if (len(CALL[0x7be670]) == 1 and CALL[0x7be670][0][0] == 0x7c2bff) else 'FAIL',
        'count=%d addrs=%s' % (len(CALL[0x7be670]), ['%#x' % s[0] for s in CALL[0x7be670]]))
print('  call sites around 0x7c2bff: ' + ', '.join('%#x %s %s' % (x[0], x[2], x[3]) for x in dis(0x7c2bd0, 0x60, 40) if x[2] in ('call', 'jmp')))

# ================= SUMMARY =================
order = ['A1', 'A2', 'A3', 'A4', 'A5', 'B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'C1', 'C2', 'C3', 'D1', 'D2', 'D3']
print('\nSUMMARY PASS=%d PARTIAL=%d FAIL=%d' % (
    sum(1 for k in order if V.get(k, ('FAIL',))[0] == 'PASS'),
    sum(1 for k in order if V.get(k, ('FAIL',))[0] == 'PARTIAL'),
    sum(1 for k in order if V.get(k, ('FAIL',))[0] == 'FAIL')))
print('VERDICTS ' + ' '.join('%s=%s' % (k, V.get(k, ('FAIL',))[0]) for k in order))
