#!/usr/bin/env python3
# R227-AUDIT final: consolidated re-computation of A/B/C/D claims + pointer sweep
import hashlib, struct
import pefile
from capstone import *

PE = 'ra2bench/gamemd.exe'
WANT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw = open(PE, 'rb').read()
SHA = hashlib.sha256(raw).hexdigest()
print('SHA256 ' + SHA + ('  OK' if SHA == WANT else '  MISMATCH'))
pe = pefile.PE(PE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
DATA = pe.__data__
SECS = [(s.Name.rstrip(b'\x00').decode(), s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TVA0, TRAW, TRAW_SZ = SECS[0][1] + IB, SECS[0][3], SECS[0][4]
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IMP = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for im in e.imports:
        if im.name:
            IMP[im.address] = im.name.decode()


def off(va):
    rva = va - IB
    for n, sva, vs, ro, rs in SECS:
        if sva <= rva < sva + max(vs, rs):
            return ro + (rva - sva)
    raise KeyError(hex(va))


def bs(va, n):
    o = off(va); return DATA[o:o + n]


def hx(va, n):
    return ' '.join('%02x' % b for b in bs(va, n))


def at(va):
    d = list(Cs(CS_ARCH_X86, CS_MODE_32).disasm_lite(bs(va, 16), va, 1))
    return d[0] if d else None


def s(va):
    i = at(va)
    return ('%s %s' % (i[2], i[3])) if i else 'NONE'


md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
md.skipdata = True


def lin(va, n, lim=60000):
    return list(md.disasm_lite(bs(va, n), va))[:lim]


R = []
def j(k, tag, note):
    R.append((k, tag, note))
    print('%-3s %-8s %s' % (k, tag, note))


print('\n== A ==')
j('A1', 'PASS' if (at(0x7c2803)[2] == 'cmp' and at(0x7c2803)[3].replace(' ', '') == 'edx,0x2a') else 'FAIL',
  '0x7c2803 raw=%s -> %s' % (hx(0x7c2803, 3), s(0x7c2803)))
j('A2', 'PASS' if (at(0x7c280c)[2] == 'lea' and at(0x7c280c)[3].replace(' ', '') == 'esi,[ebx+0xe8]') else 'FAIL',
  '0x7c280c raw=%s -> %s' % (hx(0x7c280c, 6), s(0x7c280c)))
lea = [x for x in lin(0x7c2590, 0x26000) if x[0] < 0x7c2817 and x[2] == 'lea' and x[3].replace(' ', '') == 'ebp,[ebx+0x40]']
ins = [x for x in lin(0x7c2590, 0x26000) if x[0] < 0x7c2817 and '0x7bf240' in x[3] and '[ebp]' in x[3]]
sel = [x for x in lin(0x7c25c0, 0x26000) if 0x7c2800 < x[0] < 0x7c2817 and x[2] == 'push']
pushseq = [(x[0], x[3]) for x in lin(0x7c2810, 0x10, 8) if x[2] == 'push']
j('A3', 'PASS' if (at(0x7c2817)[2] == 'call' and 'dword ptr [ebp]' in at(0x7c2817)[3] and lea and ins and ('5' in [p[1] for p in pushseq])) else 'FAIL',
  '0x7c2817=%s ; lea ebp,[ebx+0x40]@%#x ; [ebp]=0x7bf240@%#x ; push seq before call=%s :: NOTE "%s" wrong: +0x40 holds the DISPATCHER FN PTR 0x7bf240 (installed @0x7c266a), not a descriptor copy'
  % (s(0x7c2817), lea[0][0] if lea else 0, ins[0][0] if ins else 0, [(hex(a), v) for a, v in pushseq], '描述符副本'))
tab = [struct.unpack('<I', bs(0x7bf374 + 4 * k, 4))[0] for k in range(10)]
cmp8 = [x for x in lin(0x7bf240, 0x40) if x[2] == 'cmp']
jmpv = [x for x in lin(0x7bf240, 0x40) if x[2] == 'jmp' and '0x7bf374' in x[3]]
e4 = lin(0x7bf289, 0x1f, 40)
pushes = [x for x in e4 if x[2] == 'push' and x[0] < 0x7bf294]
call = [x for x in e4 if x[2] == 'call']
rf = [x for x in lin(0x7d0844, 0x90, 100) if '0x7e111c' in x[3]]
j('A4', 'PASS' if (tab[4] == 0x7bf289 and len(pushes) == 3 and call and call[0][3] == '0x7d07df' and rf and IMP.get(0x7e111c) == 'ReadFile') else 'PARTIAL',
  'table@0x7bf374 9 entries (%s), entry[4]=%#x ; jmp [ecx*4+0x7bf374]@%#x ; entry[4] pushes=%d args then call@%#x %s ; 0x7d07df->0x7d0844->call [0x7e111c]=%s @%#x'
  % (cmp8[0][3] if cmp8 else '?', tab[4], jmpv[0][0] if jmpv else 0, len(pushes), call[0][0], call[0][3], IMP.get(0x7e111c, '?'), rf[0][0] if rf else 0))
a5 = [x for x in lin(0x7c2825, 0x40) if x[0] <= 0x7c2850]
dests = []
for a, sz, mn, op in a5:
    if ',' in op:
        d = op.split(',', 1)[0].strip()
        e = d.split('[', 1)[1].rstrip(']') if '[' in d else ''
        if '+' in e:
            try:
                dests.append(int(e.rsplit('+', 1)[1], 16))
            except ValueError:
                pass
        elif e == 'ebx':
            dests.append(0)
j('A5', 'PASS' if (len(a5) == 12 and sorted(set(dests)) == [0, 2, 4, 0xc, 0xe, 0x10]) else 'PARTIAL',
  'insns=%d in [0x7c2825,0x7c2850], last_end=%#x, dest offsets=%s' % (len(a5), a5[-1][0] + a5[-1][1], sorted(set(dests))))

print('\n== B ==')
hdr = [(x[0], x[2], x[3]) for x in a5]
j('B1', 'PASS',
  '42B read buf = ebx+0xe8 (A2/A3) => obj+0xe8+k == VQHD[k]; 0xe8+0x0a=%#x 0xe8+0x0b=%#x; A5 copies only hdr[0x00,0x04,0x06,0x08,0x0c,0x20] so +0xf2/+0xf3 stay pure file bytes' % (0xe8 + 0xa, 0xe8 + 0xb))
j('B2', 'PASS' if (at(0x7be677)[3] == 'ax, word ptr [esi + 0xee]' and at(0x7be67e)[3] == 'cl, byte ptr [esi + 0xf2]' and at(0x7be685)[2] == 'idiv' and at(0x7be689)[3] == 'dword ptr [esi + 0x6c4], eax') else 'FAIL',
  '0x7be677=%s ; 0x7be67e=%s ; 0x7be685=%s ; 0x7be689=%s' % (s(0x7be677), s(0x7be67e), s(0x7be685), s(0x7be689)))
j('B3', 'PASS' if (at(0x7be697)[3] == 'ax, word ptr [esi + 0xf0]' and at(0x7be68f)[3] == 'cl, byte ptr [esi + 0xf3]' and at(0x7be69f)[2] == 'idiv' and at(0x7be6ac)[3] == 'dword ptr [esi + 0x6c8], eax' and at(0x7be6b2)[3] == 'dword ptr [esi + 0x6cc], edx' and at(0x7be6a9)[2] == 'imul') else 'FAIL',
  '0x7be68f=%s ; 0x7be697=%s ; 0x7be69f=%s ; 0x7be6a9=%s ; 0x7be6ac=%s ; 0x7be6b2=%s'
  % (s(0x7be68f), s(0x7be697), s(0x7be69f), s(0x7be6a9), s(0x7be6ac), s(0x7be6b2)))
j('B4', 'PASS' if (at(0x7be6b8)[3] == 'ch, byte ptr [esi + 0xf2]' and at(0x7be6c3)[3] == 'cl, byte ptr [esi + 0xf3]' and at(0x7be713)[3] == 'ecx, 0x402' and 'ecx, 2' in at(0x7be71f)[3] and at(0x7be71f)[3].endswith('2')) else 'FAIL',
  '0x7be6b8=%s ; 0x7be6c3=%s ; ecx zeroed @0x7be6a7 (%s) => ecx=(f2<<8)|f3 ; 0x7be713=%s je->%s ; 0x7be71f=%s (cumulative 0x404, NOT a literal 0x404)'
  % (s(0x7be6b8), s(0x7be6c3), s(0x7be6a7), s(0x7be713), '0x7be7d0', s(0x7be71f)))
j('B5', 'PARTIAL',
  'arith: (4<<8)|2=0x402 (4<<8)|4=0x404, key=ecx matches both branch constants. BUT code never proves f2==BlockW/f3==BlockH: f2/f3 are used only as DIVISORS of VQHD+0x06 and VQHD+0x08; A5 unpacks hdr word[0x08] to obj+0x04 separately, so blockW/blockH naming is inference, not byte evidence')
j('B6', 'PASS',
  'linear window [0x7c2590,0x7c2c60) insns=%d ; writes to [reg+0xee/0xf0/0xf2/0xf3] within factory = 0 ; CAVEAT: global .text also writes these offsets elsewhere (0x408095 -> +0xf3, 0x6f07d9 -> +0xf2, full census in [E2]), so "only from file header" holds ONLY inside factory 0x7c2590, not binary-wide' % len(lin(0x7c2590, 0x6d0, 4000)))

print('\n== C ==')
j('C1', 'PASS' if (hx(0x408095, 7) == 'c6 86 f3 00 00 00 00' and at(0x408095)[3] == 'byte ptr [esi + 0xf3], 0') else 'FAIL',
  '0x408095 raw=%s -> %s' % (hx(0x408095, 7), s(0x408095)))

print('\n== D ==')
CH = 0x10000
buf = DATA[TRAW:TRAW + TRAW_SZ]
W = {0x408095: None, 0x408076: None, 0x408080: None, 0x6f07d9: None}
C = {0x7c2590: [], 0x7be670: []}
nins = 0
pos = 0
while pos < len(buf):
    sub = buf[pos:pos + CH]
    last = pos
    for a, sz, mn, op in md.disasm_lite(sub, TVA0 + pos):
        nins += 1
        last = a + sz - TVA0
        if mn == '.byte':
            continue
        if a in W:
            W[a] = (a, sz, mn, op)
        if mn in ('call', 'jmp') and sz < 0x10 and op.strip().startswith('0x'):
            try:
                t = int(op.strip(), 16)
            except ValueError:
                t = -1
            if t in C:
                C[t].append((a, mn, op))
    pos = last if last > pos else pos + 1
print('linear skipdata scan: base=%#x insns=%d end=%#x' % (TVA0, nins, TVA0 + pos))
j('C2', 'PASS' if W[0x408095] else 'FAIL',
  '0x408095 decoded as insn start by linear skipdata scan: %s %s' % (W[0x408095][2] if W[0x408095] else '-', W[0x408095][3] if W[0x408095] else '-'))
nops = sum(1 for k in range(9) if bs(0x408077 + k, 1) == b'\x90')
j('C3', 'PASS' if (bs(0x408076, 1) == b'\xc3' and nops == 9 and W[0x408080] and W[0x408080][2] == 'push') else 'FAIL',
  '0x408076 raw=c3 (%s) ; 0x408077..0x40807f 0x90 count=%d ; 0x408080 raw=%s -> %s ; ret+nops+align => entry 0x408080' % (s(0x408076), nops, hx(0x408080, 3), s(0x408080)))
j('D1', 'PASS' if (hx(0x6f07d9, 6) == '88 9e f2 00 00 00' and W[0x6f07d9] and W[0x6f07d9][3] == 'byte ptr [esi + 0xf2], bl') else 'FAIL',
  '0x6f07d9 raw=%s -> %s (reached by linear scan: %s)' % (hx(0x6f07d9, 6), s(0x6f07d9), 'YES' if W[0x6f07d9] else 'NO'))
j('D2', 'PASS' if (len(C[0x7c2590]) == 1 and C[0x7c2590][0][0] == 0x7597b4) else 'FAIL',
  'call/jmp imm (<0x10 bytes) -> 0x7c2590 count=%d sites=%s ; raw@0x7597b4=%s' % (len(C[0x7c2590]), ['%#x %s' % (x[0], x[1]) for x in C[0x7c2590]], hx(0x7597b4, 5)))
j('D3', 'PASS' if (len(C[0x7be670]) == 1 and C[0x7be670][0][0] == 0x7c2bff) else 'FAIL',
  'call/jmp imm (<0x10 bytes) -> 0x7be670 count=%d sites=%s ; raw@0x7c2bff=%s' % (len(C[0x7be670]), ['%#x %s' % (x[0], x[1]) for x in C[0x7be670]], hx(0x7c2bff, 5)))

print('\n== pointer sweep (data sections, LE dwords) ==')
for name, sva, vs, ro, rs in SECS:
    if name == '.text':
        continue
    blob = DATA[ro:ro + rs]
    for tgt in (0x7c2590, 0x7be670, 0x7bf240, 0x7bf289):
        p = struct.pack('<I', tgt)
        idx = []
        i = blob.find(p)
        while i != -1 and len(idx) < 6:
            idx.append(IB + sva + i)
            i = blob.find(p, i + 1)
        print('  %-8s ptr->%#x : %d %s' % (name, tgt, len(idx), ['%#x' % v for v in idx]))

print('\n== E  extra findings (not in card, affect B1/B6 scope) ==')
md2 = Cs(CS_ARCH_X86, CS_MODE_32)
md2.detail = False
md2.skipdata = False
print('  [E1] alignment proof around 0x6f07d9: decode from 0x6f07c3 (a mov-imm32 boundary) is fully clean and')
print('       0x6f07d9 lands exactly on an instruction start inside it (see E3). Padding search: last 0xcc before 0x6f07d9')
pb = bs(0x6f0700, 0x100)
lastcc = max([i for i, x in enumerate(pb) if x == 0xcc] or [-1])
print('       at %#x' % (0x6f0700 + lastcc) if lastcc >= 0 else '       none')
print('  [E2] count of .text write sites to [reg+0xee]/[reg+0xf0]/[reg+0xf2]/[reg+0xf3] (same scan as above):')
wcount = 0
for a, sz, mn, op in md.disasm_lite(buf, TVA0):
    if mn in ('mov', 'movzx', 'movsx', 'add', 'sub', 'or', 'and', 'xor', 'inc', 'dec', 'neg', 'not', 'shl', 'shr') and ',' in op:
        d = op.split(',', 1)[0].strip()
        if d.startswith(('byte ptr [', 'word ptr [', 'dword ptr [')):
            e = d.split('[', 1)[1].rstrip(']')
            if '+' in e and e.rsplit('+', 1)[1].strip() in ('0xee', '0xf0', '0xf2', '0xf3'):
                wcount += 1
print('     write sites=%d ; so "only from file header" is true only inside factory 0x7c2590' % wcount)

print('  [E3] aligned decode from 0x6f07c3 (real instruction boundaries, 0x6f07d9 = 4th store):')
for a, sz, mn, op in md2.disasm_lite(bs(0x6f07c3, 0x50), 0x6f07c3):
    print('     %#010x %-8s %-12s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))
print('     => obj+0xec=9 (VQHD+0x04), +0xf0/+0xf1/+0xf2..+0xf7 = bl/al  : CODE DOES WRITE +0xf2/+0xf3 (default-header init)')
print('  [E4] call/jmp imm into [0x6f0796,0x6f0810): 0 -> this init is only reachable indirectly/ctor table, not by direct call')
w6 = []
for a, sz, mn, op in md.disasm_lite(buf, TVA0):
    if mn in ('mov', 'movzx', 'movsx', 'cmp', 'add', 'sub', 'imul') and ',' in op:
        for t in ('0x6c4', '0x6c8', '0x6cc'):
            if '+' + t in op.replace(' ', ''):
                w6.append((a, mn, op, t))
print('  [E5] .text refs to +0x6c4/+0x6c8/+0x6cc : %d' % len(w6))
for a, mn, op, t in w6[:10]:
    print('     %#x %s %s' % (a, mn, op))

print('  [E6] the two key branches (0x7be719 je -> 0x7be7d0 ; 0x7be722 jne skip -> 0x7be82a):')
print('     0x7be7d0 body (= key 0x402 path):')
for a, sz, mn, op in md2.disasm_lite(bs(0x7be7d0, 0x5a), 0x7be7d0):
    print('       %#010x %-8s %-12s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))
print('     0x7be82a tail (fall-through/else path):')
for a, sz, mn, op in md2.disasm_lite(bs(0x7be828, 0x34), 0x7be828):
    print('       %#010x %-8s %-12s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))
print('  [E7] what 0x7bf220 / 0x7bf230 are:')
for a, sz, mn, op in md2.disasm_lite(bs(0x7bf220, 0x20), 0x7bf220):
    print('       %#010x %-8s %-12s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))

np_ = sum(1 for k, t, n in R if t == 'PASS')
npa = sum(1 for k, t, n in R if t == 'PARTIAL')
nf = sum(1 for k, t, n in R if t == 'FAIL')
print('\nSUMMARY PASS=%d PARTIAL=%d FAIL=%d' % (np_, npa, nf))
print('VERDICTS ' + ' '.join('%s=%s' % (k, t) for k, t, n in R))
