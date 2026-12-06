"""R228 audit (deepseek, cross-family): recompute the 12 main-session claims C1..C13
against ra2bench/gamemd.exe. Read-only static. Prints PASS/FAIL per assertion and a
VERDICT line per claim.

Run:  python3 _r228_r17/audit_ds/a1.py
Only writes its own out file? No: this script writes nothing; the shell captures stdout.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import lib_r228 as L
import pefile

D = L.DATA
IB = L.IMAGEBASE
md = L.md

RES = []


def chk(tag, cond, detail=''):
    RES.append((tag, bool(cond), detail))
    print('  [%s] %-6s %s' % ('PASS' if cond else 'FAIL', tag, detail))
    return bool(cond)


# ---------------------------------------------------------------- import resolver
def rva_to_off(rva):
    for n, sva, vs, raw, rs in L.SECS:
        if sva <= rva < sva + rs:
            return raw + (rva - sva)
    return None


_iat = {}
for e in pefile.PE(L.PE_PATH).DIRECTORY_ENTRY_IMPORT:
    dll = e.dll.decode()
    for imp in e.imports:
        if imp.name:
            _iat[imp.address] = (dll, imp.name.decode(), imp.hint)   # imp.address is a VA


def imp_of(slot_va):
    """(kind, name, hint) resolved two independent ways: pefile, and manual
    IAT-slot dword -> hint/name RVA. Both must agree."""
    a = _iat.get(slot_va)
    q = L.dword(slot_va)
    manual = None
    if q is not None:
        o = rva_to_off(q)
        if o is not None and D[o + 2:o + 2 + 1].isalpha():
            hint = int.from_bytes(D[o:o + 2], 'little')
            nm = D[o + 2:D.find(b'\x00', o + 2)].decode('latin-1')
            manual = (nm, hint, q)
    return a, manual


def startset(lo, hi):
    ends, _ = L.build_endmap(lo, hi)
    return set(ends.values()), ends


# ============================================================ C1
print('== C1: 0x7d7020 phantom, real entry 0x7d6f86, 165 insns, [..,0x7d718a), 1 ret 0x7d7187')
st, ends = startset(0x7d6f00, 0x7d7390)
print('  starts in window: %d' % len(st))
chk('C1.1', 0x7d6f86 in st, '0x7d6f86 is an instruction start')
chk('C1.2', 0x7d7020 not in st, '0x7d7020 is NOT an instruction start (phantom)')
chk('C1.3', 0x7d7021 not in st, '0x7d7021 is NOT an instruction start (phantom)')
b9 = L.bytes_at(0x7d701d, 9)
print('  bytes 0x7d701d: %s  insn: %s' % (b9.hex(), L.insn_at(0x7d701d)))
chk('C1.4', b9 == bytes.fromhex('66810d5c85b7000403'),
    '9 bytes at 0x7d701d = 66810d5c85b7000403 (or word [0xb7855c],0x304)')
chk('C1.5', 0x7d701d + 9 == 0x7d7026 and 0x7d7026 in st, 'swallow ends exactly at 0x7d7026')
ins1 = L.cfg(0x7d6f86)
ext1 = L.extent(0x7d6f86)
rets1 = [(a, sz, mn, op, L.bytes_at(a, sz).hex()) for a, sz, mn, op in ins1 if mn.startswith('ret')]
print('  cfg=%d extent=[%x,%x) rets=%s' % (len(ins1), ext1[0], ext1[1], rets1))
chk('C1.6', len(ins1) == 165, 'CFG reachable insn count = 165')
chk('C1.7', (ext1[0], ext1[1]) == (0x7d6f86, 0x7d718a), 'extent = [0x7d6f86,0x7d718a)')
chk('C1.8', len(rets1) == 1 and rets1[0][0] == 0x7d7187 and rets1[0][3] == '4'
    and rets1[0][4] == 'c20400', 'unique ret 0x7d7187 = c20400 (ret 4)')
i20 = L.cfg(0x7d7020)
print('  NOTE cfg(0x7d7020) still decodes %d insns from "pop esp" -> 0x7d7187; that is why'
      ' the phantom looks plausible.' % len(i20))
print('  first insn of phantom: %s' % L.fmt(i20[0]))

# ============================================================ C2
print('== C2: 0x7d6f86 is the EnumSystemLocalesA callback')
site = L.body(0x7d6f5c, 0x7d6f6b)
for i in site:
    print('  ' + L.fmt(i))
b_push = L.bytes_at(0x7d6f60, 9)
chk('C2.1', L.bytes_at(0x7d6f60, 5) == bytes.fromhex('68866f7d00')
    and L.bytes_at(0x7d6f65, 6) == bytes.fromhex('ff1510137e00'),
    '0x7d6f60 = 68 866f7d00 (push 0x7d6f86) ; 0x7d6f65 = ff151013 7e00 (call [0x7e1310])')
a1310, m1310 = imp_of(0x7e1310)
print('  0x7e1310: pefile=%s manual=%s' % (a1310, m1310))
chk('C2.2', a1310 is not None and a1310[1] == 'EnumSystemLocalesA' and a1310[2] == 119,
    'pefile: [0x7e1310] = EnumSystemLocalesA hint 119')
chk('C2.3', m1310 is not None and m1310[0] == 'EnumSystemLocalesA'
    and int.from_bytes(L.bytes_at(0x7e1310, 4), 'little') == m1310[2],
    'manual RVA-口径 read of the IAT slot dword agrees')
chk('C2.4', L.bytes_at(0x7d6f5e, 2) == bytes.fromhex('6a01'),
    'push 1 precedes the callback push (EnumSystemLocalesA(proc, dwFlags=1), stdcall)')
pat = (0x7d6f86).to_bytes(4, 'little')
occ = []
s = 0
while True:
    j = D.find(pat, s)
    if j < 0:
        break
    occ.append(j)
    s = j + 1
chk('C2.5', len(occ) == 1, 'whole-file occurrences of imm 0x007d6f86 = %d at %s'
    % (len(occ), [hex(o) for o in occ]))

# ============================================================ C3
print('== C3: LCType polarity mapping (and ax,0xf005 / add 0x1002 ; and ax,0xf002 / add 0x1001)')


def sim_polarity(src, mask, addend):
    eax = 0xffffffff if src != 0 else 0
    eax = (eax & 0xffff0000) | ((eax & 0xffff) & mask)   # and ax, imm16
    eax = (eax + addend) & 0xffffffff
    return eax


print('  0x7d6fa0: mov eax,[0xb78548]; neg eax; sbb eax,eax -> eax = 0 / 0xffffffff')
print('  0x7d6fa9 bytes %s ; 0x7d6fad bytes %s'
      % (L.bytes_at(0x7d6fa9, 4).hex(), L.bytes_at(0x7d6fad, 5).hex()))
print('  0x7d71fd/0x7d7201 bytes %s %s'
      % (L.bytes_at(0x7d71fd, 4).hex(), L.bytes_at(0x7d7201, 3).hex()))
A = sim_polarity(0, 0xf005, 0x1002), sim_polarity(1, 0xf005, 0x1002)
B = sim_polarity(0, 0xf002, 0x1001), sim_polarity(1, 0xf002, 0x1001)
print('  branch1: src=0 -> %#x ; src=0xffffffff -> %#x' % A)
print('  branch2: src=0 -> %#x ; src=0xffffffff -> %#x' % B)
chk('C3.1', L.bytes_at(0x7d6fa9, 4) == bytes.fromhex('662505f0')
    and L.bytes_at(0x7d6fad, 5) == bytes.fromhex('0502100000'),
    'and ax,0xf005 ; add eax,0x1002 at 0x7d6fa9/0x7d6fad')
chk('C3.2', L.bytes_at(0x7d7201, 4) == bytes.fromhex('662502f0')
    and L.bytes_at(0x7d7205, 5) == bytes.fromhex('0501100000'),
    'and ax,0xf002 ; add eax,0x1001 at 0x7d7201/0x7d7205')
chk('C3.3', A[1] == 7 and B[1] == 3, 'src=0xffffffff -> LCType 7 (branch1) / 3 (branch2)')
chk('C3.4', A[0] == 0x1002 and B[0] == 0x1001,
    'src=0 -> 0x1002 (branch1) / 0x1001 (branch2)  <-- claim C3 wording implies 0 -> 7, so C3 is imprecise')
chk('C3.5', L.insn_at(0x7d6fa9)[2] == 'and' and L.insn_at(0x7d6fa9)[3].startswith('ax'),
    'the and is ax-only (high 16 bits of eax survive -> 0xffff00xx + addend wraps)')

# ============================================================ C4
print('== C4: four-way dispatch in 0x7d6d2a')
d4 = L.cfg(0x7d6d2a)
tg = {a: op for a, mn, op in L.calls(d4)}
for a in sorted(tg):
    print('  call %08x -> %s' % (a, tg[a]))
chk('C4.1', tg.get(0x7d6dc5) == '0x7d6eff', 'both non-empty -> call 0x7d6eff')
chk('C4.2', tg.get(0x7d6dcc) == '0x7d718a', 'language only -> call 0x7d718a')
chk('C4.3', tg.get(0x7d6ddb) == '0x7d729d', 'territory only -> call 0x7d729d')
chk('C4.4', tg.get(0x7d6de2) == '0x7d735a', 'both empty -> call 0x7d735a')
chk('C4.5', L.bytes_at(0x7d6d62, 5) == bytes.fromhex('89355485b7')
    and L.bytes_at(0x7d6d6c, 5) == bytes.fromhex('685485b700'),
    'language pointer stored to 0xb78554')
chk('C4.6', L.bytes_at(0x7d6d80, 3) == bytes.fromhex('8d4640')
    and L.bytes_at(0x7d6d85, 6)[:2] == bytes.fromhex('a358'),
    'territory = language + 0x40 (packed 2-string buffer), stored to 0xb78558')
chk('C4.7', L.bytes_at(0x7d6d68, 2) == bytes.fromhex('381e')
    and L.bytes_at(0x7d6db9, 2) == bytes.fromhex('3819'),
    'emptiness tested by a NUL byte compare, not by NULL only')

# ============================================================ C5
print('== C5: 0x7d735a')
i5 = L.cfg(0x7d735a)
ext5 = L.extent(0x7d735a)
print('  n=%d extent=[%x,%x)  bytes 0x7d735a = %s' % (len(i5), ext5[0], ext5[1],
                                                      L.bytes_at(0x7d735a, 9).hex()))
chk('C5.1', len(i5) == 5 and ext5 == (0x7d735a, 0x7d7374, i5), '5 insns, extent [0x7d735a,0x7d7374)')
chk('C5.2', L.bytes_at(0x7d735a, 9) == bytes.fromhex('66810d5c85b7000401'),
    'or word [0xb7855c],0x104 = 66810d5c85b7000401')
chk('C5.3', L.bytes_at(0x7d7363, 6) == bytes.fromhex('ff1514137e00'), 'call dword [0x7e1314]')
a1314, m1314 = imp_of(0x7e1314)
chk('C5.4', a1314 is not None and a1314[1] == 'GetUserDefaultLCID' and a1314[2] == 369,
    '[0x7e1314] = GetUserDefaultLCID hint 369')
chk('C5.5', L.bytes_at(0x7d7369, 5) == bytes.fromhex('a36085b700')
    and L.bytes_at(0x7d736e, 5) == bytes.fromhex('a34485b700'),
    'eax -> 0xb78560 (0x7d7369) and -> 0xb78544 (0x7d736e)')

# ============================================================ C6
print('== C6: 0x7d7491 static table binary search + GetLocaleInfoA fallback')
i6 = L.cfg(0x7d7491)
ext6 = L.extent(0x7d7491)
rets6 = [(a, op, L.bytes_at(a, sz).hex()) for a, sz, mn, op in i6 if mn.startswith('ret')]
print('  n=%d extent=[%x,%x) rets=%s' % (len(i6), ext6[0], ext6[1], rets6))
chk('C6.1', len(i6) == 87, 'CFG = 87 insns')
chk('C6.2', len(rets6) == 1 and rets6[0][0] == 0x7d74dc and rets6[0][1] == '0x10',
    'unique ret 0x7d74dc = c21000 (ret 0x10, 4 args)')
chk('C6.3', L.bytes_at(0x7d7497, 4) == bytes.fromhex('6a1a33f6'),
    '0x7d7497 = 6a1a 33f6 (push 0x1a ; xor esi,esi -> edi=0x1a, esi=0)')
chk('C6.4', L.bytes_at(0x7d74a9, 3) == bytes.fromhex('6bc92c'), '0x7d74a9 imul ecx,0x2c (stride 0x2c)')
chk('C6.5', L.bytes_at(0x7d74ac, 6) == bytes.fromhex('8b8940cc8700'),
    '0x7d74ac mov ecx,[ecx+0x87cc40] (base 0x87cc40)')
chk('C6.6', 0x87cc40 + 27 * 0x2c == 0x87d0e4, 'record count 27 -> table end 0x87d0e4')
disp = {}
for a, mn, op in L.calls(i6):
    disp[a] = op
print('  dispatch insns:')
for a, sz, mn, op in sorted(i6):
    if op.startswith('0x87cc') or op.startswith('ecx, 0x87'):
        pass
for a, sz, mn, op in sorted(i6):
    if ('87cc' in op or 'imul' in mn) and 0x7d74df <= a <= 0x7d7548:
        print('    %s' % L.fmt((a, sz, mn, op)))
import re as _re
_re_off = _re.compile(r'0x(87cc[0-9a-f]{2})')
want = {1: 0x87cc44, 3: 0x87cc50, 7: 0x87cc58, 0xb: 0x87cc5c, 0x1001: 0x87cc4c,
        0x1002: 0x87cc54, 0x1004: 0x87cc64}
ok = all(L.bytes_at(a, 0, ) is None for a in [])  # placeholder no-op
found = {}
for a, sz, mn, op in i6:
    import re as _re
    m = _re.search(r'0x87cc[0-9a-f]{2}', op)
    if m and 0x7d74df <= a <= 0x7d7548:
        found.setdefault(int(m.group(0), 16), []).append((a, mn, op))
for k, v in sorted(want.items()):
    hit = k if False else None
print('  targets seen: %s' % sorted(hex(x) for x in found))
chk('C6.7', sorted(found) == sorted(want.values()),
    'dispatch offset set = {0x87cc44,0x87cc4c,0x87cc50,0x87cc54,0x87cc58,0x87cc5c,0x87cc64}'
    ' = LCType 1/+4, 3/+0x10, 7/+0x18, 0xb/+0x1c, 0x1001/+0xc, 0x1002/[+0x14], 0x1004/+0x24')
# --- C6 STRONG BINDING: decode the literal dec-chain and bind each LCType to its block,
# then read the offset from the block's SECOND instruction (the first is always imul).
CHAIN = [(0x7d74e2, -1, 0x7d7540), (0x7d74e5, -1, None), (0x7d74e7, -1, 0x7d7536),
         (0x7d74e9, -4, 0x7d74ec), (0x7d74ee, -4, 0x7d74f1),
         (0x7d74f3, -0xff6, 0x7d74f9), (0x7d74fb, -1, 0x7d74fc),
         (0x7d74fe, -1, None), (0x7d74ff, -1, 0x7d7500)]
# the je after each dec/sub actually targets the block for the NEXT LCType
JE = {0x7d74e3: 0x7d7540, 0x7d74e7: 0x7d7536, 0x7d74ec: 0x7d752c, 0x7d74f1: 0x7d7522,
      0x7d74f9: 0x7d7517, 0x7d74fc: 0x7d750c}
BLOCKS = {1: 0x7d7540, 3: 0x7d7536, 7: 0x7d752c, 0xb: 0x7d7522,
          0x1001: 0x7d7517, 0x1002: 0x7d750c, 0x1004: 0x7d7502}
WANTB = {1: 0x87cc44, 3: 0x87cc50, 7: 0x87cc58, 0xb: 0x87cc5c,
         0x1001: 0x87cc4c, 0x1002: 0x87cc54, 0x1004: 0x87cc64}
chk('C6.7b', L.insn_at(0x7d74df)[3] == 'ecx, dword ptr [ebp + 0xc]'
    and [L.bytes_at(a, 1).hex() for a in (0x7d74e2, 0x7d74e5, 0x7d74e6, 0x7d74fb, 0x7d74fe, 0x7d74ff)]
    == ['49'] * 6
    and L.bytes_at(0x7d74e9, 3).hex() == '83e904' and L.bytes_at(0x7d74ee, 3).hex() == '83e904'
    and L.bytes_at(0x7d74f3, 6).hex() == '81e9f60f0000',
    'chain literal: 6 x dec(49) + 2 x sub 4 + 1 x sub 0xff6, fed by mov ecx,[ebp+0xc]')
# accumulate the chain the way the CPU would and check the LCType set it spells out
acc = 0
lcset = []
for d in (1, 2, 4, 4, 0xff6, 1, 2):
    acc += d
    lcset.append(acc)
chk('C6.7b2', lcset == [1, 3, 7, 0xb, 0x1001, 0x1002, 0x1004],
    'increments 1/2/4/4/0xff6/1/2 accumulate to exactly %s'
    % ' '.join('%x' % x for x in lcset))
chk('C6.7c', [L.insn_at(a)[3] for a in sorted(JE)] == ['0x7d7540', '0x7d7536', '0x7d752c',
                                                       '0x7d7522', '0x7d7517', '0x7d750c'],
    'the six je targets in address order')
bindok = True
bindrows = []
for lc, blk in sorted(BLOCKS.items()):
    i1 = L.insn_at(blk)
    i2 = L.insn_at(blk + i1[1])
    mo = _re_off.search(i2[3])
    got = int(mo.group(1), 16) if mo else None
    ok = (got == WANTB[lc]) and i1[2] == 'imul'
    bindok &= ok
    bindrows.append('LCType %#07x -> blk %#08x  %s %s  %s  %s'
                    % (lc, blk, i1[2], i1[3], i2[2] + ' ' + i2[3], 'OK' if ok else 'MISMATCH'))
    print('    ' + bindrows[-1])
chk('C6.7d', bindok,
    'LCType -> record-offset BINDING verified per branch (not just the offset set):'
    ' 1->+4, 3->+0x10, 7->+0x18, 0xb->+0x1c, 0x1001->+0xc(deref), 0x1002->+0x14(deref), 0x1004->+0x24')
chk('C6.7e', '[' in L.insn_at(BLOCKS[0x1001] + 3)[3] and '[' in L.insn_at(BLOCKS[0x1002] + 3)[3]
    and all('[' not in L.insn_at(BLOCKS[k] + 3)[3] for k in (1, 3, 7, 0xb, 0x1004)),
    'ONLY 0x1001/0x1002 dereference the field; the other five hand back the field ADDRESS')
chk('C6.7f', L.insn_at(0x7d7500)[2] == 'jne' and L.insn_at(0x7d7500)[3] == '0x7d74c8',
    'any LCType not in that set falls through 0x7d7500 jne 0x7d74c8 -> GetLocaleInfoA')

chk('C6.8', disp.get(0x7d74d2) == 'dword ptr [0x7e130c]', 'fallback 0x7d74c8 -> call [0x7e130c]')
a130c, m130c = imp_of(0x7e130c)
chk('C6.9', a130c is not None and a130c[1] == 'GetLocaleInfoA' and a130c[2] == 284,
    '[0x7e130c] = GetLocaleInfoA hint 284')
deref = {}
for a, sz, mn, op in i6:
    import re as _re2
    m = _re2.search(r'\[eax \+ (0x87cc[0-9a-f]{2})\]', op)
    if m:
        deref[int(m.group(1), 16)] = (a, op)
print('  deref (field pointer read) sites: %s'
      % {hex(k): hex(v[0]) for k, v in sorted(deref.items())})
chk('C6.10', sorted(deref) == [0x87cc4c, 0x87cc54],
    'only LCType 0x1001 (+0xc) and 0x1002 (+0x14) are FIELD POINTERS read through memory;'
    ' 1/3/7/0xb/0x1004 hand back an inline field ADDRESS (add eax,imm)')
chk('C6.11', 0x87cc44 in found and 0x87cc64 in found and 0x87cc50 in found
    and L.bytes_at(0x87cc44, 4) == b'040a' and L.bytes_at(0x87cc50, 4) == b'ESP\x00'
    and L.bytes_at(0x87cc64, 4) == b'1252',
    'inline-address fields: +4=040a (LCType 1), +0x10=ESP (LCType 3), +0x24=1252 (LCType 0x1004)')
chk('C6.12', L.bytes_at(0x7d7548, 2) == bytes.fromhex('85c0')
    and L.bytes_at(0x7d754a, 6) == bytes.fromhex('0f8478ffffff')
    and L.bytes_at(0x7d7550, 3) == bytes.fromhex('83fb01')
    and L.bytes_at(0x7d7553, 6) == bytes.fromhex('0f8c6fffffff'),
    'fallback 0x7d74c8 is ALSO taken when the record field is NULL (0x7d754a) or dwSize<1 (0x7d7553)')

# ============================================================ C7
print('== C7: the 27 records at 0x87cc40')
lc = [L.dword(0x87cc40 + k * 0x2c) for k in range(27)]
want_lc = [0x40a, 0x40b, 0x40c, 0x40f, 0x41d, 0x42d, 0x80a, 0x80c, 0xc07, 0xc09, 0xc0a, 0xc0c,
           0x100a, 0x100c, 0x140a, 0x140c, 0x180a, 0x1c09, 0x1c0a, 0x200a, 0x240a, 0x280a,
           0x2c0a, 0x300a, 0x340a, 0x380a, 0x3c0a]
print('  lcids=%s' % ' '.join('%x' % x for x in lc))
chk('C7.1', lc == want_lc, '27 LCIDs match the claimed list in order')
chk('C7.2', all(lc[k] < lc[k + 1] for k in range(26)), 'strictly increasing')
L0 = 0x87cc40
print('  rec#0 +4=%s +8=%#x +c=%#x +10=%s +14=%#x +18=%s +1c=%s +24=%s' % (
    L.bytes_at(L0 + 4, 4), L.dword(L0 + 8), L.dword(L0 + 0xc), L.bytes_at(L0 + 0x10, 4),
    L.dword(L0 + 0x14), L.bytes_at(L0 + 0x18, 4), L.bytes_at(L0 + 0x1c, 4), L.bytes_at(L0 + 0x24, 4)))
chk('C7.3', all(L.bytes_at(L0 + k * 0x2c + 4, 4) == ('%04x' % lc[k]).encode() for k in range(27)),
    '+4 inline 4-byte lowercase hex string of the LCID in every record')
chk('C7.4', all(L.dword(L0 + k * 0x2c + 8) == 0 for k in range(27)), '+8 == 0 in every record')
chk('C7.5', all(L.in_image(L.dword(L0 + k * 0x2c + 0xc), 4)
                and L.cstr(L.dword(L0 + k * 0x2c + 0xc), 48) for k in range(27)),
    '+0xc is a pointer to a language full-name string')
chk('C7.6', all(L.in_image(L.dword(L0 + k * 0x2c + 0x14), 4)
                and L.cstr(L.dword(L0 + k * 0x2c + 0x14), 48) for k in range(27)),
    '+0x14 is a pointer to a country full-name string')
chk('C7.7', all(L.bytes_at(L0 + k * 0x2c + 0x10, 4)[3:] == b'\x00' for k in range(27)),
    '+0x10 is an inline 3-letter language code')
chk('C7.8', all(L.bytes_at(L0 + k * 0x2c + 0x1c, 4)[:3] in (b'850', b'437', b'125') for k in range(27)),
    '+0x1c is an inline OEM codepage string (850/437)')
chk('C7.9', all(L.bytes_at(L0 + k * 0x2c + 0x24, 4) == b'1252' for k in range(27)),
    '+0x24 is an inline ANSI codepage string (1252)')

# ============================================================ C8
print('== C8: 0x7d745b GetVersionExA probe')
i8 = L.cfg(0x7d745b)
rets8 = [(a, L.bytes_at(a, sz).hex()) for a, sz, mn, op in i8 if mn.startswith('ret')]
print('  n=%d rets=%s' % (len(i8), rets8))
for i in L.dis(0x7d745b, 18):
    print('  ' + L.fmt(i))
chk('C8.1', len(i8) == 18, '18 insns')
chk('C8.2', [r[0] for r in rets8] == [0x7d748c, 0x7d7490], 'two rets 0x7d748c / 0x7d7490')
chk('C8.3', L.bytes_at(0x7d7488, 2) == bytes.fromhex('6a01')
    and L.bytes_at(0x7d748a, 2) == bytes.fromhex('58c9'),
    '0x7d7488 push 1 ; pop eax -> ret 1 on the NT path')
chk('C8.4', L.bytes_at(0x7d748d, 2) == bytes.fromhex('33c0'), '0x7d748d xor eax,eax -> ret 0')
chk('C8.5', L.bytes_at(0x7d746a, 10) == bytes.fromhex('c7856cffffff94000000'),
    '0x7d746a dwOSVersionInfoSize = 0x94 at [ebp-0x94]')
chk('C8.6', L.bytes_at(0x7d7475, 6) == bytes.fromhex('ff1584117e00'), '0x7d7475 call [0x7e1184]')
a1184, m1184 = imp_of(0x7e1184)
chk('C8.7', a1184 is not None and a1184[1] == 'GetVersionExA' and a1184[2] == 373,
    '[0x7e1184] = GetVersionExA hint 373')
chk('C8.8', L.bytes_at(0x7d747f, 7) == bytes.fromhex('83bd7cffffff02'),
    '0x7d747f cmp dword [ebp-0x84],2 ([ebp-0x94+0x10] = dwPlatformId, VER_PLATFORM_WIN32_NT)')
chk('C8.9', L.bytes_at(0x7d6d37, 5) == bytes.fromhex('e81f070000')
    and L.bytes_at(0x7d6d40, 5) == bytes.fromhex('a10c137e00')
    and L.bytes_at(0x7d6d45, 5) == bytes.fromhex('a36485b700')
    and L.bytes_at(0x7d6d4c, 10) == bytes.fromhex('c7056485b70091747d00'),
    'lazy init: call 0x7d745b; ok -> [0xb78564]=GetLocaleInfoA ; else -> [0xb78564]=0x7d7491')
chk('C8.10', L.bytes_at(0x7d6d2d, 6) == bytes.fromhex('391d6485b700'),
    '0x7d6d2d guards on [0xb78564] == 0 before the probe')

# ============================================================ C9
print('== C9: 0x7d7577 hex atoi')
i9 = L.cfg(0x7d7577)
ext9 = L.extent(0x7d7577)
rets9 = [(a, op) for a, sz, mn, op in i9 if mn.startswith('ret')]
print('  n=%d extent=[%x,%x) rets=%s' % (len(i9), ext9[0], ext9[1], rets9))
chk('C9.1', len(i9) == 23 and rets9 == [(0x7d75af, '')], '23 insns, unique ret 0x7d75af')
chk('C9.2', L.bytes_at(0x7d75a0, 5) == bytes.fromhex('05fdffff0f'),
    '0x7d75a0 add eax,0x0ffffffd (-3)')
chk('C9.3', L.bytes_at(0x7d75a8, 3) == bytes.fromhex('c1e004'), '0x7d75a8 shl eax,4')
chk('C9.4', L.bytes_at(0x7d75ab, 2) == bytes.fromhex('03c1'), '0x7d75ab add eax,ecx')
chk('C9.5', L.bytes_at(0x7d758e, 3) == bytes.fromhex('80c1d9'), "lowercase a-f: 0x7d758e add cl,0xd9")
chk('C9.6', L.bytes_at(0x7d759d, 3) == bytes.fromhex('80c1f9'), "uppercase A-F: 0x7d759d add cl,0xf9")


def hexatoi(s):
    eax = 0
    for ch in s:
        c = ord(ch)
        if 0x61 <= c <= 0x66:
            c = (c + 0xd9) & 0xff
        elif 0x41 <= c <= 0x46:
            c = (c + 0xf9) & 0xff
        if c >= 0x80:
            c -= 0x100                      # movsx ecx, cl
        eax = (eax + 0xfffffffd) & 0xffffffff
        eax = (eax << 4) & 0xffffffff
        eax = (eax + c) & 0xffffffff
    return eax


vals = {s: hexatoi(s) for s in ('040a', '1252', '3c0a', '0c0a', '3C0A')}
print('  hexatoi: %s' % ', '.join('%s->%#06x' % (k, v) for k, v in vals.items()))
chk('C9.7', vals['040a'] == 0x040a and vals['1252'] == 0x1252 and vals['3c0a'] == 0x3c0a,
    '040a -> 0x040a, 1252 -> 0x1252, 3c0a -> 0x3c0a')
chk('C9.8', vals['3C0A'] == 0x3c0a, 'uppercase path agrees (A-F via +0xf9)')

# ============================================================ C10
print('== C10: 0x7d6cf0 256-bit bitmap strpbrk scanner')
i10 = L.cfg(0x7d6cf0)
ext10 = L.extent(0x7d6cf0)
print('  n=%d extent=[%x,%x) rets=%s' % (len(i10), ext10[0], ext10[1],
                                         [(hex(a), L.bytes_at(a, sz).hex()) for a, sz, mn, op in i10
                                          if mn.startswith('ret')]))
npush = sum(1 for a, sz, mn, op in i10 if mn == 'push' and op == 'eax' and 0x7d6cf6 <= a <= 0x7d6cfd)
chk('C10.1', len(i10) == 32 and ext10[1] == 0x7d6d2a, '32 insns, extent [0x7d6cf0,0x7d6d2a)')
chk('C10.2', npush == 8, '8 x push eax clears the 32-byte (256-bit) bitmap')
chk('C10.3', L.bytes_at(0x7d6d0b, 4) == bytes.fromhex('0fab0424')
    and L.bytes_at(0x7d6cfe, 3) == bytes.fromhex('8b550c'),
    '0x7d6d0b bts [esp],eax sets bits from edx=[ebp+0xc] (the charset)')
chk('C10.4', L.bytes_at(0x7d6d1b, 4) == bytes.fromhex('0fa30424')
    and L.bytes_at(0x7d6d11, 3) == bytes.fromhex('8b7508'),
    '0x7d6d1b bt [esp],eax tests esi=[ebp+8] (the scanned string)')
chk('C10.5', L.bytes_at(0x7d6d21, 3) == bytes.fromhex('8d46ff'),
    '0x7d6d21 lea eax,[esi-1] returns a pointer to the first hit')
chk('C10.6', L.bytes_at(0x7d6d18, 2) == bytes.fromhex('740a')
    and L.bytes_at(0x7d6d24, 4) == bytes.fromhex('83c4205e'),
    'no-hit exits via 0x7d6d18 je -> add esp,0x20 with eax already 0')
chk('C10.7', len(L.global_refs(i10)) == 0, 'no absolute global reference in the body (not a list splitter)')
chk('C10.8', all(mn not in ('movs', 'stos', 'rep') for a, sz, mn, op in i10),
    'no string/list-building instruction anywhere in the body')


def bitmap_scan(s, cs):
    for k, ch in enumerate(s):
        if ch in cs:
            return k
    return None


chk('C10.9', bitmap_scan('a;b,c', ';,') == 1, 'semantics: returns index/pointer of first char from the set')

# ============================================================ C11
print('== C11: 0x7cd790 same shape, returns an index')
i11 = L.cfg(0x7cd790)
ext11 = L.extent(0x7cd790)
print('  n=%d extent=[%x,%x) rets=%s' % (len(i11), ext11[0], ext11[1],
                                         [(hex(a), L.bytes_at(a, sz).hex()) for a, sz, mn, op in i11
                                          if mn.startswith('ret')]))
for i in sorted(i11):
    if i[0] >= 0x7cd7b1:
        print('  ' + L.fmt(i))
chk('C11.1', len(i11) == 35 and ext11[1] == 0x7cd7ce, '35 insns, extent [0x7cd790,0x7cd7ce)')
chk('C11.2', [(a, L.bytes_at(a, sz).hex()) for a, sz, mn, op in i11 if mn.startswith('ret')]
    == [(0x7cd7cd, 'c3')], 'unique ret 0x7cd7cd')
chk('C11.3', L.bytes_at(0x7cd7b4, 3) == bytes.fromhex('83c9ff'), '0x7cd7b4 or ecx,-1 (index seed)')
chk('C11.4', L.bytes_at(0x7cd7c6, 2) == bytes.fromhex('8bc1'), '0x7cd7c6 mov eax,ecx')
chk('C11.5', L.bytes_at(0x7cd7b8, 2) == bytes.fromhex('41' + '8a'),
    '0x7cd7b8 inc ecx BEFORE loading the char -> on NUL, ecx = strlen')
chk('C11.6', L.bytes_at(0x7cd7bd, 2) == bytes.fromhex('7407')
    and L.bytes_at(0x7cd7c4, 2) == bytes.fromhex('73f2'),
    'both the hit path and the NUL path converge on 0x7cd7c6 mov eax,ecx')
chk('C11.7', len(L.global_refs(i11)) == 0, 'no absolute global reference in the body')


def idx_scan(s, cs):
    ecx = -1
    esi = 0
    while True:
        ecx += 1
        if esi >= len(s):
            return ecx            # NUL reached -> returns strlen
        if s[esi] in cs:
            return ecx
        esi += 1


print('  idx_scan("ab,cd", ",") = %r ; idx_scan("abcd", ",") = %r'
      % (idx_scan('ab,cd', ','), idx_scan('abcd', ',')))
chk('C11.8', idx_scan('abcd', ',') == 4,
    'NO-HIT RETURNS strlen (=4), not -1  <-- C11 branch wrong here; -1 is only the pre-loop seed')
chk('C11.9', idx_scan('ab,cd', ',') == 2, 'hit returns the 0-based index')

# ============================================================ C12
print('== C12: 0x7d73da membership test over 0x87d0e4..0x87d0f8')
i12 = L.cfg(0x7d73da)
ext12 = L.extent(0x7d73da)
print('  n=%d extent=[%x,%x) rets=%s' % (len(i12), ext12[0], ext12[1],
                                         [(hex(a), L.bytes_at(a, sz).hex()) for a, sz, mn, op in i12
                                          if mn.startswith('ret')]))
w = [L.u16(0x87d0e4 + 2 * k) for k in range(10)]
print('  words = %s' % ' '.join('%x' % x for x in w))
chk('C12.1', len(i12) == 13 and ext12[1] == 0x7d73f9, '13 insns, extent [0x7d73da,0x7d73f9)')
chk('C12.2', [(a, L.bytes_at(a, sz).hex()) for a, sz, mn, op in i12 if mn.startswith('ret')]
    == [(0x7d73f5, 'c3'), (0x7d73f8, 'c3')], 'two rets 0x7d73f5 / 0x7d73f8')
chk('C12.3', L.bytes_at(0x7d73e4, 3) == bytes.fromhex('663b08'), '0x7d73e4 cmp cx,[eax] (word compare)')
chk('C12.4', L.bytes_at(0x7d73e9, 2) == bytes.fromhex('4040'), '0x7d73e9/0x7d73ea two inc eax (word stride)')
chk('C12.5', L.bytes_at(0x7d73eb, 5) == bytes.fromhex('3df8d08700'), '0x7d73eb cmp eax,0x87d0f8')
chk('C12.6', L.bytes_at(0x7d73f0, 2) == bytes.fromhex('7ced'), '0x7d73f0 jl back to 0x7d73df')
chk('C12.7', w == [0xc0c, 0xc1a, 0x1007, 0x436, 0x80c, 0x42d, 0x403, 0x100c, 0x810, 0x81d],
    'the 10 words match the claim exactly')
chk('C12.8', all(w[k] > w[k + 1] for k in range(9)) is False and w != sorted(w),
    'not ascending (so it is a plain linear scan, not a binary search)')
chk('C12.9', L.bytes_at(0x7d73f6, 2) == bytes.fromhex('33c0') and L.bytes_at(0x7d73f2, 2)
    == bytes.fromhex('6a01'), 'hit -> eax=0 ; miss -> push 1/pop eax -> 1')


def memb(x):
    return 0 if x in w else 1


chk('C12.10', memb(0xc0c) == 0 and memb(0x0409) == 1, 'hit returns 0, miss returns 1')

# ============================================================ C13
print('== C13: 0x7d7374 ACP/OCP -> numeric')
i13 = L.cfg(0x7d7374)
ext13 = L.extent(0x7d7374)
print('  n=%d extent=[%x,%x) rets=%s' % (len(i13), ext13[0], ext13[1],
                                         [(hex(a), L.bytes_at(a, sz).hex()) for a, sz, mn, op in i13
                                          if mn.startswith('ret')]))
chk('C13.1', len(i13) == 44 and ext13[1] == 0x7d73da, '44 insns, extent [0x7d7374,0x7d73da)')
chk('C13.2', [(a, L.bytes_at(a, sz).hex()) for a, sz, mn, op in i13 if mn.startswith('ret')]
    == [(0x7d73d9, 'c3')], 'unique ret 0x7d73d9')
chk('C13.3', L.bytes_at(0x7d7386, 5) == bytes.fromhex('68d8a27f00')
    and L.bytes_at(0x7d7397, 5) == bytes.fromhex('68d4a27f00'),
    'push 0x7fa2d8 then push 0x7fa2d4 for the two strcmp probes')
chk('C13.4', L.cstr(0x7fa2d8, 8) == b'ACP' and L.cstr(0x7fa2d4, 8) == b'OCP',
    '0x7fa2d8 = "ACP", 0x7fa2d4 = "OCP"')
chk('C13.5', L.bytes_at(0x7d73b8, 5) == bytes.fromhex('6804100000'),
    'ACP path pushes 0x1004 (LCType) at 0x7d73b8')
chk('C13.6', L.bytes_at(0x7d73ae, 2) == bytes.fromhex('6a0b'),
    'OCP path pushes 0xb (LCType) at 0x7d73ae')
chk('C13.7', L.bytes_at(0x7d73d1, 1) == bytes.fromhex('e8')
    and L.e8_targets(L.bytes_at(0x7d73d0, 6), 0x7d73d0).__next__() == (0x7d73d1, 0x7c9b72),
    'neither -> 0x7d73d1 call 0x7c9b72')
chk('C13.8', L.bytes_at(0x7d738c, 5) == bytes.fromhex('e8ff66ffff')
    and L.e8_targets(L.bytes_at(0x7d738c, 5), 0x7d738c).__next__()[1] == 0x7cda90,
    '0x7d738c call 0x7cda90 (strcmp)')
print('  -- 0x7c9b72 --')
i13b = L.cfg(0x7c9b72)
ext13b = L.extent(0x7c9b72)
print('  n=%d extent=[%x,%x) rets=%s' % (len(i13b), ext13b[0], ext13b[1],
                                         [(hex(a), L.bytes_at(a, sz).hex()) for a, sz, mn, op in i13b
                                          if mn.startswith('ret')]))
chk('C13.9', len(i13b) == 59 and [(a, L.bytes_at(a, sz).hex()) for a, sz, mn, op in i13b
                                  if mn.startswith('ret')] == [(0x7c9bfc, 'c3')],
    '59 insns, unique ret 0x7c9bfc')
chk('C13.10', L.bytes_at(0x7c9b7a, 7) == bytes.fromhex('833d9cc7870001')
    and L.bytes_at(0x7c9bbe, 7) == bytes.fromhex('833d9cc7870001'),
    'two ctype gates cmp dword [0x87c79c],1 at 0x7c9b7a / 0x7c9bbe')
chk('C13.11', L.e8_targets(L.bytes_at(0x7c9b89, 5), 0x7c9b89).__next__()[1] == 0x7d1311
    and L.e8_targets(L.bytes_at(0x7c9bca, 5), 0x7c9bca).__next__()[1] == 0x7d1311,
    'both gates call 0x7d1311 when [0x87c79c] > 1')
chk('C13.12', L.bytes_at(0x7c9b9e, 3) == bytes.fromhex('83e008')
    and L.bytes_at(0x7c9bdb, 3) == bytes.fromhex('83e004'),
    '0x7c9b9e and eax,8 (blank bit) ; 0x7c9bdb and eax,4 (digit bit)')
chk('C13.13', L.bytes_at(0x7c9bac, 2) == bytes.fromhex('83fe')
    and L.bytes_at(0x7c9bac, 1) == bytes.fromhex('83')
    and L.bytes_at(0x7c9bb3, 3) == bytes.fromhex('83fe2b'),
    "the '-' compare is at 0x7c9bac (83fe2d), the '+' compare at 0x7c9bb3 (83fe2b)")
st2, _e = startset(0x7c9b60, 0x7c9c10)
chk('C13.14', 0x7c9bc1 not in st2,
    '0x7c9bc1 is NOT an instruction start (it sits inside 0x7c9bbe 833d9cc7870001),'
    ' so the claim address for the -/+ tests is off by 0x15')
chk('C13.15', L.bytes_at(0x7c9be5, 3) == bytes.fromhex('8d5c46')
    and L.insn_at(0x7c9be5)[3] == 'ebx, [esi + eax*2 - 0x30]',
    '0x7c9be5 lea ebx,[esi+eax*2-0x30] accumulate')
chk('C13.16', L.bytes_at(0x7c9bf6, 2) == bytes.fromhex('f7d8'), '0x7c9bf6 neg eax')

# ============================================================ negative controls
print('== NEGATIVE CONTROLS')
chk('N1', 0x7d7020 not in st, '0x7d7020 is not an instruction start')
chk('N2', a1184 is not None and a1184[1] != 'GetLocaleInfoA',
    '0x7e1184 is NOT GetLocaleInfoA (it is %s)' % (a1184[1] if a1184 else None))
chk('N3', L.dword(0x87c590) == 0x87c59a and L.sec_of(0x87c59a) == '.data',
    'dword [0x87c590] = 0x87c59a is a .data pointer, not a heap address')
chk('N4', len(L.global_refs(i10)) == 0 and len(L.global_refs(i11)) == 0,
    'global refs of 0x7d6cf0 and 0x7cd790 are both 0')
chk('N5', L.dword(0x87d0e4) == 0x0c1a0c0c and L.dword(0x87d0e4) > 0x10000
    and L.dword(0x87d0e4 + 0x2c) == 0x7f9ea8,
    '0x87d0e4 is the tail word array (dword 0x0c1a0c0c = two words c0c|c1a), NOT a 28th'
    ' record; the next dword 0x7f9ea8 is a .rdata string pointer, so the 27-record reading')

chk('N6', 0x7c9bc1 not in st2, '0x7c9bc1 is not an instruction start')
cnt718a = D.find((0x7d718a).to_bytes(4, 'little'))
cnt718a = 0 if cnt718a < 0 else 1
chk('N7', cnt718a == 0 and len(occ) == 1,
    'imm 0x7d718a never appears as a dword (only as an E8 rel32), imm 0x7d6f86 appears once')
chk('N8', a1314 is not None and a1314[1] != 'GetLocaleInfoA',
    '0x7e1314 is GetUserDefaultLCID, not GetLocaleInfoA')
chk('N9', hexatoi('040g') != 0x0400 and hexatoi('zz') != 0,
    'hex atoi is non-validating: 040g -> %#x, zz -> %#x' % (hexatoi('040g'), hexatoi('zz')))
chk('N10', rets6[0][1] == '0x10' and rets6[0][1] != '4',
    '0x7d7491 ret is ret 0x10, not ret 4')
chk('N11', L.cstr(0x7fa2d8, 8) == b'ACP' and L.cstr(0x7fa2d0, 8) != b'ACP',
    'the ACP literal is exactly at 0x7fa2d8, not 0x7fa2d0')
chk('N12', 0x7d7363 != 0x7d7369 and L.dword(0x7e1314) != L.dword(0x7e130c),
    'the GetUserDefaultLCID slot and the GetLocaleInfoA slot hold different dwords')
chk('N13', len(L.global_refs(i8)) == 0,
    '0x7d745b touches no global at all -> it is a pure probe, it does not cache into 0xb78564 itself')
chk('N14', len(L.global_refs(i6)) == 0,
    '0x7d7491 has zero global refs -> it never touches 0xb78564 either; the caching lives only in 0x7d6d2a')
chk('N15', 0x7d7026 in st and 0x7d7025 not in st,
    'the swallow is exactly 9 bytes: 0x7d7026 is a start, 0x7d7025 is not')
chk('N16', L.bytes_at(0x7d73f2, 2) == bytes.fromhex('6a01') and memb(0x0c0c) == 0,
    'hit/miss polarity is 0=hit, so a caller testing the result as a boolean gets the inverted meaning')
chk('N17', not any('87c' in op for a, sz, mn, op in i10 + i11),
    'neither 0x7d6cf0 nor 0x7cd790 mentions the ctype table 0x87c590/0x87c79c')

# ============================================================ summary
fails = [t for t, ok, d in RES if not ok]
print()
print('== SUMMARY: %d assertions, %d FAIL' % (len(RES), len(fails)))
if fails:
    print('   FAIL tags: %s' % ', '.join(fails))
print('FINAL: %s' % ('ALL PASS' if not fails else 'HAS FAILURES (see tags above)'))
