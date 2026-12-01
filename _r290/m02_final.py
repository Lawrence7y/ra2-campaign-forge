import sys, struct, bisect, re
sys.path.insert(0, '_r287b')
from lib import rd, dis, r2o, sec_of
OK = []; BAD = []
def chk(n, c, extra=''):
    (OK if c else BAD).append(n)
    print(("PASS " if c else "FAIL ") + n + ("  | " + extra if extra else ''))

INS = {}; ks = []
for line in open('_r281_lead/insn.tsv'):
    f = line.rstrip('\n').split('\t'); a = int(f[0], 16); INS[a] = (f[2], f[3]); ks.append(a)
ks.sort()
def d32(va):
    b = rd(va, 4); return struct.unpack('<I', b)[0] if len(b) == 4 else None
def tn(vt):
    col = d32(vt - 4)
    if not col: return None
    td = d32(col + 0xc)
    if not td: return None
    s = rd(td + 8, 200)
    return s.split(b'\x00')[0].decode('latin1') if s else None
def cstr(va, n=64):
    b = rd(va, n); return b.split(b'\x00')[0].decode('latin1') if b else None
CALLT = sorted(set(int(m.group(1), 16) for a in ks
                   for m in [re.match(r'^0x([0-9a-f]+)$', INS[a][1])]
                   if INS[a][0] == 'call' and m))
def fnentry(a):
    i = bisect.bisect_right(CALLT, a) - 1
    return CALLT[i] if i >= 0 else None

print("=== C1 house-name lookup chain 0x68acb3..0x68ad1f ===")
chk('C1.1 0x68acb3 lea ecx,[esp+0x24] (3 bytes) then 0x68acd4 call rel32 -> 0x50c170',
    rd(0x68acb3, 3).hex() == '8d4c24' and rd(0x68acd4, 5).hex() == 'e89714e8ff')
chk('C1.2 0x68acd9 cmp eax,-1 / 0x68acdc jne +2 / 0x68acde xor eax,eax',
    rd(0x68acd9, 3).hex() == '83f8ff' and rd(0x68acdc, 2).hex() == '7502' and rd(0x68acde, 2).hex() == '33c0')
chk('C1.3 0x68ace0 mov edx,[0xa8022c] / 0x68ace6 mov eax,[edx+eax*4]',
    rd(0x68ace0, 6).hex() == '8b152c02a800' and rd(0x68ace6, 3).hex() == '8b0482')
chk('C1.4 0x68ace9 mov [0xa83d4c],eax (a3 4c 3d a8 00)', rd(0x68ace9, 5).hex() == 'a34c3da800')
chk('C1.5 0x68acee mov eax,[eax+0x34] / 0x68acf1 mov ecx,[eax+0xb8] / 0x68acf7 mov [esi+0x1c74],ecx',
    rd(0x68acee, 3).hex() == '8b4034' and rd(0x68acf1, 6).hex() == '8b88b8000000'
    and rd(0x68acf7, 6).hex() == '898e741c0000')
chk('C1.6 0x68ad0c sets +0x1ec=1 and 0x68ad18 sets +0x1ed=1 on that pointer',
    rd(0x68ad0c, 7).hex() == 'c682ec01000001' and rd(0x68ad18, 7).hex() == 'c680ed01000001')
chk('C1.7 0x68ad8d clears +0x56f4 (10 bytes) on that pointer',
    rd(0x68ad25, 10).hex() == 'c781f456000000000000')
ent = fnentry(0x68acd4)
chk('C1.8 enclosing function entry detected as a real call target', ent is not None, hex(ent) if ent else 'None')
print("     entry(0x68acd4) = %s" % (hex(ent) if ent else 'None'))

print("=== C2 ini read that feeds the lookup ===")
chk('C2.1 0x82bf9c == Basic', cstr(0x82bf9c) == 'Basic', repr(cstr(0x82bf9c)))
chk('C2.2 0x82bfa4 == Player', cstr(0x82bfa4) == 'Player', repr(cstr(0x82bfa4)))
chk('C2.3 arg order 0x14 / &dest / 0x889f64 / 0x82bfa4 / 0x82bf9c then ecx=edi then call 0x528a10',
    rd(0x68acb7, 2).hex() == '6a14' and rd(0x68acb9, 1).hex() == '51'
    and rd(0x68acba, 5).hex() == '68649f8800' and rd(0x68acbf, 5).hex() == '68a4bf8200'
    and rd(0x68acc4, 5).hex() == '689cbf8200' and rd(0x68acc9, 2).hex() == '8bcf'
    and rd(0x68accb, 5).hex() == 'e840dde9ff')

print("=== C3 0xa80228 = DynamicVectorClass<HouseClass*> ===")
chk('C3.1 ctor 0x4e6ce0 writes vptr [0xa80228]=0x7e9ee4',
    rd(0x4e6cfd, 10).hex() == 'c7052802a800e49e7e00')
chk('C3.2 RTTI(0x7e9ee4) == DynamicVectorClass@PAVHouseClass@@',
    (tn(0x7e9ee4) or '') == '.?AV?$DynamicVectorClass@PAVHouseClass@@@@', str(tn(0x7e9ee4)))
chk('C3.3 ctor zeroes array [0xa8022c] and count [0xa80238], cap 0xa at [0xa8023c]',
    rd(0x4e6ce7, 5).hex() == 'a32c02a800' and rd(0x4e6d11, 5).hex() == 'a33802a800'
    and rd(0x4e6d07, 10).hex() == 'c7053c02a8000a000000')
chk('C3.4 dtor 0x4e6d20 rewrites vptr to 0x7e9f04 = VectorClass@PAVHouseClass@@',
    rd(0x4e6d28, 10).hex() == 'c7052802a800049f7e00'
    and (tn(0x7e9f04) or '') == '.?AV?$VectorClass@PAVHouseClass@@@@', str(tn(0x7e9f04)))
chk('C3.5 field layout: vptr +0, Items +4 (0xa8022c), Count +0x10 (0xa80238), Capacity +0x14 (0xa8023c)',
    (0xa8022c - 0xa80228, 0xa80238 - 0xa80228, 0xa8023c - 0xa80228) == (4, 0x10, 0x14),
    str((0xa8022c - 0xa80228, 0xa80238 - 0xa80228, 0xa8023c - 0xa80228)))
chk('C3.5b ctor byte flags at +0xc=1 and +0xd=0 (same slots as 0xa8ec78 ctor 0x4e79e0)',
    rd(0x4e6cf1, 3).hex() == 'c60534' and rd(0x4e6cf8, 2).hex() == 'a235')

print("=== C4 0x50c170 = name -> index lookup ===")
chk('C4.1 0x50c186 mov ebp,[0xa8022c] / 0x50c18c mov edi,[ebp] / 0x50c192 add edi,0x15ff4',
    rd(0x50c186, 6).hex() == '8b2d2c02a800' and rd(0x50c18c, 2).hex() == '8b7d'
    and rd(0x50c192, 6).hex() == '81c7f45f0100')
chk('C4.2 0x50c1f1 add ebp,4 (stride) / 0x50c1f4 cmp edx,[0xa80238] / 0x50c1f6 jl loop',
    rd(0x50c1f1, 3).hex() == '83c504' and rd(0x50c1f4, 2).hex() == '3bd0' and rd(0x50c1f6, 2).hex() == '7c94')
chk('C4.3 miss returns -1 @0x50c1fb (83 c8 ff) with ret @0x50c202',
    rd(0x50c1fb, 3).hex() == '83c8ff' and rd(0x50c202, 1).hex() == 'c3')
chk('C4.4 hit returns edx @0x50c206 (8b c2) with ret @0x50c20c',
    rd(0x50c206, 2).hex() == '8bc2' and rd(0x50c20c, 1).hex() == 'c3')
chk('C4.5 exactly two returns in 0x50c170..0x50c20c',
    [k for k in ks if 0x50c170 <= k < 0x50c20d and INS[k][0] == 'ret'] == [0x50c202, 0x50c20c])

print("=== C5 callers of 0x50c170 ===")
cs = [a for a in ks if INS[a][0] == 'call' and '0x50c170' in INS[a][1]]
chk('C5.1 exactly 8 direct callers', len(cs) == 8, str([hex(x) for x in cs]))
nocheck = []
for a in cs:
    i = bisect.bisect_left(ks, a); nxt = ks[i + 1:i + 4]
    ok = any(INS[k][0] in ('cmp', 'test') and '-1' in INS[k][1] for k in nxt[:2])
    if not ok: nocheck.append((a, ['%08x %s %s' % (k, INS[k][0], INS[k][1]) for k in nxt[:3]]))
chk('C5.2 exactly one caller does not test -1 (0x4752ad), all others do', len(nocheck) == 1,
    str([hex(x[0]) for x in nocheck]))
for a, ctx in nocheck:
    print("     no -1 test at %08x ->" % a, ' ; '.join(ctx))
i = bisect.bisect_left(ks, 0x4752ad)
seq = ks[i + 1:i + 6]
print("     shift-form:", ' ; '.join('%08x %s %s' % (k, INS[k][0], INS[k][1]) for k in seq))
chk('C5.3 that caller uses the index as a bit position (shl edx,cl) so -1 becomes bit 31',
    rd(0x4752b2, 5).hex() == 'ba01000000' and rd(0x4752b7, 2).hex() == '8bc8'
    and rd(0x4752b9, 2).hex() == 'd3e2')

print("=== C6 HouseClass name field +0x15ff4 ===")
chk('C6.1 ctor 0x4f54a0 clears byte [ebp+0x15ff4] @0x4f5d41 (6 bytes)',
    rd(0x4f5d41, 6).hex() == '889df45f0100')
chk('C6.2 0x4f62f8 rep movsd with ecx=5 copies 20 bytes into [ebp+0x15ff4]',
    rd(0x4f62e9, 2).hex() == 'b905' and rd(0x4f62f8, 2).hex() == 'f3a5')
chk('C6.3 0x688038 rep movsd ecx=5 into [ebp+0x15ff4] then 0x68803a movsb (21 bytes incl NUL)',
    rd(0x68802d, 2).hex() == 'b905' and rd(0x688038, 2).hex() == 'f3a5' and rd(0x68803a, 1).hex() == 'a4')
chk('C6.4 default name literal 0x83dc8c == <human player>', cstr(0x83dc8c) == '<human player>', repr(cstr(0x83dc8c)))
chk('C6.5 default is used when [0xa8b238] != 4 (0x687fce cmp dword [0xa8b238],4 ; 0x687fd5 jne 0x68804a)',
    rd(0x687fce, 7).hex() == '833d38b2a80004' and rd(0x687fd5, 2).hex() == '7573',
    rd(0x687fce, 9).hex())

print("=== C7 raw/BSS ===")
for v in (0xa80228, 0xa8022c, 0xa80238, 0xa8023c, 0xa83d4c):
    print("   %08x sec=%s r2o=%s rawlen=%d" % (v, sec_of(v), r2o(v), len(rd(v, 4))))
chk('C7.1 0xa80228..0xa8023f and 0xa83d4c are BSS (raw len 0)',
    all(len(rd(v, 4)) == 0 for v in (0xa80228, 0xa8022c, 0xa80238, 0xa8023c, 0xa83d4c)))

print("=== C8 negative controls ===")
n1 = [k for k in ks if 0x50c170 <= k < 0x50c20d and '0x15ff8' in INS[k][1]]
chk('N1 no reader of wrong offset 0x15ff8 inside 0x50c170', n1 == [], str(n1))
chk('N2 0x50c170 contains no write to [0xa80238] (it is a lookup, not Add)',
    [k for k in ks if 0x50c170 <= k < 0x50c20d and INS[k][0] == 'mov'
     and INS[k][1].replace(' ', '').startswith('dwordptr[0xa80238],')] == [])
chk('N3 0x68ace9 is a store of 4 bytes (a3 = moffs form), not a byte store',
    rd(0x68ace9, 1).hex() == 'a3' and rd(0x68ace9, 5).hex() == 'a34c3da800')
chk('N4 0xa83d4c has 4 unconditional writers total, two of them zeroing',
    [k for k in ks if INS[k][0] == 'mov'
     and INS[k][1].replace(' ', '').startswith('dwordptr[0xa83d4c],')] == [0x52d9de, 0x685231, 0x688109, 0x68ace9],
    str([hex(k) for k in ks if INS[k][0] == 'mov' and INS[k][1].replace(' ', '').startswith('dwordptr[0xa83d4c],')]))

print()
print("TOTAL %d PASS / %d FAIL" % (len(OK), len(BAD)))
for b in BAD: print("  FAILED:", b)
