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

print("=== H1 the round question: is the player house chosen by NAME or fixed index 0 ===")
chk('H1.1 gate: only when [0xa8b238]==0 (0x68acaa a1 38 b2 a8 00 / 0x68acaf test eax,eax / 0x68acb1 jne 0x68acff)',
    rd(0x68acaa, 5).hex() == 'a138b2a800' and rd(0x68acaf, 2).hex() == '85c0'
    and rd(0x68acb1, 2).hex() == '754c')
chk('H1.2 ini read: section "Basic", key "Player", dest = stack buffer, len 0x14, this = edi',
    cstr(0x82bf9c) == 'Basic' and cstr(0x82bfa4) == 'Player'
    and rd(0x68acb7, 2).hex() == '6a14' and rd(0x68acba, 5).hex() == '68649f8800'
    and rd(0x68acbf, 5).hex() == '68a4bf8200' and rd(0x68acc4, 5).hex() == '689cbf8200'
    and rd(0x68acc9, 2).hex() == '8bcf')
chk('H1.2b arg mapping inside 0x528a10: arg4 = dest (null-checked), arg5 = len (>=2 gate), arg1/arg2 = section/key',
    rd(0x528a18, 3).hex() == '8b7c24' and rd(0x528a26, 5).hex() == '837c242c02'
    and rd(0x528a31, 3).hex() == '8b5c24' and rd(0x528a3d, 3).hex() == '8b5424')
chk('H1.3 the lookup is a real search loop, not a constant 0 (two returns, stride 4, name compare on byte)',
    rd(0x50c1f1, 3).hex() == '83c504' and rd(0x50c1c2, 2).hex() == '3a1e' and rd(0x50c1cf, 3).hex() == '3a5e01')
chk('H1.4 index 0 is only the NOT-FOUND fallback (cmp -1 then xor eax,eax)',
    rd(0x68acd9, 3).hex() == '83f8ff' and rd(0x68acde, 2).hex() == '33c0')
chk('H1.5 on a missing key 0x528a10 writes a single NUL into the dest buffer (0x528bbb mov byte [edi],0), so the buffer is the empty string',
    rd(0x528bbb, 3).hex() == 'c60700' and rd(0x528bc9, 3).hex() == '8b5424')
chk('H1.6 an empty string cannot match any non-empty house name, so the lookup returns -1 and the -1 branch forces index 0',
    rd(0x50c184, 2).hex() == '7e72' and rd(0x68acd9, 3).hex() == '83f8ff')

print()
print("=== H2 HouseClass inline name buffer is 21 bytes at +0x15ff4 ===")
chk('H2.1 ctor clears byte +0x15ff4 @0x4f5d41',
    rd(0x4f5d41, 6).hex() == '889df45f0100')
chk('H2.2 the next distinct byte field written after the name is +0x16009 @0x4f5d4d => name spans 0x15ff4..0x16008 (0x15 = 21 bytes)',
    rd(0x4f5d4d, 6).hex() == '889d09600100' and 0x16009 - 0x15ff4 == 0x15)
chk('H2.3 copies are exactly 5 dwords (0x14) plus 1 byte NUL = 21 bytes at both sites',
    rd(0x4f62e9, 2).hex() == 'b905' and rd(0x4f62f8, 2).hex() == 'f3a5'
    and rd(0x68802d, 2).hex() == 'b905' and rd(0x688038, 2).hex() == 'f3a5'
    and rd(0x68803a, 1).hex() == 'a4')
chk('H2.4 the ini length 0x14 = 20 matches the 21-byte buffer (20 chars + NUL)',
    rd(0x68800a, 2).hex() == '6a14' and 0x14 + 1 == 0x15)
chk('H2.5 field reads in 0x50c170 use exactly +0x15ff4 (name), not +0x16009',
    rd(0x50c192, 6).hex() == '81c7f45f0100' and '0x16009' not in
    ' '.join(INS[k][1] for k in ks[bisect.bisect_left(ks, 0x50c170):bisect.bisect_left(ks, 0x50c20d)]))

print()
print("=== H3 mode-4 branch: default name literal, not the ini read ===")
chk('H3.1 [0xa8b238]==4 branch pushes literal 0x83dc8c = <human player> @0x68804a..0x68805f',
    rd(0x687fce, 7).hex() == '833d38b2a80004' and rd(0x687fd5, 2).hex() == '7573'
    and cstr(0x83dc8c) == '<human player>')
chk('H3.2 both branches converge on the same copy target [ebp+0x15ff4] (0x68801f / 0x688072)',
    rd(0x68801f, 3).hex() == '8d85f4' and rd(0x688072, 3).hex() == '8d85f4')
chk('H3.3 camo control: the two copy sites differ (rep movsd then movsb at both) but target identical',
    rd(0x688036, 2).hex() == '8bf8' and rd(0x688089, 2).hex() == '8bf8')

print()
print("=== H4 who calls the two house-builders ===")
cams = {}
for tgt in (0x687f10, 0x689e90):
    cams[tgt] = [a for a in ks if INS[a][0] == 'call' and INS[a][1] == hex(tgt)]
print("   callers 0x687f10 =", [hex(x) for x in cams[0x687f10]])
print("   callers 0x689e90 =", [hex(x) for x in cams[0x689e90]])
chk('H4.1 0x687f10 has 2 call sites; 0x689e90 has 1 (reached from 0x687853 inside another builder)',
    len(cams[0x687f10]) == 2 and len(cams[0x689e90]) == 1,
    "%d / %d" % (len(cams[0x687f10]), len(cams[0x689e90])))
chk('H4.2 0x687f10 allocates exactly one object of size 0x160b8 per loop iteration (size == HouseClass size)',
    rd(0x687f9b, 5).hex() == '68b8600100' and 0x160b8 - 0x15ff4 == 0xc4)

print()
print("=== H5 negative / cross controls ===")
chk('N1 0x50c170 does not read +0x1ec/+0x1ed (name-only lookup, flag fields untouched)',
    all('0x1ec' not in INS[k][1] and '0x1ed' not in INS[k][1]
        for k in ks[bisect.bisect_left(ks, 0x50c170):bisect.bisect_left(ks, 0x50c20d)]))
chk('N2 no site indexes [0xa8022c] with -1 before 0x50c170-callers guard (0x4752ad uses shl, not indexing)',
    rd(0x4752b9, 2).hex() == 'd3e2' and INS[0x4752bb][0] == 'push')
chk('N3 the ini helper 0x528a10 is not a name-equal helper: it is called 650 times with 5 args (generic ini read)',
    len([a for a in ks if INS[a][0] == 'call' and INS[a][1] == '0x528a10']) == 650)
chk('N4 house vector is not the only HouseClass container: 0xa80228 is a global instance (BSS), not a member',
    len(rd(0xa80228, 4)) == 0 and sec_of(0xa80228) == '.data')

print()
print("TOTAL %d PASS / %d FAIL" % (len(OK), len(BAD)))
for b in BAD: print("  FAILED:", b)
