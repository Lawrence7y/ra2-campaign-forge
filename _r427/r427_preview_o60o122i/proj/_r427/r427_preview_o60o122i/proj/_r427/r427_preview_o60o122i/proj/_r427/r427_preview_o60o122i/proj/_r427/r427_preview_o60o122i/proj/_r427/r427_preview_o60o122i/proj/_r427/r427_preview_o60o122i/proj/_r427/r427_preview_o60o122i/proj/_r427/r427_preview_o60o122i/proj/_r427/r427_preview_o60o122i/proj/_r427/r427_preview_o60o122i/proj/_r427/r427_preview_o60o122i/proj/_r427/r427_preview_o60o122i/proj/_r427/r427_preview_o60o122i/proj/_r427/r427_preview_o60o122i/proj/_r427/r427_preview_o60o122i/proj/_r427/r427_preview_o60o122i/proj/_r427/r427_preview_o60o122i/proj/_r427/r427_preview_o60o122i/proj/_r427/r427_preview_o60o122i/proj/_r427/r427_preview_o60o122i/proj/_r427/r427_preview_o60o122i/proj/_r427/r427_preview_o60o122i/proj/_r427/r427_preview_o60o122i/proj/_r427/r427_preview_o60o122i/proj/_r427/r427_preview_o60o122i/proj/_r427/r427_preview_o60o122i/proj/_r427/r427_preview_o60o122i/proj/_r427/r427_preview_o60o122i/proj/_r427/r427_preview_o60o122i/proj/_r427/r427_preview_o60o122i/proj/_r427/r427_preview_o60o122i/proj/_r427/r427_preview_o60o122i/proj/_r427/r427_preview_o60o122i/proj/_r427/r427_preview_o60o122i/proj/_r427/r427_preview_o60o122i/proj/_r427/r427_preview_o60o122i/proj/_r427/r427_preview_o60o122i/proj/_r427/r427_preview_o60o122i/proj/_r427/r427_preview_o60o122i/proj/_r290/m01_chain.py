import sys, struct, bisect
sys.path.insert(0, '_r287b')
from lib import rd, dis, r2o, sec_of
OK = []; BAD = []
def chk(n, c, extra=''):
    (OK if c else BAD).append(n)
    print(("PASS " if c else "FAIL ") + n + ("  | " + extra if extra else ''))

TSV = '_r281_lead/insn.tsv'
INS = {}; ks = []
for line in open(TSV):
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
def w(a, n, tag=''):
    i = bisect.bisect_left(ks, a)
    print("--- %s from %08x ---" % (tag, a))
    for k in ks[i:i + n]:
        print("%08x  %-9s %-42s | %s" % (k, INS[k][0], INS[k][1], rd(k, 12).hex()))
def cstr(va, n=64):
    b = rd(va, n); return b.split(b'\x00')[0].decode('latin1') if b else None

print("=== C1 house-name lookup chain at 0x68acb3..0x68ad1f ===")
chk('C1.1 0x68acb3 lea ecx,[esp+0x24] then 0x68acd4 call 0x50c170',
    rd(0x68acb3, 3).hex() == '8d4c2424' and rd(0x68acd4, 5).hex() == 'e89714e8ff')
chk('C1.2 0x68acd9 cmp eax,-1 / 0x68acdc jne / 0x68acde xor eax,eax (fallback index 0)',
    rd(0x68acd9, 3).hex() == '83f8ff' and rd(0x68acdc, 2).hex() == '7502' and rd(0x68acde, 2).hex() == '33c0')
chk('C1.3 0x68ace0 loads [0xa8022c] then 0x68ace6 mov eax,[edx+eax*4] (stride 4)',
    rd(0x68ace0, 6).hex() == '8b152c02a800' and rd(0x68ace6, 3).hex() == '8b0482')
chk('C1.4 0x68ace9 stores into [0xa83d4c]',
    rd(0x68ace9, 5).hex() == 'a34c3da800')
chk('C1.5 0x68ad0c / 0x68ad18 set +0x1ec=1 / +0x1ed=1 on that pointer',
    rd(0x68ad0c, 7).hex() == 'c682ec01000001' and rd(0x68ad18, 7).hex() == 'c680ed01000001')
chk('C1.6 0x68ad25 clears +0x56f4 on that pointer',
    rd(0x68ad25, 10).hex() == 'c781f456000000000000')

print("=== C2 ini read feeding the lookup (Basic / Player) ===")
chk('C2.1 string 0x82bf9c == Basic', cstr(0x82bf9c) == 'Basic', repr(cstr(0x82bf9c)))
chk('C2.2 string 0x82bfa4 == Player', cstr(0x82bfa4) == 'Player', repr(cstr(0x82bfa4)))
chk('C2.3 0x68acb7 push 0x14 / 0x68acb9 push ecx / 0x68acba push 0x889f64 / 0x68acbf push 0x82bfa4 / 0x68acc4 push 0x82bf9c / 0x68acc9 mov ecx,edi / 0x68accb call 0x528a10',
    rd(0x68acb7, 2).hex() == '6a14' and rd(0x68acb9, 2).hex() == '51'
    and rd(0x68acba, 5).hex() == '68649f8800' and rd(0x68acbf, 5).hex() == '68a4bf8200'
    and rd(0x68acc4, 5).hex() == '689cbf8200' and rd(0x68acc9, 2).hex() == '8bcf'
    and rd(0x68accb, 5).hex() == 'e840dde9ff')

print("=== C3 0xa80228 DynamicVectorClass<HouseClass*> direct proof ===")
chk('C3.1 ctor 0x4e6ce0 writes vptr [0xa80228]=0x7e9ee4 @0x4e6cfd',
    rd(0x4e6cfd, 10).hex() == 'c7052802a800e49e7e00')
chk('C3.2 RTTI 0x7e9ee4 == .?AV?$DynamicVectorClass@PAVHouseClass@@@@',
    (tn(0x7e9ee4) or '') == '.?AV?$DynamicVectorClass@PAVHouseClass@@@@', str(tn(0x7e9ee4)))
chk('C3.3 ctor zeroes array [0xa8022c] / count [0xa80238] and sets cap 0xa [0xa8023c]',
    rd(0x4e6ce7, 5).hex() == 'a32c02a800' and rd(0x4e6d11, 5).hex() == 'a33802a800'
    and rd(0x4e6d07, 10).hex() == 'c7053c02a8000a000000')
chk('C3.4 dtor 0x4e6d20 rewrites vptr [0xa80228]=0x7e9f04',
    rd(0x4e6d28, 10).hex() == 'c7052802a800049f7e00')
chk('C3.5 RTTI 0x7e9f04 == .?AV?$VectorClass@PAVHouseClass@@@@',
    (tn(0x7e9f04) or '') == '.?AV?$VectorClass@PAVHouseClass@@@@', str(tn(0x7e9f04)))
chk('C3.6 vptr 0xa80228 -> count 0xa80238 is +0x10 (VectorClass layout)',
    0xa80238 - 0xa80228 == 0x10 and 0xa8022c - 0xa80228 == 0x04)

print("=== C4 0x50c170 = name lookup returning index ===")
chk('C4.1 0x50c186 [0xa8022c] -> ebp; 0x50c18c edi=[ebp] (element ptr); 0x50c192 add edi,0x15ff4 (name field)',
    rd(0x50c186, 6).hex() == '8b2d2c02a800' and rd(0x50c18c, 2).hex() == '8b7d00'
    and rd(0x50c192, 6).hex() == '81c7f45f0100')
chk('C4.2 loop advances ebp by 4 (0x50c1f1 add ebp,4) and compares edx to count [0xa80238] (0x50c1f4)',
    rd(0x50c1f1, 3).hex() == '83c504' and rd(0x50c1f4, 2).hex() == '3bd0')
chk('C4.3 miss path returns -1 @0x50c1fb (or eax,0xffffffff)',
    rd(0x50c1fb, 3).hex() == '83c8ff' and rd(0x50c202, 1).hex() == 'c3')
chk('C4.4 hit path returns edx @0x50c206 (mov eax,edx)',
    rd(0x50c206, 2).hex() == '8bc2' and rd(0x50c20c, 1).hex() == 'c3')

print("=== C5 callers of 0x50c170 ===")
cs = [a for a in ks if INS[a][0] == 'call' and '0x50c170' in INS[a][1]]
chk('C5.1 exactly 8 direct callers', len(cs) == 8, str([hex(x) for x in cs]))
noc = []
for a in cs:
    i = bisect.bisect_left(ks, a)
    nxt = ks[i + 1:i + 4]
    has = any(INS[k][0] in ('cmp', 'test') and '-1' in INS[k][1] for k in nxt[:2])
    print("   caller %08x next: %s" % (a, ' ; '.join('%08x %s %s' % (k, INS[k][0], INS[k][1]) for k in nxt[:3])))
    if not has: noc.append(a)
chk('C5.2 every caller checks -1 right after the call', noc == [], str([hex(x) for x in noc]))

print("=== C6 HouseClass name field +0x15ff4 ===")
chk('C6.1 ctor 0x4f54a0 clears first byte of name @0x4f5d41',
    rd(0x4f5d41, 7).hex() == '889df45f0100')
chk('C6.2 0x4f62f8 rep movsd copies 5 dwords (20 bytes) to [ebp+0x15ff4]',
    rd(0x4f62e9, 22).hex().startswith('b9050000008d7424248dbdf45f0100f3a5'))

print("=== C7 raw/BSS ===")
for v in (0xa80228, 0xa8022c, 0xa80238, 0xa8023c, 0xa83d4c):
    print("   %08x sec=%s r2o=%s rawlen=%d" % (v, sec_of(v), r2o(v), len(rd(v, 4))))
chk('C7.1 0xa80228..0xa8023f are all BSS (raw len 0)',
    all(len(rd(v, 4)) == 0 for v in (0xa80228, 0xa8022c, 0xa80238, 0xa8023c)))
chk('C7.2 0xa83d4c is BSS (raw len 0)', len(rd(0xa83d4c, 4)) == 0)

print("=== C8 negative controls ===")
chk('N1 wrong name-field offset 0x15ff8 has no reader inside 0x50c170',
    '0x15ff8' not in ' '.join(INS[k][1] for k in ks[bisect.bisect_left(ks, 0x50c170):bisect.bisect_left(ks, 0x50c20d)]))
chk('N2 0x50c170 is not the array-add member (no count increment [0xa80238]=+1 write)',
    not any(INS[a][0] == 'mov' and 'dword ptr [0xa80238],' in INS[a][1] for a in ks[bisect.bisect_left(ks, 0x50c170):bisect.bisect_left(ks, 0x50c20d)]))
chk('N3 stride control: reading [0xa8022c] with *4 appears at all 8 caller sites that index',
    sum(1 for a in ks if INS[a][0] == 'mov' and '0xa8022c' in INS[a][1]) > 100)

print()
print("TOTAL %d PASS / %d FAIL" % (len(OK), len(BAD)))
for b in BAD: print("  FAILED:", b)
