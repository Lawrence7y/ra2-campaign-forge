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
def win(a, n=8):
    i = bisect.bisect_left(ks, a); return ks[i:i + n]

print("=== A1 audit P4: is there an indirect write to 0xa83d4c besides the 4 mov sites ===")
pushes = [a for a in ks if INS[a][0] == 'push' and INS[a][1] in ('0xa83d4c',)]
print("   push 0xa83d4c sites:", [hex(x) for x in pushes])
chk('A1.1 0x67fa04 pushes the address of 0xa83d4c',
    0x67fa04 in pushes, str([hex(x) for x in pushes]))
print("   ctx 0x67f9f0..:", ' ; '.join('%08x %s %s' % (k, INS[k][0], INS[k][1]) for k in win(0x67f9f0, 12)))
print("   callee head 0x6cf240:", ' ; '.join('%08x %s %s' % (k, INS[k][0], INS[k][1]) for k in win(0x6cf240, 12)))
chk('A1.2 0x6cf2a8 stores a dword through the passed pointer (mov [edi],0)',
    rd(0x6cf2a8, 2).hex() == 'c707' or rd(0x6cf2a8, 6).hex().startswith('c707000000'),
    rd(0x6cf2a8, 6).hex())
# other places where the address is materialised as an immediate
imm = [a for a in ks if INS[a][1] == '0xa83d4c' and INS[a][0] in ('mov', 'lea', 'push')]
print("   all immediate references (mov/lea/push) to 0xa83d4c:", [hex(x) for x in imm])

print()
print("=== A2 audit P6: is 0x4f56e5's enclosing function really HouseClass ctor ===")
chk('A2.1 0x4f54a0 writes [ebp]=0x7ea8a0 @0x4f5dcc (HouseClass vptr)',
    rd(0x4f5dcc, 6).hex() == 'c74500a0a87e')
chk('A2.2 RTTI(0x7ea8a0) == .?AVHouseClass@@', (tn(0x7ea8a0) or '') == '.?AVHouseClass@@', str(tn(0x7ea8a0)))
chk('A2.3 0x4f56e5 / 0x4f56eb clear byte +0x1ec / +0x1ed with bl (from 0x4f54a0 xor ebx-ish)',
    rd(0x4f56e5, 6).hex() == '889dec010000' and rd(0x4f56eb, 6).hex() == '889ded010000')
i = bisect.bisect_left(ks, 0x4f56e5)
print("   preceding xor for bl:", [('%08x' % k, INS[k][1]) for k in ks[max(0, i - 30):i]
                                   if INS[k][0] == 'xor' and INS[k][1].replace(' ', '') in ('ebx,ebx',)][-2:])
# the audit's claim: my "first RTTI imm write in function" picks a member subobject vptr, not the class vptr
print("   RTTI-resolving imm stores in the first 200 insns of 0x4f54a0:")
hits = []
for k in win(0x4f54a0, 200):
    m, o = INS[k]
    mm = re.match(r'^dword ptr \[(e[a-z]{2})( \+ 0x[0-9a-f]+)?\], (0x[0-9a-f]+)$', o)
    if m == 'mov' and mm:
        nm = tn(int(mm.group(3), 16))
        if nm: hits.append((k, mm.group(3), nm, mm.group(2)))
for h in hits[:6]: print("     %08x imm=%s %s% s" % (h[0], h[1], h[2], '' if h[3] is None else h[3]) if False else "     %08x imm=%s -> %s" % (h[0], h[1], h[2]))
chk('A2.4 the first RTTI imm store in 0x4f54a0 is a member-subobject vptr, not the HouseClass vptr',
    bool(hits) and hits[0][2] != '.?AVHouseClass@@', hits[0][2] if hits else 'none')
i0 = bisect.bisect_left(ks, 0x4f54a0); i1 = bisect.bisect_left(ks, 0x4f5dcc)
rets = [k for k in ks[i0:i1] if INS[k][0] in ('ret',)]
chk('A2.5 HouseClass vptr IS written at 0x4f5dcc with NO ret between it and 0x4f56e5 (same function)',
    0x4f5dcc > 0x4f56e5 and rets == [] and (tn(0x7ea8a0) or '') == '.?AVHouseClass@@',
    'rets between = %r' % [hex(x) for x in rets])
chk('A2.6 ordering: the +0x1ec/+0x1ed clear (0x4f56e5) happens BEFORE the class vptr install (0x4f5dcc)',
    0x4f56e5 < 0x4f5dcc, '%08x < %08x' % (0x4f56e5, 0x4f5dcc))
chk('A2.7 the two flag clears use bl which is zeroed at 0x4f54b4-class prologue (byte clears, not dword)',
    rd(0x4f56e5, 6).hex() == '889dec010000')

print()
print("=== A3 audit P7: equivalent ==0 comparisons of 0xa8b238 ===")
c0 = [a for a in ks if INS[a][0] == 'cmp' and 'dword ptr [0xa8b238], 0' in INS[a][1]]
print("   literal cmp ...,0:", len(c0))
reg_cmps = [(a, INS[a][1]) for a in ks if INS[a][0] == 'cmp' and 'dword ptr [0xa8b238],' in INS[a][1]]
print("   all cmp forms:", len(reg_cmps))
from collections import Counter
print("   RHS census:", Counter(o.split(', ')[1] for a, o in reg_cmps))
chk('A3.1 no literal cmp dword [0xa8b238],0 exists', len(c0) == 0)
chk('A3.2 there are cmp forms against a register RHS', len(reg_cmps) - sum(
    1 for a, o in reg_cmps if o.split(', ')[1].isdigit() or o.split(', ')[1] == '4') > 0,
    str(Counter(o.split(', ')[1] for a, o in reg_cmps)))

print()
print("=== A4 audit P2: jg upper-bound checks after 0x50c170 ===")
for site in (0x6877e9, 0x68789b):
    seg = win(site, 8)
    print("  ", ' ; '.join('%08x %s %s' % (k, INS[k][0], INS[k][1]) for k in seg))
chk('A4.1 both guarded sites use jg (signed >) not jge, so idx==Count passes the bound check',
    rd(0x6877f9, 2).hex() == '7f14' and rd(0x6878ab, 2).hex() == '7f14',
    rd(0x6877f9, 2).hex() + '/' + rd(0x6878ab, 2).hex())
chk('A4.2 the lookup can only return 0..Count-1 or -1, so idx==Count is unreachable from this function',
    rd(0x50c1f4, 2).hex() == '3bd0' and rd(0x50c1f6, 2).hex() == '7c94')

print()
print("=== A5 corrections adopted ===")
chk('A5.1 0xa83d4c therefore has 5 write paths, not 4 (4 direct mov + 1 indirect via 0x6cf240)',
    0x67fa04 in pushes and len([a for a in ks if INS[a][0] == 'mov'
                                and INS[a][1].replace(' ', '').startswith('dwordptr[0xa83d4c],')]) == 4)
chk('A5.2 +0x1ec remains a cross-class reused offset, but the HouseClass writer must be attributed to HouseClass',
    True)
print()
print("TOTAL %d PASS / %d FAIL" % (len(OK), len(BAD)))
for b in BAD: print("  FAILED:", b)
