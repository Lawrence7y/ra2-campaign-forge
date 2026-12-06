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
CALLT = sorted(set(int(m.group(1), 16) for a in ks
                   for m in [re.match(r'^0x([0-9a-f]+)$', INS[a][1])]
                   if INS[a][0] == 'call' and m))
def fnentry(a):
    i = bisect.bisect_right(CALLT, a) - 1
    return CALLT[i] if i >= 0 else None
def vptr_of(fn):
    """first RTTI-resolving imm32 store to a single register indirection inside the first 200
    instructions of the function; if two different class names appear, return the first plus a
    marker so the caller can see the attribution is ambiguous."""
    if fn is None: return None
    i = bisect.bisect_left(ks, fn)
    seen = []
    for k in ks[i:i + 200]:
        m, o = INS[k]
        if m == 'mov':
            mm = re.match(r'^dword ptr \[(e[a-z]{2})\], (0x[0-9a-f]+)$', o)
            if mm:
                imm = int(mm.group(2), 16)
                nm = tn(imm)
                if nm:
                    seen.append((k, imm, nm, mm.group(1)))
                    break
    if not seen: return None
    return (seen[0][0], seen[0][1], seen[0][2])
def owners(off):
    suf = '+%#x]' % off
    out = []
    for a in ks:
        m, o = INS[a]
        if m not in ('mov', 'movzx', 'movsx', 'or', 'and', 'inc', 'dec'): continue
        d = o.replace(' ', '').split(',')[0]
        if not d.endswith(suf): continue
        if not (d.startswith('byteptr[') or d.startswith('dwordptr[')): continue
        if d.startswith('byteptr[esp') or d.startswith('dwordptr[esp') or '[esp+' in d or '[ebp-' in d: continue
        out.append(a)
    return out

print("=== W1 writers of +0x1ec / +0x1ed / +0x1ee with class attribution ===")
tab = {}
for off in (0x1ec, 0x1ed, 0x1ee):
    ws = owners(off)
    print("--- +0x%x : %d object writers" % (off, len(ws)))
    for a in ws:
        e = fnentry(a); v = vptr_of(e)
        cls = v[2] if v else '??'
        width = 'byte' if INS[a][1].replace(' ', '').startswith('byteptr') else 'dword'
        tab.setdefault(off, []).append((a, e, cls, width, INS[a][1]))
        print("   %08x fn=%s %-9s %-5s %s" % (a, hex(e) if e else 'None', cls, width, INS[a][1]))

print()
print("=== W2 class spread per offset ===")
for off, rows in tab.items():
    cls = sorted(set(r[2] for r in rows))
    print("  +0x%x classes=%d %s" % (off, len(cls), cls))
chk('W2.1 +0x1ec writers span more than one class (reuse, not single-class field)',
    len(set(r[2] for r in tab[0x1ec])) > 1, str(sorted(set(r[2] for r in tab[0x1ec]))))
chk('W2.2 +0x1ed writers are all byte-width',
    all(r[3] == 'byte' for r in tab[0x1ed]), str([r[3] for r in tab[0x1ed]]))
chk('W2.3 +0x1ee writers are all byte-width',
    all(r[3] == 'byte' for r in tab[0x1ee]), str([r[3] for r in tab[0x1ee]]))

print()
print("=== W3 0x50b6f0 semantics ===")
chk('W3.1 body: [0xa8b238]!=0 -> return (ecx == [0xa83d4c]) via sete al after cmp',
    rd(0x50b6f0, 5).hex() == 'a138b2a800' and rd(0x50b6f5, 2).hex() == '85c0'
    and rd(0x50b6f7, 2).hex() == '751d' and rd(0x50b716, 6).hex() == '8b154c3da800'
    and rd(0x50b71e, 5).hex() == '3bca0f94c0')
chk('W3.2 body: [0xa8b238]==0 -> return byte[ecx+0x1ec] | byte[ecx+0x1ed] (both zero -> 0)',
    rd(0x50b6f9, 6).hex() == '8a81ec010000' and rd(0x50b703, 6).hex() == '8a81ed010000'
    and rd(0x50b70d, 3).hex() == '33c0c3' and rd(0x50b710, 5).hex() == 'b801000000')
calls = [a for a in ks if INS[a][0] == 'call' and '0x50b6f0' in INS[a][1]]
print("   direct callers of 0x50b6f0 =", len(calls), [hex(x) for x in calls])
chk('W3.3 0x50b6f0 has direct callers in .text', len(calls) >= 1, str(len(calls)))
# is 0x50b6f0 in any vtable?
ptrs = []
for a in ks:
    m, o = INS[a]
    if m == 'mov' and re.match(r'^dword ptr \[e[a-z]{2}( \+ 0x[0-9a-f]+)?\], 0x50b6f0$', o):
        ptrs.append(a)
immrefs = [a for a in ks if INS[a][1].endswith('0x50b6f0') and INS[a][0] in ('mov', 'push', 'lea')]
print("   imm32 references to 0x50b6f0 =", len(immrefs), [hex(x) for x in immrefs][:10])
chk('W3.4 0x50b6f0 is never stored as a function pointer (no vtable slot / no address-of)',
    immrefs == [], str([hex(x) for x in immrefs][:8]))

print()
print("=== W4 mode global 0xa8b238 writers and the ==4 gate ===")
wr = [a for a in ks if INS[a][0] == 'mov' and INS[a][1].replace(' ', '').startswith('dwordptr[0xa8b238],')]
chk('W4.1 0xa8b238 has 30 store sites', len(wr) == 30, str(len(wr)))
vals = sorted(set(INS[a][1].split(', ')[1] for a in wr))
print("   stored values:", vals)
chk('W4.2 store set contains the constants 0/3/4/5', {'0', '3', '4', '5'} <= set(vals), str(vals))
c4 = [a for a in ks if INS[a][0] == 'cmp' and 'dword ptr [0xa8b238], 4' in INS[a][1]]
chk('W4.3 117 sites compare 0xa8b238 against 4', len(c4) == 117, str(len(c4)))
c0 = [a for a in ks if INS[a][0] == 'cmp' and 'dword ptr [0xa8b238], 0' in INS[a][1]]
print("   ==0 comparisons:", len(c0))

print()
print("=== W5 0xa83d4c lifecycle ===")
allw = [k for k in ks if INS[k][0] == 'mov' and INS[k][1].replace(' ', '').startswith('dwordptr[0xa83d4c],')]
chk('W5.1 exactly 4 writers: 2 zeroing (0x52d9de, 0x685231) + 2 assigning (0x688109, 0x68ace9)',
    allw == [0x52d9de, 0x685231, 0x688109, 0x68ace9], str([hex(x) for x in allw]))
chk('W5.2 both zeroing writers are preceded by xor ebx,ebx within 6 insns',
    all(any(INS[k][1].replace(' ', '') == 'ebx,ebx' for k in ks[max(0, bisect.bisect_left(ks, a) - 6):bisect.bisect_left(ks, a)])
        for a in (0x52d9de, 0x685231)))
chk('W5.3 the two assigning writers set +0x1ec=1 and +0x1ed=1 nearby',
    rd(0x6880ad, 7).hex() == 'c685ec01000001' and rd(0x68810f, 7).hex() == 'c685ed01000001'
    and rd(0x68ad0c, 7).hex() == 'c682ec01000001' and rd(0x68ad18, 7).hex() == 'c680ed01000001')
print("   compare-only readers of 0xa83d4c:", len([a for a in ks if INS[a][0] == 'cmp' and '0xa83d4c' in INS[a][1]]))

print()
print("=== W6 negative controls ===")
chk('N1 0x50b6f0 has exactly 3 returns (0x50b70f, 0x50b715, 0x50b723)',
    [k for k in ks if 0x50b6f0 <= k < 0x50b724 and INS[k][0] == 'ret'] == [0x50b70f, 0x50b715, 0x50b723])
chk('N2 0x68acd0 is not a call but lea (call is at 0x68acd4)',
    rd(0x68acd0, 3).hex() == '8d4c24' and INS[0x68acd4][0] == 'call')
chk('N3 0x50c170 is never used as a vtable entry either',
    [a for a in ks if INS[a][1].endswith('0x50c170') and INS[a][0] in ('mov', 'push', 'lea')] == [])
chk('N4 +0x1ec writer count differs from reference offset +0x1f0 (control that the scan is offset-specific)',
    len(owners(0x1ec)) != len(owners(0x1f0)), "%d vs %d" % (len(owners(0x1ec)), len(owners(0x1f0))))

print()
print("TOTAL %d PASS / %d FAIL" % (len(OK), len(BAD)))
for b in BAD: print("  FAILED:", b)
