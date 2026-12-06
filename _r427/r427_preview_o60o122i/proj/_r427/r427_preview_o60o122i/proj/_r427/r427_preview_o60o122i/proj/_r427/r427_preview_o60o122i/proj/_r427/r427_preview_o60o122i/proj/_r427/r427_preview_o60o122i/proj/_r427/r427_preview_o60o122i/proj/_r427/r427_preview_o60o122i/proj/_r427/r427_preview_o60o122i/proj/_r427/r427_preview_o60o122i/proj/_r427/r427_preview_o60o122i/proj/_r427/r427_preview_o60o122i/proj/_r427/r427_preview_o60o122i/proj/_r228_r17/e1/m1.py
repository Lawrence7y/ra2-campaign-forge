"""R228 e1 assertion self-test: 35 independent assertions, 0 FAIL required."""
import sys, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L

P = F = 0
def ck(name, cond, got=None, want=None):
    global P, F
    if cond:
        P += 1
        print('PASS | %-62s | got=%s' % (name, got))
    else:
        F += 1
        print('FAIL | %-62s | got=%s want=%s' % (name, got, want))

def absaddrs(ins):
    out = []
    for a, sz, mn, op in ins:
        j = op.find('[0x')
        if j >= 0:
            k = op.find(']', j)
            if k > j:
                try:
                    out.append((a, int(op[j+1:k], 16)))
                except ValueError:
                    pass
    return out

r45 = L.extent(0x7d745b); a45 = r45[2]
r91 = L.extent(0x7d7491); a91 = r91[2]
r72 = L.extent(0x7c9b72); a72 = r72[2]

ck('A01 7d745b CFG count', len(a45) == 18, len(a45), 18)
ck('A02 7d745b extent', (r45[0], r45[1]) == (0x7d745b, 0x7d7491), [hex(x) for x in r45[:2]])
ck('A03 7d745b byte span', r45[1] - 0x7d745b == 54, r45[1]-0x7d745b, 54)
ck('A04 7d745b ret list', L.rets(a45) == [0x7d748c, 0x7d7490], [hex(x) for x in L.rets(a45)])
ck('A05 7d745b call count+form', L.calls(a45) == [(0x7d7475,'call','dword ptr [0x7e1184]')], [(hex(a),mn,op) for a,mn,op in L.calls(a45)])
ck('A06 7d745b first bytes', L.bytes_at(0x7d745b,8).hex() == '558bec81ec940000', L.bytes_at(0x7d745b,8).hex())
ck('A07 7d745b no bare global refs', L.global_refs(a45) == [], L.global_refs(a45), [])
ck('A08 7d745b b78564 absent', all(v != 0xb78564 for a,v in absaddrs(a45)))

for slot, name, hint in [(0x7e130c,'GetLocaleInfoA',284),(0x7e1184,'GetVersionExA',373)]:
    d = L.dword(slot)
    ok = (d is not None and not (d & 0x80000000) and
          L.u16(L.IMAGEBASE+d) == hint and L.cstr(L.IMAGEBASE+d+2) == name.encode())
    ck('B IAT %08x resolves %s' % (slot,name), ok, (hex(d), L.cstr(L.IMAGEBASE+d+2)), ('BY_RVA',name))
ck('B03 0x7e130c is RVA not ordinal', not (L.dword(0x7e130c) & 0x80000000), hex(L.dword(0x7e130c)))
ck('B04 IAT hintname VA = IB+rva', L.IMAGEBASE + L.dword(0x7e130c) == 0x810f0e, hex(L.IMAGEBASE+L.dword(0x7e130c)))

ck('C01 7d7491 CFG count', len(a91) == 87, len(a91), 87)
ck('C02 7d7491 extent', (r91[0],r91[1]) == (0x7d7491,0x7d7577), [hex(x) for x in r91[:2]])
ck('C03 7d7491 byte span', r91[1]-0x7d7491 == 230, r91[1]-0x7d7491, 230)
ck('C04 7d7491 single ret 0x7d74dc', L.rets(a91) == [0x7d74dc], [hex(x) for x in L.rets(a91)])
ck('C05 7d7491 first bytes', L.bytes_at(0x7d7491,8).hex() == '558bec5356576a1a', L.bytes_at(0x7d7491,8).hex())
push_pop = [(a,a2) for a,sz,mn,op in a91 for a2,sz2,mn2,op2 in a91
            if mn=='push' and mn2=='pop' and op=='0x1a' and op2=='edi']
ck('C06 push 0x1a / pop edi present', (0x7d7497,0x7d749b) in push_pop, push_pop)
ck('C07 7d7491 calls', [(hex(a),op) for a,mn,op in L.calls(a91)] == [('0x7d74d2','dword ptr [0x7e130c]'),('0x7d7562','0x7c91d0')], [(hex(a),op) for a,mn,op in L.calls(a91)])
ck('C08 7d7491 no b78564 ref', all(v != 0xb78564 for a,v in absaddrs(a91)))

caller = L.extent(0x7d6d2a)[2]
lines = [(hex(a),mn,op) for a,sz,mn,op in caller]
need = [('0x7d6d37','call','0x7d745b'),('0x7d6d40','mov','eax, dword ptr [0x7e130c]'),
        ('0x7d6d45','mov','dword ptr [0xb78564], eax'),
        ('0x7d6d4c','mov','dword ptr [0xb78564], 0x7d7491')]
ck('D01 caller lazy-init sequence', all(x in lines for x in need), [x for x in need if x in lines])
ck('D02 b78564 init read at 0x7d6d2d', ('0x7d6d2d','cmp','dword ptr [0xb78564], ebx') in lines)

ck('E01 7c9b72 CFG count', len(a72) == 59, len(a72), 59)
ck('E02 7c9b72 extent', (r72[0],r72[1]) == (0x7c9b72,0x7c9bfd), [hex(x) for x in r72[:2]])
ck('E03 7c9b72 byte span', r72[1]-0x7c9b72 == 139, r72[1]-0x7c9b72, 139)
ck('E04 7c9b72 single ret 0x7c9bfc', L.rets(a72) == [0x7c9bfc], [hex(x) for x in L.rets(a72)])
ck('E05 7c9b72 two calls to 0x7d1311', [(hex(a),op) for a,mn,op in L.calls(a72)] == [('0x7c9b89','0x7d1311'),('0x7c9bca','0x7d1311')], [(hex(a),op) for a,mn,op in L.calls(a72)])
grefs = [(hex(a),hex(v),mn) for a,mn,op,v in L.global_refs(a72)]
want_g = [('0x7c9b7a','0x87c79c','cmp'),('0x7c9b95','0x87c590','mov'),('0x7c9bbe','0x87c79c','cmp'),('0x7c9bd3','0x87c590','mov')]
ck('E06 7c9b72 global refs', grefs == want_g, grefs)
ck('E07 87c59a absent from 7c9b72', all(v != 0x87c59a for a,v in absaddrs(a72)), [hex(v) for a,v in absaddrs(a72)])
ck('E08 7c9b72 entry bytes', L.bytes_at(0x7c9b72,8).hex() == '535556578b7c2414', L.bytes_at(0x7c9b72,8).hex())

ck('F01 nonexistent 0x7d745a not in 7d745b', 0x7d745a not in [a for a,sz,mn,op in a45])
ck('F02 bad slot 0x7efff0 has no cstr', L.cstr(L.IMAGEBASE + L.dword(0x7efff0) + 2) is None, L.cstr(L.IMAGEBASE + L.dword(0x7efff0) + 2))
ck('F03 0x7d7491 not called by 7d745b', all(op != '0x7d7491' for a,mn,op in L.calls(a45)))
ck('F04 7c9b72 does not ref b78564', all(v != 0xb78564 for a,v in absaddrs(a72)))

ck('G01 PE sha256', hashlib.sha256(open(L.PE_PATH,'rb').read()).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

print('=== RESULT PASS=%d FAIL=%d ===' % (P,F))
sys.exit(0 if F == 0 else 1)
