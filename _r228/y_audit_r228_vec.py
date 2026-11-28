# R228-AUDIT (v2, read-only): VectorClass / DynamicVectorClass vftables, 0x6f06e0 reach
import sys, struct, re, time, hashlib
sys.path.insert(0, '_r227')
import lib_pe as L
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

T0 = time.time()
md = Cs(CS_ARCH_X86, CS_MODE_32)
D = L.DATA; IMG = L.IMAGEBASE; VA0 = L.TEXT_VA0; VA1 = L.TEXT_VA1; TLEN = VA1 - VA0
def f2o(v): return L.f2o(v)
def u32(v): return struct.unpack_from('<I', D, f2o(v))[0]
def u8(v): return D[f2o(v)]
def rb(v, n): return D[f2o(v):f2o(v) + n]
def sec(v):
    try: return L.sec_of(v)
    except Exception: return None
def o2va(off):
    for n, sva, vs, raw, rs in L.SECS:
        if rs and raw <= off < raw + rs: return IMG + sva + (off - raw)
    return None
def dis(va, nret=1, n=0x200, stop_at_ret=True):
    out = []; r = 0
    for i in md.disasm(rb(va, n), va):
        out.append((i.address, i.size, i.mnemonic, i.op_str, i.bytes.hex()))
        if stop_at_ret and i.mnemonic.startswith('ret'):
            r += 1
            if r >= nret: break
    return out
def jump_targets(va, nret=1, n=0x200):
    """instruction starts reached by forward decode from va until nret rets (exclusive of pad after)"""
    out = []; prev_end = None
    for i in md.disasm(rb(va, n), va):
        out.append((i.address, i.size, i.mnemonic, i.op_str, i.bytes.hex()))
        if i.mnemonic.startswith('ret'):
            if sum(1 for x in out if x[2].startswith('ret')) >= nret: break
    return out
def show(ins): return ' | '.join('%x:%s %s' % (a, m, o) for a, s, m, o, b in ins)
def hexat(va, n): return rb(va, n).hex()
def imm_of(op):
    m = re.search(r'0x([0-9a-f]+)$', op)
    return int(m.group(1), 16) if m else None
def calls_to(ins, tgt): return [a for a, s, m, o, b in ins if m == 'call' and imm_of(o) == tgt]
def body_len(va, n=0x400):
    """body = insns from va until a ret whose successor bytes are >=2 nop pad (own function only)"""
    ins = []
    for i in md.disasm(rb(va, n), va):
        ins.append((i.address, i.size, i.mnemonic, i.op_str, i.bytes.hex()))
        if i.mnemonic.startswith('ret'):
            nx = i.address + i.size
            if rb(nx, 2) == b'\x90\x90' or rb(nx, 1) == b'\xcc':
                break
        if len(ins) > 400: break
    end = ins[-1][0] + ins[-1][1] if ins else va
    return ins, end
V = {}
def setv(k, ok, note=''):
    V[k] = ('PASS' if ok == 1 else ('PARTIAL' if ok == 0.5 else 'FAIL'), note)
def lines(): print('-' * 100)

print('sha256 ' + hashlib.sha256(D).hexdigest())
lines()
# ---------------- A ----------------
print('== A ==')
def dwords(v, n=8): return [(v + 4 * i, u32(v + 4 * i), sec(u32(v + 4 * i))) for i in range(n)]
def colinfo(cv):
    sig, off, cd, ptd, pchd = u32(cv), u32(cv + 4), u32(cv + 8), u32(cv + 12), u32(cv + 16)
    try:
        b = rb(ptd + 8, 64); nm = b.split(b'\x00')[0].decode('latin1')
    except Exception as e: nm = 'ERR:%s' % e
    return dict(sig=sig, mdisp=off, cd=cd, ptd=ptd, pchd=pchd,
                s_ptd=sec(ptd), s_pchd=sec(pchd), name=nm)
for tag, base in (('A1', 0x7ed480), ('A2', 0x7ed9bc)):
    dw = dwords(base)
    n7 = sum(1 for x in dw[:7] if x[2] == '.text')
    b7 = dw[7]
    print('%s base=%x first7_in_text=%d secs=%s  dword8@%x=%x sec=%s'
          % (tag, base, n7, [x[2] for x in dw[:7]], b7[0], b7[1], b7[2]))
    print('   slots: ' + ' '.join('%x, ' .rstrip() % 0 + '' for _ in []) if False else
          '   slots: ' + ' '.join('[%d]%x' % (i, x[1]) for i, x in enumerate(dw[:7])))
    setv(tag, 1 if (n7 == 7 and b7[2] != '.text') else 0,
         '7/7 .text, 8th=%x sec=%s' % (b7[1], b7[2]))
for tag, base, expect, nm_expect in (
        ('A3/A4', 0x7ed480, 0x8055e0, 'VectorClass'),
        ('A3/A5', 0x7ed9bc, 0x805b10, 'DynamicVectorClass')):
    pre = base - 4
    pv = u32(pre); ps = sec(pv)
    print('%s pred_dword@%x=%x sec=%s expected=%x' % (tag, pre, pv, ps, expect))
    ci = colinfo(pv)
    want = '.?AV?$%s@PAVCellClass@@@@' % nm_expect
    valid = (ci['sig'] in (0, 1, 2) and ci['cd'] == 0 and ci['s_ptd'] == '.data'
             and ci['s_pchd'] == '.rdata')
    print('   COL@%x sig(+0)=%d mdisp(+4)=%d cd(+8)=%d pTD(+12)=0x%x(%s) pCHD(+16)=0x%x(%s)'
          % (pv, ci['sig'], ci['mdisp'], ci['cd'], ci['ptd'], ci['s_ptd'], ci['pchd'], ci['s_pchd']))
    print('   TD name=%r  want=%r  match=%s  COL_valid=%s'
          % (ci['name'], want, ci['name'] == want, valid))
    a3ok = (pv == expect and ps == '.rdata')
    print('   A3[%s] pred_dword@%x=%x sec=%s want=%x ok=%s' % (tag, pre, pv, ps, expect, a3ok))
    V.setdefault('A3', [])
    V['A3'] = V['A3'] + [(a3ok, '%s pred@%x=%x' % (tag, pre, pv))]
    setv(tag.split('/')[1], 1 if (valid and ci['name'] == want) else 0,
         'sig=%d cd=%d TD name match=%s' % (ci['sig'], ci['cd'], ci['name'] == want))
    setv('A6', 1 if ci['mdisp'] == 0 else 0, '%s mdisp=%d' % (tag, ci['mdisp']))
print('A dumps 0x7ed470..0x7ed4a0: ' + ' '.join('%x' % u32(0x7ed470 + 4 * i) for i in range(12)))
print('A dumps 0x7ed9ac..0x7ed9dc: ' + ' '.join('%x' % u32(0x7ed9ac + 4 * i) for i in range(12)))
a7ok = True
for a in (0x7ed478, 0x7ed9b4):
    sig, off, cd, ptd, pchd = u32(a), u32(a + 4), u32(a + 8), u32(a + 12), u32(a + 16)
    ok = (sig in (0, 1, 2)) and cd == 0 and sec(ptd) == '.data' and sec(pchd) == '.rdata'
    a7ok &= (not ok)
    print('A7 @%x asCOL sig=%x mdisp=%x cd=%x pTD=%x(%s) pCHD=%x(%s) valid_COL=%s'
          % (a, sig, off, cd, ptd, sec(ptd), pchd, sec(pchd), ok))
setv('A7', 1 if a7ok else 0, 'both non-COL (.text code/const dwords)')
V['A3'] = [(all(o for o, n in V['A3']), ' + '.join(n for o, n in V['A3']))]
print('A7 nearest true COLs: ' + ' '.join('%x->%x' % (v, u32(v)) for v in (0x7ed47c, 0x7ed9b8)))
lines()
# ---------------- B ----------------
print('== B ==')
T1 = [u32(0x7ed480 + 4 * i) for i in range(7)]
T2 = [u32(0x7ed9bc + 4 * i) for i in range(7)]
print('T1(0x7ed480): ' + ' '.join('%d:%x' % (i, v) for i, v in enumerate(T1)))
print('T2(0x7ed9bc): ' + ' '.join('%d:%x' % (i, v) for i, v in enumerate(T2)))
same = [i for i in range(7) if T1[i] == T2[i]]
diff = [i for i in range(7) if T1[i] != T2[i]]
print('B1 same=%s (%s) diff=%s' % (same, [hex(T1[i]) for i in same], diff))
setv('B1', 1 if same == [1, 6] and diff == [0, 2, 3, 4, 5] else 0, 'same=[1,6]')
uniq = sorted(set(T1 + T2))
print('B2 unique=%d %s' % (len(uniq), [hex(x) for x in uniq]))
setv('B2', 1 if len(uniq) == 12 else 0, '12 distinct')
lines()
# ---------------- global sweep ----------------
TARGETS = set(uniq) | {0x6f06e0}
reach = {t: [] for t in TARGETS}
seen = {t: 0 for t in TARGETS}
seg = D[f2o(VA0): f2o(VA0) + TLEN]
CH = 0x10000; ninstr = 0; starts = set()
for base in range(0, len(seg), CH):
    chunk = seg[base: base + CH + 16]; cva = VA0 + base
    cend = min(len(seg) - base, CH); pos = 0
    while pos < cend:
        lp = pos; stop = False
        for i in md.disasm_lite(chunk[pos:pos + 0x2000], cva + pos):
            a = i[0]
            if a - cva >= cend: lp = cend; stop = True; break
            ninstr += 1; lp = a - cva + i[1]
            if a in TARGETS: seen[a] += 1
            if i[2] in ('call', 'jmp'):
                t = imm_of(i[3])
                if t is not None and t in reach: reach[t].append((i[2], a))
        if stop: break
        pos = lp if lp > pos else pos + 1
print('SWEEP .text insns=%d (%.1fs)' % (ninstr, time.time() - T0))
bad = 0
for t in uniq:
    fwd = dis(t, nret=1, n=64)
    ok = len(fwd) > 0 and seen[t] > 0
    bad += 0 if ok else 1
    print('   B3 %x sweep_start=%d fwd_ok=%s first=%s' %
          (t, seen[t], len(fwd) > 0, ('%s %s' % (fwd[0][2], fwd[0][3])) if fwd else 'BAD'))
setv('B3', 1 if bad == 0 else 0, 'bad=%d' % bad)
lines()
# ---------------- C ----------------
print('== C ==')
c1ok = True; c1ret2 = True; C1RETS = []
for v in (0x589060, 0x5ad570):
    ins, end = body_len(v)
    nc = len(calls_to(ins, 0x7c8b3d))
    t1 = [(hex(x[0]), x[3]) for x in ins if x[2] == 'test' and re.search(r', 1$', x[3])]
    rets = [x[3] for x in ins if x[2].startswith('ret')]
    print('C1 %x body=%x..%x ninsn=%d calls_7c8b3d=%d test_imm1=%s ret_count=%d ret_op=%s'
          % (v, v, end - 1, len(ins), nc, t1, len(rets), rets))
    print('   %s' % show(ins))
    print('   C1 counts: calls_7c8b3d=%d test_imm1=%d ret_terminators=%d %s'
          % (nc, len(t1), len(rets), rets))
    c1ok &= (nc == 2 and len(t1) >= 1 and rets == ['4'])
    C1RETS.append(len(rets)); c1ret2 &= (len(rets) == 2)
setv('C1', 1 if (c1ok and c1ret2) else (0.5 if c1ok else 0),
     'call 0x7c8b3d x2 OK, test al,1 OK, ret4 body=%s -> %s'
     % (C1RETS, 'PASS' if (c1ok and c1ret2) else 'DISAGREE: 每条体仅 1 条 ret 4, 非两条'))
c2ok = True
for v in (0x589d90, 0x5ac5a0):
    ins, end = body_len(v)
    cl = calls_to(ins, 0x7c8b3d)
    z = [(hex(x[0]), x[3]) for x in ins if x[2].startswith('mov') and '[esi + 4]' in x[3] and x[0] > v]
    print('C2 %x body=%x..%x ninsn=%d call_7c8b3d=%s zero_[esi+4]=%s' %
          (v, v, end - 1, len(ins), [hex(a) for a in cl], z))
    c2ok &= (len(cl) == 1 and len(z) >= 1)
setv('C2', 1 if c2ok else 0, 'both: 1x call 0x7c8b3d + [esi+4]=0')
i10a = body_len(0x589d90)[0]; i10b = body_len(0x5ac5a0)[0]
h10a = [x for x in i10a if '+ 0x10]' in x[3]]
h10b = [x for x in i10b if '+ 0x10]' in x[3]]
print('C3 0x589d90 body [esi+0x10] refs=%d %s' % (len(h10a), show(h10a)))
print('C3 0x5ac5a0 body [esi+0x10] refs=%d %s' % (len(h10b), show(h10b)))
setv('C3', 1 if (len(h10a) == 0 and len(h10b) == 1 and 'ebx' in h10b[0][3].split(',')[1]) else 0,
     '589d90:0 refs, 5ac5a0:1 write (ebx=0)')
c4ok = True
for v in (0x589ce0, 0x5ad010):
    ins, end = body_len(v)
    lea = [x for x in ins if x[2] == 'lea' and 'ebp*4' in x[3]]
    cl = calls_to(ins, 0x7c8e17)
    print('C4 %x ninsn=%d lea_ebp*4=%s call_7c8e17=%s' %
          (v, len(ins), show(lea), [hex(a) for a in cl]))
    c4ok &= (len(lea) >= 1 and len(cl) >= 1)
setv('C4', 1 if c4ok else 0, 'both lea eax,[ebp*4] + call 0x7c8e17')
i1, e1 = body_len(0x589e00); i2, e2 = body_len(0x5ac5d0)
def norm(ins):
    return [(m, re.sub(r'0x[0-9a-f]+$', '<T>', o) if m.startswith('j') else o) for a, s, m, o, b in ins]
n1, n2 = norm(i1), norm(i2)
print('C5 0x589e00 %x..%x n=%d | 0x5ac5d0 %x..%x n=%d | bytes=%d/%d | norm_equal=%s'
      % (0x589e00, e1 - 1, len(i1), 0x5ac5d0, e2 - 1, len(i2), e1 - 0x589e00, e2 - 0x5ac5d0, n1 == n2))
print('   L1 %s' % show(i1)); print('   L2 %s' % show(i2))
setv('C5', 1 if (n1 == n2 and len(i1) == len(i2) and (e1 - 0x589e00) == (e2 - 0x5ac5d0)) else 0,
     'identical modulo jcc target; (arg-[ecx+4])>>2')
c6ok = True
for v, want in ((0x589dc0, 8), (0x5ad0c0, 0x10)):
    ins, end = body_len(v)
    f8 = [x for x in ins if '[ecx + 8]' in x[3]]
    f10 = [x for x in ins if '[ecx + 0x10]' in x[3]]
    print('C6 %x body=%x..%x ninsn=%d [ecx+8]refs=%s [ecx+0x10]refs=%s'
          % (v, v, end - 1, len(ins), show(f8), show(f10)))
    ok = (len(f10) > 0 and len(f8) == 0) if want == 0x10 else (len(f8) > 0 and len(f10) == 0)
    c6ok &= ok
    print('   full: %s' % show(ins))
setv('C6', 1 if c6ok else 0, '589dc0 bound=[ecx+8], 5ad0c0 bound=[ecx+0x10]')
i7, e7 = body_len(0x588ef0)
print('C7 0x588ef0 %s  bytes=%s' % (show(i7), hexat(0x588ef0, e7 - 0x588ef0)))
want7 = ['mov eax, dword ptr [ecx + 4]', 'mov ecx, dword ptr [esp + 4]',
         'mov eax, dword ptr [eax + ecx*4]', 'ret 4']
setv('C7', 1 if [(x[2] + ' ' + x[3]) for x in i7] == want7 else 0, 'exact 4-insn form')
tot = sum(len(reach[t]) for t in uniq)
raw12 = []
for x in range(len(seg) - 4):
    if seg[x] in (0xe8, 0xe9):
        rel = struct.unpack_from('<i', seg, x + 1)[0]
        if (VA0 + x) + 5 + rel in uniq: raw12.append((hex(VA0 + x), hex((VA0 + x) + 5 + rel), 'call' if seg[x] == 0xe8 else 'jmp'))
print('C8 raw e8/e9 brute-force control hits=%d %s' % (len(raw12), raw12))
for t in uniq: print('C8 %x hits=%d %s' % (t, len(reach[t]), reach[t]))
setv('C8', 1 if tot == 0 else 0, 'total direct call/jmp = %d' % tot)
lines()
# ---------------- D ----------------
print('== D ==')
def occ(val):
    pat = struct.pack('<I', val); out = []; i = D.find(pat)
    while i != -1: out.append(i); i = D.find(pat, i + 1)
    return out
def immpos(va):
    val = u32(va)
    for k in range(1, 11):
        s = va - k
        try: ins = next(md.disasm(rb(s, 16), s))
        except StopIteration: continue
        if s + ins.size == va + 4 and ins.mnemonic.startswith('mov') and ('0x%x' % val) in ins.op_str:
            return (k, s, ins.mnemonic + ' ' + ins.op_str, ins.bytes.hex())
    return None
allimm = 0; allok = 0
for tag, val, expect in (('D1', 0x7ed480, 14), ('D2', 0x7ed9bc, 5)):
    offs = occ(val); intext = []; non = []
    for o in offs:
        v = o2va(o); s = sec(v) if v else None
        (intext if s == '.text' else non).append((v, s))
    oks = [(hex(v), immpos(v)) for v, s in intext]
    good = [x for x in oks if x[1]]
    print('%s dword %x occ=%d in_text=%d non_text=%s expect=%d' % (tag, val, len(offs), len(intext), non, expect))
    print('   text VAs: %s' % [hex(v) for v, s in intext])
    print('   imm32-of-mov: %d/%d  %s' % (len(good), len(intext),
          ' '.join('%s:%s' % (v, r[2]) for v, r in oks)))
    allimm += len(intext); allok += len(good)
    setv(tag, 1 if (len(offs) == expect and len(intext) == len(offs)) else 0,
         'occ=%d all .text' % len(offs))
setv('D3', 1 if (allimm == 19 and allok == 19) else 0, '%d/%d imm32-of-mov' % (allok, allimm))
b1 = hexat(0x763313, 6); b2 = hexat(0x7632eb, 6)
print('D4 @763313=%s  @7632eb=%s' % (b1, b2))
print('   dis ctx: %s' % show([x for x in dis(0x7632d0, nret=1, n=0x60)]))
setv('D4', 1 if (b1 == 'c706bcd97e00' and b2 == 'c70680d47e00') else 0, '%s / %s' % (b2, b1))
b5a = hexat(0x763319, 7); b5b = hexat(0x763320, 7)
print('D5 @763319=%s  @763320=%s' % (b5a, b5b))
setv('D5', 1 if (b5a == 'c746140a000000' and b5b == 'c7461000000000') else 0, '[esi+0x14]=0xa, [esi+0x10]=0')
print('D6 ctx(from verified boundary 0x75e9e7): %s' % show(dis(0x75e9e7, nret=0, n=0x60)))
d6a = hexat(0x75e9fe, 10); d6b = hexat(0x75ea25, 10)
print('D6 @75e9fe=%s  @75ea25=%s  delta=0x%x' % (d6a, d6b, 0x75ea25 - 0x75e9fe))
setv('D6', 1 if (d6a == 'c786f0010000' + '80d47e00' and d6b == 'c786f0010000' + 'bcd97e00'
                 and 0x75ea25 - 0x75e9fe == 0x27) else 0, 'imm=0x7ed480 / 0x7ed9bc, delta 0x27')
d7a = hexat(0x75e9e7, 7); d7b = hexat(0x75e9f1, 7); d7c = hexat(0x75e9f8, 6)
print('D7 @75e9e7=%s  @75e9f1=%s  @75e9f8=%s' % (d7a, d7b, d7c))
setv('D7', 1 if (d7a == 'c786f801000005' and d7b == 'c686fc01000001' and d7c == '889efd010000') else 0,
     '[esi+0x1f8]=5, byte[esi+0x1fc]=1, byte[esi+0x1fd]=bl')
d8 = hexat(0x7c8b3d, 11)
print('D8 @7c8b3d=%s  dis=%s' % (d8, show(dis(0x7c8b3d, nret=1, n=32))))
setv('D8', 1 if d8 == 'ff742404e8a208000059c3' else 0, d8)
d9 = hexat(0x7c8e17, 14)
print('D9 @7c8e17=%s  dis=%s' % (d9, show(dis(0x7c8e17, nret=1, n=32))))
setv('D9', 1 if d9 == '6a01ff742408e8200600005959c3' else 0, d9)
lines()
# ---------------- E ----------------
print('== E ==')
print('E1 bytes 0x6f06d8..0x6f06e8: %s' % hexat(0x6f06d8, 0x10))
print('E1 prev-insn dis 0x6f06c8..: %s' % show(dis(0x6f06c8, nret=1, n=0x20)))
prevok = (u8(0x6f06df) == 0x90)
print('E1 byte@6f06df=%02x (nop pad); byte@6f06e0=%02x' % (u8(0x6f06df), u8(0x6f06e0)))
setv('E1', 1 if prevok else 0, 'preceded by 0x90 pad at 6f06d9..6f06df')
cl = sorted(a for k, a in reach[0x6f06e0] if k == 'call')
print('E2 call sites=%d %s' % (len(cl), [hex(x) for x in cl]))
setv('E2', 1 if cl == [0x6c2551, 0x6f198a, 0x6f1a70] else 0, '3 sites')
jm = [a for k, a in reach[0x6f06e0] if k == 'jmp']
print('E3 jmp sites=%d %s' % (len(jm), [hex(x) for x in jm]))
setv('E3', 1 if len(jm) == 0 else 0, '0')
off = occ(0x6f06e0)
print('E4 raw dword 0x6f06e0 occurrences=%d' % len(off))
setv('E4', 1 if len(off) == 0 else 0, '0')
bf = []
for x in range(len(seg) - 4):
    if seg[x] in (0xe8, 0xe9):
        rel = struct.unpack_from('<i', seg, x + 1)[0]
        if (VA0 + x) + 5 + rel == 0x6f06e0: bf.append((hex(VA0 + x), 'call' if seg[x] == 0xe8 else 'jmp'))
print('E5 raw e8/e9 brute force hits=%d %s' % (len(bf), bf))
setv('E5', 1 if sorted(int(a, 16) for a, k in bf) == cl else 0, 'brute == sweep (3)')
ins, eb = body_len(0x6f06e0, n=0x600)
print('E0 body 0x6f06e0..0x%x ninsn=%d' % (eb - 1, len(ins)))
st = [x for x in ins if any(('[esi + 0x%x]' % k) in x[3] for k in range(0xf0, 0xf8))]
srcregs = [x[3].split(', ')[-1] for x in st]
print('E6 stores=%d seq=%s' % (len(st), srcregs))
print('   %s' % show(st))
setv('E6', 1 if srcregs == ['al', 'bl', 'bl', 'bl', 'bl', 'al', 'bl', 'bl'] else 0, str(srcregs))
e7 = [(hex(x[0]), x[3]) for x in ins if x[2].startswith('mov') and 0x6f07fd <= x[0] <= 0x6f0817 and '[esi' in x[3]]
print('E7 %s' % e7)
print('   bytes 0x6f07fd..0x6f0818: %s' % hexat(0x6f07fd, 0x1b))
want7 = [('0x6f07fd', 'dword ptr [esi], 0x7f47d0'), ('0x6f0803', 'dword ptr [esi + 4], 0x7f47b4'),
         ('0x6f080a', 'dword ptr [esi + 8], 0x7f47ac'), ('0x6f0811', 'dword ptr [esi + 0xc], 0x7f47a4')]
setv('E7', 1 if e7 == want7 else 0, '4 stores exact order')
e8 = [(hex(x[0]), x[3]) for x in ins if x[2].startswith('mov') and ('[esi + 0xec]' in x[3] or '[esi + 0xb4]' in x[3])]
print('E8 %s' % e8)
print('   bytes 0x6f076b: %s   bytes 0x6f07c3: %s' % (hexat(0x6f076b, 10), hexat(0x6f07c3, 10)))
setv('E8', 1 if (('0x6f07c3', 'dword ptr [esi + 0xec], 9') in e8 and
                 ('0x6f076b', 'dword ptr [esi + 0xb4], 7') in e8) else 0, 'b4=7, ec=9')
lines()
# ---------------- SUMMARY ----------------
order = ['A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7',
         'B1', 'B2', 'B3',
         'C1', 'C2', 'C3', 'C4', 'C5', 'C6', 'C7', 'C8',
         'D1', 'D2', 'D3', 'D4', 'D5', 'D6', 'D7', 'D8', 'D9',
         'E1', 'E2', 'E3', 'E4', 'E5', 'E6', 'E7', 'E8']
print('== VERDICTS ==')
for k in order:
    ent = V.get(k, (0, 'NOT MEASURED'))
    if isinstance(ent, list):
        ok = ent[0][0]; note = ent[0][1]
    else:
        ok, note = ent
    st = ok if isinstance(ok, str) else ('PASS' if ok == 1 else ('PARTIAL' if ok == 0.5 else 'FAIL'))
    print('%s %s  %s' % (k, st, note))
cc = []
for k in order:
    ent = V.get(k)
    if ent is None: continue
    if isinstance(ent, list): ent = ent[0]
    ok = ent[0]
    cc.append(ok if isinstance(ok, str) else ('PASS' if ok == 1 else ('PARTIAL' if ok == 0.5 else 'FAIL')))
c = cc
print('SUMMARY PASS=%d PARTIAL=%d FAIL=%d  (total=%d, %.1fs)'
      % (c.count('PASS'), c.count('PARTIAL'), c.count('FAIL'), len(c), time.time() - T0))
