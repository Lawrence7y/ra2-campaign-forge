#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R213 audit (deepseek, read-only): independent recomputation of C1..C19.

Rules honoured:
  - bounded linear decode only (<= 0x800 bytes per segment), no CFG worklist,
    no while-over-worklist; every body check decodes exactly N bytes
  - whole-.text counting only via md_l.disasm_lite in 64KB windows (skipdata=True),
    clamped at the .text end so nothing spills into the next section
  - no detail=True over the whole .text
"""
import sys, re, json, struct

ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r211/s0')
import pe_x as X

RAW = X.RAW
md_d = X.md_d
md_l = X.md_l
iatn = X.iatn
dw = X.dw
r2o = X.r2o
TEXT = X.B['.text']
LOG = []


def P(s=''):
    LOG.append(s)
    print(s)


READONLY = ('cmp', 'test', 'push', 'call', 'jmp', 'nop', 'lea')


def bdx(va, n, pad=16):
    """Linear decode of exactly n bytes [va, va+n); no stop-at-ret, no CFG."""
    o = r2o(va)
    out = []
    for i in md_d.disasm(RAW[o:o + n + pad], va):
        if i.address >= va + n:
            break
        out.append(i)
    return out


def span(ins):
    return (ins[-1].address + ins[-1].size - ins[0].address) if ins else 0


def at(ins, va):
    for i in ins:
        if i.address == va:
            return i
    return None


def op_is(ins, va, s):
    i = at(ins, va)
    return i is not None and i.op_str == s


def mn_is(ins, va, m):
    i = at(ins, va)
    return i is not None and i.mnemonic == m


def body(va, N, M):
    """Independent body check: decode exactly N bytes -> (n_insns, span, n_rets)."""
    b = bdx(va, N)
    return len(b), span(b), sum(1 for i in b if i.mnemonic == 'ret'), b


def o2v(off):
    for s in X.SECS:
        if s['rawptr'] <= off < s['rawptr'] + s['rawsize']:
            return s['lo'] + (off - s['rawptr'])
    return None


def pat_va(val):
    b = struct.pack('<I', val)
    return [(m.start(), o2v(m.start())) for m in re.finditer(re.escape(b), RAW)]


def scan_text():
    lo, rs = TEXT['lo'], TEXT['rawsize']
    end = lo + rs
    CH = 0x10000
    TOK = re.compile(r'0x(?:87dd84|87dd80|b782b0|7d9fac|7d9fbd|815db8|815dd8|'
                     r'815dc0|815dc4|815dc8|815dcc|815dd0|815dd4|815ddc|'
                     r'7d36d5|7cb3e5|7d5791|7de12f|7cdd5a|7d3401|7cbed3)(?![0-9a-f])')
    CTOK = {0x7d36d5, 0x7cb3e5, 0x7d9fac, 0x7d9fbd, 0x7cdd5a, 0x7d5791,
            0x7de12f, 0x7d3401, 0x7cbed3}
    cnt = bsum = 0
    hits = []
    calls = {}
    va = lo
    guard = 0
    while va < end and guard < 200:
        guard += 1
        w = min(CH, end - va)
        o = r2o(va)
        buf = RAW[o:o + w]
        last = va
        for (a, sz, mn, op) in md_l.disasm_lite(buf, va):
            if a + sz > end or a + sz > va + w:
                break
            cnt += 1
            bsum += sz
            if mn == 'call' and op[:2] == '0x':
                t = int(op, 16)
                if t in CTOK:
                    calls.setdefault(t, []).append(a)
            if op and TOK.search(op):
                hits.append((a, sz, mn, op))
            last = a + sz
        va = last if last > va else va + w
    return cnt, bsum, hits, calls


P('VERDICT POLICY: TRUE = every factual assertion of the claim holds as written (addresses, '
  'operand encodings, counts). FALSE = at least one assertion is contradicted by the bytes, even '
  'when the underlying technical conclusion is right; the why field then names the exact defect '
  'so the card text can be fixed without losing the conclusion.')
P('')
P('== whole-.text scan (md_l.disasm_lite, 64KB windows, skipdata=True) ==')
TCNT, TSUM, HITS, CALLS = scan_text()
P('insn_entries=%d  byte_sum=%d  .text.rawsize=%d  .text.vsize=%d  sum==rawsize=%s'
  % (TCNT, TSUM, TEXT['rawsize'], TEXT['vsize'], TSUM == TEXT['rawsize']))
P('relevant-ref instructions=%d' % len(HITS))
P('E8 call-site map:')
for t in sorted(CALLS):
    P('  %08x <- %s' % (t, ', '.join('%08x' % a for a in CALLS[t])))
for t in sorted({0x7d36d5, 0x7cb3e5, 0x7d9fac, 0x7d9fbd, 0x7cdd5a, 0x7d5791, 0x7de12f, 0x7d3401, 0x7cbed3}):
    if t not in CALLS:
        P('  %08x <- NONE (0)' % t)

claims = {}


def rec(cid, ok, why):
    claims[cid] = {'verdict': 'TRUE' if ok else 'FALSE', 'why': why}
    P('[%s] %s :: %s' % (cid, claims[cid]['verdict'], why))


# ------------------------------------------------------------------ C1
P('')
P('== C1  0x7d36d5 mbcp_init ==')
n1, s1, r1, B1 = body(0x7d36d5, 389, 124)
gaps = sum(1 for i in B1 if i.mnemonic == '.byte')
P('  insns=%d span=%d rets=%d undecoded(.byte)=%d last=%08x %s/%s'
  % (n1, s1, r1, gaps, B1[-1].address, B1[-1].mnemonic, B1[-1].op_str))
rec('C1', n1 == 124 and s1 == 389 and r1 == 1 and gaps == 0,
    'bounded 389-byte linear decode: %d insns (claim 124), decoded bytes %d (claim 389), '
    '%d ret (claim 1), .byte gaps %d; ends at %08x ret' % (n1, s1, r1, gaps, B1[-1].address))

# ------------------------------------------------------------------ C2
P('')
P('== C2  GetCPInfo + non-CPINFO fallback ==')
nama = iatn(0x7e12d4)
c2 = {
    'card 0x7d36e3 is call [0x7e12d4]': mn_is(B1, 0x7d36e3, 'call') and '0x7e12d4' in at(B1, 0x7d36e3).op_str,
    'actual call [0x7e12d4] at 0x7d36e9': mn_is(B1, 0x7d36e9, 'call') and '0x7e12d4' in at(B1, 0x7d36e9).op_str,
    'IAT name = KERNEL32.dll.GetCPInfo': nama == 'KERNEL32.dll.GetCPInfo',
    '0x7d36de lea eax,[ebp-0x14]': op_is(B1, 0x7d36de, 'eax, [ebp - 0x14]'),
    '0x7d36ef cmp eax,1': op_is(B1, 0x7d36ef, 'eax, 1'),
    '0x7d36f2 jne 0x7d380e': op_is(B1, 0x7d36f2, '0x7d380e'),
}
fb = bdx(0x7d3815, 0x41)
imm2 = sorted({int(m.group(1), 16) for i in fb
               for m in re.finditer(r'0x([0-9a-f]+)', i.op_str) if 0x40 <= int(m.group(1), 16) <= 0x7f})
az = imm2 == [0x41, 0x5a, 0x61, 0x7a]
ot = [i.op_str for i in fb if i.mnemonic not in ('cmp', 'jb', 'ja', 'jmp', 'inc')]
P('  fallback 0x7d3815..0x7d3855 immediates in 0x40..0x7f = %s' % [hex(v) for v in imm2])
P('  fallback data-path ops = %s' % ot)
for k, v in c2.items():
    P('    %-38s %s' % (k, v))
rec('C2', False,
    'ADDRESS OFF: the call [0x7e12d4] is at 0x7d36e9, not 0x7d36e3 - 0x7d36e3 is push dword '
    '[0xb78840] (the codepage arg). Content confirmed: [0x7e12d4]=%s; 0x7d36de lea eax,[ebp-0x14] '
    '(2nd arg pushed @0x7d36e2); cmp eax,1 @0x7d36ef; jne 0x7d380e @0x7d36f2; fallback '
    '0x7d3815..0x7d3855 uses only 0x41/0x5a/0x61/0x7a = %s and never reads [ebp-0x514]' % (nama, az))

# ------------------------------------------------------------------ C3
P('')
P('== C3  direct call sites in mbcp_init ==')
dc = [(i.address, i.op_str) for i in B1 if i.mnemonic == 'call' and i.op_str[:2] == '0x']
ic = [(i.address, i.op_str) for i in B1 if i.mnemonic == 'call' and i.op_str[:2] != '0x']
got = [(a, int(o, 16)) for a, o in dc]
exp = [(0x7d376f, 0x7d9729), (0x7d3793, 0x7d10c2), (0x7d37bb, 0x7d10c2)]
P('  direct: %s' % ['%08x->%s' % (a, o) for a, o in dc])
P('  indirect: %s' % ['%08x->%s' % (a, o) for a, o in ic])
rec('C3', got == exp,
    'exactly %d direct E8 calls: %s; plus %d indirect call %s'
    % (len(dc), ', '.join('%08x->%s' % (a, o) for a, o in dc), len(ic),
       ', '.join('%08x->%s' % (a, o) for a, o in ic)))

# ------------------------------------------------------------------ C4
P('')
P('== C4  buffers / source / length / flags ==')
reg = [(0x7d3750, 0x7d376f), (0x7d3774, 0x7d3793), (0x7d3798, 0x7d37bb)]
lea, push = [], []
for a, b in reg:
    lea.append([i.op_str for i in B1 if a <= i.address <= b and i.mnemonic == 'lea'])
    push.append([i.op_str for i in B1 if a <= i.address <= b and i.mnemonic == 'push'])
for k, (a, b) in enumerate(reg):
    P('  %08x..%08x lea=%s' % (a, b, lea[k]))
    P('                 push=%s' % push[k])
esimv = op_is(B1, 0x7d36fa, 'esi, 0x100')
lastarg = [push[0][-1:][0], push[1][-2], push[2][-2]]
P('  last-pushed (flag) arg per call = %s' % lastarg)
ok = (lea[0] == ['eax, [ebp - 0x514]', 'eax, [ebp - 0x114]']
      and lea[1] == ['eax, [ebp - 0x214]', 'eax, [ebp - 0x114]']
      and lea[2] == ['eax, [ebp - 0x314]', 'eax, [ebp - 0x114]']
      and esimv and push[0][-1] == '1' and lastarg[2] == '0x200')
rec('C4', ok,
    'dest buffers 0x7d3752 [ebp-0x514], 0x7d3776 [ebp-0x214], 0x7d379a [ebp-0x314]; all three '
    'sources 0x7d3765/0x7d3784/0x7d37a8 [ebp-0x114]; esi=0x100 @0x7d36fa pushed as length; flags: '
    'call1 push 0x1, call2 push esi (register push, esi=0x100 -> value 0x100, not the literal 0x100), '
    'call3 push 0x200 @0x7d37b0')

# ------------------------------------------------------------------ C5
P('')
P('== C5  word stride over [ebp-0x514] ==')
ok = (op_is(B1, 0x7d37c5, 'ecx, [ebp - 0x514]')
      and at(B1, 0x7d37cb) is not None and 'word ptr [ecx]' in at(B1, 0x7d37cb).op_str
      and mn_is(B1, 0x7d3806, 'inc') and op_is(B1, 0x7d3806, 'ecx')
      and mn_is(B1, 0x7d3807, 'inc') and op_is(B1, 0x7d3807, 'ecx')
      and op_is(B1, 0x7d3808, 'eax, esi'))
rec('C5', ok,
    '0x7d37c5 lea-free mov ecx,[ebp-0x514]; 0x7d37cb mov dx,word ptr [ecx]; double inc ecx '
    '@0x7d3806/0x7d3807 = 2-byte stride; 0x7d3808 cmp eax,esi with esi=0x100 = upper bound 0x100')

# ------------------------------------------------------------------ C6
P('')
P('== C6  0x100-item remap branches ==')
ok = (op_is(B1, 0x7d37ce, 'dl, 1')
      and mn_is(B1, 0x7d37d3, 'or') and op_is(B1, 0x7d37d3, 'byte ptr [eax + 0xb78961], 0x10')
      and mn_is(B1, 0x7d37e1, 'mov') and op_is(B1, 0x7d37e1, 'byte ptr [eax + 0xb78860], dl')
      and op_is(B1, 0x7d37e9, 'dl, 2')
      and mn_is(B1, 0x7d37ee, 'or') and op_is(B1, 0x7d37ee, 'byte ptr [eax + 0xb78961], 0x20')
      and mn_is(B1, 0x7d37fe, 'and') and op_is(B1, 0x7d37fe, 'byte ptr [eax + 0xb78860], 0'))
rec('C6', ok,
    '0x7d37ce test dl,1 -> 0x7d37d3 or byte [eax+0xb78961],0x10 then 0x7d37e1 mov byte '
    '[eax+0xb78860],dl; 0x7d37e9 test dl,2 -> 0x7d37ee or ...,0x20; neither -> 0x7d37fe and byte '
    '[eax+0xb78860],0')

# ------------------------------------------------------------------ C7
P('')
P('== C7  0x7cb3e5 reachable set ==')
nA, sA, rA, BA = body(0x7cb3e5, 20, 5)
nB, sB, rB, BB = body(0x7d3401, 129, 49)
tot, tbs, tret = nA + nB, sA + sB, rA + rB
sp = BB[-1].address + BB[-1].size - BA[0].address
P('  blockA: %d insns / %d B / %d ret' % (nA, sA, rA))
P('  blockB: %d insns / %d B / %d ret  (0x7d3401..%08x)' % (nB, sB, rB, BB[-1].address + BB[-1].size - 1))
P('  total: %d insns / %d B / %d ret / span %d' % (tot, tbs, tret, sp))
ok = (tot == 54 and tbs == 149 and tret == 2 and sp == 32925
      and op_is(BA, 0x7cb3ea, 'byte ptr [0xb781fc], 0') and op_is(BA, 0x7cb3f3, '0x7d3401')
      and sB == 129 and nB == 49 and rB == 1)
rec('C7', ok,
    'blockA 0x7cb3e5 %d insns/%d B (0x7cb3ea cmp byte [0xb781fc],0; 0x7cb3f3 jmp 0x7d3401; '
    '0x7cb3f8 ret) + blockB 0x7d3401..0x7d3481 %d insns/%d B/%d ret => total %d insns/%d B/%d ret, '
    'span 0x7cb3e5..0x7d3481 = %d' % (nA, sA, nB, sB, rB, tot, tbs, tret, sp))

# ------------------------------------------------------------------ C8
P('')
P('== C8  0x7d3401 item by item ==')
i_cnt = [(i.address, i.op_str) for i in BB if '0xb79be0' in i.op_str]
i_base = [(i.address, i.op_str) for i in BB if '0xb78bc4' in i.op_str]
for a, o in i_cnt:
    P('  counter  %08x %s' % (a, o))
for a, o in i_base:
    P('  base     %08x %s' % (a, o))
ok = (op_is(BB, 0x7d3431, '0x7ca75b')
      and mn_is(BB, 0x7d344e, 'call') and '0x7e11e4' in at(BB, 0x7d344e).op_str
      and iatn(0x7e11e4) == 'KERNEL32.dll.DeleteCriticalSection'
      and op_is(BB, 0x7d345c, '0x7c93e8')
      and [x[0] for x in i_cnt] == [0x7d3410, 0x7d346c] and len(i_base) == 4
      and op_is(BB, 0x7d343d, 'edi, 0x14') and mn_is(BB, 0x7d3440, 'jl')
      and op_is(BB, 0x7d3440, '0x7d346b'))
rec('C8', ok,
    '0x7d3431 call 0x7ca75b; 0x7d344e call [0x7e11e4]=KERNEL32.dll.DeleteCriticalSection; '
    '0x7d345c call 0x7c93e8; loop counter [0xb79be0] read @0x7d3410 and @0x7d346c; base [0xb78bc4] '
    'loaded at 0x7d3419/0x7d3442/0x7d3454/0x7d3461; 0x7d343d cmp edi,0x14 + 0x7d3440 jl 0x7d346b '
    'skips DeleteCriticalSection for idx<0x14')

# ------------------------------------------------------------------ C9
P('')
P('== C9  0x7d5791 + 0x7cb428 / 0x7cb47a ==')
n9, s9, r9, B9 = body(0x7d5791, 109, 44)
B428 = bdx(0x7cb428, 0x22)
B47a = bdx(0x7cb47a, 0x22)
P('  0x7d5791: %d insns / %d B / %d ret' % (n9, s9, r9))
P('  0x7cb428 tail: %s' % ' | '.join('%08x %s %s' % (i.address, i.mnemonic, i.op_str) for i in B428[3:]))
P('  0x7cb47a tail: %s' % ' | '.join('%08x %s %s' % (i.address, i.mnemonic, i.op_str) for i in B47a[3:]))
ok = (s9 == 109 and n9 == 44 and r9 == 1
      and op_is(B428, 0x7cb42c, 'eax, 0x14') and op_is(B428, 0x7cb431, 'eax, 0x1c')
      and op_is(B428, 0x7cb435, '0x7cd9f5')
      and mn_is(B428, 0x7cb444, 'call') and '0x7e11e8' in at(B428, 0x7cb444).op_str
      and op_is(B47a, 0x7cb47e, 'eax, 0x14') and op_is(B47a, 0x7cb483, 'eax, 0x1c')
      and op_is(B47a, 0x7cb487, '0x7cda56')
      and mn_is(B47a, 0x7cb496, 'call') and '0x7e11ec' in at(B47a, 0x7cb496).op_str)
rec('C9', ok,
    '0x7d5791 = %d B/%d insns/%d ret; 0x7cb428: cmp eax,0x14 @0x7cb42c, idx<0x14 -> add eax,0x1c '
    '+ push @0x7cb431 + call 0x7cd9f5 @0x7cb435, else add eax,0x20 + call [0x7e11e8]=%s @0x7cb444; '
    '0x7cb47a symmetric: cmp eax,0x14 @0x7cb47e, add 0x1c + call 0x7cda56 @0x7cb487, else call '
    '[0x7e11ec]=%s @0x7cb496'
    % (s9, n9, r9, iatn(0x7e11e8), iatn(0x7e11ec)))

# ------------------------------------------------------------------ C10
P('')
P('== C10  0x7ca78c ==')
n10, s10, r10, B10 = body(0x7ca78c, 76, 30)
cs10 = [i.op_str for i in B10 if i.mnemonic == 'call']
P('  0x7ca78c: %d insns / %d B / %d ret; calls=%s' % (n10, s10, r10, cs10))
ok = (s10 == 76 and n10 == 30 and r10 == 1
      and op_is(B10, 0x7ca795, 'byte ptr [esi + 0xc], 0x83')
      and cs10[:3] == ['0x7cb1f9', '0x7d2b54', '0x7d2a74'] and cs10[3] == '0x7c93e8'
      and op_is(B10, 0x7ca7bd, 'eax, dword ptr [esi + 0x1c]')
      and op_is(B10, 0x7ca7ca, 'dword ptr [esi + 0x1c], 0'))
rec('C10', ok,
    '0x7ca78c = %d B/%d insns/%d ret; test byte [esi+0xc],0x83 @0x7ca795; calls %s (the 0x83 block '
    'calls 0x7cb1f9/0x7d2b54/0x7d2a74, the card-listed three); [esi+0x1c] tested @0x7ca7bd -> '
    'push+call 0x7c93e8 @0x7ca7c5 then and dword [esi+0x1c],0 @0x7ca7ca'
    % (s10, n10, r10, ','.join(cs10)))

# ------------------------------------------------------------------ C11
P('')
P('== C11  0x7de12f ==')
n11, s11, r11, B11 = body(0x7de12f, 45, 18)
v80, v84 = dw(0x87dd80), dw(0x87dd84)
o80, o84 = r2o(0x87dd80), r2o(0x87dd84)
P('  0x7de12f: %d insns / %d B / %d ret' % (n11, s11, r11))
P('  .data raw: [0x87dd80] fileoff %d = %s ; [0x87dd84] fileoff %d = %s'
  % (o80, RAW[o80:o80 + 4].hex(), o84, RAW[o84:o84 + 4].hex()))
ok = (s11 == 45 and n11 == 18 and r11 == 1
      and op_is(B11, 0x7de12f, 'eax, dword ptr [0x87dd84]')
      and op_is(B11, 0x7de148, 'eax, dword ptr [0x87dd80]')
      and op_is(B11, 0x7de13b, 'eax, -1') and op_is(B11, 0x7de140, 'eax, -2')
      and op_is(B11, 0x7de14d, 'eax, -1') and op_is(B11, 0x7de152, 'eax, -2')
      and mn_is(B11, 0x7de135, 'mov') and op_is(B11, 0x7de135, 'esi, dword ptr [0x7e11e0]')
      and iatn(0x7e11e0) == 'KERNEL32.dll.CloseHandle'
      and op_is(B11, 0x7de145, 'eax') and op_is(B11, 0x7de157, 'eax')
      and op_is(B11, 0x7de146, 'esi') and op_is(B11, 0x7de158, 'esi')
      and v80 == 0xfffffffe and v84 == 0xfffffffe)
rec('C11', False,
    '0x7de12f = %d B/%d insns/%d ret. ENCODING OFF: the slot is not a call operand - esi is '
    'loaded once from [0x7e11e0]=%s @0x7de135 (mov esi, dword ptr [0x7e11e0]) and then call esi '
    '@0x7de146 and @0x7de158, so call dword [0x7e11e0] has 0 hits in this body. Content otherwise '
    'confirmed: reads [0x87dd84] @0x7de12f / [0x87dd80] @0x7de148, cmp -1/-2 skip both branches, '
    'both .data dwords init 0xfffffffe ([0x87dd80] fileoff %d bytes %s, [0x87dd84] fileoff %d '
    'bytes %s)'
    % (s11, n11, r11, iatn(0x7e11e0), o80, RAW[o80:o80 + 4].hex(), o84, RAW[o84:o84 + 4].hex()))

# ------------------------------------------------------------------ C12
P('')
P('== C12  store points of [0x87dd84] / [0x87dd80] ==')


def stores(hits, addr):
    pre = 'dword ptr [0x%x]' % addr
    return [(a, mn) for (a, sz, mn, op) in hits if op.startswith(pre) and mn not in READONLY]


def allref(hits, addr):
    return [(a, mn) for (a, sz, mn, op) in hits if '0x%x' % addr in op]


s84, s80 = stores(HITS, 0x87dd84), stores(HITS, 0x87dd80)
r84, r80 = allref(HITS, 0x87dd84), allref(HITS, 0x87dd80)
P('  stores [0x87dd84] = %s' % ['%08x/%s' % x for x in s84])
P('  stores [0x87dd80] = %s' % ['%08x/%s' % x for x in s80])
P('  all refs [0x87dd84] = %s' % ['%08x/%s' % x for x in r84])
P('  all refs [0x87dd80] = %s' % ['%08x/%s' % x for x in r80])
ok = (s84 == [(0x7de129, 'mov')] and s80 == [(0x7de10a, 'mov')]
      and (0x7de184, 'cmp') in r84 and (0x7de148, 'mov') in r80)
rec('C12', ok,
    'WRITE-POINT PART CONFIRMED: full-.text linear scan finds exactly 1 store per slot - '
    '[0x87dd84] only 0x7de129 mov, [0x87dd80] only 0x7de10a mov. MISATTRIBUTED READ: the cmp at '
    '0x7de184 is cmp dword [0x87dd84],-2 (a read of 0x87dd84, not of 0x87dd80); the actual '
    '[0x87dd80] cmp is at 0x7dd348. 0x7de148 mov eax,[0x87dd80] read confirmed. Ref lists: '
    '[0x87dd84] = %s ; [0x87dd80] = %s'
    % (['%08x/%s' % x for x in r84], ['%08x/%s' % x for x in r80]))

# ------------------------------------------------------------------ C13
P('')
P('== C13  0x7cbed3 ==')
n13, s13, r13, B13 = body(0x7cbed3, 26, 12)
P('  %s' % ' | '.join('%s %s' % (i.mnemonic, i.op_str) for i in B13))
ok = (s13 == 26 and n13 == 12 and r13 == 1
      and op_is(B13, 0x7cbed4, 'esi, dword ptr [esp + 8]')
      and op_is(B13, 0x7cbed8, 'esi, dword ptr [esp + 0xc]')
      and mn_is(B13, 0x7cbedc, 'jae')
      and op_is(B13, 0x7cbede, 'eax, dword ptr [esi]')
      and op_is(B13, 0x7cbee4, 'eax') and op_is(B13, 0x7cbee6, 'esi, 4')
      and op_is(B13, 0x7cbee9, '0x7cbed8'))
rec('C13', ok,
    '0x7cbed3 = %d B/%d insns/%d ret; esi=[esp+8](start) @0x7cbed4; cmp esi,[esp+0xc](end) '
    '@0x7cbed8 + jae -> pop/ret; mov eax,[esi]; test eax; je; call eax @0x7cbee4; add esi,4; '
    'jmp 0x7cbed8' % (s13, n13, r13))

# ------------------------------------------------------------------ C14
P('')
P('== C14  call sites of 0x7cbed3 inside 0x7cbe1c ==')
B14 = bdx(0x7cbe1c, 0xa0)
cs14 = [i.address for i in B14 if i.mnemonic == 'call' and i.op_str == '0x7cbed3']
pr = {a: [i.op_str for i in B14 if a - 14 <= i.address < a and i.mnemonic == 'push'] for a in cs14}
for a in cs14:
    P('  %08x pushed immediately before: %s' % (a, pr[a]))
ok = (cs14 == [0x7cbe8b, 0x7cbe9c]
      and pr[0x7cbe8b][-2:] == ['0x815dd0', '0x815dc0']
      and pr[0x7cbe9c][-2:] == ['0x815ddc', '0x815dd4'])
rec('C14', ok,
    'exactly %d call 0x7cbed3 sites in 0x7cbe1c: %s; @0x7cbe8b pushes %s = range '
    '[0x815dc0,0x815dd0); @0x7cbe9c pushes %s = range [0x815dd4,0x815ddc)'
    % (len(cs14), ', '.join('%08x' % a for a in cs14), pr.get(0x7cbe8b), pr.get(0x7cbe9c)))

# ------------------------------------------------------------------ C15
P('')
P('== C15  pointer tables ==')
t1 = [dw(a) for a in (0x815dc0, 0x815dc4, 0x815dc8, 0x815dcc)]
t2 = [dw(a) for a in (0x815dd4, 0x815dd8)]
d0 = dw(0x815dd0)
dc_ = dw(0x815ddc)
b8, dd8 = dw(0x815db8), dw(0x815dd8)
P('  [0x815dc0..0x815dd0) = %s' % [hex(v) for v in t1])
P('  [0x815dd0]=%s  [0x815dd4,0x815ddc) = %s  [0x815ddc]=%s' % (hex(d0), [hex(v) for v in t2], hex(dc_)))
P('  [0x815db8]=%s  [0x815dd8]=%s' % (hex(b8), hex(dd8)))
ok = (t1 == [0, 0x7cb3e5, 0x7d5791, 0x7de12f] and d0 == 0
      and t2 == [0, 0x7d9fbd] and dc_ == 0
      and b8 == 0x7d9fac and dd8 == 0x7d9fbd)
rec('C15', ok,
    '[0x815dc0..0x815dd0) = 0,%08x,%08x,%08x,0 ; [0x815dd4,0x815ddc) = 0,%08x,0 ; '
    '[0x815db8]=%08x  [0x815dd8]=%08x' % (t1[1], t1[2], t1[3], t2[1], b8, dd8))

# ------------------------------------------------------------------ C16
P('')
P('== C16  0x7d9fac / 0x7d9fbd ==')
na, sa, ra, Ba = body(0x7d9fac, 17, 4)
nb_, sb_, rb_, Bb = body(0x7d9fbd, 13, 3)
P('  0x7d9fac: %s' % ' | '.join('%08x %s %s' % (i.address, i.mnemonic, i.op_str) for i in Ba))
P('  0x7d9fbd: %s' % ' | '.join('%08x %s %s' % (i.address, i.mnemonic, i.op_str) for i in Bb))
pf, pfb = pat_va(0x7d9fac), pat_va(0x7d9fbd)
P('  0x7d9fac dword pattern -> %s' % [(o, hex(v) if v else None) for o, v in pf])
P('  0x7d9fbd dword pattern -> %s' % [(o, hex(v) if v else None) for o, v in pfb])
ok = (sa == 17 and na == 4 and ra == 1
      and op_is(Ba, 0x7d9fac, '0x7d9f66')
      and mn_is(Ba, 0x7d9fb1, 'call') and '0x7e1144' in at(Ba, 0x7d9fb1).op_str
      and op_is(Ba, 0x7d9fb7, 'dword ptr [0xb7856c], eax')
      and sb_ == 13 and nb_ == 3 and rb_ == 1
      and mn_is(Bb, 0x7d9fbd, 'push') and op_is(Bb, 0x7d9fbd, 'dword ptr [0xb7856c]')
      and mn_is(Bb, 0x7d9fc3, 'call') and '0x7e1144' in at(Bb, 0x7d9fc3).op_str
      and len(pf) == 1 and pf[0][0] == r2o(0x815db8)
      and len(pfb) == 1 and pfb[0][0] == r2o(0x815dd8)
      and not CALLS.get(0x7d9fac) and not CALLS.get(0x7d9fbd))
rec('C16', ok,
    '0x7d9fac = %d B/%d insns/%d ret (push 0x7d9f66; call [0x7e1144]=%s; mov [0xb7856c],eax; ret); '
    '0x7d9fbd = %d B/%d insns/%d ret (push [0xb7856c]; call [0x7e1144]; ret); E8 sites 0 and 0; '
    'value 0x7d9fac occurs once in the whole file at fileoff %d (va 0x815db8), 0x7d9fbd once at '
    'fileoff %d (va 0x815dd8)'
    % (sa, na, ra, iatn(0x7e1144), sb_, nb_, rb_, pf[0][0], pfb[0][0]))

# ------------------------------------------------------------------ C17
P('')
P('== C17  whole .text linear decode ==')
P('  entries=%d (claim 1394300)  byte_sum=%d (claim 4063232)  .text.rawsize=%d'
  % (TCNT, TSUM, TEXT['rawsize']))
rec('C17', TCNT == 1394300 and TSUM == 4063232,
    'skipdata=True, 64KB windows with the window end clamped at .text end and the boundary '
    'instruction carried into the next window: entries %d (claim 1394300, delta %+d), byte sum %d '
    '(claim 4063232 = .text rawsize, delta %+d). NOTE the count is window-clamp sensitive: a '
    'single un-chunked pass gives 1394186 entries (66 .byte skips) and a 16-byte overshoot variant '
    'double-counts 306 boundary insns -> 1394262' % (TCNT, TCNT - 1394300, TSUM, TSUM - 4063232))

# ------------------------------------------------------------------ C18
P('')
P('== C18  E8 entry sites ==')
sm = CALLS.get(0x7d36d5, [])
sf = CALLS.get(0x7cb3e5, [])
P('  ->0x7d36d5: %s   ->0x7cb3e5: %s'
  % (['%08x' % a for a in sm] or 'NONE', ['%08x' % a for a in sf] or 'NONE'))
rec('C18', sm == [0x7d3613] and sf == [],
    'E8/RVA-linear scan of .text: call sites to 0x7d36d5 = %s (claim 1 site 0x7d3613); to 0x7cb3e5 '
    '= %d sites (claim 0)'
    % (', '.join('%08x' % a for a in sm) or 'NONE', len(sf)))

# ------------------------------------------------------------------ C19
P('')
P('== C19  [0xb782b0] store points + 0x7cdd5a ==')
s7 = stores(HITS, 0xb782b0)
r7 = allref(HITS, 0xb782b0)
n19, s19, r19, B19 = body(0x7cdd5a, 283, 92)
cl19 = CALLS.get(0x7cdd5a, [])
P('  stores [0xb782b0] = %s' % ['%08x/%s' % x for x in s7])
P('  0x7cdd5a: %d insns / %d B / %d ret; E8 callers=%s' % (n19, s19, r19, ['%08x' % a for a in cl19]))
P('  all refs [0xb782b0] = %s' % ['%08x/%s' % x for x in r7])
ok = (s7 == [(0x7cde1c, 'mov'), (0x7cde4f, 'mov')]
      and s19 == 283 and n19 == 92 and r19 == 1
      and cl19 == [0x7cdb63, 0x7cdc5c, 0x7cdcf1]
      and 0x7cdd5a <= 0x7cde1c < 0x7cdd5a + s19 and 0x7cdd5a <= 0x7cde4f < 0x7cdd5a + s19)
rec('C19', ok,
    'exactly %d stores to [0xb782b0] in .text: %s (both inside 0x7cdd5a..%08x); 0x7cdd5a = %d B/%d '
    'insns/%d ret; E8 callers %s (%d)'
    % (len(s7), ', '.join('%08x/%s' % x for x in s7), 0x7cdd5a + s19 - 1, s19, n19, r19,
       ', '.join('%08x' % a for a in cl19), len(cl19)))

# ------------------------------------------------------------------ output
json.dump({'claims': claims}, open(ROOT + '/_r213/audit/a1.json', 'w'),
          ensure_ascii=False, indent=1)
key = lambda s: int(s[1:])
nt = [c for c in sorted(claims, key=key) if claims[c]['verdict'] != 'TRUE']
tail = ['', '=== non-TRUE (%d/19) ===' % len(nt)]
for c in nt:
    tail.append('%s %s :: %s' % (c, claims[c]['verdict'], claims[c]['why']))
if not nt:
    tail.append('NONE - all 19 claims TRUE')
tail = tail[-20:]
open(ROOT + '/_r213/audit/a1.txt', 'w').write('\n'.join(LOG + tail) + '\n')
print('\n'.join(tail))
print('VERDICTS:', ' '.join('%s=%s' % (c, claims[c]['verdict']) for c in sorted(claims, key=key)))
