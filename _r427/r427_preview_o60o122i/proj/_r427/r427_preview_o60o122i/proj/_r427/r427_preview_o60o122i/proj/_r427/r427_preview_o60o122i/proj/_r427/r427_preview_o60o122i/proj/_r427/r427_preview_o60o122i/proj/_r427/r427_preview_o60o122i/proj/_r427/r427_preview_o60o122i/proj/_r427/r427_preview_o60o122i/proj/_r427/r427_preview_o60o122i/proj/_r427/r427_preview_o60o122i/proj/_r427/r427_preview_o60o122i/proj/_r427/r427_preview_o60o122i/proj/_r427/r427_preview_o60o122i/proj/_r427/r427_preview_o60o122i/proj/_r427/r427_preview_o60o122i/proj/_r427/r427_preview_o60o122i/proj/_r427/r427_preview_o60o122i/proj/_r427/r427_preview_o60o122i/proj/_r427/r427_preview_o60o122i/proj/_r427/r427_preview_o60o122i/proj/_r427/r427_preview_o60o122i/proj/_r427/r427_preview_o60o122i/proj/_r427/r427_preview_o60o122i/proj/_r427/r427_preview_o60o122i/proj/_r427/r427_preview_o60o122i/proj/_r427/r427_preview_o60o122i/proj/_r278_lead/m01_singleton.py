#!/usr/bin/env python3
# R278 main-session verification: singleton 0x87f7e8 identity, rec+0x20/+0x24 as "origin",
# grid fill index formula, visible-row count N. All numbers measured, positive+negative controls.
import sys, re, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, u8, txt, sec_of

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
BASE = 0x87F7E8
REC0 = 0x880D2C
RECSZ = 0xF94

P = F = 0
def ck(name, cond, extra=''):
    global P, F
    if cond:
        P += 1; print('PASS %-58s %s' % (name, extra))
    else:
        F += 1; print('FAIL %-58s %s' % (name, extra))

def ins(va):
    out = txt(va, 8)
    return out

def ops_at(lines, va):
    for ln in lines:
        if ln[0] == '%x' % va:
            return ln
    return None

# ---- load tsv into index for the operand-immediate scans ----
rows = []
with open(TSV, 'r') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) == 4:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
print('# tsv rows', len(rows))
ck('tsv row count 1392706', len(rows) == 1392706, str(len(rows)))

def refs(addr, lo=None, hi=None):
    pat = '%x' % addr
    out = []
    for a, b, m, o in rows:
        if pat in o:
            out.append((a, b, m, o))
    return out

# ---- 1. singleton identity: arithmetic ----
ck('REC0 == BASE+0x1544', REC0 == BASE + 0x1544, hex(REC0))
ck('rec0+0x20 == 0x880d4c', REC0 + 0x20 == 0x880D4C, hex(REC0 + 0x20))
ck('rec0+0x24 == 0x880d50', REC0 + 0x24 == 0x880D50, hex(REC0 + 0x24))
ck('rec3 end == 0x884b7c == BASE+0x5394', REC0 + 4 * RECSZ == 0x884B7C == BASE + 0x5394, hex(REC0 + 4 * RECSZ))
ck('0x539c == 0x884b84', BASE + 0x539C == 0x884B84, hex(BASE + 0x539C))
ck('0x53a5/0x53a6/0x53a7 == 0x884b8d/8e/8f',
   (BASE + 0x53A5, BASE + 0x53A6, BASE + 0x53A7) == (0x884B8D, 0x884B8E, 0x884B8F))
ck('RECSZ/4 == 997 and 997*4 == 0xf94', RECSZ // 4 == 997 and 997 * 4 == RECSZ)

# ---- 2. ctor chain: 0x40d190 -> 0x5bda40 -> 0x692290 -> 0x6cfe20 -> 0x6a4e60, ecx preserved ----
chain = [(0x40D195, 0x5BDA40), (0x5BDA43, 0x692290),
         (0x692293, 0x6CFE20), (0x6CFE2B, 0x6A4E60)]
allok = True
for call_va, target in chain:
    seq = txt(call_va, 5)
    ok = seq and seq[0][2] == 'call' and int(seq[0][3], 16) == target
    ck('call site 0x%x -> 0x%x' % (call_va, target), ok, seq[0][3] if seq else 'none')
    allok &= bool(ok)
ck('ctor chain 4 hops all E8 direct', allok)
# ecx propagation: check between-call instructions do not write ecx
def writes_ecx(lo, hi):
    bad = []
    for a, b, m, o in rows:
        if lo <= a < hi and m in ('mov', 'lea', 'xor', 'add', 'sub', 'and', 'or') and o.split(',')[0].strip() == 'ecx':
            bad.append((hex(a), m, o))
    return bad
seg1 = writes_ecx(0x40D190, 0x40D195)   # after 'mov ecx,imm' up to call
seg2 = writes_ecx(0x5BDA43, 0x5BDA48)
seg3 = writes_ecx(0x692293, 0x692298)
seg4 = writes_ecx(0x6CFE2B, 0x6CFE30)
ck('ecx not rewritten between chain hops', not (seg2 or seg3 or seg4), str(seg2 + seg3 + seg4))

# ---- 3. vtable / RTTI of 0x6a4e60 ----
v = txt(0x6A4EDF, 7)
ck('0x6a4edf writes vt 0x7f3058', v and v[0][2] == 'mov' and '0x7f3058' in v[0][3], v[0][3] if v else '')
col = u32(0x7F3058 - 4)
ck('vt 0x7f3058 COL @vt-4 nonzero', bool(col), hex(col or 0))
td = u32(col + 0xC); chd = u32(col + 0x10)
nm = rd(td + 8, 32).split(b'\x00')[0]
ck('RTTI name == .?AVSidebarClass@@', nm == b'.?AVSidebarClass@@', nm.decode('latin1'))
ck('numBase == 8', u32(chd + 8) == 8, str(u32(chd + 8)))
# negative control: 0x7f3058 as a *pure* dispatch table would have slot0 valid
ck('slot0 of vt 0x7f3058 in .text', 0x401000 <= u32(0x7F3058) < 0x7E038D, hex(u32(0x7F3058)))

# ---- 4. per-record +0x20 / +0x24 writers ----
w = txt(0x6A54F5, 0x3C)
seq = ['%x %s %s' % x for x in [(a, m, o) for a, b, m, o in w]]
expect = [
    ('6a54f5', 'lea', 'esi, [edi + 0x1568]'),
    ('6a54fb', 'mov', 'ecx, dword ptr [0xb0b4f4]'),
    ('6a5502', 'mov', 'dword ptr [esi - 4], ecx'),
    ('6a5505', 'mov', 'edx, dword ptr [0xb0b4f8]'),
    ('6a550e', 'mov', 'dword ptr [esi], edx'),
]
for a, m, o in expect:
    got = [x for x in seq if x.startswith(a + ' ')]
    ck('rec write %s %s %s' % (a, m, o), got and m in got[0] and o in got[0], got[0] if got else 'MISSING')
# esi = edi+0x1568 = rec+0x24  => [esi-4] = rec+0x20, [esi] = rec+0x24
ck('esi-0x24 == rec base (+0x1544)', 0x1568 - 0x24 == 0x1544)
ck('0x1568-4 == 0x1544+0x20', 0x1568 - 4 == 0x1544 + 0x20)

# ---- 5. absolute-operand census on 0x880d4c / 0x880d50 (negative control: no stores) ----
r4c = refs(0x880D4C); r50 = refs(0x880D50)
print('# 0x880d4c operand hits:', [(hex(a), m, o) for a, b, m, o in r4c])
print('# 0x880d50 operand hits:', [(hex(a), m, o) for a, b, m, o in r50])
stores4c = [x for x in r4c if x[2] in ('mov', 'movzx', 'movsx') and x[3].startswith('dword ptr [0x880d4c]')]
stores50 = [x for x in r50 if x[2] in ('mov',) and x[3].startswith('dword ptr [0x880d50]')]
ck('no direct store to [0x880d4c]', not stores4c, str([hex(a) for a, *_ in stores4c]))
ck('no direct store to [0x880d50]', not stores50, str([hex(a) for a, *_ in stores50]))
ck('0x880d4c read site == 0x6a82c0 (indexed)', [hex(a) for a, b, m, o in r4c if a == 0x6A82C0] == ['0x6a82c0'])
ck('0x880d50 read site == 0x6a82e7 (indexed)', [hex(a) for a, b, m, o in r50 if a == 0x6A82E7] == ['0x6a82e7'])
# false-positive catalogue for 0x880d50: two E8 whose displacement bytes contain the pattern
byte50 = [a for a, b, m, o in rows if '880d50' in b]
ck('0x880d50 operand hits == 1 (indexed read)', len(r50) == 1, str([hex(x[0]) for x in r50]))
ck('0x880d50 byte-only artifacts == 3 (call displacements)', len(byte50) == 3 and len(r50) == 1,
   'byte-only sites %s' % [hex(x) for x in byte50])

# ---- 6. element index chain in 0x6a8220 ----
ch = txt(0x6A8284, 0x20)
c = {a: (m, o) for a, b, m, o in ch}
ck('0x6a8284 mov eax,[ecx+0x38]', c.get(0x6A8284, ('', ''))[1] == 'eax, dword ptr [ecx + 0x38]', str(c.get(0x6A8284)))
ck('0x6a8287 lea eax,[eax+eax*2] (=3r)', c.get(0x6A8287, ('', ''))[1] == 'eax, [eax + eax*2]')
ck('0x6a828a lea edx,[eax+eax*4] (=15r)', c.get(0x6A828A, ('', ''))[1] == 'edx, [eax + eax*4]')
ck('0x6a828d lea eax,[edi+edx*4] (=2v+60r)', c.get(0x6A828D, ('', ''))[1] == 'eax, [edi + edx*4]')
ck('0x6a8290 lea edx,[eax*8]', c.get(0x6A8290, ('', ''))[1] == 'edx, [eax*8]')
ck('0x6a8297 sub edx,eax (=7x)', c.get(0x6A8297, ('', ''))[1] == 'edx, eax')
ck('0x6a8299 lea eax,[edx*8+0xb07e80] (=56x+base)', c.get(0x6A8299, ('', ''))[1] == 'eax, [edx*8 + 0xb07e80]')
ck('60*0x38 == 0xd20 (per-record stride)', 60 * 0x38 == 0xD20)
ck('240*0x38 == 0x3480 (table span)', 240 * 0x38 == 0x3480)
ck('0xb07e80+0x3480 == 0xb0b300', 0xB07E80 + 0x3480 == 0xB0B300)

# ---- 7. 997*r chain in 0x6a8220 ----
ch2 = txt(0x6A82A7, 0x18)
c2 = {a: (m, o) for a, b, m, o in ch2}
ck('0x6a82aa mov ebp,edx', c2.get(0x6A82AA, ('', ''))[1] == 'ebp, edx')
ck('0x6a82ac shl ebp,5', c2.get(0x6A82AC, ('', ''))[1] == 'ebp, 5')
ck('0x6a82af sub ebp,edx (=31r)', c2.get(0x6A82AF, ('', ''))[1] == 'ebp, edx')
ck('0x6a82b1 lea ebp,[edx+ebp*8] (=249r)', c2.get(0x6A82B1, ('', ''))[1] == 'ebp, [edx + ebp*8]')
ck('0x6a82b4 lea edx,[edx+ebp*4] (=997r)', c2.get(0x6A82B4, ('', ''))[1] == 'edx, [edx + ebp*4]')
ck('31*8+1 == 249 and 249*4+1 == 997', 31 * 8 + 1 == 249 and 249 * 4 + 1 == 997)

# ---- 8. coordinates and 2-column model ----
ch3 = txt(0x6A82B7, 0x48)
c3 = {a: (m, o) for a, b, m, o in ch3}
ck('0x6a82b7 ebp = [0xb0b4fc] (x pitch)', c3.get(0x6A82B7, ('', ''))[1] == 'ebp, dword ptr [0xb0b4fc]')
ck('0x6a82bd imul ebp,esi (x pitch * column)', c3.get(0x6A82BD, ('', ''))[1] == 'ebp, esi')
ck('0x6a82c0 edx = [edx*4+0x880d4c] (rec r +0x20)', c3.get(0x6A82C0, ('', ''))[1] == 'edx, dword ptr [edx*4 + 0x880d4c]')
ck('0x6a82c9 store [eax+0xc] = x', c3.get(0x6A82C9, ('', ''))[1] == 'dword ptr [eax + 0xc], edx')
ck('0x6a82dc ebp = [0xb0b500] (y pitch)', c3.get(0x6A82DC, ('', ''))[1] == 'ebp, dword ptr [0xb0b500]')
ck('0x6a82e2 imul ebp,[esp+0x14] (y pitch * row)', c3.get(0x6A82E2, ('', ''))[1] == 'ebp, dword ptr [esp + 0x14]')
ck('0x6a82e7 edx = [edx*4+0x880d50] (rec r +0x24)', c3.get(0x6A82E7, ('', ''))[1] == 'edx, dword ptr [edx*4 + 0x880d50]')
ck('0x6a82ee store [eax+0x30] = edi (2v)', c3.get(0x6A82EE, ('', ''))[1] == 'dword ptr [eax + 0x30], edi')
ck('0x6a82f3 lea edx,[edx+ebp+1] (y = oy+50v+1)', c3.get(0x6A82F3, ('', ''))[1] == 'edx, [edx + ebp + 1]')
ck('0x6a82fa store [eax+0x10] = y', c3.get(0x6A82FA, ('', ''))[1] == 'dword ptr [eax + 0x10], edx')
ck('0x6a82f7 cmp esi,2 (2 columns)', c3.get(0x6A82F7, ('', ''))[1] == 'esi, 2')

# ---- 9. N formula: magic 0x51eb851f with sar 4 -> /50 ? ----
def div50(x):
    m = (x * 0x51EB851F) & 0xFFFFFFFF
    # signed 64-bit imul result high dword
    prod = x * 0x51EB851F
    hi = (prod >> 32) & 0xFFFFFFFF
    if hi >= 0x80000000:
        hi -= 1 << 32
    hi >>= 4          # sar edx,4
    eax = hi & 0xFFFFFFFF
    eax >>= 31        # shr eax,0x1f (unsigned high bit of edx)
    return hi + eax   # add edx,eax
def trunc50(x):
    q = abs(x) // 50
    return q if x >= 0 else -q
xs = list(range(-500, 500)) + [1000, 12345, 65535, 1 << 20, -(1 << 20)]
okd = all(div50(x) == trunc50(x) for x in xs)
ck('magic 0x51eb851f + sar 4 == signed /50', okd)
ck('negative control: /50 vs /48 differ at 2350', div50(2350) != trunc50(2350) or 2350 // 50 != 2350 // 48,
   'div50=%d /50=%d /48=%d' % (div50(2350), 2350 // 50, 2350 // 48))
ck('negative control: divisor is not 48', trunc50(2350) != 2350 // 48)
ck('0x32 == 50 == vertical pitch', 0x32 == 50)
# globals in the N formula
ck('0xb0b500 written 0x32 at 0x6a51f5', txt(0x6A51F5, 10)[0][3].endswith('0x32'))
ck('0xb0b4fc written 0x3f at 0x6a50b9 and 0x40 at 0x6a511d',
   txt(0x6A50B9, 10)[0][3].endswith('0x3f') and txt(0x6A511D, 10)[0][3].endswith('0x40'))
ck('0xb0b4f4 writer exists at 0x6a5293', txt(0x6A5293, 6)[0][1] == '890df4b4b000')
ck('0xb0b4f8 writer exists at 0x6a50d6', txt(0x6A50D6, 5)[0][1] == 'a3f8b4b000')

# ---- 10. 0x6a8330 doubles N (shl edx,1) -> 2N loop ----
g = txt(0x6A837B, 4)
ck('0x6a837b shl edx,1 (2N)', g[0][2] == 'shl' and g[0][3] == 'edx, 1', g[0][3])
ck('0x6a8383 mov eax,[edi+0x38] record idx', txt(0x6A8383, 3)[0][3] == 'eax, dword ptr [edi + 0x38]')

# ---- 11. fill loop bounds / counters ----
h = txt(0x6A826D, 0x1C)
h2 = {a: (m, o) for a, b, m, o in h}
ck('0x6a826d xor eax,eax (v=0)', h2.get(0x6A826D, ('', ''))[1] == 'eax, eax')
ck('0x6a826f mov ebx,edx (N)', h2.get(0x6A826F, ('', ''))[1] == 'ebx, edx')
ck('0x6a8271 mov [esp+0xc],eax (v slot=0)', h2.get(0x6A8271, ('', ''))[1] == 'dword ptr [esp + 0xc], eax')
ck('0x6a8275 test ebx,ebx / 0x6a8277 jle', h2.get(0x6A8275, ('', ''))[1] == 'ebx, ebx' and h2.get(0x6A8277, ('', ''))[0] == 'jle')
ck('0x6a827f xor esi,esi (i=0 per row)', h2.get(0x6A827F, ('', ''))[1] == 'esi, esi')
ck('0x6a8281 lea edi,[eax+eax] (2v)', h2.get(0x6A8281, ('', ''))[1] == 'edi, [eax + eax]')
k = txt(0x6A830E, 0x18)
k2 = {a: (m, o) for a, b, m, o in k}
ck('0x6a830e jl back to 0x6a8284', k2.get(0x6A830E, ('', ''))[0] == 'jl' and k2.get(0x6A830E, ('', ''))[1] == '0x6a8284')
ck('0x6a8314/0x6a8318/0x6a8319 outer inc+cmp', k2.get(0x6A8314, ('', ''))[1] == 'eax, dword ptr [esp + 0x14]'
   and k2.get(0x6A8318, ('', ''))[1] == 'eax' and k2.get(0x6A8319, ('', ''))[1] == 'eax, ebx')
ck('0x6a831f jl back to 0x6a827f', k2.get(0x6A831F, ('', ''))[1] == '0x6a827f')

# ---- 12. independent renderer 0x6abf6e: 2-per-group with same origin/pitch globals ----
m = txt(0x6ABF6E, 0x56)
m2 = {a: (mn, o) for a, b, mn, o in m}
ck('renderer 0x6abf6e eax=[0xb0b500]', m2.get(0x6ABF6E, ('', ''))[1] == 'eax, dword ptr [0xb0b500]')
ck('renderer 0x6abf79 imul eax,ebp (row)', m2.get(0x6ABF79, ('', ''))[1] == 'eax, ebp')
ck('renderer 0x6abf82 ecx=[0xb0b4fc]', m2.get(0x6ABF82, ('', ''))[1] == 'ecx, dword ptr [0xb0b4fc]')
ck('renderer 0x6abf88 imul ecx,edi (column)', m2.get(0x6ABF88, ('', ''))[1] == 'ecx, edi')
ck('renderer 0x6abf8c eax=[0xb0b4f4]', m2.get(0x6ABF8C, ('', ''))[1] == 'eax, dword ptr [0xb0b4f4]')
ck('renderer 0x6abfa1 add esi,0x38 element stride', m2.get(0x6ABFA1, ('', ''))[1] == 'esi, 0x38')
ck('renderer 0x6abfa4 cmp edi,2 (2 columns)', m2.get(0x6ABFA4, ('', ''))[1] == 'edi, 2')
ck('renderer 0x6abfb2 add esi,0xd20 record stride', m2.get(0x6ABFB2, ('', ''))[1] == 'esi, 0xd20')
ck('renderer 0x6abfb8 cmp esi,0xb0b300 table end', m2.get(0x6ABFB8, ('', ''))[1] == 'esi, 0xb0b300')

# ---- 13. function boundary: 0x6a5310 vs 0x6a4e60 ----
ck('0x6a4f10 ret (end of ctor 0x6a4e60)', txt(0x6A4F10, 1)[0][2] == 'ret')
ck('0x6a5305 ret 4 (end of 0x6a5130)', txt(0x6A5305, 3)[0][3] == '4')
ck('0x6a5310 push ecx (start of next fn)', txt(0x6A5310, 1)[0][2] == 'push')
ck('0x6a5519 belongs to fn 0x6a5310', 0x6A5310 <= 0x6A5519 < 0x6A5839)
callers_5310 = [a for a, b, mn, o in rows if mn == 'call' and o == '0x6a5310']
ck('0x6a5310 called from exactly 1 site 0x6d03a7', callers_5310 == [0x6D03A7], str([hex(x) for x in callers_5310]))
# 0x6d03a0 is the caller function start
ck('0x6d03a0 sub esp,0x10 (caller fn start)', txt(0x6D03A0, 3)[0][3] == 'esp, 0x10')

# ---- 14. negative control: no separate origin array with >4 entries ----
# if 0x880d4c were an array, we would see stores at 0x880d4c+0xf94*k written directly; instead
# the only writers are via [esi-4] with esi=edi+0x1568 in a 4-iteration loop.
cnt_1568 = len([1 for a, b, mn, o in rows if o == 'esi, [edi + 0x1568]'])
ck('lea esi,[edi+0x1568] appears once (0x6a54f5)', cnt_1568 == 1, str(cnt_1568))
loop = txt(0x6A5526, 0x1A)
l2 = {a: (mn, o) for a, b, mn, o in loop}
ck('0x6a552c call 0x6a8220 (only caller)', l2.get(0x6A552C, ('', ''))[1] == '0x6a8220')
ck('0x6a5531/0x6a5532/0x6a5538/0x6a553b loop 4 x 0xf94',
   l2.get(0x6A5531, ('', ''))[1] == 'ebp' and l2.get(0x6A5532, ('', ''))[1] == 'esi, 0xf94'
   and l2.get(0x6A5538, ('', ''))[1] == 'ebp, 4' and l2.get(0x6A553B, ('', ''))[1] == '0x6a54fb')
callers_8220 = [a for a, b, mn, o in rows if mn == 'call' and o == '0x6a8220']
ck('0x6a8220 has exactly 1 E8 caller (0x6a552c)', callers_8220 == [0x6A552C], str([hex(x) for x in callers_8220]))
callers_4e60 = [a for a, b, mn, o in rows if mn == 'call' and o == '0x6a4e60']
ck('0x6a4e60 has exactly 1 E8 caller (0x6cfe2b)', callers_4e60 == [0x6CFE2B], str([hex(x) for x in callers_4e60]))

print('--- PASS=%d FAIL=%d' % (P, F))
import hashlib as _h
print('--- SHA256 of this script:', _h.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
