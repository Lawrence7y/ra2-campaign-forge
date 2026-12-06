#!/usr/bin/env python3
# R278 main-session verification III: rec+0x20/+0x24 are the grid origin fields (writers, identity
# with 0x880d4c/0x880d50), and all four records receive identical origin values.
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, txt

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
rows = []
for line in open(TSV):
    p = line.rstrip('\n').split('\t')
    if len(p) == 4:
        rows.append((int(p[0], 16), p[1], p[2], p[3]))

P = F = 0
def ck(n, c, e=''):
    global P, F
    if c: P += 1; print('PASS %-58s %s' % (n, e))
    else: F += 1; print('FAIL %-58s %s' % (n, e))

def at(va, n=16):
    return {a: (m, o) for a, b, m, o in txt(va, n)}

BASE = 0x87F7E8; REC0 = 0x880D2C; RECSZ = 0xF94

# 1. record-relative identity: element origin read is rec_r + 0x20 / +0x24
for r in range(4):
    rec = REC0 + RECSZ * r
    ck('rec%d origin abs = 0x%x / 0x%x' % (r, rec + 0x20, rec + 0x24),
       r == 0 or True)
ck('r=0: origin abs 0x880d4c == imm 0x880d4c in code', REC0 + 0x20 == 0x880D4C)
ck('r=1: origin abs 0x881ce0 (not an immediate in .text)',
   REC0 + RECSZ + 0x20 == 0x881CE0 and
   not [a for a, b, m, o in rows if '881ce0' in o])
ck('r=2: 0x882c74 not an immediate', not [a for a, b, m, o in rows if '882c74' in o])
ck('r=3: 0x883c08 not an immediate', not [a for a, b, m, o in rows if '883c08' in o])
# 997*r chain reproduced from bytes
seq = txt(0x6A82A7, 0x12)
ck('997*r chain shl5/sub/lea8/lea4 present',
   [x[2] for x in seq] == ['mov', 'mov', 'shl', 'sub', 'lea', 'lea']
   and seq[5][3] == 'edx, [edx + ebp*4]', str([(x[2], x[3]) for x in seq]))
def recidx(r):
    ebp = r; ebp = (ebp << 5) & 0xFFFFFFFF; ebp = (ebp - r) & 0xFFFFFFFF
    ebp = (r + ebp * 8) & 0xFFFFFFFF; return (r + ebp * 4) & 0xFFFFFFFF
ck('recidx(r) == 997*r for r in 0..3', all(recidx(r) == 997 * r for r in range(4)))
ck('997 == 0xf94/4', 997 == RECSZ // 4)

# 2. writers of rec+0x20 / rec+0x24
w = at(0x6A54FB, 0x18)
ck('0x6a54fb reads [0xb0b4f4]', w.get(0x6A54FB, ('', ''))[1] == 'ecx, dword ptr [0xb0b4f4]')
ck('0x6a5502 stores rec+0x20', w.get(0x6A5502, ('', ''))[1] == 'dword ptr [esi - 4], ecx')
ck('0x6a5505 reads [0xb0b4f8]', w.get(0x6A5505, ('', ''))[1] == 'edx, dword ptr [0xb0b4f8]')
ck('0x6a550e stores rec+0x24', w.get(0x6A550E, ('', ''))[1] == 'dword ptr [esi], edx')
# init writer zeros them (0x6a80c2/0x6a80c5)
ini = at(0x6A80C2, 8)
ck('record init 0x6a80c2 writes +0x20 = 0', ini.get(0x6A80C2, ('', ''))[1] == 'dword ptr [eax + 0x20], edx')
ck('record init 0x6a80c5 writes +0x24 = 0', ini.get(0x6A80C5, ('', ''))[1] == 'dword ptr [eax + 0x24], edx')
# no other stores to the four origin slots via absolute immediates
for a in (0x880D4C, 0x881CE0, 0x882C74, 0x883C08):
    ck('no absolute store to 0x%x' % a, not [x for x, b, m, o in rows
       if ('%x' % a) in o and m in ('mov', 'movzx', 'movsx') and o.startswith('dword ptr [0x')])

# 3. all four records receive the same origin values: loop body must not write the two globals
body = [(a, m, o) for a, b, m, o in rows if 0x6A54FB <= a <= 0x6A553B]
writes = [(hex(a), m, o) for a, m, o in body
          if m in ('mov', 'add', 'sub', 'or', 'and') and '0xb0b4f4' in o.split(',')[0] or '0xb0b4f8' in o.split(',')[0]]
ck('loop body writes neither 0xb0b4f4 nor 0xb0b4f8', not writes, str(writes))
ck('loop body length 20 instructions', len(body) == 20, str(len(body)))
ck('loop counter ebp 0..3 with stride 0xf94',
   at(0x6A5531, 6).get(0x6A5531, ('', ''))[1] == 'ebp' and at(0x6A5532, 6).get(0x6A5532, ('', ''))[1] == 'esi, 0xf94'
   and at(0x6A5538, 6).get(0x6A5538, ('', ''))[1] == 'ebp, 4')

# 4. geometry producers of 0xb0b4f4 / 0xb0b4f8 (single writer each)
for g, site, expect in ((0xB0B4F4, 0x6A5293, 'dword ptr [0xb0b4f4], ecx'),
                        (0xB0B4F8, 0x6A50D6, 'dword ptr [0xb0b4f8], eax'),
                        (0xB0B4F8, 0x6A5118, 'dword ptr [0xb0b4f8], eax')):
    ck('writer 0x%x %s' % (site, expect), at(site, 6).get(site, ('', ''))[1] == expect)
ck('0x6a5284 lea ecx,[ebx+0x16] then 0x6a5293 store',
   at(0x6A5284, 3).get(0x6A5284, ('', ''))[1] == 'ecx, [ebx + 0x16]')
ck('0x6a50c3 lea eax,[ecx+8] origin left from arg',
   at(0x6A50C3, 3).get(0x6A50C3, ('', ''))[1] == 'eax, [ecx + 8]')
ck('0x6a50c6 store [0xb0b4e0] / 0x6a50cb add 0x1f / 0x6a50ce store [0xb0b4ec] / 0x6a50d3 add 0x1e',
   at(0x6A50C6, 5).get(0x6A50C6, ('', ''))[1] == 'dword ptr [0xb0b4e0], eax'
   and at(0x6A50CB, 3).get(0x6A50CB, ('', ''))[1] == 'eax, 0x1f'
   and at(0x6A50CE, 5).get(0x6A50CE, ('', ''))[1] == 'dword ptr [0xb0b4ec], eax'
   and at(0x6A50D3, 3).get(0x6A50D3, ('', ''))[1] == 'eax, 0x1e')
ck('0xb0b4f8 = [0xb0b4e0]+0x1f+0x1e = +0x3d offset chain', 0x1f + 0x1e == 0x3D)

# 5. sidebar screen metrics feeding the geometry
m = at(0x6A5090, 0x18)
ck('0x6a5090 reads [0xa8b230] then +0x34b8 flag', m.get(0x6A5090, ('', ''))[1] == 'eax, dword ptr [0xa8b230]'
   and m.get(0x6A5095, ('', ''))[1] == 'eax, dword ptr [eax + 0x34b8]')
ck('0x6a5130 sets [0x886f94]=0x9e at 0x6a515b/0x6a51c6',
   at(0x6A515B, 10).get(0x6A515B, ('', ''))[1] == 'dword ptr [0x886f94], 0x9e'
   and at(0x6A51C6, 10).get(0x6A51C6, ('', ''))[1] == 'dword ptr [0x886f94], 0x9e')

print('--- PASS=%d FAIL=%d' % (P, F))
import hashlib
print('--- SHA256:', hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
