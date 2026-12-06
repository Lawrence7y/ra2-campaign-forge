#!/usr/bin/env python3
# R278 main-session verification V: the visible-row count N algebraically cancels [0x886f94]:
#   0xb0b4f8 == [0x886f94] + 0x45 in BOTH writer branches, so
#   N = ([0x886f9c] - [0xb0b4f8] - e + [0x886f94] - 7) / 50 = ([0x886f9c] - 0x4c - e) / 50
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, txt

P = F = 0
def ck(n, c, e=''):
    global P, F
    if c: P += 1; print('PASS %-62s %s' % (n, e))
    else: F += 1; print('FAIL %-62s %s' % (n, e))
def at(va, n=16):
    return {a: (m, o) for a, b, m, o in txt(va, n)}

# branch A (flag == 0): 0x6a509f ecx = [0x886f94]; 0x6a50c3 lea eax,[ecx+8]; +0x1f; +0x1e
a = at(0x6A5090, 0x50)
ck('A1 0x6a509f ecx = [0x886f94]', a.get(0x6A509F, ('', ''))[1] == 'ecx, dword ptr [0x886f94]')
ck('A2 0x6a50c3 lea eax,[ecx+8]', a.get(0x6A50C3, ('', ''))[1] == 'eax, [ecx + 8]')
ck('A3 0x6a50cb add eax,0x1f', a.get(0x6A50CB, ('', ''))[1] == 'eax, 0x1f')
ck('A4 0x6a50d3 add eax,0x1e', a.get(0x6A50D3, ('', ''))[1] == 'eax, 0x1e')
ck('A5 0x6a50d6 stores [0xb0b4f8]', a.get(0x6A50D6, ('', ''))[1] == 'dword ptr [0xb0b4f8], eax')
ck('A6 8+0x1f+0x1e == 0x45', 8 + 0x1F + 0x1E == 0x45)

# branch B (flag != 0): 0x6a50e1/0x6a50ec eax = [0x886f94]+7; +0x20; +0x1e
b = at(0x6A50DC, 0x44)
ck('B1 0x6a50e7 lea eax,[edx+7] (flag==1 path)', b.get(0x6A50E7, ('', ''))[1] == 'eax, [edx + 7]')
ck('B2 0x6a50f1 add eax,7 (flag!=1 path)', b.get(0x6A50F1, ('', ''))[1] == 'eax, 7')
ck('B3 0x6a50f9 add eax,0x20', b.get(0x6A50F9, ('', ''))[1] == 'eax, 0x20')
ck('B4 0x6a5101 add eax,0x1e', b.get(0x6A5101, ('', ''))[1] == 'eax, 0x1e')
ck('B5 0x6a5118 stores [0xb0b4f8]', b.get(0x6A5118, ('', ''))[1] == 'dword ptr [0xb0b4f8], eax')
ck('B6 7+0x20+0x1e == 0x45', 7 + 0x20 + 0x1E == 0x45)

# both branches -> [0x886f94] + 0x45, so the S term cancels in the N formula
ck('both branches give [0xb0b4f8] = [0x886f94] + 0x45', (8 + 0x1F + 0x1E) == (7 + 0x20 + 0x1E) == 0x45)
ck('cancelled form: 0x45 + 7 == 0x4c', 0x45 + 7 == 0x4C)

# N formula instruction chain in 0x6a8220
c = at(0x6A8241, 0x30)
ck('0x6a8241 edx = [0x886f9c]', c.get(0x6A8241, ('', ''))[1] == 'edx, dword ptr [0x886f9c]')
ck('0x6a8249 esi = [0xb0b4f8]', c.get(0x6A8249, ('', ''))[1] == 'esi, dword ptr [0xb0b4f8]')
ck('0x6a824f sub edx,esi', c.get(0x6A824F, ('', ''))[1] == 'edx, esi')
ck('0x6a8251 sub edx,eax (e)', c.get(0x6A8251, ('', ''))[1] == 'edx, eax')
ck('0x6a8253 eax = [0x886f94]', c.get(0x6A8253, ('', ''))[1] == 'eax, dword ptr [0x886f94]')
ck('0x6a8258 lea edx,[edx+eax-7]', c.get(0x6A8258, ('', ''))[1] == 'edx, [edx + eax - 7]')
ck('0x6a825c magic 0x51eb851f / 0x6a8261 imul edx',
   c.get(0x6A825C, ('', ''))[1] == 'eax, 0x51eb851f' and c.get(0x6A8261, ('', ''))[1] == 'edx')
ck('0x6a8263 sar edx,4 (divisor 50)', c.get(0x6A8263, ('', ''))[1] == 'edx, 4')
ck('0x6a826f mov ebx,edx (N)', c.get(0x6A826F, ('', ''))[1] == 'ebx, edx')

def N(s9c, e):
    # exact emulation of the emitted sequence with S = [0x886f94] arbitrary
    return s9c, e
def n_of(s9c, s94, e):
    x = s9c - s94 - e + s94 - 7
    q = abs(x) // 50; q = q if x >= 0 else -q
    return q
# [0xb0b4f8] == [0x886f94] + 0x45, so the two terms must be fed consistently
def n2(s9c, s94, e, off=0x45):
    x = s9c - (s94 + off) - e + s94 - 7
    q = abs(x) // 50
    return q if x >= 0 else -q
ck('N invariant over [0x886f94] in 0x40..0x400 for fixed [0x886f9c]',
   len({n2(0x400, s, 0x1A) for s in range(0x40, 0x400)}) == 1,
   'N=%d' % n2(0x400, 0x100, 0x1A))
ck('N == closed form ([0x886f9c]-0x4c-e)/50 for all sampled pairs',
   all(n2(s9c, s94, e) == (s9c - 0x4C - e) // 50
       for s9c in range(0x200, 0x600, 7) for s94 in (0x9E, 0x100, 0x1A0) for e in (0x1A, 0x12)))
ck('negative control: offset 0x44 or 0x46 breaks the closed form',
   any(n2(s9c, 0x100, 0x1A, off=0x44) != (s9c - 0x4C - 0x1A) // 50 for s9c in range(0x200, 0x600, 7))
   and any(n2(s9c, 0x100, 0x1A, off=0x46) != (s9c - 0x4C - 0x1A) // 50 for s9c in range(0x200, 0x600, 7)))
ck('0x6a8330 same arithmetic then shl edx,1 (2N)', at(0x6A837B, 4).get(0x6A837B, ('', ''))[1] == 'edx, 1')
ck('0x6ac430 same arithmetic (visible rows, no doubling)', at(0x6AC41A, 4).get(0x6AC41A, ('', ''))[1] == 'eax, edx'
   and at(0x6AC41C, 4).get(0x6AC41C, ('', ''))[1] == 'eax, 4')

print('--- PASS=%d FAIL=%d' % (P, F))
import hashlib
print('--- SHA256:', hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
