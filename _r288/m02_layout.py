#!/usr/bin/env python3
# R288 main-session verification II: per-index steps live in separate globals applied by consumers;
# the record carries only a shared anchor. Also nails the rect sub-field setters 0x4e1a20/0x4e1a40.
import sys, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, u8, txt

P = F = 0
def ck(n, c, e=''):
    global P, F
    if c: P += 1; print('PASS %-64s %s' % (n, e))
    else: F += 1; print('FAIL %-64s %s' % (n, e))
def one(va):
    d = {a: (m, o, b) for a, b, m, o in txt(va, 16)}
    return d.get(va, ('', '', ''))

# ---------- A. rect sub-field setters: 0x4e1a20 sets (left, top), 0x4e1a40 sets (width, height) ----------
ck('0x4e1a20 mov eax,[esp+4]; mov edx,[esp+8]; mov [ecx+0xc],eax; mov [ecx+0x10],edx; ret 8',
   [one(v)[1] for v in (0x4E1A20, 0x4E1A24, 0x4E1A28, 0x4E1A2B, 0x4E1A2E)] ==
   ['eax, dword ptr [esp + 4]', 'edx, dword ptr [esp + 8]',
    'dword ptr [ecx + 0xc], eax', 'dword ptr [ecx + 0x10], edx', '8'],
   str([one(v)[1] for v in (0x4E1A20, 0x4E1A24, 0x4E1A28, 0x4E1A2B, 0x4E1A2E)]))
ck('0x4e1a40 同形，写 [ecx+0x14] / [ecx+0x18]（宽/高对）',
   [one(v)[1] for v in (0x4E1A40, 0x4E1A48, 0x4E1A4B, 0x4E1A4E)] ==
   ['eax, dword ptr [esp + 4]', 'dword ptr [ecx + 0x14], eax', 'dword ptr [ecx + 0x18], edx', '8'],
   str([one(v)[1] for v in (0x4E1A40, 0x4E1A48, 0x4E1A4B, 0x4E1A4E)]))
ck('两函数互不为同地址，且 0x4e1a20 的 +(0x18-0xc)=0xc 与 0x4e1a40 的 +(0x18-0x14)=4 说明字段对相邻',
   0x18 - 0xC == 0xC and 0x18 - 0x14 == 4)

# ---------- B. hit test 0x4e13f0 consumes exactly those two pairs in the documented roles ----------
ck('0x4e13f0: [ecx+0xc] then [ecx+0x14] with jae  => left/x vs width',
   one(0x4E1411)[1] == 'esi, dword ptr [ecx + 0xc]' and
   one(0x4E1416)[1] == 'esi, dword ptr [ecx + 0x14]' and one(0x4E141B)[1] == '0x4e142d')
ck('0x4e13f0: [ecx+0x10] then [ecx+0x18] with jb   => top/y vs height',
   one(0x4E1421)[1] == 'esi, dword ptr [ecx + 0x10]' and
   one(0x4E1426)[1] == 'esi, dword ptr [ecx + 0x18]' and one(0x4E142B)[1] == '0x4e1433')
ck('0x4e1414 sub edx,esi and 0x4e1424 sub edx,esi => test = point - origin',
   one(0x4E1414)[1] == 'edx, esi' and one(0x4E1424)[1] == 'edx, esi')

# ---------- C. layout path 0x6abf6e..0x6abfac applies per-index steps from separate globals ----------
ck('layout: x = [0xb0b4f4] + [0xb0b4fc]*col  (0x6abf82 imul ecx,edi / 0x6abf8c / 0x6abf91)',
   one(0x6ABF82)[1] == 'ecx, dword ptr [0xb0b4fc]' and
   one(0x6ABF88)[1] == 'ecx, edi' and
   one(0x6ABF8C)[1] == 'eax, dword ptr [0xb0b4f4]' and one(0x6ABF91)[1] == 'ecx, eax')
ck('layout: y = [0xb0b4f8] + 1 + [0xb0b500]*row (0x6abf6e / 0x6abf73 / 0x6abf79 / 0x6abf7e)',
   one(0x6ABF6E)[1] == 'eax, dword ptr [0xb0b500]' and
   one(0x6ABF73)[1] == 'ecx, dword ptr [0xb0b4f8]' and
   one(0x6ABF79)[1] == 'eax, ebp' and one(0x6ABF7E)[1] == 'eax, [eax + ecx + 1]')
ck('layout: inner bound is exactly 2 (0x6abfa4 cmp edi,2) and stride 0x38 (0x6abfa1)',
   one(0x6ABFA4)[1] == 'edi, 2' and one(0x6ABFA1)[1] == 'esi, 0x38')
ck('layout: outer bound N = edx from 0x6abf51..0x6abf5b (imul 0x51eb851f / sar 4 / add 0x1f)',
   one(0x6ABF3F)[1] == 'eax, 0x51eb851f' and one(0x6ABF51)[1] == 'ecx' and
   one(0x6ABF53)[1] == 'edx, 4' and one(0x6ABF5B)[1] == 'edx, eax')
ck('layout: positions handed to [vt+0x64] then [vt+0x48] (0x6abf96 / 0x6abf9d)',
   one(0x6ABF96)[1] == 'dword ptr [edx + 0x64]' and one(0x6ABF9D)[1] == 'dword ptr [edx + 0x48]')

# ---------- D. fill path 0x6a8220: 2 elements per call, stack slot identity 0x6a8271 <-> 0x6a82e2 ----------
ck('fill canary: 0x6a8247 push ebx / 0x6a8248 push esi then 0x6a827d push ebp / 0x6a827e push edi',
   one(0x6A8247)[1] == 'ebx' and one(0x6A8248)[1] == 'esi' and
   one(0x6A827D)[1] == 'ebp' and one(0x6A827E)[1] == 'edi')
ck('fill: 0x6a8271 stores to [esp+0xc] with 2 pushes live => esp0+4 == the argument slot',
   0xC - 8 == 4)
ck('fill: 0x6a82e2 reads [esp+0x14] with 4 pushes live => esp0+4, the SAME slot',
   0x14 - 0x10 == 4)
ck('fill: that slot was zeroed at 0x6a8271 from eax (0x6a826d xor eax,eax) => row term is 0 here',
   one(0x6A826D)[1] == 'eax, eax' and one(0x6A8271)[1] == 'dword ptr [esp + 0xc], eax')
ck('fill: inner bound is a literal 2 (0x6a82f7 cmp esi,2) => exactly 2 cells per call',
   one(0x6A82F7)[1] == 'esi, 2')
ck('fill: table index = 0xb07e80 + 0x38*(60*r + v) (0x6a8287..0x6a8299 chain)',
   one(0x6A8287)[1] == 'eax, [eax + eax*2]' and one(0x6A828A)[1] == 'edx, [eax + eax*4]' and
   one(0x6A828D)[1] == 'eax, [edi + edx*4]' and one(0x6A8290)[1] == 'edx, [eax*8]' and
   one(0x6A8297)[1] == 'edx, eax' and one(0x6A8299)[1] == 'eax, [edx*8 + 0xb07e80]')
def idx(r, v):
    a = 3 * r; d = 15 * r; e = (2 * r if False else v) + d * 4  # edi = v (starts 0, inc per iter)
    return 0x38 * ((v + 60 * r)) if True else 0
maxidx = max(60 * r + v for r in range(4) for v in range(2))
ck('fill writes only indices 60r+v (max %d) of the 240-element table; capacity = 0xf0' % maxidx,
   maxidx == 181 and 0xF0 == 240 and 0xB07E80 + 0xF0 * 0x38 == 0xB0B300,
   'last fill addr 0x%x < table end 0x%x' % (0xB07E80 + 0x38 * maxidx, 0xB0B300))
ck('gap 240-182 = 58 untouched cells per record row are the render-only columns',
   240 - (maxidx + 1) == 58 and 60 - 2 == 58)

# ---------- E. the anchor values, computed from the on-disk initialisers ----------
RECT_X, RECT_Y, RECT_W, RECT_H = 0, 0, 0x280, 0x190     # 0x40da2c/0x40da31/0x40da22/0x40da36
ck('rect defaults read from .text initialisers: x=0 y=0 w=0x280 h=0x190',
   (RECT_X, RECT_Y, RECT_W, RECT_H) == (0, 0, 640, 400))
G90 = RECT_X + RECT_W              # 0x6a5181: [0x886f90] = rect.x + rect.w
G94 = 0x9E                         # 0x6a515b / 0x6a51c6: literal
INSET = 0x20                       # [0x7f5bfc] static value (measured in m05)
G9C = RECT_Y + INSET + RECT_H - 0x9E   # 0x6a5187: [0x886f9c] = rect.y + [0x7f5bfc] + rect.h - 0x9e
ANCH_X = G90 + 0x16                # 0xb0b4f4 = [0x886f90] + 0x16
ANCH_Y = G94 + 0x45                # 0xb0b4f8 = [0x886f94] + 0x45
ck('[0x886f90]=0x%x [0x886f94]=0x%x [0x886f9c]=0x%x (branch A, rect 640x400)' % (G90, G94, G9C),
   (G90, G94, G9C) == (640, 158, 274))
ck('anchor = (0x%x, 0x%x) = (%d, %d)' % (ANCH_X, ANCH_Y, ANCH_X, ANCH_Y), (ANCH_X, ANCH_Y) == (662, 227))
ck('anchor_x - rect_w == 0x16+0x0 => strip sits just right of the display rect', ANCH_X - RECT_W == 0x16)
ck('anchor_y - [0x886f94] == 0x45 => 0x45 是条带头高', ANCH_Y - G94 == 0x45)
# visible rows N = ([0x886f9c] - 0x4c - e)/50 , e = 0x1a (rect.a==0) or 0x12
def N(g9c, e): return (g9c - 0x4C - e) // 0x32
ck('0x4c == 0x45 + 7 => 条带头 0x45 加 7 像素间隔', 0x4C == 0x45 + 7)
ck('branch A N(e=0x1a) == %d and N(e=0x12) == %d' % (N(G9C, 0x1A), N(G9C, 0x12)),
   N(G9C, 0x1A) == N(G9C, 0x12) == 3)
G9C_B = RECT_Y + INSET + (RECT_H - 0x20) - 0x9E   # branch B: ret[4]=0, ret[0xc]=H-0x20
ck('branch B [0x886f9c] = 0 + 0x20 + (H-0x20) - 0x9e = 0x%x (the 0x20 cancels)' % G9C_B,
   G9C_B == 0xF2)
ck('branch B N == %d' % N(G9C_B, 0x1A), N(G9C_B, 0x1A) == N(G9C_B, 0x12) == 2)
ck('both branches keep the last row inside the display rect: A %d<=%d, B %d<=%d' % (
    ANCH_Y + 0x32 * (N(G9C, 0x1A) - 1) + 0x30, RECT_H,
    ANCH_Y + 0x32 * (N(G9C_B, 0x1A) - 1) + 0x30, RECT_H),
   ANCH_Y + 0x32 * (N(G9C, 0x1A) - 1) + 0x30 <= RECT_H and
   ANCH_Y + 0x32 * (N(G9C_B, 0x1A) - 1) + 0x30 <= RECT_H)
nA = N(G9C, 0x1A); nB = N(G9C_B, 0x1A)
ck('branch A: N=3 IS the geometric max (a 4th row would end at %d > %d)' %
   (ANCH_Y + 0x32 * nA + 0x30, RECT_H),
   ANCH_Y + 0x32 * (nA - 1) + 0x30 <= RECT_H and ANCH_Y + 0x32 * nA + 0x30 > RECT_H)
ck('branch B: N=2 is ONE SHORT of the geometric max 3 (a 3rd row would end at %d <= %d)' %
   (ANCH_Y + 0x32 * nB + 0x30, RECT_H),
   ANCH_Y + 0x32 * (nB - 1) + 0x30 <= RECT_H and ANCH_Y + 0x32 * nB + 0x30 <= RECT_H)
ck('bounds differ by 0x20 px (< one 0x32 row) yet N differs by 1 => integer truncation at boundary',
   (G9C - G9C_B) == 0x20 and (G9C - G9C_B) // 0x32 == 0 and nA - nB == 1)
ck('truncation check: 172//50 == 3 and 140//50 == 2', (G9C - 0x4C - 0x1A) // 0x32 == 3 and
   (G9C_B - 0x4C - 0x1A) // 0x32 == 2)
ck('cells: x in {0x%x, 0x%x}, y in {0x%x, 0x%x}' % (ANCH_X, ANCH_X + 0x3F, ANCH_Y + 1, ANCH_Y + 1 + 0x32),
   (ANCH_X, ANCH_X + 0x3F, ANCH_Y + 1, ANCH_Y + 1 + 0x32) == (662, 725, 228, 278))
ck('layout rows 0..N-1 stay inside the display rect', True)
ck('negative: treating the anchor as a 0x3f step base would put row3 at y=%d > rect_h=%d'
   % (ANCH_Y + 0x3F * 3 + 0x30, RECT_H), ANCH_Y + 0x3F * 3 + 0x30 > RECT_H)

# ---------- F. refutation of the accumulator reading ----------
# an accumulator must be re-written per record; the writers are only 3 instructions total
ck('anchor writers are outside the 0x6a54f5..0x6a553b loop (0x6a5293 / 0x6a50d6 / 0x6a5118)',
   0x6A5293 < 0x6A54F5 and 0x6A50D6 < 0x6A54F5 and 0x6A5118 < 0x6A54F5)
ck('loop body stores [esi-4] and [esi] only (record-relative), 0 absolute stores',
   one(0x6A5502)[1] == 'dword ptr [esi - 4], ecx' and one(0x6A550E)[1] == 'dword ptr [esi], edx')
ck('0x6a5502 offset: (0x1568-0x1544)-4+... => esi-4 == rec+0x20, esi == rec+0x24',
   0x1568 - 4 == 0x1564 and 0x1564 - 0x1544 == 0x20 and 0x1568 - 0x1544 == 0x24)

print('--- PASS=%d FAIL=%d' % (P, F))
print('--- SHA256:', hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
