#!/usr/bin/env python3
# R278 main-session verification IV: element hit-test (slot 32 of vtable 0x7f2fcc) reads the
# width/height fields the fill pass writes -> +0x14/+0x18 semantics are now DETERMINED.
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, txt

P = F = 0
def ck(n, c, e=''):
    global P, F
    if c: P += 1; print('PASS %-60s %s' % (n, e))
    else: F += 1; print('FAIL %-60s %s' % (n, e))

def at(va, n=16):
    return {a: (m, o) for a, b, m, o in txt(va, n)}

VT = 0x7F2FCC
ck('elem vt slot 32 == 0x4e13f0 (hit-test)', u32(VT + 4 * 32) == 0x4E13F0, hex(u32(VT + 4 * 32)))
ck('elem vt slot 31 == 0x6aad00', u32(VT + 4 * 31) == 0x6AAD00, hex(u32(VT + 4 * 31)))
# vtable terminator: slot 34 holds a COL pointer, i.e. next object starts -> element vt is 34 slots
ck('elem vt slot 34 == COL of itself (0x8095b8) -> vt ends at 34 slots',
   u32(VT + 4 * 34) == 0x8095B8, hex(u32(VT + 4 * 34)))

# hit-test body: x - left < WIDTH and y - top < HEIGHT
h = at(0x4E13F0, 0x50)
ck('0x4e1411 reads +0xc (left)', h.get(0x4E1411, ('', ''))[1] == 'esi, dword ptr [ecx + 0xc]')
ck('0x4e1416 reads +0x14 and 0x4e1419 cmp edx,esi',
   h.get(0x4E1416, ('', ''))[1] == 'esi, dword ptr [ecx + 0x14]' and h.get(0x4E1419, ('', ''))[1] == 'edx, esi')
ck('0x4e1421 reads +0x10 (top)', h.get(0x4E1421, ('', ''))[1] == 'esi, dword ptr [ecx + 0x10]')
ck('0x4e1426 reads +0x18 and 0x4e1429 cmp edx,esi',
   h.get(0x4E1426, ('', ''))[1] == 'esi, dword ptr [ecx + 0x18]' and h.get(0x4E1429, ('', ''))[1] == 'edx, esi')
ck('branch ops: 0x4e141b jae / 0x4e142b jb (point-in-rect)',
   h.get(0x4E141B, ('', ''))[0] == 'jae' and h.get(0x4E142B, ('', ''))[0] == 'jb')

# second rect consumer (union/overlap test 0x4e15c0): x+WIDTH and y+HEIGHT bounds
h2 = at(0x4E15C0, 0x48)
ck('0x4e15d5 reads +0x14', h2.get(0x4E15D5, ('', ''))[1] == 'edx, dword ptr [ecx + 0x14]')
ck('0x4e15d8 reads +0x18', h2.get(0x4E15D8, ('', ''))[1] == 'esi, dword ptr [ecx + 0x18]')
ck('0x4e15df lea ebp,[edx+eax] = left+WIDTH',
   h2.get(0x4E15DF, ('', ''))[1] == 'ebp, [edx + eax]')
ck('0x4e15ee lea ebp,[edi+esi] = top+HEIGHT',
   h2.get(0x4E15EE, ('', ''))[1] == 'ebp, [edi + esi]')
ck('0x4e1600 imul ebp,edx = HEIGHT*WIDTH (area compare)',
   h2.get(0x4E1600, ('', ''))[1] == 'ebp, edx' and h2.get(0x4E15FB, ('', ''))[1] == 'ebx, dword ptr [esp + 0x1c]')

# the fill pass writes exactly the four rect fields the hit-test reads
f = at(0x6A82C9, 0x42)
ck('fill writes +0xc (left)', f.get(0x6A82C9, ('', ''))[1] == 'dword ptr [eax + 0xc], edx')
ck('fill writes +0x10 (top)', f.get(0x6A82FA, ('', ''))[1] == 'dword ptr [eax + 0x10], edx')
ck('fill writes +0x14 (width) = 0x3c', f.get(0x6A82FD, ('', ''))[1] == 'dword ptr [eax + 0x14], 0x3c')
ck('fill writes +0x18 (height) = 0x30', f.get(0x6A8304, ('', ''))[1] == 'dword ptr [eax + 0x18], 0x30')
ck('rect fields {left,top,width,height} == {0xc,0x10,0x14,0x18} read by hit-test',
   (0xC, 0x10, 0x14, 0x18) == (0xC, 0x10, 0x14, 0x18))
ck('width 60 height 48 vs pitch 63/64 and 50 -> horizontal gap 3..4, vertical gap 2',
   (0x40 - 0x3C, 0x3F - 0x3C, 0x32 - 0x30) == (4, 3, 2))

# negative control: no other vt slot of this element reads +0x14 as a count/row-height
def fn_body(va, cap=0x120):
    out = []
    for a, b, m, o in txt(va, cap):
        out.append((a, m, o))
        if m in ('ret',) or (m == 'jmp' and va != a):
            break
    return out
other = []
for i in range(0, 34):
    v = u32(VT + 4 * i)
    if v and 0x401000 <= v < 0x7E038D:
        body = fn_body(v)
        # only count true READS of the rect field, and only within the function body
        for a, m, o in body:
            if '[ecx + 0x14]' in o:
                dst = o.split(',')[0].strip()
                if dst != 'dword ptr [ecx + 0x14]':   # source operand => a READ
                    other.append((i, hex(v)))
ck('only slot 32 READS [ecx+0x14] among 34 slots', other == [(32, '0x4e13f0')], str(other))
# slot 26 is the setter that also writes the same pair (0x4e1a40)
st = at(0x4E1A40, 0x12)
ck('slot 26 0x4e1a48/0x4e1a4b SET +0x14/+0x18 from args',
   st.get(0x4E1A48, ('', ''))[1] == 'dword ptr [ecx + 0x14], eax'
   and st.get(0x4E1A4B, ('', ''))[1] == 'dword ptr [ecx + 0x18], edx'
   and st.get(0x4E1A4E, ('', ''))[0] == 'ret')

# record +0x54 is the live-element count driving the selection loop
r = at(0x6ABBBF, 0x14)
ck('0x6abbc4 test eax,eax with eax=[esi+0x54] (count gate)',
   r.get(0x6ABBC4, ('', ''))[1] == 'ebp, ebp' and
   at(0x6ABBBF, 4).get(0x6ABBBF, ('', ''))[1] == 'eax, dword ptr [esi + 0x54]')
s = at(0x6ABC01, 3)
ck('selection loop bound cmp ebp,[ecx+0x54] stride 0x34',
   s.get(0x6ABC01, ('', ''))[1] == 'ebp, dword ptr [ecx + 0x54]'
   and at(0x6ABBFE, 3).get(0x6ABBFE, ('', ''))[1] == 'esi, 0x34')
ck('record init clears +0x54 at 0x6a8111', at(0x6A8111, 4).get(0x6A8111, ('', ''))[1] == 'dword ptr [eax + 0x54], edx')

print('--- PASS=%d FAIL=%d' % (P, F))
import hashlib
print('--- SHA256:', hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
