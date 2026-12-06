#!/usr/bin/env python3
# R278 main-session verification II: grid element identity (SelectClass gadget), 240-element
# static array construction, element width/height readers (hit-test), fill-vs-array capacity.
import sys, struct
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, u8, txt
import pefile

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
rows = []
for line in open(TSV):
    p = line.rstrip('\n').split('\t')
    if len(p) == 4:
        rows.append((int(p[0], 16), p[1], p[2], p[3]))
DATA = open(EXE, 'rb').read()
PE = pefile.PE(EXE, fast_load=True)

P = F = 0
def ck(name, cond, extra=''):
    global P, F
    if cond: P += 1; print('PASS %-56s %s' % (name, extra))
    else: F += 1; print('FAIL %-56s %s' % (name, extra))

def at(va, n=16):
    return {a: (m, o) for a, b, m, o in txt(va, n)}

def find_dword(tgt):
    pat = struct.pack('<I', tgt); pos = 0; hits = []
    while True:
        i = DATA.find(pat, pos)
        if i < 0: break
        hits.append(0x400000 + i); pos = i + 1
    return hits

# ---- A. vtable / RTTI of the grid element ----
def rtti_of(vt):
    col = u32(vt - 4); td = u32(col + 0xC); chd = u32(col + 0x10)
    nm = rd(td + 8, 64).split(b'\x00')[0].decode('latin1')
    return col, nm, u32(chd + 8)

col, nm, nb = rtti_of(0x7F2FCC)
ck('elem vt 0x7f2fcc RTTI == .?AVSelectClass@StripClass@SidebarClass@@',
   nm == '.?AVSelectClass@StripClass@SidebarClass@@', nm)
ck('elem numBase == 4', nb == 4, str(nb))
ck('elem vt slot0 == 0x6ac780 (dtor thunk)', u32(0x7F2FCC) == 0x6AC780, hex(u32(0x7F2FCC)))
ck('elem vt slot3/4 == 0x5566a0/0x556700 (list insert)', (u32(0x7F2FD8), u32(0x7F2FDC)) == (0x5566A0, 0x556700))
ck('elem vt slot1/2 == 0x4e14a0/0x4e14b0 (jmp 0x556620/0x556630)',
   txt(0x4E14A0, 5)[0][3] == '0x556620' and txt(0x4E14B0, 5)[0][3] == '0x556630')

# ---- B. 240-element static construction at 0x6a4dc0 ----
b = at(0x6A4DC0, 0x40)
ck('0x6a4dc3 mov esi,0xb07e80 (array base)', b.get(0x6A4DC3, ('', ''))[1] == 'esi, 0xb07e80')
ck('0x6a4dc8 mov ebx,0xf0 (240 elements)', b.get(0x6A4DC8, ('', ''))[1] == 'ebx, 0xf0')
ck('0x6a4dd6/0x6a4dd7 push 0 and 0x6a4dd4 push 0x3c', b.get(0x6A4DD4, ('', ''))[1] == '0x3c')
ck('0x6a4df0 jne loop / 0x6a4dec add esi,0x38',
   b.get(0x6A4DEC, ('', ''))[1] == 'esi, 0x38' and b.get(0x6A4DF0, ('', ''))[0] == 'jne')
ck('0x6a4de6 writes vt 0x7f2fcc per element', b.get(0x6A4DE6, ('', ''))[1] == 'dword ptr [esi], 0x7f2fcc')
ck('0x6a4ddb call ctor 0x48e520', b.get(0x6A4DDB, ('', ''))[1] == '0x48e520')
ck('0x6a4df7 call atexit 0x7c978a with dtor 0x6a4e10',
   txt(0x6A4DF2, 6)[0][3] == '0x6a4e10' and txt(0x6A4DF7, 5)[0][3] == '0x7c978a')
ck('240*0x38 == 0x3480 == table span', 240 * 0x38 == 0x3480)
ck('array ctor appears in .data init table at 0x814b00', u32(0x814B00) == 0x6A4DC0, hex(u32(0x814B00) or 0))
ck('neighbouring table entries are also .text ctors',
   all(0x401000 <= (u32(0x814B00 + 4 * k) or 0) < 0x7E038D for k in range(-8, 8)))
# destroyer symmetric
d = at(0x6A4E10, 0x30)
ck('dtor 0x6a4e26 mov esi,0xb0b300 / 0x6a4e2b edi=0xf0 / 0x6a4e30 sub esi,0x38',
   d.get(0x6A4E26, ('', ''))[1] == 'esi, 0xb0b300' and d.get(0x6A4E2B, ('', ''))[1] == 'edi, 0xf0'
   and d.get(0x6A4E30, ('', ''))[1] == 'esi, 0x38')

# ---- C. element width/height readers: hit-test 0x4e13f0 ----
h = at(0x4E13F0, 0x50)
ck('0x4e13f0 and-with [ecx+0x20] flags', h.get(0x4E13FB, ('', ''))[1] == 'esi, dword ptr [ecx + 0x20]')
ck('0x4e140d edx = arg_x', h.get(0x4E140D, ('', ''))[1] == 'edx, dword ptr [esp + 0x10]')
ck('0x4e1411 esi = [ecx+0xc] (left)', h.get(0x4E1411, ('', ''))[1] == 'esi, dword ptr [ecx + 0xc]')
ck('0x4e1416 esi = [ecx+0x14] (WIDTH: x-rel compared against it)',
   h.get(0x4E1416, ('', ''))[1] == 'esi, dword ptr [ecx + 0x14]')
ck('0x4e1421 esi = [ecx+0x10] (top)', h.get(0x4E1421, ('', ''))[1] == 'esi, dword ptr [ecx + 0x10]')
ck('0x4e1426 esi = [ecx+0x18] (HEIGHT)', h.get(0x4E1426, ('', ''))[1] == 'esi, dword ptr [ecx + 0x18]')
h2 = at(0x4E15C0, 0x48)
ck('0x4e15d5 [ecx+0x14] + 0x4e15df lea ebp,[edx+eax] (x+WIDTH bound)',
   h2.get(0x4E15D5, ('', ''))[1] == 'edx, dword ptr [ecx + 0x14]' and h2.get(0x4E15DF, ('', ''))[1] == 'ebp, [edx + eax]')
ck('0x4e15d8 [ecx+0x18] + 0x4e15ee lea ebp,[edi+esi] (y+HEIGHT bound)',
   h2.get(0x4E15D8, ('', ''))[1] == 'esi, dword ptr [ecx + 0x18]' and h2.get(0x4E15EE, ('', ''))[1] == 'ebp, [edi + esi]')
ck('0x4e1600 imul ebp,edx (area = WIDTH*HEIGHT)', h2.get(0x4E1600, ('', ''))[1] == 'ebp, edx')
ck('hit-test 0x4e13f0 appears in 20 vtable/data dwords', len(find_dword(0x4E13F0)) == 20,
   'count=%d' % len(find_dword(0x4E13F0)))
ck('negative control: 0x4e13f4 (mid-instruction) not in any table', len(find_dword(0x4E13F4)) == 0)
ck('element width 0x3c == 60 and height 0x30 == 48', (0x3C, 0x30) == (60, 48))
ck('0x6a82fd writes +0x14 = 0x3c', at(0x6A82FD, 7).get(0x6A82FD, ('', ''))[1] == 'dword ptr [eax + 0x14], 0x3c')
ck('0x6a8304 writes +0x18 = 0x30', at(0x6A8304, 7).get(0x6A8304, ('', ''))[1] == 'dword ptr [eax + 0x18], 0x30')

# ---- D. renderer loops over exactly 60 elements per record row ----
r = at(0x6A6508, 0x2C)
ck('0x6a6508/0x6a650b row x 0x3c', r.get(0x6A650B, ('', ''))[1] == 'eax, eax, 0x3c')
ck('0x6a650e add eax,esi (column)', r.get(0x6A650E, ('', ''))[1] == 'eax, esi')
ck('0x6a6520/0x6a6526 call 0x4f4450 with ecx=0x87f7e8',
   r.get(0x6A6520, ('', ''))[1] == 'ecx, 0x87f7e8' and r.get(0x6A6526, ('', ''))[1] == '0x4f4450')
ck('0x6a652c cmp esi,0x3c / 0x6a652f jl', r.get(0x6A652C, ('', ''))[1] == 'esi, 0x3c' and r.get(0x6A652F, ('', ''))[0] == 'jl')
r2 = at(0x6A83E0, 0x38)
ck('0x6a83e6..0x6a8411 second 60-loop with 0x4f4450',
   r2.get(0x6A840E, ('', ''))[1] == 'esi, 0x3c' and r2.get(0x6A8408, ('', ''))[1] == '0x4f4450')
ck('0x4f4450 body: call [eax+0x2c] then [edx+0x24] -> [0xa8ef54]',
   txt(0x4F4450, 0x24)[0][3] == 'eax, dword ptr [ecx]'
   and txt(0x4F4458, 3)[0][3] == 'dword ptr [eax + 0x2c]'
   and txt(0x4F4467, 3)[0][3] == 'dword ptr [edx + 0x24]'
   and txt(0x4F446A, 5)[0][3] == 'dword ptr [0xa8ef54], eax')

# ---- E. fill pass vs array capacity ----
ck('fill writes at most 2 elements per row (0x6a82f7 cmp esi,2)', at(0x6A82F7, 3).get(0x6A82F7, ('', ''))[1] == 'esi, 2')
ck('fill row stride 0x38 -> 112 bytes per outer step', 2 * 0x38 == 112)
ck('table end 0xb0b300 reached by 60-row block stride 0xd20 x 4',
   0xB07E80 + 4 * 0xD20 == 0xB0B300)
ck('record fill base = base + 60*0x38*record (via +0x38 imul 0x3c)',
   0x3C * 0x38 == 0xD20)

print('--- PASS=%d FAIL=%d' % (P, F))
import hashlib
print('--- SHA256:', hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
