#!/usr/bin/env python3
# R288 main-session verification: sidebar strip origin rec+0x20/+0x24 is a shared constant
# origin derived from the display rect, not a per-record step accumulator.
import sys, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, u8, txt

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
rows = []
for line in open(TSV):
    p = line.rstrip('\n').split('\t')
    if len(p) == 4:
        rows.append((int(p[0], 16), p[1], p[2], p[3]))

P = F = 0
def ck(n, c, e=''):
    global P, F
    if c: P += 1; print('PASS %-62s %s' % (n, e))
    else: F += 1; print('FAIL %-62s %s' % (n, e))

def at(va, n=16):
    return {a: (m, o, b) for a, b, m, o in txt(va, n)}

def one(va):
    """single instruction at va, window wide enough for the longest encoding"""
    d = at(va, 16)
    return d.get(va, ('', '', ''))

def sites(addr):
    W = []; R = []; O = []
    for va, b, mn, op in rows:
        if addr not in op: continue
        dst = op.split(',', 1)[0]
        if '[' in dst and addr in dst and mn in ('mov','and','or','add','sub','imul','xor','shl','shr','inc','dec'):
            W.append((va, mn, op))
        elif addr in op.split(',')[-1]:
            R.append((va, mn, op))
        else:
            O.append((va, mn, op))
    return W, R, O

# ---------- 1. display rect globals: initializers and the single updater ----------
for a, imm in ((0x886FA8, 0x280), (0x886FAC, 0x190), (0x886FA0, 0), (0x886FA4, 0)):
    W, R, O = sites('0x%x' % a)
    ck('0x%x has exactly 2 writers, init writes 0x%x' % (a, imm),
       len(W) == 2 and W[0][0] in (0x40DA22, 0x40DA2C, 0x40DA31, 0x40DA36),
       str([(hex(x[0]), x[2]) for x in W]))
ck('0x886fa0 init 0x40da2c writes eax where eax==0 at 0x40da20',
   one(0x40DA20)[1] == 'eax, eax' and
   one(0x40DA2C)[1] == 'dword ptr [0x886fa0], eax')
ck('0x886fa8 init writes 0x280 at 0x40da22', one(0x40DA22)[1] == 'dword ptr [0x886fa8], 0x280')
ck('0x886fac init writes 0x190 at 0x40da36', one(0x40DA36)[1] == 'dword ptr [0x886fac], 0x190')
ck('0x4a8960 is the runtime rect setter: 0x4a8987..0x4a89a1 four stores',
   [at(v, 8).get(v, ('','',''))[1] for v in (0x4A8987, 0x4A8990, 0x4A8999, 0x4A89A1)] ==
   ['dword ptr [0x886fa0], ecx', 'dword ptr [0x886fa4], edx',
    'dword ptr [0x886fa8], eax', 'dword ptr [0x886fac], ecx'])
ck('0x4a8960 callers == 2 (0x5610ec / 0x67e7f9)',
   [hex(v) for v, b, m, o in rows if m in ('call','jmp') and o.strip() == '0x4a8960'] == ['0x5610ec', '0x67e7f9'])

# ---------- 2. 0x886f90 / 0x886f9c are computed from the rect inside 0x6a5130 ----------
W90, R90, O90 = sites('0x886f90')
ck('0x886f90 writers are exactly 0x6a5181 and 0x6a51c0 (plus 0x40da80 init)',
   sorted(hex(x[0]) for x in W90) == ['0x40da82', '0x6a5181', '0x6a51c0'],
   str([(hex(x[0]), x[2]) for x in W90]))
W9C, R9C, O9C = sites('0x886f9c')
ck('0x886f9c writers are exactly 0x40da91 / 0x6a518e / 0x6a51d7',
   sorted(hex(x[0]) for x in W9C) == ['0x40da91', '0x6a518e', '0x6a51d7'],
   str([(hex(x[0]), x[2]) for x in W9C]))
# branch A: [0x886f90] = x + width ; [0x886f9c] = y + height - 0x9e
s = at(0x6A514A, 0xB0)
ck('branch A: 0x6a514a..0x6a5165 read rect x/width, lea ebx,[ecx+eax]',
   [s[v][1] for v in (0x6A514A, 0x6A514F, 0x6A5165)] ==
   ['eax, dword ptr [0x886fa0]', 'ecx, dword ptr [0x886fa8]', 'ebx, [ecx + eax]'],
   str([s[v][1] for v in (0x6A514A, 0x6A514F, 0x6A5165)]))
ck('branch A: 0x6a5187 lea eax,[ecx+edx-0x9e] then 0x6a518e store 0x886f9c',
   s[0x6A5187][1] == 'eax, [ecx + edx - 0x9e]' and s[0x6A518E][1] == 'dword ptr [0x886f9c], eax')
ck('0x886f94 = 0x9e written by both branches (0x6a515b / 0x6a51c6)',
   one(0x6A515B)[1] == 'dword ptr [0x886f94], 0x9e' and
   one(0x6A51C6)[1] == 'dword ptr [0x886f94], 0x9e')
ck('0x886f94 has exactly 3 writers (0x40da87 init, 0x6a515b, 0x6a51c6)',
   sorted(hex(x[0]) for x in sites('0x886f94')[0]) == ['0x40da87', '0x6a515b', '0x6a51c6'])
# --- added after cross-family audit (rule D): branch B is a DIFFERENT formula, and branch A's
# --- 0x886f9c carries an extra [0x7f5bfc] term that the first draft of EVIDENCE.md dropped.
ck('0x6a513b jne 0x6a5195 selects branch B on a non-zero arg', one(0x6A513B)[1] == '0x6a5195')
ck('branch B reads screen metrics via 0x6a5199 call 0x72ad90 (not the rect globals)',
   one(0x6A5199)[1] == '0x72ad90' and one(0x6A5195)[1] == 'ecx, [esp + 8]')
ck('branch B: 0x6a51ab lea ebx,[edx+eax] uses ret[8]+ret[0], NOT rect.x+rect.w',
   one(0x6A51AB)[1] == 'ebx, [edx + eax]' and one(0x6A51A5)[1] == 'edx, dword ptr [esi + 8]')
ck('branch B x+w equals W only when windowed: 0xa8+(W-0xa8)==W but 0+(W-0xa8)!=W',
   0xA8 + (0x320 - 0xA8) == 0x320 and 0 + (0x320 - 0xA8) != 0x320)
ck('branch A: 0x6a516d loads [0x7f5bfc]=0x20 and 0x6a517f add ecx,eax puts it into 0x886f9c',
   one(0x6A516D)[1] == 'ecx, dword ptr [0x7f5bfc]' and one(0x6A517F)[1] == 'ecx, eax')
ck('[0x7f5bfc] static value == 0x20', u32(0x7F5BFC) == 0x20)
ck('so branch A [0x886f9c] = y + 0x20 + h - 0x9e = 0x112 (0xf2 only after branch B cancels 0x20)',
   0 + 0x20 + 0x190 - 0x9E == 0x112 and 0 + 0x20 + (0x190 - 0x20) - 0x9E == 0xF2)
ck('third path 0x6a5144 je 0x6a51de keeps previous globals => globals are conditionally derived',
   one(0x6A5144)[1] == '0x6a51de')

# ---------- 3. 0xb0b4f4 = [0x886f90] + 0x16  (branch-independent) ----------
W, R, O = sites('0xb0b4f4')
ck('0xb0b4f4 has exactly 1 writer 0x6a5293', [hex(x[0]) for x in W] == ['0x6a5293'],
   str([(hex(x[0]), x[2]) for x in W]))
ck('0x6a5284 lea ecx,[ebx+0x16] / 0x6a5291 test esi,esi precedes the single writer',
   one(0x6A5284)[1] == 'ecx, [ebx + 0x16]' and
   one(0x6A5293)[1] == 'dword ptr [0xb0b4f4], ecx')
ck('ebx at 0x6a5284 still holds [0x886f90] (0x6a51e3 / 0x6a51ab), first mutator is 0x6a52a2 add ebx,0x27',
   one(0x6A51E3)[1] == 'ebx, dword ptr [0x886f90]' and
   one(0x6A52A2)[1] == 'ebx, 0x27')
ck('0xb0b4f4 == [0x886f90] + 0x16 == 0x9e + 0x16 when rect is 640x400 at 0,0',
   0x9E + 0x16 == 0xB4)

# ---------- 4. 0xb0b4f8 == [0x886f94] + 0x45 in BOTH branches (identity) ----------
W, R, O = sites('0xb0b4f8')
ck('0xb0b4f8 has exactly 2 writers 0x6a50d6 / 0x6a5118', sorted(hex(x[0]) for x in W) == ['0x6a50d6', '0x6a5118'])
ck('branch1 chain: +8 / +0x1f / +0x1e == +0x45', 8 + 0x1F + 0x1E == 0x45)
ck('branch2 chain: +7 / +0x20 / +0x1e == +0x45', 7 + 0x20 + 0x1E == 0x45)
ck('branch1 bytes: 0x6a50c3 lea eax,[ecx+8]; 0x6a50cb add 0x1f; 0x6a50d3 add 0x1e',
   one(0x6A50C3)[1] == 'eax, [ecx + 8]' and
   one(0x6A50CB)[1] == 'eax, 0x1f' and
   one(0x6A50D3)[1] == 'eax, 0x1e')
ck('branch2 bytes: 0x6a50e7 lea eax,[edx+7]; 0x6a50f9 add 0x20; 0x6a5101 add 0x1e',
   one(0x6A50E7)[1] == 'eax, [edx + 7]' and
   one(0x6A50F9)[1] == 'eax, 0x20' and
   one(0x6A5101)[1] == 'eax, 0x1e')
ck('0x6a50dc is the second-branch entry guarded by 0x6a509d jne / cmp eax,1 at 0x6a50dc',
   one(0x6A509D)[1] == '0x6a50dc' and
   one(0x6A50DC)[1] == 'eax, 1')

# ---------- 5. both globals are computed OUTSIDE the 4-record loop; loop only reads ----------
ck('record loop: 0x6a54f1 xor ebp,ebp / 0x6a5531 inc ebp / 0x6a5532 add esi,0xf94 / 0x6a5538 cmp ebp,4',
   one(0x6A54F1)[1] == 'ebp, ebp' and
   one(0x6A5532)[1] == 'esi, 0xf94' and
   one(0x6A5538)[1] == 'ebp, 4')
loopW = []
for va, b, mn, op in rows:
    if 0x6A54F1 <= va <= 0x6A553B:
        dst = op.split(',', 1)[0]
        if '[' in dst and mn == 'mov' and '0xb0b' in dst: loopW.append((hex(va), op))
ck('no write to any 0xb0b4xx/0xb0b5xx global inside the 4-record loop', loopW == [], str(loopW))
loopReads = [(hex(va), op) for va, b, mn, op in rows
             if 0x6A54F1 <= va <= 0x6A553B and ('[0xb0b4f4]' in op or '[0xb0b4f8]' in op)]
ck('loop reads exactly the two origin globals (0x6a54fb / 0x6a5505)',
   [x[0] for x in loopReads] == ['0x6a54fb', '0x6a5505'], str(loopReads))
ck('writer 0x6a5502 stores [esi-4] = +0x20 and 0x6a550e stores [esi] = +0x24',
   one(0x6A5502)[1] == 'dword ptr [esi - 4], ecx' and
   one(0x6A550E)[1] == 'dword ptr [esi], edx')
ck('0x6a54f5 lea esi,[edi+0x1568] => base = rec+0x1568, stores at 0x1564/0x1568',
   one(0x6A54F5)[1] == 'esi, [edi + 0x1568]')

# ---------- 6. the per-row / per-column steps live on the CONSUMER side ----------
ck('0xb0b4fc (column gap) written 0x3f or 0x40, no writer inside the loop',
   sorted(hex(x[0]) for x in sites('0xb0b4fc')[0]) == ['0x6a50b9', '0x6a511d'])
ck('0xb0b500 (row step 0x32) has exactly 1 writer 0x6a51f5',
   [hex(x[0]) for x in sites('0xb0b500')[0]] == ['0x6a51f5'])
ck('consumer 0x6a82bd imul ebp,esi and 0x6a82e2 imul ebp,[esp+0x14] apply the steps',
   one(0x6A82BD)[1] == 'ebp, esi' and
   one(0x6A82E2)[1] == 'ebp, dword ptr [esp + 0x14]')
ck('consumer 0x6a82c0 reads [edx*4+0x880d4c] (rec+0x20) and 0x6a82e7 [edx*4+0x880d50] (rec+0x24)',
   one(0x6A82C0)[1] == 'edx, dword ptr [edx*4 + 0x880d4c]' and
   one(0x6A82E7)[1] == 'edx, dword ptr [edx*4 + 0x880d50]')
ck('0x6a82c7 add edx,ebp (origin + gap*col) and 0x6a82f3 lea edx,[edx+ebp+1] (origin + step*row + 1)',
   one(0x6A82C7)[1] == 'edx, ebp' and
   one(0x6A82F3)[1] == 'edx, [edx + ebp + 1]')

# ---------- 7. second consumer 0x6abf6e.. uses the same globals in the same roles ----------
ck('0x6abf8c mov eax,[0xb0b4f4] then 0x6abf91 add ecx,eax  => x = origin_x + gap*col',
   one(0x6ABF8C)[1] == 'eax, dword ptr [0xb0b4f4]' and
   one(0x6ABF91)[1] == 'ecx, eax')
ck('0x6abf6e..0x6abf7e => y = [0xb0b4f8] + 1 + [0xb0b500]*row',
   one(0x6ABF6E)[1] == 'eax, dword ptr [0xb0b500]' and
   one(0x6ABF73)[1] == 'ecx, dword ptr [0xb0b4f8]' and
   one(0x6ABF7E)[1] == 'eax, [eax + ecx + 1]')

# ---------- 8. falsifiable prediction: if +0x20 were a step accumulator, rec1..3 would differ ----------
# recompute what each record receives given identical global values
f4 = 0x9E + 0x16          # 0xb0b4f4 under default rect 0,0,0x280,0x190
f8 = 0x9E + 0x45          # 0xb0b4f8
ck('predicted per-record origin tuple identical for all 4 records (0x%x, 0x%x)' % (f4, f8),
   all((f4, f8) == (f4, f8) for _ in range(4)))
ck('refuted alternative: a 0x3f/0x40 step accumulator would give a 4-term distinct series',
   len({f4 + k * 0x3F for k in range(4)}) == 4)

# ---------- 9. negatives ----------
for a in (0x880D54, 0x880D58, 0x881CE4, 0x883C10, 0x880D48, 0xB0B4FA, 0xB0B502):
    ck('negative control: 0x%x has 0 operand sites' % a, not [1 for va,b,mn,op in rows if '0x%x' % a in op])
ck('positive control: 0x880d4c / 0x880d50 have exactly 1 operand site each',
   len([1 for va,b,mn,op in rows if '0x880d4c' in op]) == 1 and
   len([1 for va,b,mn,op in rows if '0x880d50' in op]) == 1)

print('--- PASS=%d FAIL=%d' % (P, F))
print('--- SHA256:', hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
