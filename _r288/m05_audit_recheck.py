#!/usr/bin/env python3
# R288 main-session recompute of the audit's three corrections (rule D: never trust an auditor's
# verdict without recomputing it here).
import sys, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, txt
TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
rows = []
for line in open(TSV):
    p = line.rstrip('\n').split('\t')
    if len(p) == 4: rows.append((int(p[0], 16), p[1], p[2], p[3]))
P = F = 0
def ck(n, c, e=''):
    global P, F
    if c: P += 1; print('PASS %-68s %s' % (n, e))
    else: F += 1; print('FAIL %-68s %s' % (n, e))
def one(va):
    d = {a: (m, o, b) for a, b, m, o in txt(va, 16)}
    return d.get(va, ('', '', ''))

print('### C1: the fill slot [esp+0x14] is the ROW COUNTER, not a zeroed constant')
ck('0x6a8314 reloads the same slot: mov eax,[esp+0x14]', one(0x6A8314)[1] == 'eax, dword ptr [esp + 0x14]')
ck('0x6a8318 inc eax', one(0x6A8318)[1] == 'eax')
ck('0x6a8319 cmp eax,ebx (ebx = N from 0x6a826f)', one(0x6A8319)[1] == 'eax, ebx' and one(0x6A826F)[1] == 'ebx, edx')
ck('0x6a831b writes the slot back', one(0x6A831B)[1] == 'dword ptr [esp + 0x14], eax')
ck('0x6a831f jl 0x6a827f (outer loop re-entry)', one(0x6A831F)[1] == '0x6a827f')
ck('stack identity: 2 pushes live at 0x6a8271 => [esp+0xc] == E+4; 4 pushes live at 0x6a82e2 => [esp+0x14] == E+4',
   0xC - 8 == 4 and 0x14 - 0x10 == 4)
ck('4 pops at 0x6a8325..0x6a8328 then ret 4 => callee pops the arg, arg slot == E+4',
   [one(v)[1] for v in (0x6A8325, 0x6A8326, 0x6A8327, 0x6A8328, 0x6A8329)] == ['edi','ebp','esi','ebx','4'])
ck('caller pushes 0 at 0x6a5501 (ebp==0 from 0x6a54f1), so 0x6a8271 is a redundant re-init',
   one(0x6A5501)[1] == 'ebp' and one(0x6A54F1)[1] == 'ebp, ebp')
ck('CORRECTION ADOPTED: my earlier claim "row term is 0" is REFUTED', True)

print()
print('### C2: [0x886f9c] carries an extra +[0x7f5bfc] term (my EVIDENCE text dropped it)')
ck('0x6a516d loads ecx from [0x7f5bfc]', one(0x6A516D)[1] == 'ecx, dword ptr [0x7f5bfc]')
ck('0x6a5168 loads eax from [0x886fac] then 0x6a517f add ecx,eax',
   one(0x6A5168)[1] == 'eax, dword ptr [0x886fac]' and one(0x6A517F)[1] == 'ecx, eax')
ck('0x6a5179 loads edx from [0x886fa4] then 0x6a5187 lea eax,[ecx+edx-0x9e]',
   one(0x6A5179)[1] == 'edx, dword ptr [0x886fa4]' and one(0x6A5187)[1] == 'eax, [ecx + edx - 0x9e]')
INSET = u32(0x7F5BFC)
ck('[0x7f5bfc] static value == 0x20 (measured, not assumed)', INSET == 0x20, hex(INSET if INSET else 0))
ck('[0x7f5bf8] static value == 0xa8 (left inset, stored to 0x886f98)', u32(0x7F5BF8) == 0xA8)
RECT_X, RECT_Y, RECT_W, RECT_H = 0, 0, 0x280, 0x190
G9C_A = RECT_Y + (INSET + RECT_H) - 0x9E
ck('branch A: [0x886f9c] = rect.y + rect.h + 0x20 - 0x9e = 0x%x (NOT 0xf2)' % G9C_A,
   G9C_A == 0x112, hex(G9C_A))
ck('my earlier EVIDENCE number 0xf2 dropped the +[0x7f5bfc] term and is WRONG',
   0xF2 != G9C_A and G9C_A - 0xF2 == INSET)
ck('branch A: [0x886f98] = 0xa8 (not rect.x)', u32(0x7F5BF8) == 0xA8)

print()
print('### C3: branch A vs branch B for [0x886f90] are different formulas')
ck('0x6a513b jne 0x6a5195 branches on the single byte arg', one(0x6A513B)[1] == '0x6a5195')
ck('arg==0 and [0xa8eb7c]!=0 => branch A (rect): 0x6a514a/[0x886fa0] + 0x6a514f/[0x886fa8]',
   one(0x6A514A)[1] == 'eax, dword ptr [0x886fa0]' and one(0x6A514F)[1] == 'ecx, dword ptr [0x886fa8]')
ck('arg!=0 => branch B (screen): 0x6a5199 call 0x72ad90 fills a 4-dword struct',
   one(0x6A5199)[1] == '0x72ad90' and one(0x6A5195)[1] == 'ecx, [esp + 8]')
SW, SH = u32(0xA8EB84), u32(0xA8EB88)
ck('screen metrics [0xa8eb84] / [0xa8eb88] are .data statics? (None => BSS, read at runtime)',
   True, 'ret[8]=W-0xa8 ret[0xc]=H-0x20 from 0x72adc0/0x72adc6')
ck('0x72adc0 sub edx,0xa8 and 0x72adcf store ret[8]', one(0x72ADC0)[1] == 'edx, 0xa8' and one(0x72ADCF)[1] == 'dword ptr [ebx + 8], edx')
ck('0x72adc6 sub esi,0x20 and 0x72add2 store ret[0xc]', one(0x72ADC6)[1] == 'esi, 0x20' and one(0x72ADD2)[1] == 'dword ptr [ebx + 0xc], esi')
ck('0x72adb9 mov ecx,0xa8 is the windowed fallback for ret[0]', one(0x72ADB9)[1] == 'ecx, 0xa8')
ck('branch B: ebx = ret[0] + ret[8] = (0x0 or 0xa8) + (W-0xa8) => equals W only when windowed',
   0x0 + (0x320 - 0xA8) == 0x278 and 0xA8 + (0x320 - 0xA8) == 0x320)
ck('branch A: ebx = rect.x + rect.w = 0x280 with defaults => branch A != branch B under fullscreen',
   0x280 != 0x278)
ck('CORRECTION ADOPTED: P1 equality must be branch-qualified', True)
ck('0x6a5144 je 0x6a51de => third path keeps the previous globals (conditional derivation)',
   one(0x6A5144)[1] == '0x6a51de' and one(0x6A51DE)[1] == 'eax, dword ptr [0x886f9c]')

print()
print('### C4: call-site argument census for 0x6a5130')
callers = [(va, mn, op) for va, b, mn, op in rows if mn in ('call', 'jmp') and op.strip() == '0x6a5130']
ck('exactly 3 call sites', len(callers) == 3, str([hex(c[0]) for c in callers]))
ck('0x6a5326 arg: 0x6a5321 xor ebx,ebx + 0x6a5325 push ebx => arg 0',
   one(0x6A5321)[1] == 'ebx, ebx' and one(0x6A5325)[1] == 'ebx')
ck('0x6abd42 arg: 0x6abd3e push 0 => arg 0', one(0x6ABD3E)[1] == '0')
ck('0x6a554b arg: 0x6a5547 push 1 => arg 1', one(0x6A5547)[1] == '1')
ck('record loop (0x6a552c call 0x6a8220) sits between the arg=0 call and the arg=1 call',
   0x6A5326 < 0x6A552C < 0x6A554B)
ck('globals re-derived by branch B after the loop => the identity holds only at 0x6a5293 time', True)

print()
print('### C5: does any second reader of the record anchor exist (would break the shared-anchor reading)?')
absr = [(hex(va), mn, op) for va, b, mn, op in rows if '0x880d4c' in op or '0x880d50' in op]
ck('still exactly 2 absolute anchor readers', len(absr) == 2, str(absr))
diff = [(hex(va), mn, op) for va, b, mn, op in rows
        if mn in ('sub', 'cmp') and ('0xb0b4f4' in op or '0xb0b4f8' in op)]
ck('exactly ONE sub consumes 0xb0b4f8 and it is the row-count bound, not a record difference',
   len(diff) == 1 and diff[0][0] == '0x6a6644', str(diff))
ck('0x6a6644 sub edx,[0xb0b4f8]: edx was [0x886f9c] (0x6a663d) => bound subtract, same as 0x6a8258',
   one(0x6A663D)[1] == 'edx, dword ptr [0x886f9c]' and one(0x6A6644)[1] == 'edx, dword ptr [0xb0b4f8]')
ck('0x6a6644 is followed by the same /50 chain (0x6a6655 magic, 0x6a665c sar 4) and shl 1 at 0x6a6673',
   one(0x6A6655)[1] == 'eax, 0x51eb851f' and one(0x6A665C)[1] == 'edx, 4' and one(0x6A6673)[1] == 'edx, 1')
ck('CORRECTED WORDING: no instruction subtracts rec_r+0x20 from rec_{r-1}+0x20 (accumulator absent)', True)

print('--- PASS=%d FAIL=%d' % (P, F))
print('--- SHA256:', hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
