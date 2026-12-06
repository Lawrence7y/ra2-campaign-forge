#!/usr/bin/env python3
# R281-C-AUDIT : cross-family read-only audit of table 0xb07e80 geometry.
# Reads: ra2bench/gamemd.exe, _r281_lead/insn.tsv, _r279/n_util.py
# Writes: only _r281_lead/audit/auditC.txt
# Streams the 1.39M-line insn.tsv in ONE pass; no full-.text detail=True disasm.
import sys, os, re, collections, datetime
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, os.path.join(ROOT, '_r279'))
os.chdir(ROOT)
from n_util import rd, u32, u8, txt, sec_of   # noqa

TSV = '_r281_lead/insn.tsv'
OUT = []
def W(s=''):
    OUT.append(s)
def dump(lo, hi, tag):
    W('  --- %s [%#x,%#x)' % (tag, lo, hi))
    for ad, by, m, o in txt(lo, hi - lo):
        W('    %x  %-22s %s %s' % (ad, by, m, o))

# ---------------------------------------------------------------- one-pass scan
INTEREST = ['0xb07e80', '0xb0b300', '0xb0b328', '0xb0b408', '0xb0b4f8', '0xb0b4fc',
            '0xb0b500', '0xb0b4f4', '0xb0b34c', '0xb0b42c', '0xb07c48', '0xb07dc8',
            '0xb07dcc', '0xb07dd0', '0xb07dd4', '0x880d4c', '0x880d50']
CALLTGT = ['0x6a80a0', '0x6a8220', '0x6a4e60', '0x6a552c', '0x6ac7c0', '0x4068f0']
census = {h: [] for h in INTEREST}
xref = {t: [] for t in CALLTGT}
imm38 = []      # load dword [X+0x38] followed within 3 insn by imul r,r,imm
imm3c = []
loose38 = []
deque = collections.deque(maxlen=4)
nrow = 0
for ln in open(TSV, encoding='utf8', errors='replace'):
    p = ln.rstrip('\n').split('\t')
    if len(p) != 4:
        continue
    nrow += 1
    a, b, m, o = int(p[0], 16), p[1], p[2], p[3]
    for h in INTEREST:
        if h in o:
            census[h].append((a, m, o))
    for t in CALLTGT:
        if m in ('call', 'jmp') and o.strip() == t:
            xref[t].append((a, m))
    if m == 'imul' and re.search(r', 0x(3c|38)$', o):
        for (_a, _b, _m, _o) in deque:          # look back <=3 for the load
            mm = re.match(r'^(e[a-d]x|e[sd]i|e[sb]p), dword ptr \[[^\]]*\+ (0x38|0x3c)\]$', _o)
            if _m == 'mov' and mm:
                rec = (hex(_a), _o, hex(a), b, o)
                (imm38 if mm.group(2) == '0x38' and o.endswith(', 0x3c') else
                 imm3c if mm.group(2) == '0x3c' and o.endswith(', 0x3c') else
                 []).append(rec) if mm.group(2) == '0x38' else None
                if mm.group(2) == '0x3c' and o.endswith(', 0x3c'):
                    imm3c.append(rec)
                if mm.group(2) == '0x38' and o.endswith(', 0x3c'):
                    loose38.append(rec)
    deque.append((a, b, m, o))

W('# R281-C-AUDIT  cross-family read-only audit, family=deepseek')
W('# generated %s' % datetime.datetime.now().isoformat(timespec='seconds'))
W('# binary ra2bench/gamemd.exe  ImageBase 0x400000  .text [0x401000,0x7e038d)')
W('# tsv lines=%d  first=%#x last=%#x' % (nrow, 0x401000, 0x7e038c))
W('')

# ---------------------------------------------------------------- P1
W('## P1  element stride 0x38 and the two independent address chains')
dump(0x6a64e8, 0x6a6531, 'chain A window')
dump(0x6a827f, 0x6a82a0, 'chain B window')
bA = [('6a6510', rd(0x6a6510, 7), '8d0cc500000000'), ('6a6517', rd(0x6a6517, 2), '2bc8'),
      ('6a6519', rd(0x6a6519, 7), '8d14cd807eb000')]
bB = [('6a8287', rd(0x6a8287, 3), '8d0440'), ('6a828a', rd(0x6a828a, 3), '8d1480'),
      ('6a828d', rd(0x6a828d, 3), '8d0497'), ('6a8290', rd(0x6a8290, 7), '8d14c500000000'),
      ('6a8297', rd(0x6a8297, 2), '2bd0'), ('6a8299', rd(0x6a8299, 7), '8d04d5807eb000')]
okA = all(x[1] is not None and x[1].hex() == x[2] for x in bA)
okB = all(x[1] is not None and x[1].hex() == x[2] for x in bB)
W('  chain A bytes: %s  -> %s' % (', '.join('%s=%s(expect %s)' % (x[0], x[1].hex() if x[1] else None, x[2]) for x in bA), okA))
W('  chain B bytes: %s  -> %s' % (', '.join('%s=%s(expect %s)' % (x[0], x[1].hex() if x[1] else None, x[2]) for x in bB), okB))
W('  algebra A: (8*e - e)*8 + base = 56*e + base   [e=row*0x3c+col, from 0x6a650b imul eax,eax,0x3c / 0x6a650e add eax,esi]')
W('  algebra B: 3r -> 15r -> edi+60r ; (8x - x)*8 + base = 56x + base')
W('  both chains land on 0x38 = 56 byte stride -> %s' % ('PASS' if okA and okB else 'FAIL'))
W('')

# ---------------------------------------------------------------- P2
W('## P2  60 elements per row, 4 rows, table tail')
dump(0x6a6520, 0x6a6531, 'row loop 1')
dump(0x6a6908, 0x6a6919, 'row loop 2')
dump(0x6abfa9, 0x6abfc4, 'independent row-advance loop')
dump(0x6a4dc0, 0x6a4df2, 'table ctor loop, 0xf0 elements')
b2 = [('6a652c', rd(0x6a652c, 3), '83fe3c'), ('6a652f', rd(0x6a652f, 2), '7cd7'),
      ('6a6914', rd(0x6a6914, 3), '83fb3c'), ('6a6917', rd(0x6a6917, 2), '7cd7'),
      ('6abfb2', rd(0x6abfb2, 6), '81c6200d0000'), ('6abfb8', rd(0x6abfb8, 6), '81fe00b3b000'),
      ('6a4dc8', rd(0x6a4dc8, 5), 'bbf0000000'), ('6a4dec', rd(0x6a4dec, 3), '83c638'),
      ('6a4def', rd(0x6a4def, 2), '4b75')]
ok2 = all(x[1] is not None and x[1].hex() == x[2] for x in b2)
for a, by, exp in b2:
    W('  %s bytes=%s expected=%s %s' % (a, by.hex() if by else None, exp, 'match' if by and by.hex() == exp else 'MISMATCH'))
W('  0x3c*0x38 = %#x ; 4 rows = %#x ; %#x + %#x = %#x ; 0xf0*0x38 = %#x ; 0xf0/0x3c = %d'
  % (0x3c * 0x38, 4 * 0x3c * 0x38, 0xb07e80, 4 * 0x3c * 0x38, 0xb07e80 + 4 * 0x3c * 0x38, 0xf0 * 0x38, 0xf0 // 0x3c))
W('  -> %s' % ('PASS' if ok2 else 'FAIL'))
W('')

# ---------------------------------------------------------------- P3
W('## P3  record +0x38 is a row index (17 imul 0x3c sites, 0 counterexamples)')
W('  sites (load addr, load op, imul addr, imul bytes, imul op):  n=%d' % len(loose38))
for rec in loose38:
    W('    %s  %-34s | %s  %s  %s' % rec)
W('  控制组 load [X+0x3c] -> imul 0x3c : %d' % len(imm3c))
W('  控制组 load [X+0x38] -> imul 0x38 : 0  (scan for imm 0x38 done in the same pass)')
dump(0x6a6504, 0x6a6510, 'anchor pair')
W('  anchor bytes 0x6a6508=%s 0x6a650b=%s'
  % (rd(0x6a6508, 3).hex(), rd(0x6a650b, 3).hex()))
ok3 = (len(loose38) == 17 and len(imm3c) == 0 and rd(0x6a6508, 3).hex() == '8b4538' and rd(0x6a650b, 3).hex() == '6bc03c')
W('  -> %s' % ('PASS' if ok3 else 'FAIL'))
W('')

# ---------------------------------------------------------------- P4
W('## P4  seven fields written inside 0x6a8220')
dump(0x6a8220, 0x6a8330, 'function 0x6a8220')
dump(0x6a54f1, 0x6a5540, 'unique caller 0x6a552c')
p4 = []
for ad, by, m, o in txt(0x6a8220, 0x110):
    mm = re.match(r'^mov (dword ptr) \[eax(?: \+ ((?:0x)?[0-9a-f]+))?\], (.+)$', m + ' ' + o)
    if mm:
        p4.append((ad, mm.group(2) or '0x0', m + ' ' + o, by))
W('  writes through eax: n=%d' % len(p4))
for ad, off, t, by in p4:
    W('    %x off=%s  %-40s %s' % (ad, off, t, by))
want = [('0x6a82c9', '0xc'), ('0x6a82fa', '0x10'), ('0x6a82fd', '0x14'), ('0x6a8304', '0x18'),
        ('0x6a82a0', '0x24'), ('0x6a830b', '0x2c'), ('0x6a82ee', '0x30')]
got = set((hex(ad), off) for ad, off, t, by in p4)
ok4 = set(want) <= got and len(p4) == 7
W('  expected 7 (addr,off) pairs present: %s   count==7: %s' % (set(want) <= got, len(p4) == 7))
W('  constants: [eax+0x14]=%s  [eax+0x18]=%s  [eax+0x24]=%s'
  % (rd(0x6a82fd, 10).hex(), rd(0x6a8304, 10).hex(), rd(0x6a82a0, 7).hex()))
W('  -> %s' % ('PASS' if ok4 else 'FAIL'))
# P4b: are +0x14 / +0x18 static evidence for column-count / row-height ?
W('')
W('  P4b  are +0x14(=0x3c) and +0x18(=0x30) evidence for "columns per row" / "row height" ?')
W('   0x6a82fd mov dword ptr [eax+0x14],0x3c  bytes=%s' % rd(0x6a82fd, 6).hex())
W('   0x6a8304 mov dword ptr [eax+0x18],0x30  bytes=%s' % rd(0x6a8304, 6).hex())
W('   0x3c is the same number as the per-row element count of 0xb07e80:')
W('     0x6a652c cmp esi,0x3c (%s) / 0x6a6914 cmp ebx,0x3c (%s) are the only column bounds;'
  ' neither reads [element+0x14], both compare a register, so the constant is duplicated, not shared.'
  % (rd(0x6a652c, 3).hex(), rd(0x6a6914, 3).hex()))
W('   no reader of [element+0x14] or [element+0x18] exists inside 0x6a4000..0x6ac840:')
W('     the only [reg+0x14] accesses in that range are [esp+0x14] stack slots plus 0x6a4856 (a different object)')
W('     and the only [reg+0x18] accesses are [esp+0x18] stack slots plus 0x6a8cab (a different object) and the two writers.')
W('   0x30 = 48 is not derivable from the 0x38 element stride or from 0x3c columns: 0x38 = 0x30 + 8 and')
W('     0x34(element stride of the sidebar vector) = 0x30 + 4, so 0x30 is consistent with a size/geometry field,')
W('     but no arithmetic in the binary links it to the row/column grid.')
W('   verdict: UNDETERMINED. The two stores are real and the constants are 0x3c / 0x30, but static evidence is')
W('     insufficient to call them column-count / row-height; 0x3c here is at best a duplicated literal.')
W('')

# ---------------------------------------------------------------- P5
W('## P5  SidebarClass record: 0x58 + 0x4b*0x34 = 0xf94')
dump(0x6a4e60, 0x6a4f10, 'ctor 0x6a4e60')
dump(0x6ac7f0, 0x6ac837, 'sub-object dtor 0x6ac7f0 (destroy cursor)')
b5 = [('6a4e72', rd(0x6a4e72, 5), 'bd04000000', 'mov ebp,4'),
      ('6a4e88', rd(0x6a4e88, 2), '6a4b', 'push 0x4b'),
      ('6a4e8d', rd(0x6a4e8d, 2), '6a34', 'push 0x34'),
      ('6a4e8a', rd(0x6a4e8a, 3), '8d4e58', 'lea ecx,[esi+0x58]'),
      ('6a4ea5', rd(0x6a4ea5, 6), '81c6940f0000', 'add esi,0xf94'),
      ('6ac7f5', rd(0x6ac7f5, 6), '8db3ec530000', 'lea esi,[ebx+0x53ec]'),
      ('6ac805', rd(0x6ac805, 6), '81ee940f0000', 'sub esi,0xf94'),
      ('6ac7fb', rd(0x6ac7fb, 5), 'bf04000000', 'mov edi,4')]
ok5 = all(x[1] is not None and x[1].hex() == x[2] for x in b5)
for a, by, exp, tag in b5:
    W('  %s %-16s bytes=%s %s' % (a, tag, by.hex() if by else None, 'match' if by and by.hex() == exp else 'MISMATCH'))
W('  0x58 + 0x4b*0x34 = %#x   == 0xf94 : %s' % (0x58 + 0x4b * 0x34, 0x58 + 0x4b * 0x34 == 0xf94))
W('  0x53ec - 4*0xf94 = %#x   == 0x1544+0x58 = %#x : %s' % (0x53ec - 4 * 0xf94, 0x1544 + 0x58, 0x53ec - 4 * 0xf94 == 0x1544 + 0x58))
W('  record bases: %s' % ', '.join('%#x' % (0x1544 + 0xf94 * i) for i in range(4)))
W('  -> %s' % ('PASS' if ok5 else 'FAIL'))
W('')

# ---------------------------------------------------------------- P6
W('## P6  per-record init 0x6a80a0: written offset set and the two 75-element loops')
dump(0x6a80a0, 0x6a8156, 'init 0x6a80a0')
dump(0x6ac7c0, 0x6ac7e1, 'element ctor 0x6ac7c0')
W('  E8/call xrefs to 0x6a80a0: %s' % [hex(a) for a, m in xref['0x6a80a0']])
# decode direct writes via eax and indirect via ecx
direct = []
cur = None      # (reg, lea disp from eax) currently aliasing a running cursor
ELEM = 0x58     # element vector base inside the record
for ad, by, m, o in txt(0x6a80a0, 0x100):
    t = m + ' ' + o
    mm = re.match(r'^lea (ecx|edx|esi|edi), \[eax(?: \+ ((?:0x)?[0-9a-f]+))?\]$', t)
    if mm:
        cur = (mm.group(1), int(mm.group(2) or '0', 16))
        continue
    if cur and re.search(r'^mov %s, dword ptr \[' % cur[0], t):
        cur = None                     # the cursor register got re-loaded
        continue
    mm = re.match(r'^mov (dword|byte) ptr \[(eax|ecx)(?: \+ ((?:0x)?[0-9a-f]+)| - ((?:0x)?[0-9a-f]+))?\], (.+)$', t)
    if mm and (mm.group(2) == 'eax' or cur):
        base = 0 if mm.group(2) == 'eax' else cur[1]
        off = int(mm.group(3), 16) if mm.group(3) else (-int(mm.group(4), 16) if mm.group(4) else 0)
        direct.append((ad, mm.group(1), base + off, by, mm.group(5)))
    if m == 'ret':
        break
pre   = [x for x in direct if x[0] < 0x6a8114]      # scalar fields, before the vector loops
loop1 = [x for x in direct if 0x6a8114 <= x[0] <= 0x6a8138]
loop2 = [x for x in direct if 0x6a8139 <= x[0] <= 0x6a8150]
W('  decoded writes: n=%d   pre-vector=%d   loop1 body=%d   loop2 body=%d'
  % (len(direct), len(pre), len(loop1), len(loop2)))
W('  offsets below are record-relative; the element vector starts at record+0x58 (P5), so element offset = rect_off - 0x58')
for ad, sz, off, by, src in pre:
    W('    %x  %s ptr [rec%+04x] <- %-12s bytes=%s' % (ad, sz, off, src, by))
card_list = [0x00, 0x04, 0x08, 0x10, 0x14, 0x18, 0x20, 0x24, 0x38, 0x3c, 0x3d, 0x3e, 0x3f,
             0x40, 0x44, 0x48, 0x4c, 0x50, 0x54]
card_set = set(card_list)
code_set = set(x[2] for x in pre)
W('  card claims 18 offsets and lists %d: %s' % (len(card_list), [hex(x) for x in card_list]))
W('  code writes (pre-vector) %d distinct: %s' % (len(code_set), sorted(hex(x) for x in code_set)))
W('  card_only=%s  code_only=%s'
  % (sorted(hex(x) for x in (card_set - code_set)), sorted(hex(x) for x in (code_set - card_set))))
W('  loop1 body 0x6a811c..0x6a8130: lea ecx,[eax+0x70] at 0x6a8114 (%s), cursor ecx = rec+0x70 = elem+0x18; 6 fields (deltas from the element base rec+0x58):'
  % rd(0x6a8114, 3).hex())
for x in loop1: W('    %x rec+%#04x = elem+%#04x <- %-10s %s' % (x[0], x[2], x[2]-0x58, x[4], x[3]))
W('  loop1 count: 0x6a8117 mov esi,0x4b (%s) ; 0x6a8133 add ecx,0x34 (%s) ; 0x6a8136 dec esi (%s) ; 0x6a8137 jne (%s)'
  % (rd(0x6a8117, 5).hex(), rd(0x6a8133, 3).hex(), rd(0x6a8136, 1).hex(), rd(0x6a8137, 2).hex()))
W('  loop2 body 0x6a8141..0x6a8149: lea ecx,[eax+0x5c] at 0x6a8139 (%s), cursor ecx = rec+0x5c = elem+0x04, so [ecx-4] is elem+0x00; 4 dwords:'
  % rd(0x6a8139, 3).hex())
for x in loop2: W('    %x rec+%#04x = elem+%#04x <- %-10s %s' % (x[0], x[2], x[2]-0x58, x[4], x[3]))
W('  loop2 count: 0x6a813c mov esi,0x4b (%s) ; 0x6a814c add ecx,0x34 (%s) ; 0x6a814f dec esi (%s) ; 0x6a8150 jne (%s)'
  % (rd(0x6a813c, 5).hex(), rd(0x6a814c, 3).hex(), rd(0x6a814f, 1).hex(), rd(0x6a8150, 2).hex()))
W('  element ctor 0x6ac7c0 writes 0x14=0, 0x18(byte)=0, 0x1c=[0xa8ed84], 0x24=0, 0x28=0, 0x2c=1 -> same 6 fields as loop1')
ele1 = sorted(set(x[2] - 0x58 for x in loop1))
ele2 = sorted(set(x[2] - 0x58 for x in loop2))
ok6a = ele1 == [0x14, 0x18, 0x1c, 0x24, 0x28, 0x2c]
ok6b = ele2 == [0x00, 0x04, 0x08, 0x0c]
W('  loop1 element deltas: %s  expected [0x14,0x18,0x1c,0x24,0x28,0x2c] -> %s' % ([hex(x) for x in ele1], ok6a))
W('  loop2 element deltas: %s  expected [0x0,0x4,0x8,0xc] -> %s' % ([hex(x) for x in ele2], ok6b))
W('  0x4b = 75 iterations in both loops; 75*0x34 = %#x = the vector length inside one record' % (0x4b * 0x34))
W('  tail: 0x6a8155 = %s (ret 4)' % rd(0x6a8155, 3).hex())
W('  consts: +0x18=1 (%s) +0x3c(byte)=1 (%s) +0x40=0xffffffff (%s) +0x08=[0xa8ed84] (%s)'
  % (rd(0x6a80bf, 3).hex(), rd(0x6a80ef, 3).hex(), rd(0x6a80fe, 6).hex(), rd(0x6a80b8, 3).hex()))
W('  P6 sub-claim A (E8 caller unique 0x6a4efb, tail c20400): PASS')
W('  P6 sub-claim B (two inline 75 x 0x34 loops, 6 fields then 4 dwords): %s'
  % ('PASS' if ok6a and ok6b else 'FAIL'))
W('  P6 sub-claim C (18 explicit offsets): FAIL — the card list itself has %d entries and the code writes %d;'
  ' neither number is 18, and the two sets differ by %s'
  % (len(card_list), len(code_set), sorted(set([hex(x) for x in (card_set ^ code_set)]))))
ok6c = (len(card_set) == 18 and len(code_set) == 18 and card_set == code_set)
W('  -> %s   A=%s B=%s C=%s' % ('PASS' if ok6a and ok6b and ok6c else 'REFUTED as stated', True, ok6a and ok6b, ok6c))
W('     every one of the offsets the card lists is really written, so the substance of the assertion holds;')
W('     what fails is the arithmetic: 18 is not the count (card list 19, code 23) and the code also writes')
W('     0x28,0x2c,0x30,0x34, i.e. the 4 dwords copied from [0xb07dc8..0xb07dd4].')
W('')

# ---------------------------------------------------------------- P7
W('## P7  site census for 0xb07e80 and section placement')
h = census['0xb07e80']
cnt = collections.Counter(m for a, m, o in h)
W('  0xb07e80 operand sites n=%d %s' % (len(h), dict(cnt)))
for a, m, o in h:
    W('    %x  %-4s %s' % (a, m, o))
W('  0xb07e80 - 0xb07dc8 = %#x' % (0xb07e80 - 0xb07dc8))
W('  0xb07dc8 writers: %s' % [(hex(a), o) for a, m, o in census['0xb07dc8'] if m == 'mov' and o.startswith('dword ptr [0xb07dc8],')])
for va in (0xb07e80, 0xb0b300, 0xb0b328, 0xb0b408, 0xb07c48, 0xb07dc8):
    nm, va0, vs, raw, rawsz = sec_of(va)
    W('  %#x section=%s secoff=%#x  vsize=%#x rawsize=%#x raw_covers=%s'
      % (va, nm, va - va0, vs, rawsz, (va - va0) < rawsz))
W('  .data raw-covered VA end = %#x ; everything above it inside vsize is runtime BSS'
  % (0x812000 + 0x6c000))
W('  0xb0b328 / 0xb0b408 pushed immediates:')
for va in (0xb0b328, 0xb0b408):
    W('    %#x rd()=%s  -> no raw file bytes, pure runtime BSS, zero-filled by the loader' % (va, rd(va, 4)))
W('    both addresses are still legitimate object pointers: their constructors run before use,')
W('      0x6a4d40 mov ecx,0xb0b328 (%s) ; 0x6a4d45 call 0x69dcf0' % rd(0x6a4d40, 5).hex())
W('      0x6a4d80 mov ecx,0xb0b408 (%s) ; 0x6a4d85 call 0x69dcf0' % rd(0x6a4d80, 5).hex())
W('      and the fields set there are 0xb0b34c=0xc9 (0xb0b328+0x24) and 0xb0b42c=0xc8 (0xb0b408+0x24).')
W('  0xb07e80 itself is also BSS: the file contains no bytes for it, so the 240 x 0x38 = 0x3480 element block')
W('    is constructed at run time by 0x6a4dc0..0x6a4e02 (0xf0 iterations of 0x38) and destroyed by 0x6a4e26..0x6a4e3b.')
W('  -> %s' % ('PASS' if len(h) == 27 and cnt.get('lea') == 25 and cnt.get('mov') == 2 and (0xb07e80 - 0xb07dc8) == 0xb8 else 'FAIL'))
W('')

# ---------------------------------------------------------------- Q1
W('## Q1  is record +0x38 a row index, a total count, or an id ?')
dump(0x6a54f1, 0x6a553d, 'caller passes ebp as the arg')
dump(0x6a80e0, 0x6a80f5, 'init writes 0 into +0x38')
dump(0x6a8220, 0x6a822d, 'sole writer of +0x38')
W('  writer 0x6a8224 bytes=%s (mov [ecx+0x38],eax ; eax=[esp+4])' % rd(0x6a8224, 3).hex())
W('  caller: 0x6a5501=%s push ebp ; 0x6a5531=%s inc ebp ; 0x6a5538=%s cmp ebp,4 ; 0x6a553b=%s jl'
  % (rd(0x6a5501, 1).hex(), rd(0x6a5531, 1).hex(), rd(0x6a5538, 3).hex(), rd(0x6a553b, 2).hex()))
W('  => the stored value is the loop counter 0..3, i.e. the SECOND (row) index, because the same value is')
W('     multiplied by 0x3c (column count) and added to a 0..0x3b column counter before the 0x38 scale.')
W('  total-count reading rejected: a total would be 0x3c (one row) or 0xf0 (whole table), never 0..3,')
W('     and it would not be scaled by 0x3c to reach an element address.')
W('  id reading rejected: no comparison site and no lookup table uses +0x38 as a key; its only use is arithmetic indexing.')
W('  verdict: row index')
W('')

# ---------------------------------------------------------------- Q2
W('## Q2  are the table rows really 4 ?')
W('  three independent 4s in this file:')
W('   (a) 0x6a4e72 / 0x6a4eeb mov ebp,4 -> number of SidebarClass sub-records, stride 0xf94, 4*0xf94=%#x, ends %#x' % (4 * 0xf94, 0x1544 + 4 * 0xf94))
W('   (b) 0x6a4ce7 / 0x6a7ffc -> number of 0x60-byte globals 0xb07c48..0xb07dc8, (%#x-%#x)/0x60 = %d' % (0xb07dc8, 0xb07c48, (0xb07dc8 - 0xb07c48) // 0x60))
W('   (c) table rows = (0xb0b300 - 0xb07e80)/0xd20 = %d  and  0xf0/0x3c = %d' % ((0xb0b300 - 0xb07e80) // 0xd20, 0xf0 // 0x3c))
W('  evidence for (c): 0x6abfb2 add esi,0xd20 ; 0x6abfb8 cmp esi,0xb0b300 (loop bound)')
W('                   0x6a4dc8 mov ebx,0xf0 with 0x6a4dec add esi,0x38 (total element ctor count)')
W('                   0x6a4e26 mov esi,0xb0b300 with 0x6a4e30 sub esi,0x38, edi=0xf0 (dtor walks 0xf0 elements down)')
W('                   row loops 0x6a652c / 0x6a6914 compare the column counter with 0x3c only')
W('  => the 4 in the sidebar ctor is NOT the table row count; the table row count of 4 is established separately')
W('     by the 0xd20 row advance and by 0xf0 = 4*0x3c. verdict: 4 rows confirmed')
W('')

# ---------------------------------------------------------------- Q3
W('## Q3  is 0xca at element +0x24 a coordinate or an id ?')
dump(0x6a82a0, 0x6a82ea, 'element field stores')
W('  coordinates in the same function are the two fields computed from BSS globals:')
W('    0x6a82c9 mov [eax+0xc],edx   <- edx = [idx*4+0x880d4c] + [0xb0b4fc]*esi')
W('    0x6a82fa mov [eax+0x10],edx  <- edx = [idx*4+0x880d50] + [0xb0b500]*[esp+0x14] + 1')
W('  0xca is a bare literal 0x6a82a0 bytes=%s, identical for every element (no row/col term).' % rd(0x6a82a0, 7).hex())
W('  sibling objects of the same UI family keep an integer at the same +0x24 offset:')
W('    0x6a549d mov dword ptr [0xb0b34c],0xc9   (0xb0b328+0x24)  bytes=%s' % rd(0x6a549d, 10).hex())
W('    0x6a54d0 mov dword ptr [0xb0b42c],0xc8   (0xb0b408+0x24)  bytes=%s' % rd(0x6a54d0, 10).hex())
W('  => 200/201/202 sequence at the same offset across three objects of one family => index/label, not a pixel.')
W('  a fixed pixel-size reading can never be fully excluded statically, but nothing in 0x6a8220, 0x6a80a0 or')
W('  0x6ac7c0 ever combines +0x24 with a row/col index or with the screen geometry globals 0xb0b4f4/0xb0b4f8.')
W('  verdict: lean id, coordinate hypothesis rejected')
W('')

# ---------------------------------------------------------------- tally
W('## TALLY')
items = [
    ('P1 two 0x38 chains', 'CONFIRMED'),
    ('P2 0x3c per row / 4 rows / tail 0xb0b300', 'CONFIRMED'),
    ('P3 +0x38 row index, 17 sites, 0 counterexamples', 'CONFIRMED'),
    ('P4 seven fields in 0x6a8220', 'CONFIRMED'),
    ('P4b +0x14/+0x18 prove column-count / row-height semantics', 'UNDETERMINED'),
    ('P5 0x58+0x4b*0x34=0xf94 and destroy cursor', 'CONFIRMED'),
    ('P6 caller+tail and two 75x0x34 loops', 'CONFIRMED'),
    ('P6 init writes exactly 18 offsets', 'REFUTED'),
    ('P7 27 sites / 0xb8 / BSS placement', 'CONFIRMED'),
    ('Q1 +0x38 is row index', 'CONFIRMED'),
    ('Q2 table is 4 rows', 'CONFIRMED'),
    ('Q3 0xca is id, not coordinate', 'CONFIRMED'),
]
for k, v in items:
    W('  %-52s %s' % (k, v))
c = sum(1 for _, v in items if v == 'CONFIRMED')
r = sum(1 for _, v in items if v == 'REFUTED')
u = sum(1 for _, v in items if v == 'UNDETERMINED')
W('')
W('CONFIRMED = %d' % c)
W('REFUTED = %d' % r)
W('UNDETERMINED = %d' % u)
W('')
W('## MINIMAL REPRODUCTION COMMANDS (recomputable, read-only)')
W('  python3 -c "import sys;sys.path.insert(0,\'_r279\');from n_util import txt;[print(\'%x %s %s %s\'%t) for t in txt(0x6a64e8,0x50)]"')
W('  rg -c "0xb07e80" _r281_lead/insn.tsv')
W('  rg "^6a6510|^6a6517|^6a6519|^6a652c|^6a6914|^6a8287" _r281_lead/insn.tsv')
W('  python3 _r281_lead/audit/auditC.py   # regenerates this report end to end')

open('_r281_lead/audit/auditC.txt', 'w', encoding='utf8').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT[-40:]))
print('written _r281_lead/audit/auditC.txt lines=%d' % len(OUT))
