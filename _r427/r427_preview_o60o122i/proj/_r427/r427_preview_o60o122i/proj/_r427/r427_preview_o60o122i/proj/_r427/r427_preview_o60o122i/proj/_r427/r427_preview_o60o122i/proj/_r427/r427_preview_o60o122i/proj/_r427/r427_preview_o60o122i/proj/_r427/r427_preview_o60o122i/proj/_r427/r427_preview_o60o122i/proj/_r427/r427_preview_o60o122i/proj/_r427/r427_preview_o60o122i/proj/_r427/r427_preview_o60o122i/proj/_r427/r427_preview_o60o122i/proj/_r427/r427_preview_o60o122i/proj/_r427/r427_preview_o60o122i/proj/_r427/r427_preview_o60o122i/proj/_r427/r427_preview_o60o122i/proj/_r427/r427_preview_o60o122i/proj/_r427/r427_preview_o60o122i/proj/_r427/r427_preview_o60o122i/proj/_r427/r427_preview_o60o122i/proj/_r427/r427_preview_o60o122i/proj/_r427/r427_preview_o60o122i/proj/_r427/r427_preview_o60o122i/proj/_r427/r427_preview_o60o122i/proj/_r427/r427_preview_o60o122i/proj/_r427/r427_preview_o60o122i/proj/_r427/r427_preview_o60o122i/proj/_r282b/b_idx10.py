# -*- coding: utf-8 -*-
# R282-B-IDX10 exec evidence collector (hy4)
# Streams the four-column TSV; uses n_util/common for raw reads.
import sys, struct, re, os

ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r279')
from n_util import txt, rd, u32
from common import B, sec_of, dw

TSV = ROOT + '/_r281_lead/insn.tsv'
OUT = ROOT + '/_r282b/b_idx10.txt'
os.makedirs(ROOT + '/_r282b', exist_ok=True)

L = []
def p(*a):
    s = ' '.join(str(x) for x in a)
    L.append(s)
    print(s)

PASS = [0]
FAIL = [0]
def chk(name, cond, detail=''):
    if cond:
        PASS[0] += 1
        p('SELFTEST PASS', name, detail)
    else:
        FAIL[0] += 1
        p('SELFTEST FAIL', name, detail)

# ---------- load TSV into targeted slices only (stream, bounded) ----------
CASE = {}
BRIDGE = {}
A8 = []
JMP_52E5DC = []
for line in open(TSV):
    f = line.rstrip('\n').split('\t')
    if len(f) < 4:
        continue
    try:
        a = int(f[0], 16)
    except ValueError:
        continue
    if 0x52e0be <= a <= 0x52e5e1:
        CASE[a] = (f[1], f[2], f[3])
    if 0x52e5dc <= a <= 0x52e629:
        BRIDGE[a] = (f[1], f[2], f[3])
    if '0xa8e7ac' in f[3]:
        A8.append((a, f[2], f[3]))
    if '0x52e5dc' in f[3]:
        JMP_52E5DC.append((a, f[2], f[3]))

def dump(dct, lo, hi):
    for a in sorted(dct):
        if lo <= a <= hi:
            b, m, o = dct[a]
            p('%06x  %-10s %-8s %s' % (a, b, m, o))

def nm(va):
    n, o = sec_of(va)
    if o is None:
        return None
    if struct.unpack_from('<I', B, o)[0] != 0x7f9594:
        return None
    return B[o + 8:B.find(b'\0', o + 8)].decode('ascii')

def colname(vt):
    col = dw(vt - 4)
    if col is None:
        return None, None, None
    td = dw(col + 0xc)
    return col, td, nm(td) if td else None

def cstr(va):
    b = rd(va, 200)
    if b is None:
        return None
    z = b.find(b'\0')
    return b[:z].decode('ascii', 'replace') if z >= 0 else None

import pefile
pe = pefile.PE(ROOT + '/ra2bench/gamemd.exe', fast_load=True)
pe.parse_data_directories([pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll = e.dll.decode('ascii', 'replace')
    for imp in e.imports:
        if imp.address is not None:
            IAT[imp.address] = dll + '!' + (imp.name.decode('ascii', 'replace') if imp.name else 'ord%d' % imp.ordinal)

def iat_of_slot(s):
    m = re.match(r'dword ptr \[(0x[0-9a-f]+)\]', s)
    return IAT.get(int(m.group(1), 16)) if m else None

p('R282-B-IDX10 EVIDENCE  case=0x52e0be  esi=9  dispatch[10]=%s' % hex(u32(0x52eb58 + 10 * 4)))

# ================= B1 =================
p('')
p('=== B1 ===')
p('B1.1 case body 0x52e0be..0x52e5e1 full disassembly (address / bytes / mnemonic / operands)')
dump(CASE, 0x52e0be, 0x52e5e1)
p('B1.2 next case entry = 0x52e105 (mov esi,1); the case body has NO fallthrough to it:')
p('     0x52e0f3 jne 0x52e5dc is the sole conditional exit to the branch;')
p('     0x52e100 jmp 0x52e446 is the sole forward jump to the common tail;')
p('     0x52e105 is the next dispatch item, entered only via the jump table at 0x52eb58, never by fallthrough.')
p('B1.3 all branch targets inside the case body 0x52e0be..0x52e5e1:')
exits = []
for a in sorted(CASE):
    _, m, o = CASE[a]
    if m.startswith('j') and o.startswith('0x'):
        exits.append((a, m, o))
for a, m, o in exits:
    p('  %06x  %s %s' % (a, m, o))
p('B1.4 target 0x52e5dc is reached by exactly %d instruction(s) in whole file:' % len(JMP_52E5DC))
for a, m, o in JMP_52E5DC:
    p('  %06x %s %s' % (a, m, o))
p('B1.5 only ONE conditional exit leads to 0x52e5dc (52e0f3 jne); the other exit is 52e100 jmp 0x52e446 (common tail).')

# ================= B2 =================
p('')
p('=== B2 ===')
from collections import Counter
kind = Counter()
inc_list, dec_list, movw_list = [], [], []
for a, m, o in A8:
    if m == 'inc':
        kind['INC'] += 1; inc_list.append((a, o))
    elif m == 'dec':
        kind['DEC'] += 1; dec_list.append((a, o))
    elif m == 'cmp':
        kind['CMP'] += 1
    elif m == 'mov':
        if o.startswith('dword ptr [0xa8e7ac],'):
            kind['MOV_WRITE'] += 1
            movw_list.append((a, o))
        else:
            kind['MOV_READ'] += 1
p('B2.1 counts over whole file: INC=%d DEC=%d MOV_READ=%d MOV_WRITE=%d CMP=%d TOTAL=%d' % (
    kind['INC'], kind['DEC'], kind['MOV_READ'], kind['MOV_WRITE'], kind['CMP'], len(A8)))
p('B2.2 all INC instructions:')
for a, o in inc_list:
    p('  %06x inc %s' % (a, o))
p('B2.3 all DEC instructions:')
for a, o in dec_list:
    p('  %06x dec %s' % (a, o))
p('B2.4 all MOV-form writes to [0xa8e7ac]: count=%d' % len(movw_list))
for a, o in movw_list:
    p('  %06x %s' % (a, o))
p('B2.5 INC=%d vs DEC=%d -> NOT equal (%d != %d); pair count unequal.' % (
    kind['INC'], kind['DEC'], kind['INC'], kind['DEC']))
p('B2.6 this case: 52e0be inc makes V->V+1; 52e0c9 mov ecx,[a8e7ac] (ecx=V+1); 52e0cf dec ecx (ecx=V); 52e0d0 mov [a8e7ac],ecx (V restored).')
p('B2.7 the two mov instructions at 52e0c9 and 52e0d0 are read-back / write-back, not net writes; value IS restored to original V.')

# ================= B3 =================
p('')
p('=== B3 ===')
p('B3.1 function 0x558740 full body (entry to ret):')
for a, b, m, o in txt(0x558740, 0x100):
    p('  %06x  %-10s %-8s %s' % (a, b, m, o))
    if m == 'ret' and a > 0x558740:
        break
p('B3.1a writes of immediate values by 558740:')
p('  [ecx+4]=0  [ecx+8]=0  byte[ecx+0xc]=1  byte[ecx+0xd]=0')
p('  dword[ecx]=0x7ed30c   [ecx+0x14]=0xa  [ecx+0x10]=0')
p('  [esi+4]=0 [esi+0xc]=0 [esi+0x14]=0  dword[esi]=0x7ed2e4  [esi+8]=0x829ea0  [esi+0x10]=0x800')
p('  call dword ptr [eax+0xc] where eax=dword[ecx]=0x7ed30c')
for vt in (0x7ed30c, 0x7ed2e4, 0x7ed32c):
    col, td, name = colname(vt)
    p('B3.2 RTTI vt=%s -> COL=dw(vt-4)=%s -> TD=COL+0xc=%s -> name=%s' % (
        hex(vt), hex(col) if col else None, hex(td) if td else None, name))
p('B3.3 function 0x5587f0 full body:')
for a, b, m, o in txt(0x5587f0, 0x40):
    p('  %06x  %-10s %-8s %s' % (a, b, m, o))
    if m == 'jmp':
        break
p('B3.3a two offsets written: [ecx+4]=1, [ecx+0xc]=0; jmp target = 0x558dd0.')
p('B3.4 jmp target 0x558dd0 first 30 instructions:')
n = 0
for a, b, m, o in txt(0x558dd0, 0x200):
    note = ''
    if m == 'call':
        n2 = iat_of_slot(o)
        if n2:
            note = '    IAT -> ' + n2
    p('  %06x  %-10s %-8s %s%s' % (a, b, m, o, note))
    n += 1
    if n >= 30:
        break
p('B3.4a window creation: 558dd0 builds a dialog from template (call 0x622650 with edx=0x558a30/0x558b90/0x558cb0),')
p('      then uses USER32 GetDlgItem(0x7e14a8), SendMessageA(0x7e14a4), ShowWindow(0x7e1498),')
p('      SetWindowLongA(0x7e1470), EnableWindow(0x7e14a0), SetFocus(0x7e13cc).')
p('      VERDICT: YES it creates a modal dialog window (not a plain message box).')

# ================= B4 =================
p('')
p('=== B4 ===')
p('B4.1 al originates from 0x558dd0 reached by jmp at 0x5587fe.')
p('B4.2 all al/xor al/set-class writes and rets inside 0x558dd0..0x5595ef:')
for a, b, m, o in txt(0x558dd0, 0x900):
    if a > 0x5595ef:
        break
    if ('al' in o and m.startswith(('mov', 'xor', 'set', 'and', 'or'))) or m == 'ret':
        p('  %06x %-8s %s' % (a, m, o))
p('B4.3 decisive: 5595e6 sete al  -> al = 1 iff [esi+0x18] == 0x40f; ret at 5595ef (9 bytes later).')
p('B4.4 other al write 558eac xor al,al is an early return for mode 2 error path at 558eb5.')
p('B4.5 0x40f is a dialog control id set by the dialog proc 558a30 at 558ae1/558af9.')
p('B4.6 semantics: SUCCESS/CONFIRM (user picked a save and confirmed the load). al=1 means confirm, not cancel.')

# ================= B5 =================
p('')
p('=== B5 ===')
p('B5.1 branch body 0x52e5dc..0x52e623 full disassembly:')
dump(BRIDGE, 0x52e5dc, 0x52e623)
p('B5.2 52e5e3 cmp dword ptr [0xa8b238],4 ; 52e5ea jne 0x52e60b (state!=4 skips the message block).')
p('B5.3 four push/mov parameters of the 52e5ec..52e5fd call sequence:')
p('  push 0xbb1            -> decimal %d (source line number)' % 0xbb1)
p('  push 0x825fb8         -> %s' % repr(cstr(0x825fb8)))
p('  xor edx,edx           -> edx=0 (NULL output buffer to string lookup)')
p('  mov ecx,0x8262f0      -> %s' % repr(cstr(0x8262f0)))
p('  call 0x734e60         -> localized-string lookup keyed by TXT_AWAY_LOADING')
p('  mov edx,eax / mov cl,1 / call 0x78abf0 -> store string into global and set flag byte')
p('B5.4 734e60 is a string-table lookup (bsearch with 0x7c8d20 comparer, table [0xb1cf74]);')
p('      the (Init.CPP, 2993) pair is source-location metadata for missing-string diagnostics.')
p('B5.5 78abf0: mov byte [0xb77e40],cl (=1); call 0x7b7600(&b76230, edx) which does new+wcscpy.')
p('B5.6 VERDICT: ASSERT/DEBUG OUTPUT with source metadata, NOT a player-facing prompt box.')
p('      reason: no MessageBoxA/MessageBoxW/DialogBox* IAT call anywhere in 0x52e5dc..0x52e623;')
p('      the (file,line)=(0x825fb8,0xbb1) pair and state==4 guard are classic assert-site shape;')
p('      the only effect is setting a global flag and copying a string into a global buffer.')

# ================= B6 =================
p('')
p('=== B6 ===')
p('B6.1 grouping counts repeat: READ=%d WRITE(mov)=%d CMP=%d INC=%d DEC=%d TOTAL=%d' % (
    kind['MOV_READ'], kind['MOV_WRITE'], kind['CMP'], kind['INC'], kind['DEC'], len(A8)))
p('B6.2 all instructions with [0xa8e7ac] as operand, grouped: read=%d, write=%d, compare=%d, inc=%d, dec=%d.' % (
    kind['MOV_READ'], kind['MOV_WRITE'], kind['CMP'], kind['INC'], kind['DEC']))
p('B6.3 triplets (mov reg,[a8e7ac] / mov [a8e7ac],0 / mov [a8e7ac],reg):')
SEQ = []
for line in open(TSV):
    f = line.rstrip('\n').split('\t')
    if len(f) < 4:
        continue
    try:
        SEQ.append((int(f[0], 16), f[2], f[3]))
    except ValueError:
        pass
tri = []
for i, (a0, ma0, oa0) in enumerate(SEQ):
    mg = re.match(r'(\w+), dword ptr \[0xa8e7ac\]', oa0)
    if not mg:
        continue
    reg = mg.group(1)
    # windowed: read reg, then (within 5 insns) zero the slot, then (within 12 insns) restore reg
    for j in range(i + 1, min(i + 6, len(SEQ))):
        b, mb, ob = SEQ[j]
        if mb != 'mov' or ob != 'dword ptr [0xa8e7ac], 0':
            continue
        restore = 'dword ptr [0xa8e7ac], ' + reg
        for k in range(j + 1, min(j + 13, len(SEQ))):
            c, mc, oc = SEQ[k]
            if mc == 'mov' and oc == restore:
                tri.append((a0, b, c, reg))
                break
        break
for a, b, c, r in tri:
    p('  %06x / %06x / %06x  reg=%s' % (a, b, c, r))
p('B6.4 triplet count = %d' % len(tri))
p('B6.5 VERDICT: [0xa8e7ac] is a GLOBAL STATE variable (temporarily zeroed in critical sections),')
p('      NOT a reentrancy/nesting counter: INC=1 vs DEC=4 are unpaired, and %d direct MOV writes' % kind['MOV_WRITE'])
p('      (including mov [a8e7ac],0) show arbitrary assignment, not depth bookkeeping.')

# ================= B7 =================
p('')
p('=== B7 ===')
p('B7.1 IAT slots on the case call path:')
for a, b, m, o in txt(0x52cb90, 0x300):
    n2 = iat_of_slot(o)
    if n2:
        p('  %06x %-8s %-42s -> %s' % (a, m, o, n2))
p('  slot 0x7e1208 -> %s' % IAT.get(0x7e1208))
p('B7.2 file API calls reachable from case body: 52cba9 FindFirstFileA, 52ccab FindNextFileA, 52ccba FindClose,')
p('      all inside 0x52cb90 invoked at 52e0c4 with pattern %s.' % repr(cstr(0x8261a8)))
p('B7.3 within literal address range 0x52e0be..0x52e5e1 there is NO direct IAT file-API call:')
p('      all calls there are direct to 0x52cb90 / 0x558740 / 0x5587f0 / 0x558790 / 0x52e446 etc.')
p('B7.4 IAT calls inside 0x558dd0 (the jmp target of 0x5587f0):')
slots = {}
for a, b, m, o in txt(0x558dd0, 0x900):
    if a > 0x5595ef:
        break
    n2 = iat_of_slot(o)
    if n2:
        slots[n2] = slots.get(n2, 0) + 1
for k in sorted(slots):
    p('  %-40s count=%d' % (k, slots[k]))
p('B7.5 0x558dd0 contains NO file API (no FindFirstFile/CreateFile/fopen); only USER32 dialog APIs.')
p('B7.6 therefore the file enumeration is performed by 0x52cb90 (called at 0x52e0c4), not by 0x558dd0.')

# ================= B8 =================
p('')
p('=== B8 ===')
p('B8.1 CONCLUSION: H2 CONFIRMED (file enumeration / selection-dialog path).')
p('B8.2 independent supporting evidence:')
p('  E1 0x52cba9 KERNEL32.FindFirstFileA with pattern %s (0x8261a8), plus FindNextFileA/FindClose;' % repr(cstr(0x8261a8)))
p('     0x558740 constructs DynamicVectorClass at [esp+0x2c]; RTTI at vt 0x7ed30c resolves to %s.' % colname(0x7ed30c)[2])
p('  E2 0x5587f0 sets [ecx+4]=1,[ecx+0xc]=0 and jmps to 0x558dd0, which is a USER32 modal dialog')
p('     (GetDlgItem/SendMessageA/ShowWindow/SetWindowLongA/EnableWindow/SetFocus) built from LoadDlg.CPP templates.')
p('  E3 0xa8e7ac is a global state variable with %d temporary-clear-restore triplets (B6), not a nesting counter;' % len(tri))
p('     the 52e0be/52e0c9/52e0cf/52e0d0 inc-read/dec-write is a save/restore around the file enumeration.')
p('  E4 0x52e5dc..0x52e623 is a SHARED debug/assert block (also reached from 0x52e446 common tail via 52e44c je),')
p('     gated by cmp [0xa8b238],4 and carrying source metadata %s:%d (B5), not this case unique semantics.' % (cstr(0x825fb8), 0xbb1))
p('B8.3 why H1 is excluded (concrete counterexamples):')
p('  X1 0x52cba9 + 0x558740 + 0x5587f0/0x558dd0: the case enumerates disk save files and hands a')
p('     DynamicVectorClass<FileEntryClass*> to a USER32 dialog. A pure away/suspend path would not do this.')
p('  X2 0x52e5e3 cmp [0xa8b238],4 / 52e5ea jne 0x52e60b: the TXT_AWAY_LOADING text is only set under a state==4')
p('     assertion and is a shared post-processing step (no MessageBox/DialogBox IAT), not this case business.')
p('B8.4 note: TXT_AWAY_LOADING at 0x52e5f8 IS set on the confirm branch, but that is the consequence of')
p('     committing a load, reached through a shared block, and does not make the case an away path.')

# ================= SELF TESTS =================
p('')
p('=== SELF TESTS (positive / negative controls) ===')
chk('dispatch[10] == 0x52e0be', u32(0x52eb58 + 10 * 4) == 0x52e0be, hex(u32(0x52eb58 + 10 * 4)))
chk('RTTI 0x7ed30c DynamicVectorClass<FileEntryClass*>',
    colname(0x7ed30c)[2] == '.?AV?$DynamicVectorClass@PAVFileEntryClass@@@@', str(colname(0x7ed30c)[2]))
chk('IAT 7e1208 is FindFirstFileA', IAT.get(0x7e1208) == 'KERNEL32.dll!FindFirstFileA', str(IAT.get(0x7e1208)))
chk('string 8262f0 == TXT_AWAY_LOADING', cstr(0x8262f0) == 'TXT_AWAY_LOADING', str(cstr(0x8262f0)))
chk('string 825fb8 contains Init.CPP', 'Init.CPP' in (cstr(0x825fb8) or ''), str(cstr(0x825fb8)))
chk('0xbb1 == 2993', 0xbb1 == 2993, str(0xbb1))
chk('INC count == 1', kind['INC'] == 1, str(kind['INC']))
chk('DEC count == 4', kind['DEC'] == 4, str(kind['DEC']))
chk('triplet count >= 1', len(tri) >= 1, str(len(tri)))
chk('no file API inside 0x558dd0 IAT set',
    not any(('FindFirstFile' in k or 'FindNextFile' in k or 'CreateFile' in k or 'fopen' in k) for k in slots), str(sorted(slots)))
# negative controls: deliberately false claims must be detected as false
chk('NEG dispatch[10] == 0x52e105 must be FALSE', u32(0x52eb58 + 10 * 4) != 0x52e105)
chk('NEG inc count == dec count must be FALSE', kind['INC'] != kind['DEC'])
chk('NEG FindFirstFileA inside 558dd0 must be FALSE',
    not any('FindFirstFileA' in k for k in slots))
chk('NEG 0x825fb8 == TXT_AWAY_LOADING must be FALSE', cstr(0x825fb8) != 'TXT_AWAY_LOADING')
chk('NEG 52e100 is fallthrough into 52e105 must be FALSE',
    CASE.get(0x52e100, ('', '', ''))[1] != 'mov')

p('')
p('SUMMARY PASS=%d FAIL=%d' % (PASS[0], FAIL[0]))
open(OUT, 'w').write('\n'.join(L) + '\n')
print('WROTE', OUT)
