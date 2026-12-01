# -*- coding: utf-8 -*-
"""R276 authoritative recompute of the vtable-install displacement law.

Defect found in R275's measurement chain: the store operand was parsed with the
regex '^dword ptr \[reg(?: \+ 0x..)?\]$'.  capstone prints a displacement below
0xa in DECIMAL (dword ptr [eax + 4]) and 0xa and above in hex.  So every store
whose displacement is 0..9 was silently dropped (773 sites).  This script uses a
parser that accepts both spellings and reports both the corrected and the old
numbers, so the two口径 are directly comparable.
"""
import sys, struct, re, collections
sys.path.insert(0, '_r275')
from common import B, sec_of, dw, raw_span, TIVFT
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

name_re = re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')


def tdn(td):
    n, o = sec_of(td)
    if o is None or o + 0xd0 > len(B):
        return None
    if struct.unpack_from('<I', B, o)[0] != TIVFT:
        return None
    if not name_re.match(B[o + 8:o + 8 + 200]):
        return None
    return B[o + 8:B.find(b'\0', o + 8)].decode('ascii')


def core(n):
    if not isinstance(n, str):
        return None
    n = n[4:] if n[:4] in ('.?AV', '.?AU') else n
    return n[:-2] if n.endswith('@@') else n


COLS = {}
VTS = {}
for sn in ('.rdata', '.data'):
    base, span = raw_span(sn)
    for c in range(base, base + span - 0x1c, 4):
        if dw(c) != 0:
            continue
        if tdn(dw(c + 0xc)):
            COLS[c] = dw(c + 4)
    for va in range(base, base + span - 4, 4):
        v0 = dw(va)
        if v0 is None or sec_of(v0)[0] != '.text':
            continue
        if dw(va - 4) in COLS:
            VTS[va] = dw(va - 4)

FAM = collections.defaultdict(list)
for v, c in VTS.items():
    FAM[core(tdn(dw(c + 0xc)))].append(v)

code = B[0x1000:0x1000 + 0x3df38d]
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.skipdata = True
ins = []
for off in range(0, len(code), 64 * 1024):
    for t in md.disasm_lite(code[off:off + 64 * 1024], 0x401000 + off):
        ins.append(t)

imms = {'0x%x' % v: v for v in VTS}
OLD = re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
NEW = re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+|0x[0-9a-f]+|\d+|0x[0-9a-f]+))?\]$')
NEW2 = re.compile(r'^dword ptr \[(\w+)(?: \+ ([0-9a-fx]+))?\]$')


def num(tok):
    if tok is None:
        return 0
    if tok.startswith('0x'):
        return int(tok, 16)
    return int(tok, 10)


stores_old = []
stores_new = []
for i, (a, sz, mn, op) in enumerate(ins):
    if mn != 'mov' or ', ' not in op:
        continue
    pp = op.split(', ')
    if len(pp) != 2:
        continue
    v = imms.get(pp[1])
    if v is None:
        continue
    m = NEW2.match(pp[0])
    if not m:
        continue
    stores_new.append((i, a, m.group(1), num(m.group(2)), v))
    if OLD.match(pp[0]):
        stores_old.append((i, a, m.group(1), num(m.group(2)), v))

OUT = []
OUT.append('G0 COL=%d vtable=%d names=%d' % (len(COLS), len(VTS), len(FAM)))
OUT.append('G1 mov-imm vtable stores: OLD parser=%d ; CORRECTED parser=%d ; newly recovered=%d'
           % (len(stores_old), len(stores_new), len(stores_new) - len(stores_old)))
esp_old = sum(1 for s in stores_old if s[2] == 'esp')
esp_new = sum(1 for s in stores_new if s[2] == 'esp')
OUT.append('G2 esp-base stores: OLD=%d NEW=%d' % (esp_old, esp_new))
lostdisp = collections.Counter(s[3] for s in stores_new if s not in stores_old)
OUT.append('G3 displacement histogram of the recovered stores: %s' % (lostdisp.most_common(12),))

REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp')


def resolve(i, reg):
    bias = 0
    cur = reg
    seen = 0
    for k in range(1, 15):
        j = i - k
        if j < 0:
            return (reg, 0)
        a2, s2, m2, o2 = ins[j]
        if not (o2.startswith(cur + ',') or o2.startswith(cur + ' ')):
            continue
        if m2 == 'lea' and o2.startswith(cur + ', '):
            src = o2.split(', ')[1]
            mm = re.match(r'^\[(\w+)(?: \+ ([0-9a-fx]+))?\]$', src)
            if mm:
                bias += num(mm.group(2))
                if mm.group(1) == cur:
                    return (cur, bias)
                cur = mm.group(1)
                seen += 1
                continue
            return (cur, bias)
        if m2 in ('add', 'sub') and o2.startswith(cur + ', '):
            try:
                imm = num(o2.split(', ')[1])
            except ValueError:
                return (cur, bias)
            bias += imm if m2 == 'add' else -imm
            continue
        mm = re.match(r'^([a-z0-9]+), ([a-z0-9]+)$', o2)
        if m2 == 'mov' and mm and mm.group(1) == cur and mm.group(2) in REGS:
            cur = mm.group(2)
            seen += 1
            continue
        if m2 == 'mov' and o2.startswith(cur + ','):
            return (cur, bias)
    return (cur, bias)


def run(label, stores, keysuf):
    res = []
    for (i, a, reg, disp, v) in stores:
        if reg == 'esp':
            continue
        root, bias = resolve(i, reg)
        res.append((a, root, bias, disp, v, reg))
    for dom, f in (('multi-COL', lambda n: len(FAM[n]) > 1),
                   ('single-COL', lambda n: len(FAM[n]) <= 1)):
        for kt, kf in (('root-reg', lambda r: r[1]), ('raw-reg', lambda r: r[4])):
            GRP = collections.defaultdict(list)
            for r in res:
                GRP[(r[0] >> 12, kf(r), core(tdn(dw(VTS[r[3]] + 0xc))) if False else
                     core(tdn(COLS and dw(VTS[r[3]] + 0xc))))].append(r)
            tot = eq = cons = 0
            for k, gg in GRP.items():
                if len(gg) < 2 or not f(k[2]):
                    continue
                tot += 1
                d = [r[3] + r[2] - VTS[r[3]] for r in gg]
                eq += all(x == 0 for x in d)
                cons += (len(set(d)) == 1)
            OUT.append('G4 %s key=%-8s dom=%-10s groups=%-4d EQUAL=%-4d(viol %-4d) CONSIST=%-4d(viol %-4d)'
                       % (label, kt, dom, tot, eq, tot - eq, cons, tot - cons))


# NOTE: VTS[v] is the COL va; the offset field is dw(COL+4). Keep that explicit.
def run2(label, stores):
    res = []
    for (i, a, reg, disp, v) in stores:
        if reg == 'esp':
            continue
        root, bias = resolve(i, reg)
        off = dw(VTS[v] + 4)
        nm = core(tdn(dw(VTS[v] + 0xc)))
        res.append((a, root, bias, disp, v, reg, off, nm))
    for dom, f in (('multi-COL', lambda n: len(FAM[n]) > 1),
                   ('single-COL', lambda n: len(FAM[n]) <= 1)):
        for kt, kf in (('root-reg', lambda r: r[1]), ('raw-reg', lambda r: r[5])):
            GRP = collections.defaultdict(list)
            for r in res:
                GRP[(r[0] >> 12, kf(r), r[7])].append(r)
            tot = eq = cons = 0
            for k, gg in GRP.items():
                if len(gg) < 2 or not f(k[2]):
                    continue
                tot += 1
                d = [r[3] + r[2] - r[6] for r in gg]
                eq += all(x == 0 for x in d)
                cons += (len(set(d)) == 1)
            OUT.append('G5 %s key=%-8s dom=%-10s groups=%-4d EQUAL=%-4d(viol %-4d) CONSIST=%-4d(viol %-4d)'
                       % (label, kt, dom, tot, eq, tot - eq, cons, tot - cons))


run2('OLD-parser', stores_old)
run2('NEW-parser', stores_new)
open('_r276/lead_stores_fixed.txt', 'w').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))
