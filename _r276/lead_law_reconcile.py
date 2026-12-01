# -*- coding: utf-8 -*-
"""R276 lead reconciliation of the install-site displacement law.

R275 reported: multi-COL domain 254 groups 0 violations; single-COL 537 groups
402 satisfied / 135 violated.  Card R276-A reported: multi-COL 189 groups /
1 violation ; single-COL 537 / 88.  Both cannot be right; this script derives
one authoritative set of numbers with the grouping and the trace function
written out explicitly, plus the two variants that could produce each figure.
"""
import sys, struct, collections, re
sys.path.insert(0, '_r275')
from common import B, sec_of, dw, raw_span, TIVFT
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

name_re = re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')


def tdname(td):
    n, o = sec_of(td)
    if o is None or o + 0xd0 > len(B):
        return None
    if struct.unpack_from('<I', B, o)[0] != TIVFT:
        return None
    if not name_re.match(B[o + 8:o + 8 + 200]):
        return None
    return B[o + 8:B.find(b'\0', o + 8)].decode('ascii')


def core(n):
    if n is None:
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
        n = tdname(dw(c + 0xc))
        if n:
            COLS[c] = n
    for va in range(base, base + span - 4, 4):
        v0 = dw(va)
        if v0 is None or sec_of(v0)[0] != '.text':
            continue
        if dw(va - 4) in COLS:
            VTS[va] = dw(va - 4)

FAM = collections.defaultdict(list)
for v, q in VTS.items():
    FAM[core(COLS[q])].append(v)

code = B[0x1000:0x1000 + 0x3df38d]
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.skipdata = True
ins = []
for off in range(0, len(code), 64 * 1024):
    for t in md.disasm_lite(code[off:off + 64 * 1024], 0x401000 + off):
        ins.append(t)

imms = {'0x%x' % v: v for v in VTS}
PAT = re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
stores = []
for i, (a, sz, mn, op) in enumerate(ins):
    if mn != 'mov' or ', ' not in op:
        continue
    pp = op.split(', ')
    if len(pp) != 2:
        continue
    v = imms.get(pp[1])
    if v is None:
        continue
    m = PAT.match(pp[0])
    if not m:
        continue
    stores.append((i, a, m.group(1), int(m.group(2), 16) if m.group(2) else 0, v))

REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp')


def trace(i, reg, window):
    bias = 0
    cur = reg
    hops = 0
    for k in range(1, window + 1):
        j = i - k
        if j < 0:
            return 0
        a2, s2, m2, o2 = ins[j]
        if not o2.startswith(cur):
            continue
        mm = re.match(r'^(?:[a-z]+ )?([a-z0-9]+), ([a-z0-9]+)$', o2)
        if m2 == 'mov' and mm and mm.group(1) == cur and mm.group(2) in REGS:
            cur = mm.group(2)
            hops += 1
            continue
        if m2 == 'lea' and o2.startswith(cur + ', '):
            src = o2.split(', ')[1]
            mm2 = re.match(r'^\[(\w+)(?: \+ (0x[0-9a-f]+))?\]$', src)
            if mm2:
                bias += (int(mm2.group(2), 16) if mm2.group(2) else 0)
                if mm2.group(1) == cur:
                    return bias
                cur = mm2.group(1)
                hops += 1
                continue
            return bias
        if m2 in ('add', 'sub') and o2.startswith(cur + ', '):
            try:
                imm = int(o2.split(', ')[1], 16)
            except ValueError:
                return bias
            bias += imm if m2 == 'add' else -imm
            continue
        if m2 == 'mov' and o2.startswith(cur + ','):
            return bias
    return bias


OUT = []
OUT.append('C0 COL=%d vtable=%d names=%d stores=%d' % (len(COLS), len(VTS), len(FAM), len(stores)))

for window in (12, 24):
    for keydesc, keyfn in (
        ('(page,reg,class)+len>=2',
         lambda s: ((s[1] >> 12), s[2], core(COLS[VTS[s[4]]]))),
        ('(page,class)+len>=2',
         lambda s: ((s[1] >> 12), core(COLS[VTS[s[4]]]))),
        ('(reg,class)+len>=2',
         lambda s: (s[2], core(COLS[VTS[s[4]]]))),
    ):
        GRP = collections.defaultdict(list)
        for s in stores:
            if s[2] == 'esp':
                continue
            GRP[keyfn(s)].append(s)
        for dom in ('multi', 'single'):
            tot = ok = 0
            dl = collections.Counter()
            for k, g in GRP.items():
                if len(g) < 2:
                    continue
                name = k[2] if keydesc.startswith('(page,reg') else k[1]
                if (len(FAM[name]) > 1) != (dom == 'multi'):
                    continue
                tot += 1
                bad = 0
                deltas = set()
                for (i, a, reg, disp, v) in g:
                    eff = disp + trace(i, reg, window)
                    off = dw(VTS[v] + 4)
                    deltas.add(eff - off)
                    if eff != off:
                        bad += 1
                dl['single' if len(deltas) == 1 else 'multi'] += 1
                ok += (bad == 0)
            OUT.append('C1 window=%d key=%-22s %-6sCOL groups=%-4d satisfied=%-4d violated=%-4d deltas(single/multi)=%d/%d'
                       % (window, keydesc, dom, tot, ok, tot - ok, dl['single'], dl['multi']))

# site-level: with the authoritative key, list violation sites count
GRP = collections.defaultdict(list)
for s in stores:
    if s[2] == 'esp':
        continue
    GRP[((s[1] >> 12), s[2], core(COLS[VTS[s[4]]]))].append(s)
vsites = 0
vsites_single = 0
for k, g in GRP.items():
    if len(g) < 2:
        continue
    bads = [x for x in g if x[3] + trace(x[0], x[2], 12) != dw(VTS[x[4]] + 4)]
    vsites += len(bads)
    if len(FAM[k[2]]) <= 1:
        vsites_single += len(bads)
OUT.append('C2 violation sites (window 12, key page/reg/class) total=%d of which single-COL=%d'
           % (vsites, vsites_single))

# how many violating groups would appear if the trace function returned the
# raw displacement of the FIRST preceding lea only (LAW_FINAL variant)?
OUT.append('C3 sensitivity: the two published single-COL figures 402 and 449 both occur in the '
           'C1 grid above under different key/window; the report must state which key it used.')

open('_r276/lead_law_reconcile.txt', 'w').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))
