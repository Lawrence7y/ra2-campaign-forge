"""R295 m01b: this-relative field census in the 27 known 0xa8b238 methods.
Alias tracking: this enters in ecx; track mov reg,<this-alias> at function head,
count [reg + disp] while the alias is not redefined. Read-only over insn.tsv."""
import re, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib295 import Corpus, hx

C = Corpus()
BASE = 0xa8b238
METHODS = [0x6970A0,0x6977C0,0x697AD0,0x697B70,0x697E70,0x6980C0,0x6990A0,0x699450,
           0x69A1F0,0x69A300,0x69A310,0x69AE70,0x69AE90,0x69B170,0x69B600,0x69B700,
           0x69B720,0x69B760,0x69B7E0,0x69B8C0,0x69BAB0,0x69BB40,0x69BBE0,0x69BBF0,
           0x69BC20,0x69BC60,0x69BD60]
R294_OFFS = {0x0,0x15C,0x160,0x174,0x178,0x688,0x2840,0x284C,0x292C,0x3074,0x30D8}

def body(entry):
    i = C.a2i[entry]
    j = i
    while j < C.N - 1:
        mn = C.ins[j][2]
        if mn.startswith('ret'):
            nxt = C.ins[j + 1]
            if nxt[2] in ('nop', 'int3') or nxt[0] in C.tgt:
                return i, j
        j += 1
    return i, C.N - 1

MEM = re.compile(r'\[([a-z]{2,4})(?:\s*([+-])\s*0x([0-9a-f]+))?\]')
DEF_RX = re.compile(r'^([a-z]{2,4}),')

rows = []
alloff = {}
for m in METHODS:
    i0, i1 = body(m)
    regs = {'ecx'}          # registers currently holding this
    offs = {}
    for a, bs, mn, op in C.ins[i0:i1 + 1]:
        # memory accesses
        for mt in MEM.finditer(op):
            reg, sign, num = mt.group(1), mt.group(2), mt.group(3)
            if reg in regs:
                d = int(num, 16) if num else 0
                if sign == '-':
                    d = -d
                offs.setdefault(d, []).append((a, mn, op))
        # definition of a register: dst
        md = DEF_RX.match(op)
        if md:
            dst = md.group(1)
            src = op.split(',', 1)[1].strip()
            if mn == 'mov' and src in regs:
                regs.add(dst)
            elif dst in regs and not (mn == 'mov' and src in regs):
                regs.discard(dst)
        if mn == 'pop' and op in regs:
            regs.discard(op)
        if mn.startswith('call'):
            # callee may clobber caller-saved; keep ebp/ebx/esi/edi (callee-saved)
            for r in ('eax', 'ecx', 'edx'):
                if r != 'ecx' or True:
                    pass
    rows.append((m, C.ins[i0][0], C.ins[i1][0], i1 - i0 + 1, offs))
    for d in offs:
        alloff.setdefault(d, []).append(m)

print('== m01b this-field census, alias-tracked ==')
for m, s, e, n, offs in rows:
    print('%06x [%06x..%06x] n=%4d fields=%s' % (m, s, e, n,
          ','.join('%s:%d' % (hx(d), len(v)) for d, v in sorted(offs.items()))))

got = set(alloff)
print('\nunion (%d): %s' % (len(got), ','.join(hx(d) for d in sorted(got))))
print('R294 11 offsets all present:', R294_OFFS <= got, ' missing:', [hx(d) for d in sorted(R294_OFFS - got)])
print('NEW offsets not in R294 set:', ','.join(hx(d) for d in sorted(got - R294_OFFS)))
print('negative offsets:', [hx(d) for d in sorted(got) if d < 0])
