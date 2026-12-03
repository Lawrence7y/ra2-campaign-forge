"""R295 m04: map INI key -> Session-object field offset in the loader 0x6980c0
(and the saver 0x699450). Pure insn.tsv + literal resolution, read-only."""
import sys, os, re, bisect
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib295 import Corpus, Chk, hx
from str295 import Va

C = Corpus(); V = Va()
ADDR = [r[0] for r in C.ins]

READERS = {
    0x5276d0: 'ReadInt',
    0x5295f0: 'ReadBool',
    0x475540: 'ReadStr?',
    0x474430: 'WriteStr?',
    0x529560: 'WriteBool',
}

def clos(entry, cap=4000):
    """jump-closed function body indices [i0,i1]."""
    i0 = C.a2i[entry]
    reach = {i0}
    work = [i0]
    last_ret = None
    lim = min(C.N - 1, i0 + cap)
    while work:
        i = work.pop()
        j = i
        while j <= lim:
            a, bs, mn, op = C.ins[j]
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$', op):
                t = C.a2i.get(int(op, 16))
                if t is not None and t not in reach:
                    reach.add(t); work.append(t)
                if mn == 'jmp':
                    break
            if mn.startswith('ret'):
                last_ret = j if last_ret is None or j > last_ret else last_ret
                break
            if mn == 'int3':
                break
            j += 1
    # body = contiguous span from entry to max reachable index that is <= last ret region
    hi = max(reach)
    # extend to the last ret at/after hi
    k = hi
    while k < C.N - 1 and not C.ins[k][2].startswith('ret'):
        k += 1
    return i0, k

def keymap(entry, label):
    i0, i1 = clos(entry)
    print('==== %s %06x..%06x n=%d' % (label, entry, C.ins[i1][0], i1 - i0 + 1))
    rows = []
    sect = None
    for i in range(i0, i1 + 1):
        a, bs, mn, op = C.ins[i]
        if mn == 'push' and re.match(r'^0x[0-9a-f]+$', op):
            va = int(op, 16)
            s = V.cstr(va, 64)
            if s is None:
                continue
            try:
                sx = s.decode('ascii')
            except UnicodeDecodeError:
                continue
            if not re.match(r'^[A-Za-z0-9_.\- ]+$', sx):
                continue
            # key if a reader call follows within 40 insns and this push is the 1st/2nd arg
            for k in range(i + 1, min(i + 42, i1 + 1)):
                mn2, op2 = C.ins[k][2], C.ins[k][3]
                if mn2 == 'call' and re.match(r'^0x[0-9a-f]+$', op2):
                    t = int(op2, 16)
                    if t in READERS:
                        # find next store to [ebp+0xNNNN] / [esi+0xNNNN] / [edi+..] within 12
                        st = None
                        for m in range(k + 1, min(k + 14, i1 + 1)):
                            mm = re.match(r'^(dword|byte|word) ptr \[(ebp|esi|edi) \+ 0x([0-9a-f]+)\], (.+)$',
                                          C.ins[m][3])
                            if mm:
                                st = (C.ins[m][0], mm.group(1), int(mm.group(3), 16), mm.group(4), mm.group(2))
                                break
                        rows.append((sx, READERS[t], C.ins[a][0], st))
                    break
            else:
                continue
    for sx, rd, pa, st in rows:
        if st:
            print('  %-26s %-11s push@%06x  -> [%s+%s] w=%s src=%s @%06x' %
                  (sx, rd, pa, st[4], hx(st[2]), st[1], st[3], st[0]))
        else:
            print('  %-26s %-11s push@%06x  -> no store found' % (sx, rd, pa))
    return rows

r1 = keymap(0x6980c0, 'LOADER')
print()
r2 = keymap(0x699450, 'SAVER')

print('\n== section pushes (non-key) in loader ==')
i0, i1 = clos(0x6980c0)
seen = set()
for i in range(i0, i1 + 1):
    a, bs, mn, op = C.ins[i]
    if mn == 'push' and re.match(r'^0x[0-9a-f]+$', op):
        va = int(op, 16)
        s = V.cstr(va, 48)
        if s and s not in seen and len(s) < 40:
            seen.add(s)
print(', '.join(sorted(x.decode('ascii', 'replace') for x in seen)))
