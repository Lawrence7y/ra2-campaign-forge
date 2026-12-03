"""R295 m04b: INI key -> Session object field offset, anchored on reader/writer calls.
For each call to a known INI reader/writer: scan back <=8 insns for the nearest
push of a resolvable identifier literal (the key), and scan forward <=14 insns for
the store into [ebp/esi/edi + disp]. Read-only."""
import sys, os, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib295 import Corpus, hx
from str295 import Va

C = Corpus(); V = Va()

READ = {0x5276d0: 'ReadInt', 0x5295f0: 'ReadBool', 0x475540: 'ReadStr', 0x5276a0: 'ReadStr2',
        0x528a10: 'ReadStr3', 0x5296a0: 'ReadX'}
WRITE = {0x529560: 'WriteBool', 0x5276f0: 'WriteInt', 0x4753f0: 'WriteStr', 0x474430: 'WriteStr2'}

IDENT = re.compile(r'^[A-Za-z][A-Za-z0-9_.\- ]{0,40}$')

def ident(va):
    s = V.cstr(va, 64)
    if not s:
        return None
    try:
        sx = s.decode('ascii')
    except UnicodeDecodeError:
        return None
    return sx if IDENT.match(sx) else None

def clos(entry, cap=6000):
    i0 = C.a2i[entry]
    reach = {i0}; work = [i0]; lim = min(C.N - 1, i0 + cap)
    while work:
        i = work.pop(); j = i
        while j <= lim:
            a, bs, mn, op = C.ins[j]
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$', op):
                t = C.a2i.get(int(op, 16))
                if t is not None and t not in reach:
                    reach.add(t); work.append(t)
                if mn == 'jmp':
                    break
            if mn.startswith('ret') or mn == 'int3':
                break
            j += 1
    hi = max(reach); k = hi
    while k < C.N - 1 and not C.ins[k][2].startswith('ret'):
        k += 1
    return i0, k

STORE = re.compile(r'^(dword|byte|word) ptr \[(ebp|esi|edi|ebx) \+ 0x([0-9a-f]+)\](?:, (.+))?$')

def scan(entry, label, table):
    i0, i1 = clos(entry)
    print('==== %s %06x..%06x n=%d' % (label, entry, C.ins[i1][0], i1 - i0 + 1))
    out = []
    for i in range(i0, i1 + 1):
        a, bs, mn, op = C.ins[i]
        if mn != 'call' or not re.match(r'^0x[0-9a-f]+$', op):
            continue
        t = int(op, 16)
        if t not in table:
            continue
        key = None; keyva = None
        for b in range(i - 1, max(i0 - 1, i - 9), -1):
            bmn, bop = C.ins[b][2], C.ins[b][3]
            if bmn == 'push' and re.match(r'^0x[0-9a-f]+$', bop):
                k = ident(int(bop, 16))
                if k:
                    key = k; keyva = int(bop, 16); break
        field = None
        for f in range(i + 1, min(i + 15, i1 + 1)):
            m = STORE.match(C.ins[f][3])
            if m:
                field = (C.ins[f][0], m.group(1), m.group(2), int(m.group(3), 16), m.group(4))
                break
        out.append((key, keyva, a, table[t], field))
        if key:
            if field:
                print('  %-24s %-10s call@%06x -> [%s+%s] %s src=%s store@%06x' %
                      (key, table[t], a, field[2], hx(field[3]), field[1], field[4], field[0]))
            else:
                print('  %-24s %-10s call@%06x -> (no store within 14)' % (key, table[t], a))
        else:
            print('  %-24s %-10s call@%06x -> (no key literal)' % ('<none>', table[t], a))
    return out

a = scan(0x6980c0, 'LOADER', READ)
print()
b = scan(0x699450, 'SAVER', WRITE)
