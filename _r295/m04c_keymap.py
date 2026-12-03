"""R295 m04c: INI key -> Session object field offset.
cdecl arg order for these readers is: call(ReadX, section, key, default) pushed
right-to-left, so at the call site the nearest push is the SECTION and the one
before it is the KEY. Resolve both. Read-only."""
import sys, os, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib295 import Corpus, hx
from str295 import Va

C = Corpus(); V = Va()

READ = {0x5276d0: 'ReadInt', 0x5295f0: 'ReadBool', 0x475540: 'ReadStr',
        0x528a10: 'ReadStrC', 0x5296a0: 'ReadB'}
WRITE = {0x529560: 'WriteBool', 0x5276f0: 'WriteInt', 0x474430: 'WriteStr'}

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

def argpush(i0, i, n):
    """collect up to n preceding push-imm operands (nearest first), skipping non-push."""
    got = []
    b = i - 1
    while b >= i0 and len(got) < n and i - b <= 14:
        mn, op = C.ins[b][2], C.ins[b][3]
        if mn == 'push':
            if re.match(r'^0x[0-9a-f]+$', op):
                got.append((C.ins[b][0], int(op, 16), ident(int(op, 16))))
            else:
                got.append((C.ins[b][0], None, op))
        elif mn == 'call':
            break
        b -= 1
    return got

def scan(entry, label, table):
    i0, i1 = clos(entry)
    print('==== %s %06x..%06x n=%d' % (label, entry, C.ins[i1][0], i1 - i0 + 1))
    for i in range(i0, i1 + 1):
        a, bs, mn, op = C.ins[i]
        if mn != 'call' or not re.match(r'^0x[0-9a-f]+$', op):
            continue
        t = int(op, 16)
        if t not in table:
            continue
        args = argpush(i0, i, 4)
        sect = args[0][2] if len(args) > 0 else None
        key = args[1][2] if len(args) > 1 else None
        dflt = args[2] if len(args) > 2 else None
        field = None
        for f in range(i + 1, min(i + 15, i1 + 1)):
            m = STORE.match(C.ins[f][3])
            if m:
                field = (C.ins[f][0], m.group(1), m.group(2), int(m.group(3), 16), m.group(4))
                break
        fs = ('[%s+%s] %s <- %s @%06x' % (field[2], hx(field[3]), field[1], field[4], field[0])
              if field else '(no direct store within 14)')
        print('  %-16s %-10s %-18s call@%06x  %s' %
              (sect or '?', table[t], key or '?', a, fs))

scan(0x6980c0, 'LOADER', READ)
print()
scan(0x699450, 'SAVER', WRITE)
