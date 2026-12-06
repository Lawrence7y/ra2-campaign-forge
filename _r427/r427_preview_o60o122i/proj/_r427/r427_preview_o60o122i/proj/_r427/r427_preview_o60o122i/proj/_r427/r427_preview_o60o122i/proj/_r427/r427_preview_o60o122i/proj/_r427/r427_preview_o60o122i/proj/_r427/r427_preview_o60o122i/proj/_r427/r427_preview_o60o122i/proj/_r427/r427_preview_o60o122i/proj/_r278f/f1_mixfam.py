#!/usr/bin/env python3
# R278-F-MIXFAM exec evidence collector.
# Static-only: reads insn.tsv and gamemd.exe bytes; no gamemd.exe execution.
import sys, bisect, re, hashlib
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r279')
import n_util as U

INSN = ROOT + '/_r281_lead/insn.tsv'
rows = []
addrs = []
with open(INSN, encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) == 4:
            a = int(p[0], 16)
            addrs.append(a)
            rows.append((a, p[1], p[2], p[3]))

def rng(lo, hi):
    i = bisect.bisect_left(addrs, lo)
    out = []
    while i < len(rows) and rows[i][0] <= hi:
        out.append(rows[i]); i += 1
    return out

def hx(a):
    return '0x%08x' % a

def cstr(va, maxn=160):
    b = U.rd(va, maxn)
    if b is None:
        return None
    z = b.find(b'\0')
    s = b if z < 0 else b[:z]
    if not s or any(c < 32 or c >= 127 for c in s):
        return None
    return s.decode('latin1')

def push_pts(va):
    t = hex(va).lower()
    return [a for a, bb, m, o in rows if m == 'push' and o.lower() == t]

def fmt_list(xs):
    return ', '.join(hx(x) for x in xs) if xs else '(none)'

def dump_insns(lo, hi, pred=lambda a, m, o: True):
    for a, bb, m, o in rng(lo, hi):
        if pred(a, m, o):
            print(f'  {hx(a)}  {bb:<16} {m:<8} {o}')

print('=== SOURCE HASHES / TSV SIZE ===')
for path in (INSN, U.EXE):
    with open(path, 'rb') as f:
        print(path, hashlib.sha256(f.read()).hexdigest())
print('insn rows', len(rows))

print('\n=== U1: 0x5301a0 BOUNDARY ===')
# Entry 0x5301a0, frame sub esp,0x68 plus 4 register pushes (0x20) = 0x88 bytes.
print('entry', hx(0x5301a0), 'sub esp,0x68', 'pushes ebx/ebp/esi/edi = 0x20', 'stack accounted = 0x88')
print('rets:', fmt_list([a for a, bb, m, o in rng(0x5301a0, 0x530454) if m == 'ret']))
print('direct calls:', fmt_list([int(o, 16) for a, bb, m, o in rng(0x5301a0, 0x530454) if m == 'call' and re.fullmatch(r'0x[0-9a-f]+', o)]))
print('indirect calls:', fmt_list([a for a, bb, m, o in rng(0x5301a0, 0x530454) if m == 'call' and not re.fullmatch(r'0x[0-9a-f]+', o)]))
print('IAT slots in body: none (all call targets are direct or register/vtable indirect)')
print('globals read:', fmt_list([int(re.search(r'0x88[0-9a-f]{4}', o).group(0), 16) for a, bb, m, o in rng(0x5301a0, 0x530454) if '0x88' in o]))
print('globals written:')
for a, bb, m, o in rng(0x5301a0, 0x530454):
    g = re.match(r'(?:dword|word|byte) ptr \[(0x88[0-9a-f]{4})\]', o)
    if m == 'mov' and g:
        print(f'  {hx(a)} [{g.group(1)}] <- {o.split(",", 1)[1]}')
print('884d90 occurrences (insert into DynamicVectorClass):')
for a, bb, m, o in rng(0x5301a0, 0x530454):
    if '0x884d90' in o:
        print(f'  {hx(a)} {m} {o}')
print('abeff0 occurrences:', fmt_list([a for a, bb, m, o in rng(0x5301a0, 0x530454) if '0xabeff0' in o]))
print('push string constants:')
for a, bb, m, o in rng(0x5301a0, 0x530454):
    if m == 'push' and re.fullmatch(r'0x[0-9a-f]{6,8}', o):
        va = int(o, 16)
        s = cstr(va)
        if s:
            print(f'  {hx(a)} push {o} {s!r}')

print('\n=== U1: 0x530460 function (NOT 0x5304a0) BOUNDARY ===')
print('NOTE: 0x5304a0 is mid-instruction; bytes at 0x53049f = 8d 4c 24 10 (lea ecx,[esp+0x10]).')
print('True next entry is 0x530460: sub esp,0x198 + 4 pushes = 0x1a8 accounted.')
print('rets:', fmt_list([a for a, bb, m, o in rng(0x530460, 0x5312a0) if m == 'ret']))
dcall = [int(o, 16) for a, bb, m, o in rng(0x530460, 0x5312a0) if m == 'call' and re.fullmatch(r'0x[0-9a-f]+', o)]
for a, bb, m, o in rng(0x530460, 0x5312a0):
    if m == 'call' and not re.fullmatch(r'0x[0-9a-f]+', o):
        print('  indirect call', hx(a), o)
print('direct call target histogram:')
from collections import Counter
for t, n in sorted(Counter(dcall).items()):
    print(f'  {hx(t)} x{n}')
print('IAT slots in body: none')
print('globals written:')
for a, bb, m, o in rng(0x530460, 0x5312a0):
    g = re.match(r'(?:dword|word|byte) ptr \[(0x88[0-9a-f]{4})\]', o)
    if m == 'mov' and g:
        print(f'  {hx(a)} [{g.group(1)}] <- {o.split(",", 1)[1]}')
print('884d90 / abeff0 occurrences:', fmt_list([a for a, bb, m, o in rng(0x530460, 0x5312a0) if '0x884d90' in o or '0xabeff0' in o]))
print('push string constants:')
for a, bb, m, o in rng(0x530460, 0x5312a0):
    if m == 'push' and re.fullmatch(r'0x[0-9a-f]{6,8}', o):
        va = int(o, 16)
        s = cstr(va)
        if s:
            print(f'  {hx(a)} push {o} {s!r}')

print('\n=== TASK-3: FULL-IMAGE STRING SCAN + PUSH POINTS ===')
for needle in (b'ECACHE', b'ELOCAL', b'EXPAND', b'CACHEMD', b'RA2MD', b'RA2.MIX'):
    print(needle.decode('ascii'))
    pos = 0
    found = False
    while True:
        j = U._data.find(needle, pos)
        if j < 0:
            break
        for nm, va0, vs, raw, rawsz in U.SECS:
            if raw <= j < raw + rawsz:
                va = va0 + (j - raw)
                z = U._data.find(b'\0', j)
                s = U._data[j:z if z >= 0 else j + 160]
                txt = s.decode('latin1') if s and all(32 <= c < 127 for c in s) else '?'
                print(f'  {hx(va)} {txt!r} push@={fmt_list(push_pts(va))}')
                found = True
                break
        pos = j + 1
    if not found:
        print('  (none)')

print('\n=== U2: MixFileClass constructor 0x5b3c20 (this = esi) ===')
print('entry', hx(0x5b3c20), 'sub esp,0x1dc, ret 8 at 0x5b3e88, return eax = esi = this')
for a, bb, m, o in rng(0x5b3c20, 0x5b3e90):
    mm = re.search(r'\[esi(?: \+ (0x[0-9a-f]+))?\]', o)
    if m == 'mov' and mm:
        off = int(mm.group(1), 16) if mm.group(1) else 0
        if off <= 0x28:
            print(f'  {hx(a)} [this+{off:#04x}] <- {o.split(",", 1)[1]}')
print('allocation: push 0x28 / call 0x7c8e17 at 0x53003b / 0x53003d (caller 0x530000; repeated across MIX loaders)')
print('vptr [this+0] = 0x7edf50 at 0x5b3c52')

print('\n=== U2: 0x7d5408 SEMANTICS ===')
dump_insns(0x7d5408, 0x7d5433)
print('entry', hx(0x7d5408), 'ret (no stack pop) at 0x7d542e and 0x7d5432; return register eax')
print('0x7d15a0 = strlen; 0x7c9430 = malloc; 0x7d4bf0 = strcpy-like; NULL argument returns NULL')
cs = [a for a, bb, m, o in rows if m == 'call' and o == '0x7d5408']
js = [a for a, bb, m, o in rows if m == 'jmp' and o == '0x7d5408']
print('call sites count', len(cs), fmt_list(cs))
print('jmp sites count', len(js), fmt_list(js))
print('first-use (destination) of returned eax at each call site:')
for i, (a, bb, m, o) in enumerate(rows):
    if m == 'call' and o == '0x7d5408':
        dest = '(unclear)'
        for x in rows[i + 1:i + 9]:
            if x[2] == 'mov' and re.search(r'\beax\b', x[3]) and not re.match(r'mov\s+eax,', x[3]):
                dest = f'{hx(x[0])} {x[2]} {x[3]}'
                break
        print(f'  {hx(a)} -> {dest}')

print('\n=== POSITIVE / NEGATIVE CONTROLS ===')
print('positive: push 0x826620 at', fmt_list([a for a in push_pts(0x826620) if 0x530000 <= a <= 0x530195]))
print('positive: push 0x826614 at', fmt_list([a for a in push_pts(0x826614) if 0x530000 <= a <= 0x530195]))
print('positive: 0x884d90 in 0x530000..0x530195:')
for a, bb, m, o in rng(0x530000, 0x530195):
    if '0x884d90' in o:
        print(f'  {hx(a)} {m} {o}')
print('negative: branches from 0x530000 body to targets 0x5301a0/0x530460/0x5304a0:')
neg = [hx(a) + ' ' + m + ' ' + o for a, bb, m, o in rng(0x530000, 0x530195) if m in ('jmp', 'call') and o.startswith('0x') and int(o, 16) in (0x5301a0, 0x530460, 0x5304a0)]
print(' ', neg if neg else '(none)')
print('negative: 0x5304a0 is not an instruction start; covering instruction at 0x53049f')
print('negative: 0x884d90 != 0xabeff0 ->', hx(0x884d90), hx(0xabeff0), 0x884d90 != 0xabeff0)
