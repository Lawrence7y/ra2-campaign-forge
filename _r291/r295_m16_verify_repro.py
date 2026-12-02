"""R295 m16: consolidated PASS/FAIL verification of every R295 claim, with negative
controls. Read-only over _r281_lead/insn.tsv + a few gamemd.exe byte windows."""
import sys, os, re, struct, bisect
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib295 import Corpus, Chk
from str295 import Va

C = Corpus(); V = Va(); A = [r[0] for r in C.ins]
K = Chk('R295')

def dw(va):
    b = V.read(va, 4)
    return struct.unpack('<I', b)[0] if b else None

def td_name(vt):
    col = dw(vt - 4)
    td = dw(col + 0xc)
    nm = V.cstr(td + 8, 96)
    return col, td, (nm.decode('ascii') if nm else None)

def win(a, b):
    i = bisect.bisect_left(A, a); j = bisect.bisect_right(A, b)
    return [(r[0], r[2], r[3]) for r in C.ins[i:j + 1]]

# ---------- P1: past-state reproduction (27 methods, 219 this-call sites) ----------
sites = [a for a, bs, mn, op in C.ins if mn == 'mov' and op.replace(' ', '') == 'ecx,0xa8b238']
tg = set()
for a in sites:
    for k in range(1, 8):
        r = C.ins[C.a2i[a] + k]
        if r[2] == 'call' and re.match(r'^0x[0-9a-f]+$', r[3]):
            tg.add(int(r[3], 16)); break
K.eq(len(sites), 219, 'P1a this-call sites = 219')
K.eq(len(tg), 27, 'P1b distinct member methods = 27')
rev = sum(1 for a, bs, mn, op in C.ins if mn == 'mov' and op.replace(' ', '') == 'ecx,0xa8b237')
K.eq(rev, 0, 'P1c reverse control mov ecx,0xa8b237 = 0')

# ---------- P2: singleton +0x04 = MultiplayerGameMode* ----------
load_args = [(a, mn, op) for a, mn, op in win(0x69840b, 0x69843d)]
K.ok(any('0x83efd0' in op for _, _, op in load_args), 'P2a key literal GameMode pushed at 0x698413',
     V.cstr(0x83efd0, 32).decode())
K.ok(any('0x82642c' in op for _, _, op in load_args), 'P2b section literal MultiPlayer at 0x698418')
K.ok(any(a == 0x698422 for a, _, _ in load_args), 'P2c ReadInt call at 0x698422')
K.ok(any(op.replace(' ', '') == 'dwordptr[ebp+4],eax' for _, _, op in load_args),
     'P2d store to this+0x04 (0x698430 / 0x69843a)')
sel = win(0x5d5f30, 0x5d5ff8)
K.ok(any(a == 0x5d5f3d and '0x7eed20' in op for a, _, op in sel), 'P2e 0x5d5f30 loads vtable 0x7eed20')
K.ok(any((mn + ' ' + op).replace(' ', '') == 'cmpdwordptr[eax+0x28],ecx' for _, mn, op in sel),
     'P2f 0x5d5f30 matches element field +0x28 against the int')
fb = win(0x5d5e10, 0x5d5ecf)
K.ok(any(a == 0x5d5ec7 for a, _, op in fb), 'P2g 0x5d5e10 fallback reads Items[0]')
K.ok(any((mn + ' ' + op).replace(' ', '') == 'moveax,dwordptr[eax]' for _, mn, op in fb),
     'P2h fallback returns first element')
_, _, n = td_name(0x7eed20)
K.eq(n, '.?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@', 'P2i RTTI of 0x7eed20')

# ---------- P3: ctor vptr immediates ----------
ctor = win(0x6970a0, 0x6972ff)
vp = {}
for a, mn, op in ctor:
    m = re.match(r'^dword ptr \[(e[a-z]p) \+ 0x([0-9a-f]+)\], 0x7([0-9a-f]{5})$', op)
    if m:
        vp[int(m.group(2), 16)] = (a, int('0x7' + m.group(3), 16))
K.ok(0x690 in vp and vp[0x690][1] == 0x7f11f4, 'P3a [this+0x690] <- 0x7f11f4')
K.ok(0x8f0 in vp and vp[0x8f0][1] == 0x7f11d4, 'P3b [this+0x8f0] <- 0x7f11d4')
_, _, n690 = td_name(0x7f11f4); _, _, n8f0 = td_name(0x7f11d4)
K.eq(n690, '.?AV?$DynamicVectorClass@PAVMultiMission@@@@', 'P3c RTTI 0x7f11f4')
K.eq(n8f0, '.?AV?$DynamicVectorClass@PAUGlobalPacketType@@@@', 'P3d RTTI 0x7f11d4')
ea_load = [(a, mn, op) for a, mn, op in ctor if a == 0x697287]
K.ok(bool(ea_load) and ea_load[0][2].replace(' ', '') == 'eax,0x7ee370',
     'P3e 0x697287 loads eax with 0x7ee370')
three = [(a, mn, op) for a, mn, op in ctor
         if mn == 'mov' and re.match(r'^dword ptr \[e[a-z]p \+ 0x28(0c|24|3c)\], eax$', op)]
K.eq([a for a, _, _ in three], [0x6972a5, 0x6972d0, 0x6972fb],
     'P3f three vptr stores from eax at 0x280c / 0x2824 / 0x283c')
_, _, nnode = td_name(0x7ee370)
K.eq(nnode, '.?AV?$DynamicVectorClass@PAUNodeNameType@@@@', 'P3g RTTI 0x7ee370')
_, _, nbase = td_name(0x7ee390)
K.eq(nbase, '.?AV?$VectorClass@PAUNodeNameType@@@@', 'P3h RTTI 0x7ee390 (base view)')

# dtor switches the same three slots to the base vptr 0x7ee390
dt = win(0x697980, 0x697a05)
K.ok(any(a == 0x697996 and '0x7ee390' in op for a, mn, op in dt),
     'P3i dtor loads edi with base vptr 0x7ee390 at 0x697996')
base_w = [a for a, mn, op in dt
          if mn == 'mov' and re.match(r'^dword ptr \[esi \+ 0x28(0c|24|3c)\], edi$', op)]
K.eq(base_w, [0x69799d, 0x6979ce, 0x697a01],
     'P3j dtor rewrites the same 3 slots to the base view')

# ---------- P4: negative controls ----------
K.eq(sum(1 for a, bs, mn, op in C.ins if mn == 'push' and '0xa8b238' in op), 0,
     'P4a no push of 0xa8b238')
K.eq(sum(1 for a, bs, mn, op in C.ins if mn == 'lea' and '0xa8b238' in op), 0,
     'P4b no lea of 0xa8b238')
K.eq(sum(1 for a, bs, mn, op in C.ins
         if mn == 'mov' and re.match(r'^dword ptr \[0xa8b238\], 0x7', op)), 0,
     'P4c no vptr write into the singleton')
K.eq(sum(1 for a, bs, mn, op in C.ins if re.search(r'0x7ee370\b', op)), 3,
     'P4d 0x7ee370 referenced 3x')
K.eq(sum(1 for a, bs, mn, op in C.ins if re.search(r'0x7ee390\b', op)), 7,
     'P4e 0x7ee390 referenced 7x')
K.eq(sum(1 for a, bs, mn, op in C.ins if re.search(r'0x7f11f4\b', op)), 1,
     'P4f 0x7f11f4 referenced 1x')
K.eq(sum(1 for a, bs, mn, op in C.ins if re.search(r'0x7f11d4\b', op)), 1,
     'P4g 0x7f11d4 referenced 1x')
w = [(a, op) for a, bs, mn, op in C.ins
     if mn == 'mov' and re.match(r'^dword ptr \[0xa8b238\]', op)]
K.eq(len(w), 30, 'P4h 0xa8b238 has exactly 30 write sites')

# ---------- P5: INI key table reproduced ----------
rows = []
for i in range(C.a2i[0x6980c0], C.a2i[0x698ca6] + 1):
    r = C.ins[i]
    if r[2] != 'call' or not re.match(r'^0x[0-9a-f]+$', r[3]):
        continue
    if int(r[3], 16) not in (0x5276d0, 0x5295f0, 0x475540):
        continue
    got = []
    b = i - 1
    while b >= C.a2i[0x6980c0] and len(got) < 2 and i - b <= 12:
        if C.ins[b][2] == 'push' and re.match(r'^0x[0-9a-f]+$', C.ins[b][3]):
            got.append(int(C.ins[b][3], 16))
        b -= 1
    if len(got) == 2:
        s = V.cstr(got[0], 40); k = V.cstr(got[1], 40)
        if s and k:
            rows.append((s.decode(), k.decode()))
K.eq(len(rows), 28, 'P5a loader INI reads with both section+key literal = 28')
K.eq(len({r[1] for r in rows}), 28, 'P5a2 all 28 keys distinct')
K.ok(('MultiPlayer', 'GameMode') in rows, 'P5b (MultiPlayer, GameMode) present')
K.ok(('MultiPlayer', 'Color') in rows and ('MultiPlayer', 'Side') in rows,
     'P5c Color / Side keys present')
K.ok(('SerialDefaults', 'Port') in rows, 'P5d SerialDefaults / Port present')
uniq = sorted({r[1] for r in rows})
print('   keys:', ','.join(uniq))

# ---------- P6: no negative this-relative access ----------
neg = 0
for a, bs, mn, op in C.ins:
    for m in re.finditer(r'\[(e[a-d]x|e[sd]i|ebp) - 0x[0-9a-f]+\]', op):
        neg += 1
K.ok(neg > 0, 'P6a corpus does contain negative-displacement forms (control is meaningful)', 'n=%d' % neg)

print()
fails = K.report()
print('RESULT', 'OK' if fails == 0 else 'FAILED=%d' % fails)
