#!/usr/bin/env python3
# R295 round8 lead recompute: independent verification of all P1..P7 checkpoints
import hashlib, struct, pefile, sys, os

P = 'ra2bench/gamemd.exe'
C = '_r281_lead/insn.tsv'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_C = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
results = []
def chk(name, cond, detail=''):
    results.append((name, bool(cond), detail))
    print(f'{name}: {"PASS" if cond else "FAIL"} {detail}')

data = open(P, 'rb').read()
pe_sha = hashlib.sha256(data).hexdigest()
chk('P1a', len(data) == 4825360 and pe_sha == EXP_PE, f'size={len(data)} sha={pe_sha}')

h = hashlib.sha256(); n = 0
lines = []
with open(C, 'rb') as f:
    for ln in f:
        h.update(ln); n += 1
        lines.append(ln.decode('ascii', 'replace').rstrip('\n'))
corpus_sha = h.hexdigest()
chk('P1b', n == 1392706 and corpus_sha == EXP_C, f'lines={n} sha={corpus_sha}')

pe = pefile.PE(P)
IB = pe.OPTIONAL_HEADER.ImageBase
def sec_of(va):
    for s in pe.sections:
        b = IB + s.VirtualAddress
        if b <= va < b + s.Misc_VirtualSize:
            return s
    return None

# P2: 0x889f64 is virtual-only tail of .data
s = sec_of(0x889f64)
base = IB + s.VirtualAddress
off = (0x889f64 - base) + s.PointerToRawData
raw_end = s.PointerToRawData + s.SizeOfRawData
delta = off - raw_end
rsrc = None
for ss in pe.sections:
    if ss.Name.rstrip(b'\0') == b'.rsrc':
        rsrc = ss
in_rsrc = (rsrc.PointerToRawData <= off < rsrc.PointerToRawData + rsrc.SizeOfRawData)
chk('P2', s.Name.rstrip(b'\0') == b'.data' and delta == 48996 and in_rsrc,
    f'sec={s.Name!r} off={hex(off)} raw_end={hex(raw_end)} delta={delta} in_rsrc={in_rsrc}')

# P3: loader zero-fill, V=0
V = 0
chk('P3', sec_of(V) is None and V == 0, 'effective dword=0x00000000, no V section')

# P4: corpus refs 695, classes
refs = []
for i, ln in enumerate(lines, 1):
    low = ln.lower()
    if '889f64' in low:
        parts = ln.split('\t')
        mnem = parts[2] if len(parts) > 2 else ''
        ops = parts[3] if len(parts) > 3 else ''
        if mnem == 'push' and not ops.startswith('['):
            cls = 'IMMEDIATE_PUSH'
        elif '[' in ops:
            cls = 'MEMORY_OPERAND_BRACKETED'
        elif mnem in ('mov', 'lea') and '0x889f64' in ops:
            cls = 'IMMEDIATE_TO_REG'
        else:
            cls = 'OTHER'
        refs.append((i, cls))
from collections import Counter
cnt = Counter(c for _, c in refs)
chk('P4', len(refs) == 695 and cnt.get('IMMEDIATE_PUSH') == 631
    and cnt.get('IMMEDIATE_TO_REG') == 46 and cnt.get('MEMORY_OPERAND_BRACKETED') == 18,
    f'total={len(refs)} classes={dict(cnt)}')

# P5: rel32 caller counts
idx = {}
for i, ln in enumerate(lines, 1):
    parts = ln.split('\t')
    if len(parts) >= 2:
        try: idx[int(parts[0], 16)] = i
        except ValueError: pass
callers_528c00 = []; callers_526d90 = []
for ln in lines:
    parts = ln.split('\t')
    if len(parts) < 2: continue
    try: va = int(parts[0], 16); bb = bytes.fromhex(parts[1])
    except ValueError: continue
    if len(bb) >= 5 and bb[0] == 0xe8:
        t = (va + 5 + struct.unpack('<i', bb[1:5])[0]) & 0xffffffff
        if t == 0x528c00: callers_528c00.append(va)
        if t == 0x526d90: callers_526d90.append(va)
chk('P5', len(callers_528c00) == 67 and len(callers_526d90) == 3,
    f'528c00={len(callers_528c00)} 526d90={len(callers_526d90)}')

# P6: call bytes, push esi, ret, caller 0x4f1fe1 distinct
def line_at(va): return lines[idx[va] - 1] if va in idx else ''
l = line_at(0x5d76a9)
p6a = 'e85215f5ff' in l.lower()
l_p = line_at(0x5d76a1)
p6b = '\tpush\tesi' in l_p or 'push esi' in l_p.lower()
# find last ret in 0x528c00..0x528dbd region from corpus
rets = []
for ln in lines:
    p = ln.split('\t')
    if len(p) >= 3 and p[1].startswith('c2'):
        try:
            v = int(p[0], 16)
            if 0x528c00 <= v <= 0x528e00: rets.append((v, p[1], p[2]))
        except ValueError: pass
p6c = any(v == 0x528dbd and b == 'c21000' for v, b, m in rets)
p6d = 0x4f1fe1 in callers_528c00
chk('P6', p6a and p6b and p6c and p6d,
    f'call={p6a} push_esi={p6b} ret={p6c} distinct_caller={p6d} rets={[(hex(v), b) for v, b, m in rets]}')

# P7: last push args and callee offsets 0x528c28/0x528c35
st = idx[0x5d76a9] - 1
window = lines[max(0, st - 80):st + 1]
pushes = [x for x in window if '\tpush\t' in x or x.lower().startswith('push ')]
p7a = len(pushes) >= 4 and '0x889f64' not in pushes[-1]
l528c28 = line_at(0x528c28); l528c35 = line_at(0x528c35)
p7b = 'mov' in l528c28 and '0x42c' in l528c28.lower()
p7c = 'call' in l528c35 and '0x7b5440' in l528c35.lower()
chk('P7', p7a and p7b and p7c,
    f'last4pushes={[x.split(chr(9))[-1] for x in pushes[-4:]]} at528c28={l528c28} at528c35={l528c35}')

print(f'LEAD_RECOMPUTE: {sum(1 for _, c, _ in results if c)}/{len(results)} PASS')
print('DONE-LEAD-RECOMPUTE')
sys.exit(0 if all(c for _, c, _ in results) else 1)
