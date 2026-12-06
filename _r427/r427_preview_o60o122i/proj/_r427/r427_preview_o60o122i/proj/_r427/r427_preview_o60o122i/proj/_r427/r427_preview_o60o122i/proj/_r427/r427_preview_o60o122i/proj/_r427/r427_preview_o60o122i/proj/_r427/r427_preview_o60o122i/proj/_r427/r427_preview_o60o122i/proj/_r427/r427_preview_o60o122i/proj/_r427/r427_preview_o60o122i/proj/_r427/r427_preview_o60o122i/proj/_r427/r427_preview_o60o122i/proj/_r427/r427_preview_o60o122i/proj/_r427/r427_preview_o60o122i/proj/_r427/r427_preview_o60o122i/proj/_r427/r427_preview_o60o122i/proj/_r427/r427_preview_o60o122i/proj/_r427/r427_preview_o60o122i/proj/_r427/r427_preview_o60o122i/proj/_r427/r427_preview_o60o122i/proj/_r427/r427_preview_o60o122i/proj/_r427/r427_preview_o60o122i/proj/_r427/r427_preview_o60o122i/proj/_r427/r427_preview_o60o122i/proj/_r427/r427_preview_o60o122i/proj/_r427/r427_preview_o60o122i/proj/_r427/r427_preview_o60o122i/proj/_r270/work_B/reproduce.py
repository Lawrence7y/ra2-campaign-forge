#!/usr/bin/env python3
import pefile, struct, capstone, re, bisect, math, json, random, hashlib
from collections import Counter

EXE = 'ra2bench/gamemd.exe'
SHA = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
print('SHA256', SHA)

p = pefile.PE(EXE)
b = p.__data__

def rva2off(rva):
    for s in p.sections:
        va = s.VirtualAddress
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if va <= rva < va + size:
            o = rva - va + s.PointerToRawData
            if o < len(b):
                return o
    raise ValueError('bad rva ' + hex(rva))

def f32(va):
    return struct.unpack_from('<f', b, rva2off(va - 0x400000))[0]

def f64(va):
    return struct.unpack_from('<d', b, rva2off(va - 0x400000))[0]

def fround(x):
    return struct.unpack('<f', struct.pack('<f', x))[0]

def fbits(x):
    return struct.unpack('<I', struct.pack('<f', x))[0]

STEP = f32(0x8650b8)
T = [f32(0x8610b4 + 4 * i) for i in range(4097)]

def metrics(name, pred):
    ae = [abs(pred(i) - T[i]) for i in range(4097)]
    rel = [ae[i] / max(abs(T[i]), 1e-12) for i in range(1, 4097)]
    im = max(range(4097), key=lambda i: ae[i])
    ir = max(range(4096), key=lambda j: rel[j])
    print('Q1_CAND', name, 'max_abs', ae[im], 'at_i', im,
          'max_rel', rel[ir], 'at_i', ir + 1, 'last', pred(4096))

print('=== Q1 ===')
print('T0', T[0], 'T4096', T[4096],
      'monotonic', all(T[i + 1] >= T[i] for i in range(4096)))
print('STEP_F32', STEP, 'bytes', b[rva2off(0x8650b8 - 0x400000):rva2off(0x8650b8 - 0x400000) + 4].hex())
for i in [1, 2, 10, 100, 200, 500, 1000, 2000, 4000, 4096]:
    print('Q1_DRIFT', i, 'tan_div_i', math.tan(T[i]) / i)
vs = [math.tan(T[i]) / i for i in range(1, 4097)]
print('Q1_DRIFT_RANGE 1..200', min(vs[:200]), max(vs[:200]))
print('Q1_DRIFT_RANGE 1000..4096', min(vs[999:]), max(vs[999:]))

metrics('atan(i*step_f32)', lambda i: math.atan(i * STEP))
metrics('atan(i/40.96)', lambda i: math.atan(i / 40.96))
metrics('atan(i/40.9611875)', lambda i: math.atan(i / 40.9611875))
metrics('atan2(i,40.96)', lambda i: math.atan2(i, 40.96))
acc = []
x = 0.0
for i in range(4097):
    acc.append(x)
    x = fround(x + STEP)
metrics('accum_f32(step_f32)', lambda i: acc[i])
metrics('atan(accum_f32(step_f32))', lambda i: math.atan(acc[i]))
metrics('f32(atan(accum_f32))', lambda i: fround(math.atan(acc[i])))
metrics('f32(atan(i*step_f32))', lambda i: fround(math.atan(i * STEP)))
num = sum(i * math.tan(T[i]) for i in range(1, 4097))
den = sum(i * i for i in range(1, 4097))
vfit = num / den
print('VFIT', vfit)
metrics('atan(i*vfit)', lambda i: math.atan(i * vfit))
metrics('f32(atan(i*vfit))', lambda i: fround(math.atan(i * vfit)))
ulp = []
exact = 0
for i in range(4097):
    u = fbits(T[i]) - fbits(math.atan(i * STEP))
    if u == 0:
        exact += 1
    else:
        ulp.append((i, u))
print('Q1_ULP atan(i*step) exact', exact, 'mismatch', len(ulp),
      'ulp_delta_min', min(u for i, u in ulp), 'ulp_delta_max', max(u for i, u in ulp),
      'sample', ulp[:10])

print('=== Q2 ===')
a4096 = 4096 * STEP
a4097 = 4097 * STEP
print('Q2 4096*step rad', a4096, 'deg', math.degrees(a4096),
      'atan', math.atan(a4096), 'atan_deg', math.degrees(math.atan(a4096)))
print('Q2 4097*step rad', a4097, 'deg', math.degrees(a4097),
      'atan', math.atan(a4097), 'atan_deg', math.degrees(math.atan(a4097)))
print('Q2 4096*step turns', a4096 / (2 * math.pi),
      '4097*step turns', a4097 / (2 * math.pi))
print('Q2 sat f32 pi/2', f32(0x7e897c), 'pi/2 double', math.pi / 2,
      'sat_deg', math.degrees(f32(0x7e897c)))

print('=== Q3 ===')
for va in [0x7e1740, 0x7e1748, 0x7e1750, 0x7e1760]:
    o = rva2off(va - 0x400000)
    print('Q3', hex(va), 'f32', f32(va), 'f64', f64(va),
          'bytes8', b[o:o + 8].hex())

print('=== Q4 ===')
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
ts, te = 0x1000, 0x1000 + 0x3e0000
targets = {0x4cad50: [], 0x4cade0: []}
rets = []
for a, size, mnem, op in md.disasm_lite(b[ts:te], 0x401000):
    if mnem == 'call':
        m = re.match(r'0x([0-9a-fA-F]+)', op.strip())
        if m:
            t = int(m.group(1), 16)
            if t in targets:
                targets[t].append(a)
    if mnem == 'ret':
        rets.append(a)

def owner(site):
    i = bisect.bisect_left(rets, site)
    if i == 0:
        return 0x401000
    s = rets[i - 1] + 1
    off = rva2off(s - 0x400000)
    while s < site and b[off] == 0x90:
        s += 1
        off += 1
    return s

ctor_off = rva2off(0x812000 - 0x400000)
ctors = set()
for i in range(3945):
    v = struct.unpack_from('<I', b, ctor_off + 4 * i)[0]
    if 0x401000 <= v < 0x7df000:
        ctors.add(v)
print('Q4 ctor_count', len(ctors))
q4_lines = []
for t in [0x4cad50, 0x4cade0]:
    ss = targets[t]
    print('Q4_TARGET', hex(t), 'count', len(ss))
    print('Q4_SITES', hex(t), ' '.join(hex(x) for x in ss))
    owners = [owner(x) for x in ss]
    print('Q4_OWNERS', hex(t), ' '.join(hex(x) for x in owners))
    print('Q4_DISTINCT_OWNERS', hex(t), len(set(owners)))
    inctor = [x for x, o in zip(ss, owners) if o in ctors]
    print('Q4_IN_CTOR', hex(t), len(inctor),
          'owners', sorted(set(owner(x) for x in inctor)))
    q4_lines.append('target ' + hex(t) + ' count ' + str(len(ss)))
    q4_lines.append('sites ' + ' '.join(hex(x) for x in ss))
    q4_lines.append('owners ' + ' '.join(hex(x) for x in owners))
open('_r270/work_B/Q4_SITES.txt', 'w').write('\n'.join(q4_lines) + '\n')

print('=== N2 ===')
for t in [0x4cad00, 0x4cad80, 0x4cadb0, 0x4cae30, 0x4cae60, 0x4cad20]:
    # rescan cheaply for each neighbor
    n = 0
    for a, size, mnem, op in md.disasm_lite(b[ts:te], 0x401000):
        if mnem == 'call':
            m = re.match(r'0x([0-9a-fA-F]+)', op.strip())
            if m and int(m.group(1), 16) == t:
                n += 1
    print('N2_NEIGHBOR', hex(t), 'count', n)

print('=== Q5 ===')
pre = [f32(0x8610a4 + 4 * i) for i in range(4)]
post = [f32(0x8620b8 + 4 * i) for i in range(8)]
print('Q5_PRE', ' '.join(str(x) for x in pre))
print('Q5_POST', ' '.join(str(x) for x in post))
print('Q5_RANGE atan', hex(0x8610b4), hex(0x8610b4 + 4097 * 4),
      'tan', hex(0x85d0a4), hex(0x85d0a4 + 2048 * 4),
      'overlap', 0x8610b4 < 0x85d0a4 + 2048 * 4 and 0x85d0a4 < 0x8620b8)

print('=== N1 ===')
rnd = random.Random(270)
rdata = [s for s in p.sections if s.Name.startswith(b'.rdata')][0]
maxoff = rdata.SizeOfRawData - 4097 * 4
for off in [rnd.randrange(0, maxoff) for _ in range(3)]:
    va = 0x400000 + rdata.VirtualAddress + off
    ro = rdata.PointerToRawData + off
    A = struct.unpack_from('<4097f', b, ro)
    ae = [abs(math.atan(i * STEP) - A[i]) for i in range(4097)]
    im = max(range(4097), key=lambda i: ae[i])
    print('N1_RANDOM off', hex(off), 'va', hex(va), 'max_abs', ae[im], 'at_i', im,
          'first3', A[:3])
