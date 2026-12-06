import struct, math, json, pefile

EXE = 'ra2bench/gamemd.exe'
pe = pefile.PE(EXE, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
secs = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def rd(va, n):
    for nm, rva, vs, pr, rs in secs:
        if rva <= va < rva + vs:
            o = pr + (va - rva); return data[o:o + n]
    return b''
def D(va): return struct.unpack('<d', rd(va, 8))[0]
def F(va): return struct.unpack('<f', rd(va, 4))[0]

PI180 = D(0x7e1700)
A = PI180 * D(0x7e1730)
B = PI180 * D(0x7e1728)
K = D(0x7e8970)
CU = D(0x7e1738)
print('PI180=%r A=%r B=%r A-B=%r K=%r half=%r' % (PI180, A, B, A - B, K, CU))

def trunc(x):
    return int(x) if x >= 0 else -int(-x)

def tan_lookup(x):
    # 0x4cad50: fmull K; ftol(RC=3 truncate); and 0x80000fff; flds tab[eax]
    i = trunc(x * K)
    i &= 0x80000fff
    return F(0x85d0a4 + 4 * i), i

def atan_lookup(x):
    # 0x4cade0: fdivs 0x8650b8(25/1024); ftol; abs; cmp 0x1001; flds tab[eax]
    q = x / F(0x8650b8)
    i = trunc(q)
    if abs(i) >= 0x1001:
        return math.copysign(math.pi / 2, x), None
    return F(0x8610b4 + 4 * abs(i)) * (1 if x >= 0 else -1), abs(i)

t, idx = tan_lookup(A - B)
C = math.sqrt(2.0 * 256.0 * 256.0)
W = trunc(t * C * 0.5)
print('tan idx=%d tan=%r  C=%r  → W=%d (0x%x)' % (idx, t, C, W, W))
print('reference tan(30deg)=%r ; ratio W/256=%r ; tan(30)/sqrt2=%r'
      % (math.tan(math.pi / 6), W / 256.0, math.tan(math.pi / 6) / math.sqrt(2)))
# consumers
s1, i1 = atan_lookup(W / 256.0)
s2, i2 = atan_lookup(2.0 * W / C)
print('S1 atan(W/256)=%.9f rad = %.6f deg (idx %s)' % (s1, math.degrees(s1), i1))
print('S2 atan(2W/C)=%.9f rad = %.6f deg (idx %s)  [A-B=%.6f deg]'
      % (s2, math.degrees(s2), i2, math.degrees(A - B)))
print('S3 trunc(4W+0.5) = %d' % trunc(4 * W + 0.5))
# stability: perturb index +-1
for d in (-2, -1, 0, 1, 2):
    t2, _ = tan_lookup(A - B)
    ii = trunc((A - B) * K) + d
    ii &= 0x80000fff
    tt = F(0x85d0a4 + 4 * ii)
    print('   idx%+d -> tan=%.9f W=%d' % (d, tt, trunc(tt * C * 0.5)))
json.dump({'A': A, 'B': B, 'tan_idx': idx, 'tan': t, 'C': C, 'W': W,
           'S1_rad': s1, 'S1_deg': math.degrees(s1), 'S2_rad': s2, 'S2_deg': math.degrees(s2),
           'S3': trunc(4 * W + 0.5)}, open('_r264/m43_sim.json', 'w'), indent=1)
