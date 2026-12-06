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
def U(va): return struct.unpack('<I', rd(va, 4))[0]
def F(va): return struct.unpack('<f', rd(va, 4))[0]

# --- reimplementation of 0x4cac40 straight from the instruction sequence ---
TAB = 0x8650bc
def fast_sqrt(x):
    if x == 0.0: return 0.0
    if x < 0.0: x = -x
    b = struct.unpack('<I', struct.pack('<f', x))[0]
    m = b & 0x7fffff
    e = (b >> 23) - 0x7f
    if e & 1: m |= 0x800000
    e >>= 1
    m >>= 10
    v = U(TAB + 4 * m) + ((e + 0x7f) << 23)
    return struct.unpack('<f', struct.pack('<I', v & 0xffffffff))[0]

tests = [131072.0, 65536.0, 2.0, 1.0, 0.5, 1000000.0, 1e-6, 7.0]
print('--- fast_sqrt (0x4cac40) vs math.sqrt')
for t in tests:
    print('   sqrt(%g) algo=%.9g math=%.9g  rel_err=%.2e' % (t, fast_sqrt(t), math.sqrt(t),
          abs(fast_sqrt(t) - math.sqrt(t)) / math.sqrt(t)))
# negative control: claim "0x4cac40 is a clamp to 0.0" would predict the same result for all inputs
print('   negative control (all-equal would mean clamp, not sqrt):',
      len({round(fast_sqrt(t), 6) for t in tests}) == len(tests))

# --- full record-0 pipeline replay with the verified helper semantics ---
PI180 = struct.unpack('<d', rd(0x7e1700, 8))[0]
A = PI180 * 90.0
B = PI180 * 60.0
K = struct.unpack('<d', rd(0x7e8970, 8))[0]
C = fast_sqrt(2.0 * (256.0 ** 2))
def tanL(x):
    i = int(x * K) & 0x80000fff
    return F(0x85d0a4 + 4 * i), i
def atanL(x):
    i = int(x / 0.024413354694843292)
    if abs(i) >= 0x1001:
        return math.copysign(math.pi / 2, x), None
    return math.copysign(F(0x8610b4 + 4 * abs(i)), x), abs(i)
t, ti = tanL(A - B)
W = int(t * C * 0.5)
s1, i1 = atanL(W / 256.0)
s2, i2 = atanL(2.0 * W / C)
print('--- replay: A=%.9f B=%.9f A-B=%.9f' % (A, B, A - B))
print('   tan table idx=%d tan=%.9f  C=%.6f  W=%d' % (ti, t, C, W))
print('   S1 atan(W/256)=%.6f deg (idx %d)' % (math.degrees(s1), i1))
print('   S2 atan(2W/C)=%.6f deg (idx %d)' % (math.degrees(s2), i2))
print('   S3 trunc(4W+0.5)=%d' % int(4 * W + 0.5))
print('   check 2W/C=%.9f vs tan(A-B)=%.9f  rel=%.2e'
      % (2 * W / C, math.tan(A - B), abs(2 * W / C - math.tan(A - B)) / math.tan(A - B)))
json.dump({'fast_sqrt': {str(t): fast_sqrt(t) for t in tests}, 'W': W, 'C': C,
           'S1_deg': math.degrees(s1), 'S2_deg': math.degrees(s2)}, open('_r264/m44.json', 'w'), indent=1)
