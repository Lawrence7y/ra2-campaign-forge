import json, re, struct, collections, bisect, pefile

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
def DBL(va): return struct.unpack('<d', rd(va, 8))[0]
def D32(va): return struct.unpack('<I', rd(va, 4))[0]
def F32(va): return struct.unpack('<f', rd(va, 4))[0]
def I(x): return x if isinstance(x, int) else int(str(x), 16)

# --- 1. helper bodies ---
def dump(lo, hi, tag):
    out = []
    for ln in open('/tmp/text_r264_a.txt', errors='replace'):
        m = re.match(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s+\t(.*)$', ln)
        if not m: continue
        a = int(m.group(1), 16)
        if lo <= a < hi:
            out.append('   %08x  %-22s %s' % (a, m.group(2), m.group(3)))
    print('=== %s [%08x,%08x)' % (tag, lo, hi))
    for x in out: print(x)
    return out
dump(0x4cac40, 0x4cacf0, 'clamp-helper 0x4cac40')
dump(0x7c8fb0, 0x7c90e0, 'two-arg FPU helper 0x7c8fb0')
print('--- constants')
for va in (0x7e1748, 0x7e1718, 0x7e1720, 0x7e1708, 0x7e1710, 0x7e1700):
    print('   %08x  dbl=%r  f32=%r  u32=%08x' % (va, DBL(va), F32(va), D32(va)))
# signature ops in helper
body = []
for ln in open('/tmp/text_r264_a.txt', errors='replace'):
    m = re.match(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s+\t(.*)$', ln)
    if not m: continue
    a = int(m.group(1), 16)
    if 0x7c8fb0 <= a < 0x7c9200:
        body.append(m.group(3).strip())
for sig in ('fyl2x', 'f2xm1', 'fscale', 'fpatan', 'fsqrt', 'fprem', 'frndint', 'fxtract', 'fyl2xp1'):
    n = sum(1 for t in body if t.startswith(sig))
    print('   helper op %-8s count=%d' % (sig, n))

# --- 2. hypothesis test: C = 2*pow(256,2) vs 2*atan2(256,2) ---
import math
cands = {'2*pow(256,2)': 2 * (256.0 ** 2), '2*atan2(256,2)': 2 * math.atan2(256, 2),
         '2*sqrt(256)': 2 * math.sqrt(256.0), '2*log2(256)': 2 * math.log2(256.0),
         '2*pow(2,256)': 2 * (2.0 ** 256) if False else float('inf')}
for k, v in cands.items():
    W = int(math.tan(math.pi / 6) * v / 2) if v == v and v != float('inf') else None
    print('   cand C=%-16s -> W=int(tan30*C/2)=%s' % (k, W))
print('   16.16 reading: int(tan30*65536) = %d' % int(math.tan(math.pi / 6) * 65536))
print('   exact tan(30deg)=%r  tan(pi/6)*65536=%r' % (math.tan(math.pi / 6), math.tan(math.pi / 6) * 65536))
