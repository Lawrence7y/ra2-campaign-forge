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
def D(va): return struct.unpack('<d', rd(va, 8))[0]
def I(x): return x if isinstance(x, int) else int(str(x), 16)
TX = secs[0]; TBASE, TVS, TPR, TRS = TX[1], TX[2], TX[3], TX[4]
raw = data[TPR:TPR + TRS]; N = len(raw)
pat = re.compile(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s+\t(.*)$')
ins = []
for ln in open('/tmp/text_r264_a.txt', errors='replace'):
    m = pat.match(ln)
    if m: ins.append((int(m.group(1), 16), m.group(3).strip()))
ins.sort(); A = [a for a, _ in ins]
def mnem(t): return t.split()[0] if t else ''
fstarts = set()
for i in range(len(ins) - 1):
    if mnem(ins[i][1]) in ('ret', 'int3'):
        j = i + 1
        while j < len(ins) and mnem(ins[j][1]) in ('nop', 'int3'): j += 1
        if j < len(ins): fstarts.add(ins[j][0])
fsl = sorted(fstarts); fidx = {f: i for i, f in enumerate(fsl)}
def body(f):
    k = fidx[f]; end = fsl[k + 1] if k + 1 < len(fsl) else TBASE + N
    return [ins[j][1] for j in range(bisect.bisect_left(A, f), bisect.bisect_left(A, end))]

blk = json.load(open('_r264/m46_blocks.json'))
b0 = [I(x) for x in blk['block0']]
# e8/e9 caller census for block-0 functions
callers = collections.defaultdict(list)
for i in range(N - 4):
    if raw[i] in (0xe8, 0xe9):
        t = TBASE + i + 5 + struct.unpack_from('<i', raw, i + 1)[0]
        callers[t].append(TBASE + i)
t1 = struct.unpack('<%dI' % ((0x815da0 - 0x812004) // 4), rd(0x812004, 0x815da0 - 0x812004))
t2 = struct.unpack('<4I', rd(0x815dac, 16))
order = {}
for i, v in enumerate(list(t1) + list(t2)): order.setdefault(v, i)
print('block-0 functions: startup membership + caller counts')
rows = []
for f in b0:
    cs = callers.get(f, [])
    rows.append((f, order.get(f), len(cs), ['%08x' % c for c in cs[:3]]))
    print('  %08x startupIdx=%-5s callers=%d %s' % (f, order.get(f), len(cs), ['%08x' % c for c in cs[:3]]))
nz = [r for r in rows if r[2]]
print('block-0 funcs with >=1 e8/e9 caller: %d / %d' % (len(nz), len(rows)))
# startup index contiguity of block 0
ii = sorted(order[f] for f in b0 if f in order)
print('block-0 startup indices: n=%d min=%d max=%d span=%d contiguous=%s'
      % (len(ii), min(ii), max(ii), max(ii) - min(ii) + 1, max(ii) - min(ii) + 1 == len(ii)))

# ---- block-0 arithmetic: reproduce each slot value from constants only ----
def f32(x): return struct.unpack('<f', struct.pack('<f', x))[0]
def fast_sqrt(x):
    b = struct.unpack('<I', struct.pack('<f', float(x)))[0]
    m = b & 0x7fffff; e = ((b >> 23) & 0xff) - 0x7f
    if e & 1: m |= 0x800000
    e >>= 1; m >>= 10
    v = struct.unpack('<I', rd(0x8650bc + 4 * m, 4))[0] + ((e + 0x7f) << 23)
    return struct.unpack('<f', struct.pack('<I', v & 0xffffffff))[0]
PI = D(0x7e1700)
C = fast_sqrt(D(0x7e1708) * D(0x7e1710) * D(0x7e1710))
Aq = PI * D(0x7e1730)
Bq = PI * D(0x7e1728)
vals = {
    '0x87e1a0 (C)': C,
    '0x87e280 (C/60)': C / D(0x7e16f8),
    '0x87e268 (1/(C/60))': D(0x7e1718) / (C / D(0x7e16f8)),
    '0x87e260 (pi/180*45)': PI * D(0x7e1720),
    '0x87e1a8 (B=pi/180*60)': Bq,
    '0x87e190 (A=pi/180*90)': Aq,
    'sqrt2*256': 256 * (2 ** 0.5),
}
for k, v in vals.items(): print('  %-26s = %.12g' % (k, v))
import math
ti = int((Aq - Bq) * D(0x7e8970)) & 0x80000fff
t = struct.unpack('<f', rd(0x85d0a4 + 4 * ti, 4))[0]
W = int(t * C * 0.5)
print('  W(0x87e288) = %d ; 4W+0.5 -> %d (0x87e27c) ; 2W=%d (0x87e248 via atan)'
      % (W, int(4 * W + 0.5), 2 * W))
print('  sanity: tan(30)=%.9f  (A-B)=%.9f  2W/C=%.9f  rel.err=%.2e'
      % (math.tan(math.pi / 6), Aq - Bq, 2 * W / C, abs(2 * W / C - math.tan(Aq - Bq)) / math.tan(Aq - Bq)))
json.dump({'block0_callers': [['%08x' % r[0], r[1], r[2], r[3]] for r in rows],
           'block0_startup_span': [min(ii), max(ii), max(ii) - min(ii) + 1],
           'C': C, 'W': W}, open('_r264/m47.json', 'w'), indent=1)
