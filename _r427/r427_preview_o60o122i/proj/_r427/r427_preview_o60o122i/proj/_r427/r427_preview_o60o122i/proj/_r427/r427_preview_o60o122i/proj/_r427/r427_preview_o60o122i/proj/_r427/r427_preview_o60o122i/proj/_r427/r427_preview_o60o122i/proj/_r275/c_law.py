# c_law.py -- A6 slot-displacement law, A7 immediate-reference test, A8 .detour bytes
# strategy: chunked linear disasm (<=64KB), no detail=True, streamed.
import struct, json, re
from collections import defaultdict, Counter
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

IMG = 'ra2bench/gamemd.exe'
B = open(IMG, 'rb').read()
SECS = [('.text', 0x401000, 0x3df38d, 0x1000, 0x3e0000),
        ('.rdata', 0x7e1000, 0x30074, 0x3e1000, 0x31000),
        ('.data', 0x812000, 0x367be4, 0x412000, 0x6c000),
        ('.rsrc', 0xb7a000, 0x18128, 0x47e000, 0x19000),
        ('.detour', 0xb93000, 0x2718, 0x497000, 0x3000)]

def sec_of(va):
    for nm, base, vsz, raw, rsz in SECS:
        if base <= va < base + vsz:
            if va - base + 4 > rsz:
                return nm, None
            return nm, raw + (va - base)
    return None, None

def dw(va):
    nm, o = sec_of(va)
    if o is None or o + 4 > len(B):
        return None
    return struct.unpack_from('<I', B, o)[0]

C = json.load(open('_r275/c_census.json'))
COLS = set(x[0] for x in C['COLS'])
COLNAME = {x[0]: x[2] for x in C['COLS']}
VT = C['VT']
VTSET = set(VT)
SYM = json.load(open('out/reverse/symbols.json'))['classes']
SYMVT = set(int(r['vtable_va'], 16) for r in SYM.values() if r.get('vtable_va'))
SECOND = VTSET - SYMVT
print('A7 setup: measured VT=%d symbols VT=%d secondary=%d' % (len(VTSET), len(SYMVT), len(SECOND)))

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

TEXT_VA, TEXT_RAW, TEXT_LEN = 0x401000, 0x1000, 0x3df38d
CH = 0x10000

re_mem = re.compile(r'^dword ptr \[([a-z]{3})(?: \+ (0x[0-9a-f]+|\d+))?\], (0x[0-9a-f]+)$')
re_lea = re.compile(r'^([a-z]{3}), \[([a-z]{3})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
re_regimm = re.compile(r'^([a-z]{3}), (0x[0-9a-f]+|\d+)$')
BRK = {'ret', 'jmp', 'ljmp', 'int3', 'iret', 'hlt', 'nop'}

stores = []        # (site_va, basereg, disp, imm)
imm_sites = []     # (site_va, imm)  any 32-bit imm operand == some VT
all_imm_refs = defaultdict(list)

def num(s):
    return int(s, 16) if s.startswith('0x') else int(s)

for off in range(0, TEXT_LEN, CH):
    n = min(CH, TEXT_LEN - off)
    blob = B[TEXT_RAW + off: TEXT_RAW + off + n]
    start = TEXT_VA + off
    delta = {}
    for (va, size, mn, ops) in md.disasm_lite(blob, start):
        if mn in BRK or mn.startswith('j'):
            delta = {}
            continue
        # track register deltas (pre-added base register)
        m = re_lea.match(ops)
        if m and mn == 'lea':
            d, sb, ds = m.group(1), m.group(2), m.group(3)
            base = delta.get(sb, 0) if sb != 'esp' else 0
            delta[d] = base + (num(ds) if ds else 0)
            continue
        m = re_regimm.match(ops)
        if m and mn in ('add', 'sub', 'mov', 'xor', 'and', 'or'):
            d, v = m.group(1), num(m.group(2))
            if mn == 'add':
                delta[d] = delta.get(d, 0) + v
            elif mn == 'sub':
                delta[d] = delta.get(d, 0) - v
            elif mn == 'xor' and v == 0:
                delta[d] = 0
            else:
                delta[d] = 0
            continue
        # memory store of an immediate
        if mn == 'mov':
            m = re_mem.match(ops)
            if m:
                br, ds, im = m.group(1), m.group(2), num(m.group(3))
                disp = num(ds) if ds else 0
                stores.append((va, br, disp, im, delta.get(br, 0)))
                if im in VTSET:
                    all_imm_refs[im].append(va)
                continue
        # any immediate matching a VT anywhere else (push imm / mov reg,imm / cmp)
        for tok in re.findall(r'(0x[0-9a-f]{6,8})', ops):
            v = num(tok)
            if v in VTSET:
                all_imm_refs[v].append(va)
                imm_sites.append((va, v))
                break

print('A6 sweep: total mov-store-imm sites=%d ; distinct imm values=%d' % (len(stores), len(set(s[3] for s in stores))))
vstored = set(s[3] for s in stores if s[3] in VTSET)
print('A6 sweep: VTs stored at least once = %d / %d' % (len(vstored), len(VTSET)))

ok = []
bad = []
for (site, br, disp, im, d) in stores:
    if im not in VTSET:
        continue
    col = dw(im - 4)
    if col not in COLS:
        bad.append((site, disp, im, None, d, br))
        continue
    off_field = dw(col + 4)
    if disp == off_field:
        ok.append((site, disp, im, off_field, d, br))
    else:
        bad.append((site, disp, im, off_field, d, br))
print('A6 raw口径 disp(disp+0)==COL.offset : ok=%d bad=%d' % (len(ok), len(bad)))

# with base-register delta compensation
ok2, bad2 = 0, []
for (site, br, disp, im, d) in stores:
    if im not in VTSET:
        continue
    col = dw(im - 4)
    off_field = dw(col + 4) if col in COLS else None
    if disp + d == off_field:
        ok2 += 1
    else:
        bad2.append((site, br, disp, d, disp + d, im, off_field))
print('A6 delta-compensated disp : ok=%d bad=%d' % (ok2, len(bad2)))
bst = Counter((b[4], b[6]) for b in bad2)
print('A6 remaining bad (disp_eff -> offset) top: ' + str(bst.most_common(12)))
print('A6 remaining bad sample: ' + ' | '.join('%s: disp=%d d=%d eff=%d imm=0x%x off=%s' % (
    hex(b[0]), b[2], b[3], b[4], b[5], b[6]) for b in bad2[:10]))
# which VTs still unvalidated
badset = set(b[5] for b in bad2)
okset = set()
for (site, br, disp, im, d) in stores:
    if im in VTSET:
        col = dw(im - 4)
        if col in COLS and disp + d == dw(col + 4):
            okset.add(im)
print('A6 VT-level: satisfied=%d unsatisfied=%d unsatisfied_distinct=%d' % (len(okset), len(VTSET) - len(okset), len(badset)))
print('A6 unsatisfied VT names (up to 20): ' + str([COLNAME.get(dw(v - 4), '?') for v in sorted(badset)][:20]))
unref = [v for v in VTSET if v not in all_imm_refs]
print('A6 VTs never stored via mov: %d ; of those, never appearing as imm at all: %d' % (
    len(VTSET - vstored), len(unref)))

# ---- A7 ----
hit2 = sum(1 for v in SECOND if v in all_imm_refs)
print('A7 secondary VTs referenced by a 32-bit immediate in .text : %d / %d' % (hit2, len(SECOND)))
sites2 = sum(len(all_imm_refs[v]) for v in SECOND)
print('A7 total immediate reference sites for secondary VTs : %d' % sites2)
hitsym = sum(1 for v in SYMVT if v in all_imm_refs)
print('A7 (contrast) symbols.json VTs referenced : %d / %d' % (hitsym, len(SYMVT)))
# negative control: random non-vtable .rdata addresses
import random
random.seed(275)
pool = []
for _ in range(260):
    va = 0x7e1000 + 4 * random.randrange(0, 0x30000 // 4)
    if va in VTSET or dw(va) in COLS:
        continue
    pool.append(va)
h = sum(1 for v in pool if v in all_imm_refs)
print('A7 CONTROL %d random .rdata addrs referenced by imm in .text : %d (%.1f%%)' % (len(pool), h, 100.0 * h / max(1, len(pool))))
# stronger control: random addresses inside .data (non-code pointers)
pool2 = [0x812000 + 4 * random.randrange(0, 0x6c000 // 4) for _ in range(260)]
h2 = sum(1 for v in pool2 if v in all_imm_refs)
print('A7 CONTROL2 %d random .data addrs referenced by imm in .text : %d (%.1f%%)' % (len(pool2), h2, 100.0 * h2 / len(pool2)))
# control3: addresses of type_info names (definitely referenced) vs random
print('A7 CONTROL3 raw dword byte-scan vs disasm imm: count of secondary VTs whose LE dword occurs anywhere in .text = %d' % (
    sum(1 for v in SECOND if struct.pack('<I', v) in B[TEXT_RAW:TEXT_RAW + TEXT_LEN])))

# ---- A8 ----
pat = struct.pack('<I', 0x727444)
occ = []
i = B.find(pat)
while i >= 0:
    occ.append(i)
    i = B.find(pat, i + 1)
print('A8 image-wide occurrences of LE dword 0x727444 : %d at %s' % (len(occ), [hex(x) for x in occ]))
d_raw, d_va, d_vsz, d_rsz = 0x497000, 0xb93000, 0x2718, 0x3000
print('A8 those inside .detour (raw 0x%x..0x%x): %s' % (d_raw, d_raw + d_rsz, [hex(x) for x in occ if d_raw <= x < d_raw + d_rsz]))
print('A8 .detour fileoff of first occ = 0x%x -> RVA 0x%x VA 0x%x' % (occ[0], occ[0] - d_raw + d_va, occ[0] - d_raw + d_va) if occ else 'none')
print('A8 .detour first 16 bytes = ' + B[d_raw:d_raw + 16].hex(' '))
mz = B.find(b'MZ', d_raw, d_raw + d_rsz)
print('A8 MZ at fileoff 0x%x (expect 0x497040)' % mz)
e_lfanew = struct.unpack_from('<I', B, mz + 0x3c)[0]
print('A8 e_lfanew = 0x%x ; bytes at mz+e_lfanew = %s' % (e_lfanew, B[mz + e_lfanew:mz + e_lfanew + 4].hex(' ')))
print('A8 .detour bytes at +0x40..0x50 = ' + B[d_raw + 0x40:d_raw + 0x50].hex(' '))
# count MZ occurrences in whole image for completeness
mzc = []
i = B.find(b'MZ')
while i >= 0:
    mzc.append(i)
    i = B.find(b'MZ', i + 1)
print('A8 image-wide MZ occurrences: %d at %s' % (len(mzc), [hex(x) for x in mzc[:10]]))

json.dump({'stores': stores}, open('_r275/c_stores.json', 'w'))
print('done')
