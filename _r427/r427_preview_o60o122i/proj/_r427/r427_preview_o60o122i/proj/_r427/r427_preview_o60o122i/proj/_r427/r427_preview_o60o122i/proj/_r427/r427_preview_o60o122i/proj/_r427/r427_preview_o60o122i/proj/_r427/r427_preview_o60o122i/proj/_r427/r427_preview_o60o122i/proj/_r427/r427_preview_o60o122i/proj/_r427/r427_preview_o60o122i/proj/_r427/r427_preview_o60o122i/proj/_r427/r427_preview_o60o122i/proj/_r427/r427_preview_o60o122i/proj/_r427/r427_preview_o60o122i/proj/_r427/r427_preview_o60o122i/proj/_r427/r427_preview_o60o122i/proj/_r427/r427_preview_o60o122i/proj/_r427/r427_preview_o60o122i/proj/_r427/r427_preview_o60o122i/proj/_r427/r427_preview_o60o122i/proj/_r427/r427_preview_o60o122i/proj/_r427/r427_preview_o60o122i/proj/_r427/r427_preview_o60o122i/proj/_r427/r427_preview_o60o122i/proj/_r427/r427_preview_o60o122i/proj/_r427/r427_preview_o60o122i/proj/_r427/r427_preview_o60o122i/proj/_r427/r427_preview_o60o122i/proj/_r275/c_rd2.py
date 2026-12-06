# c_rd2.py -- memory-lean recursive descent; A7 full + A6 context dump for every off-by-4 site
import struct, json, re
from collections import defaultdict, Counter, deque
import capstone
from capstone import CS_ARCH_X86, CS_MODE_32

IMG = 'ra2bench/gamemd.exe'
B = open(IMG, 'rb').read()
SECS = [('.text', 0x401000, 0x3df38d, 0x1000, 0x3e0000),
        ('.rdata', 0x7e1000, 0x30074, 0x3e1000, 0x31000),
        ('.data', 0x812000, 0x367be4, 0x412000, 0x6c000),
        ('.rsrc', 0xb7a000, 0x18128, 0x47e000, 0x19000),
        ('.detour', 0xb93000, 0x2718, 0x497000, 0x3000)]
TX_VA, TX_RAW, TX_LEN = 0x401000, 0x1000, 0x3df38d
TX_END = TX_VA + TX_LEN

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

def cstr(va):
    nm, o = sec_of(va)
    if o is None:
        return None
    e = B.find(b'\0', o, o + 300)
    try:
        return B[o:e].decode('ascii')
    except Exception:
        return None

C = json.load(open('_r275/c_census.json'))
COLS = [tuple(x) for x in C['COLS']]
COLSET = set(x[0] for x in COLS)
VTSET = set(C['VT'])
NAME = {x[0]: x[2] for x in COLS}
def off_of(vt):
    c = dw(vt - 4)
    return dw(c + 4) if c in COLSET else None

md = capstone.Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

seen = bytearray(TX_LEN)          # 1 byte per text address
seeds = set()
import pefile
pe = pefile.PE(IMG, fast_load=True)
seeds.add(pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint)
for i in range(TX_RAW, TX_RAW + TX_LEN - 5):
    if B[i] in (0xE8, 0xE9):
        rel = struct.unpack_from('<i', B, i + 1)[0]
        tgt = TX_VA + (i - TX_RAW) + 5 + rel
        if TX_VA <= tgt < TX_END:
            seeds.add(tgt)
for v in VTSET:
    j = 0
    while j <= 400:
        f = dw(v + 4 * j)
        if f is None or not (TX_VA <= f < TX_END):
            break
        seeds.add(f)
        j += 1

stores = []            # (va, base_reg, disp, imm)
immops = defaultdict(list)   # imm value -> [site]
nins = 0
work = deque(sorted(seeds))
while work:
    va = work.popleft()
    while TX_VA <= va < TX_END and not seen[va - TX_VA]:
        o = TX_RAW + (va - TX_VA)
        ins = next(md.disasm(B[o:o + 16], va, count=1), None)
        if ins is None:
            break
        nins += 1
        seen[va - TX_VA] = ins.size
        mn, ops = ins.mnemonic, ins.op_str
        # --- collect 32-bit immediates outside memory operands ---
        outside = re.sub(r'\[[^\]]*\]', '', ops)
        for tok in re.findall(r'0x([0-9a-f]{4,8})', outside):
            v = int(tok, 16)
            if v in VTSET:
                immops[v].append(va)
        # --- collect mov-imm-to-memory ---
        if mn in ('mov', 'movl'):
            m = re.match(r'^(?:dword ptr )?\[([a-z]{2,3})(?: \+ (0x[0-9a-f]+))?\], (0x[0-9a-f]+)$', ops)
            if m:
                stores.append((va, m.group(1), int(m.group(2), 16) if m.group(2) else 0, int(m.group(3), 16)))
        nxt = va + ins.size
        if mn.startswith('j') and mn != 'jmp':
            m = re.match(r'^0x([0-9a-f]+)$', ops)
            if m:
                t = int(m.group(1), 16)
                if TX_VA <= t < TX_END:
                    work.append(t)
            va = nxt
            continue
        if mn == 'jmp':
            m = re.match(r'^0x([0-9a-f]+)$', ops)
            if m:
                t = int(m.group(1), 16)
                if TX_VA <= t < TX_END:
                    work.append(t)
            break
        if mn in ('ret', 'retq', 'int3', 'hlt', 'iret', 'iretd'):
            break
        va = nxt
cov = sum(seen)
print('RD: instructions=%d ; text bytes covered=%d / %d (%.1f%%) ; work exhausted' % (
    nins, cov, TX_LEN, 100.0 * cov / TX_LEN))

vst = [s for s in stores if s[3] in VTSET]
print('A6: mov-imm-to-mem sites=%d ; VT sites=%d ; distinct VTs=%d' % (len(stores), len(vst), len(set(s[3] for s in vst))))
ex = [s for s in vst if s[2] == off_of(s[3])]
print('A6: disp==COL.offset : %d / %d = %.1f%%' % (len(ex), len(vst), 100.0 * len(ex) / len(vst)))
nz = [s for s in vst if off_of(s[3]) != 0]
nzx = [s for s in nz if s[2] == off_of(s[3])]
print('A6: non-zero-offset vtable stores=%d ; exact=%d ; not-exact=%d' % (len(nz), len(nzx), len(nz) - len(nzx)))
stv = set(s[3] for s in vst)
okv = set(s[3] for s in ex)
print('A6 VT-level: stored=%d exact=%d never-stored=%d' % (len(stv), len(okv), len(VTSET - stv)))

# ---- A7 ----
SYM = json.load(open('out/reverse/symbols.json'))['classes']
SYMVT = set(int(r['vtable_va'], 16) for r in SYM.values() if r.get('vtable_va'))
SECOND = sorted(VTSET - SYMVT)
h = [v for v in SECOND if v in immops]
print()
print('A7: secondary VTs referenced by a 32-bit immediate = %d / %d ; total sites=%d' % (
    len(h), len(SECOND), sum(len(immops[v]) for v in h)))
print('A7 misses: %s' % [(hex(v), NAME.get(dw(v - 4), '?')) for v in SECOND if v not in immops])
print('A7 contrast symbols VTs referenced = %d / %d ; sites=%d' % (
    sum(1 for v in SYMVT if v in immops), len(SYMVT), sum(len(immops[v]) for v in SYMVT)))
import random
random.seed(275)
def ctl(lo, hi, n=260):
    out, t = [], 0
    while len(out) < n and t < n * 80:
        t += 1
        va = lo + 4 * random.randrange(0, (hi - lo) // 4)
        if va in VTSET or dw(va) in COLSET:
            continue
        out.append(va)
    return len(out), sum(1 for v in out if v in immops)
for nm, lo, hi in (('.rdata', 0x7e1000, 0x7e1000 + 0x30000), ('.data', 0x812000, 0x812000 + 0x6c000)):
    n, k = ctl(lo, hi)
    print('A7 CONTROL %d random %s addrs with a $imm reference : %d (%.1f%%)' % (n, nm, k, 100.0 * k / n))
# control: how many *aliased* (.rdata COL / type_info / vtable) vs plain data
print('A7 CONTROL5 frequency of any given 32-bit constant as $imm in validated code: '
      'mean per-address hit prob = %.4f%%' % (100.0 * len(set(v for v in immops)) / (1 << 24)))

# ---- A6: context dump for not-exact non-zero-offset sites ----
print()
print('=== A6 context for every non-exact non-zero-offset store (backward 8 instructions) ===')
ins_at = {}
for va, (sz, mn, ops) in ():
    pass
# rebuild linear map of validated bytes for backward display
val_va = [va for va in range(TX_VA, TX_END) if seen[va - TX_VA]]
def back(va, n=8):
    out = []
    i = val_va.index(va) if va in ins_at else None
    # walk backwards over validated instruction starts
    pos = None
    lo, hi = 0, len(val_va) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if val_va[mid] == va:
            pos = mid
            break
        if val_va[mid] < va:
            lo = mid + 1
        else:
            hi = mid - 1
    if pos is None:
        return []
    j = pos - 1
    cur = va
    while j >= 0 and len(out) < n:
        a = val_va[j]
        if a + seen[a - TX_VA] == cur:
            ins = next(md.disasm(B[TX_RAW + a - TX_VA: TX_RAW + a - TX_VA + 16], a, count=1), None)
            if ins:
                out.append((a, ins.mnemonic + ' ' + ins.op_str))
                cur = a
        j -= 1
    return list(reversed(out))
cnt = 0
for s in sorted(nz, key=lambda x: x[0]):
    if s[2] == off_of(s[3]):
        continue
    cnt += 1
    if cnt > 8:
        break
    print('--- 0x%x  disp=%d imm=0x%x off=%d %s' % (s[0], s[2], s[3], off_of(s[3]), NAME.get(dw(s[3] - 4), '?')))
    for a, t in back(s[0], 8):
        print('     0x%x  %s' % (a, t))
    ins = next(md.disasm(B[TX_RAW + s[0] - TX_VA: TX_RAW + s[0] - TX_VA + 16], s[0], count=1), None)
    print('   >>0x%x  %s' % (s[0], ins.mnemonic + ' ' + ins.op_str if ins else '?'))
json.dump({'vst': vst}, open('_r275/c_vst2.json', 'w'))
