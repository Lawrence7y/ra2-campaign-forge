# c_rd.py -- recursive-descent validated instruction set, then A6/A7 re-measured on validated code only
import struct, json, re
from collections import defaultdict, Counter, deque
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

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

from capstone import CS_OPT_SYNTAX_INTEL
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
md.syntax = CS_OPT_SYNTAX_INTEL

# --- seed set: PE entry point, exported/direct call targets, and every E8/E9 rel32 target ---
pe_eip = struct.unpack_from('<I', B, 0x1000 - 0x1000 + 0x3c)[0] if False else None
import pefile
pe = pefile.PE(IMG, fast_load=True)
entry = pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint
print('PE entry VA = 0x%x' % entry)
seeds = set([entry])
ncall = 0
for i in range(TX_RAW, TX_RAW + TX_LEN - 5):
    op = B[i]
    if op in (0xE8, 0xE9):
        rel = struct.unpack_from('<i', B, i + 1)[0]
        tgt = (TX_VA + (i - TX_RAW)) + 5 + rel
        if TX_VA <= tgt < TX_END:
            seeds.add(tgt)
            ncall += 1
print('E8/E9 direct-call/jmp targets inside .text = %d (distinct %d)' % (ncall, len(seeds)))

for v in VTSET:
    j = 0
    while True:
        f = dw(v + 4 * j)
        if f is None or not (TX_VA <= f < TX_END):
            break
        seeds.add(f)
        j += 1
        if j > 400:
            break
print('seeds after adding vtable entries = %d' % len(seeds))

# --- recursive descent ---
code = {}                      # va -> (size, mnemonic, op_str)
work = deque(sorted(seeds))
CAP = 900000
while work and len(code) < CAP:
    va = work.popleft()
    while TX_VA <= va < TX_END and va not in code:
        off = TX_RAW + (va - TX_VA)
        ins = next(md.disasm(B[off:off + 16], va, count=1), None)
        if ins is None:
            break
        code[va] = (ins.size, ins.mnemonic, ins.op_str)
        mn, ops = ins.mnemonic, ins.op_str
        nxt = va + ins.size
        if mn.startswith('j') and mn not in ('jmp',):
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
print('validated instructions = %d (cap %d) ; queue exhausted=%s' % (len(code), CAP, not work))
cov = len(code) * 1.0
print('text bytes covered approx = %d / %d' % (sum(v[0] for v in code.values()), TX_LEN))

# --- A6 on validated code only ---
stores = []
for va, (sz, mn, ops) in code.items():
    if mn not in ('mov', 'movl'):
        continue
    m = re.match(r'^(?:dword ptr )?\[([a-z]{3})(?: \+ (0x[0-9a-f]+))?\], (0x[0-9a-f]+)$', ops)
    if not m:
        continue
    stores.append((va, m.group(1), int(m.group(2), 16) if m.group(2) else 0, int(m.group(3), 16)))
vst = [s for s in stores if s[3] in VTSET]
print()
print('A6 (validated code): mov $imm,disp(reg) sites=%d ; VT sites=%d ; distinct VTs=%d' % (
    len(stores), len(vst), len(set(s[3] for s in vst))))
ex = [s for s in vst if s[2] == off_of(s[3])]
print('A6 (validated): disp == COL.offset : %d / %d = %.1f%%' % (len(ex), len(vst), 100.0 * len(ex) / len(vst)))
nz = [s for s in vst if off_of(s[3]) != 0]
nzx = [s for s in nz if s[2] == off_of(s[3])]
print('A6 (validated): sites writing a NON-ZERO offset vtable = %d ; exact = %d ; not exact = %d' % (
    len(nz), len(nzx), len(nz) - len(nzx)))
print('A6 (validated): not-exact non-zero-offset sites:')
for s in sorted(nz, key=lambda x: x[0]):
    if s[2] != off_of(s[3]):
        print('   0x%x disp=%d imm=0x%x off=%d %s' % (s[0], s[2], s[3], off_of(s[3]), (NAME.get(dw(s[3] - 4)) or '?')))
stv = set(s[3] for s in vst)
okv = set(s[3] for s in ex)
print('A6 (validated) VT-level: stored=%d exact=%d never-stored=%d' % (len(stv), len(okv), len(VTSET - stv)))
print('A6 (validated) stored-but-never-exact = %d : %s' % (
    len(stv - okv), [NAME.get(dw(v - 4), '?')[:30] for v in sorted(stv - okv)][:20]))

# --- A7 on validated code only ---
immref = defaultdict(list)
for va, (sz, mn, ops) in code.items():
    for tok in re.findall(r'(?<![0-9a-fx])0x([0-9a-f]+)', ops.split('[')[0] if '[' in ops else ops):
        v = int(tok, 16)
        if v in VTSET:
            immref[v].append(va)
            break
SYM = json.load(open('out/reverse/symbols.json'))['classes']
SYMVT = set(int(r['vtable_va'], 16) for r in SYM.values() if r.get('vtable_va'))
SECOND = sorted(VTSET - SYMVT)
h = [v for v in SECOND if v in immref]
print()
print('A7 (validated code): secondary VTs with a $imm reference = %d / %d ; sites = %d' % (
    len(h), len(SECOND), sum(len(immref[v]) for v in h)))
print('A7 (validated code): secondary VTs with NO $imm reference: %s' % [(hex(v), NAME.get(dw(v - 4), '?')) for v in SECOND if v not in immref])
print('A7 (validated code): symbols VT with $imm reference = %d / %d' % (sum(1 for v in SYMVT if v in immref), len(SYMVT)))
# control: any-addressed-imm random .rdata / .data
import random
random.seed(275)
def ctl(lo, hi, n=260):
    out, t = [], 0
    while len(out) < n and t < n * 60:
        t += 1
        va = lo + 4 * random.randrange(0, (hi - lo) // 4)
        if va in VTSET or dw(va) in COLSET:
            continue
        out.append(va)
    return len(out), sum(1 for v in out if v in immref)
for nm, lo, hi in (('.rdata', 0x7e1000, 0x7e1000 + 0x30000), ('.data', 0x812000, 0x812000 + 0x6c000),
                   ('.text', 0x401000, 0x401000 + 0x3df000)):
    n, k = ctl(lo, hi)
    print('A7 CONTROL %d random %s addrs with $imm reference in validated .text : %d (%.1f%%)' % (n, nm, k, 100.0 * k / n))
json.dump({'vst': vst}, open('_r275/c_vst.json', 'w'))
