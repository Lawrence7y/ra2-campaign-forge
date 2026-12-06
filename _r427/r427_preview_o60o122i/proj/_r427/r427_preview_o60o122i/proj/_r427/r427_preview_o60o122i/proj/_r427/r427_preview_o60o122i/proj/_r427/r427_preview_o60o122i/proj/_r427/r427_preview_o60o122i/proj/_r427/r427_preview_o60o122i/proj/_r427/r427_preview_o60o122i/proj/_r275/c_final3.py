# c_final3.py -- A6 closure: backward base-register resolution on RD-validated stream, all sites
import struct, json, re
from collections import defaultdict, Counter, deque
import capstone
from capstone import CS_ARCH_X86, CS_MODE_32
import pefile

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

C = json.load(open('_r275/c_census.json'))
COLSET = set(x[0] for x in C['COLS'])
VTSET = set(C['VT'])
NAME = {x[0]: x[2] for x in C['COLS']}
def off_of(vt):
    c = dw(vt - 4)
    return dw(c + 4) if c in COLSET else None

md = capstone.Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
md.syntax = capstone.CS_OPT_SYNTAX_INTEL

pe = pefile.PE(IMG, fast_load=True)
seeds = {pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint}
for i in range(TX_RAW, TX_RAW + TX_LEN - 5):
    if B[i] in (0xE8, 0xE9):
        rel = struct.unpack_from('<i', B, i + 1)[0]
        t = TX_VA + (i - TX_RAW) + 5 + rel
        if TX_VA <= t < TX_END:
            seeds.add(t)
for v in VTSET:
    j = 0
    while j <= 400:
        f = dw(v + 4 * j)
        if f is None or not (TX_VA <= f < TX_END):
            break
        seeds.add(f)
        j += 1

seen = bytearray(TX_LEN)
insmap = {}
work = deque(sorted(seeds))
while work:
    va = work.popleft()
    while TX_VA <= va < TX_END and not seen[va - TX_VA]:
        o = TX_RAW + (va - TX_VA)
        ins = next(md.disasm(B[o:o + 16], va, count=1), None)
        if ins is None:
            break
        seen[va - TX_VA] = ins.size
        insmap[va] = (ins.size, ins.mnemonic, ins.op_str)
        mn, ops = ins.mnemonic, ins.op_str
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
print('RD: %d instructions, %d/%d bytes (%.1f%%)' % (len(insmap), sum(seen), TX_LEN, 100.0 * sum(seen) / TX_LEN))

# store sites from the validated map
stores = []
for va, (sz, mn, ops) in insmap.items():
    if mn not in ('mov', 'movl'):
        continue
    m = re.match(r'^(?:dword ptr )?\[([a-z]{2,3})(?: \+ (0x[0-9a-f]+))?\], (0x[0-9a-f]+)$', ops)
    if m:
        stores.append((va, m.group(1), int(m.group(2), 16) if m.group(2) else 0, int(m.group(3), 16)))
vst = [s for s in stores if s[3] in VTSET]
print('A6 RD-validated VT stores = %d ; distinct VTs = %d' % (len(vst), len(set(s[3] for s in vst))))
ex = [s for s in vst if s[2] == off_of(s[3])]
print('A6 disp==off = %d / %d = %.1f%%' % (len(ex), len(vst), 100.0 * len(ex) / len(vst)))

def findpre(va, reg, maxback=40):
    """walk back within the block over RD-validated contiguous instructions"""
    cur = va
    got = None
    for _ in range(maxback):
        prev = None
        for d in range(1, 16):
            a = cur - d
            if a in insmap and a + insmap[a][0] == cur:
                prev = a
                break
        if prev is None:
            return ('gap', 0)
        sz, mn, ops = insmap[prev]
        if mn in ('ret', 'int3', 'hlt') or mn.startswith('j') or mn == 'call':
            return ('barrier', 0)
        m = re.match(r'^%?([a-z]{2,3}), \[([a-z]{2,3})(?: \+ (0x[0-9a-f]+))?\]$', ops)
        if mn == 'lea' and m and m.group(1) == reg:
            return ('lea', int(m.group(3), 16) if m.group(3) else 0)
        m = re.match(r'^(0x[0-9a-f]+), %?([a-z]{2,3})$', ops)
        if mn in ('add', 'sub') and m and m.group(2) == reg:
            v = int(m.group(1), 16)
            return (mn, v if mn == 'add' else -v)
        if mn.startswith('mov') and re.search(r',\s*%?' + reg + r'$', ops):
            return ('redef', 0)
        cur = prev
    return ('none', 0)

ok2 = []
bad2 = []
for s in vst:
    if s[2] == off_of(s[3]):
        continue
    k, d = findpre(s[0], s[1])
    if k in ('lea', 'add', 'sub') and (s[2] + d == off_of(s[3]) or s[2] - d == off_of(s[3])):
        ok2.append((s, k, d))
    else:
        bad2.append((s, k, d))
print()
print('A6 non-exact sites = %d ; explained by pre-offsetted base register = %d ; unexplained = %d' % (
    len(vst) - len(ex), len(ok2), len(bad2)))
print('A6 pre-offset evidence (site, base, disp, lea/add, imm, off, classname):')
for s, k, d in sorted(ok2, key=lambda x: x[0][0]):
    print('   0x%x base=%%%s disp=%d  %s=%d  imm=0x%x off=%d  %s' % (
        s[0], s[1], s[2], k, d, s[3], off_of(s[3]), (NAME.get(dw(s[3] - 4)) or '?')))
print('A6 unexplained detail:')
for s, k, d in sorted(bad2, key=lambda x: x[0][0]):
    print('   0x%x base=%%%s disp=%d %s=%d imm=0x%x off=%d %s' % (
        s[0], s[1], s[2], k, d, s[3], off_of(s[3]), (NAME.get(dw(s[3] - 4)) or '?')))
stv = set(s[3] for s in vst)
oks = set(s[3] for s in ex) | set(s[3] for s, _, _ in ok2)
print()
print('A6 VT-level: stored=%d ; law-consistent=%d ; violators=%d ; never stored=%d' % (
    len(stv), len(oks & stv), len(stv - oks), 1214 - len(stv)))
print('A6 remaining violators: %s' % [(hex(v), (NAME.get(dw(v - 4)) or '?')[:36], off_of(v)) for v in sorted(stv - oks)])
