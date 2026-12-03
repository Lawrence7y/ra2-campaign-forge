"""R295 round12 lead rule-D recomputation of audit precision claims. Read-only."""
import os, sys, re, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r295')
from lib295 import Corpus
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
FUNCS = [0x5d05f0, 0x5d0660, 0x5d06c0, 0x5d07e0, 0x5d07f0, 0x5d0ae0, 0x5d0d40, 0x5d1460]
AUDIT_END = {'0x5d07f0': 0x5d083f, '0x5d0ae0': 0x5d0b1b, '0x5d0d40': 0x5d0d7b, '0x5d1460': 0x5d149b}
CARD_END = {'0x5d07f0': 0x5d0836, '0x5d0ae0': 0x5d0b13, '0x5d0d40': 0x5d0d73, '0x5d1460': 0x5d1493}
P = F = 0
def chk(cond, label, detail=''):
    global P, F
    if cond: P += 1; print('PASS', label, detail)
    else: F += 1; print('FAIL', label, detail)

data = open(PE, 'rb').read()
pe = pefile.PE(PE)
secs = [(s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData) for s in pe.sections]
def va2off(va):
    rva = va - 0x400000
    for lo, hi, raw in secs:
        if lo <= rva < hi: return raw + rva - lo
    return None
def rb(va, n):
    o = va2off(va)
    return data[o:o+n] if o is not None else b''
def dword(va):
    return int.from_bytes(rb(va, 4), 'little')

c = Corpus()
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

print('== audit N4 claim: final ret vs reported end ==')
for s in FUNCS:
    key = hex(s)
    # walk TSV from function start to true final ret, including all branches, by taking last ret before next int3/function boundary
    i = c.idx(s)
    j = i
    last_ret = None
    while j < c.N and j < i + 100:
        a, bs, mn, op = c.ins[j]
        if mn.startswith('ret'): last_ret = a
        if mn == 'int3' and last_ret is not None: break
        if j > i and c.a2i.get(a) is not None and c.fstart(a) == s and False: pass
        j += 1
    # Instead: use corpus fend of start (first ret), then scan forward until a non-ret boundary marker.
    first = c.fend(s)
    # all ret instructions in contiguous TSV span from s until int3 or 12th instr past first ret
    rets = []
    for k in range(c.idx(s), min(c.idx(s) + 100, c.N)):
        a, bs, mn, op = c.ins[k]
        if mn.startswith('ret'): rets.append(a)
        if mn == 'int3' and rets: break
        if rets and a > first + 16: break
    final = rets[-1] if rets else first
    exp = AUDIT_END.get(key, first)
    chk(final == exp, 'FINAL_RET_' + key, 'got=%#x exp=%#x card=%#x' % (final, exp, CARD_END.get(key, first)))

print('== audit N1 claim: eight-window E8E9 = 475, plus control 59 = 533 ==')
def byte_hits(va, end):
    b = rb(va, end - va + 1)
    return sum(1 for x in b if x in (0xe8, 0xe9))
eight = sum(byte_hits(s, CARD_END.get(hex(s), c.fend(s))) for s in FUNCS)
# with 4KB windows as card A did
eight4k = sum(sum(1 for x in rb(s, 4096) if x in (0xe8, 0xe9)) for s in FUNCS)
ctrl4k = sum(1 for x in rb(0x5d0611, 4096) if x in (0xe8, 0xe9))
print('  E8E9 exact-body=%d card-window-4k=%d control-4k=%d' % (eight, eight4k, ctrl4k))
chk(eight == 0, 'EIGHT_BODIES_ZERO_E8E9_BYTES', str(eight))
chk(eight4k == 475, 'EIGHT_4K_WINDOWS_475', str(eight4k))
print('  note: control 4K window has %d E8E9 bytes, sum with control=%d; card prose 533 is imprecise' % (ctrl4k, eight4k + ctrl4k))

print('== audit N2/N3 claim: accessor window 11 bytes, comparison 52 bytes ==')
for s in [0x5d0660, 0x5d06c0, 0x5d07e0]:
    n = c.fend(s) - s + 1
    chk(n == 11, 'ACCESSOR_BYTES_%x' % s, str(n))
for s in [0x5d0ae0, 0x5d0d40, 0x5d1460]:
    n = c.fend(s) - s + 1
    chk(n == 52, 'COMPARE_BYTES_%x' % s, str(n))

print('== audit N6 claim: SUMMARY_B stale self-sha ==')
sb = os.path.join(ROOT, '_r295/round12/b/SUMMARY_B.md')
actual = hashlib.sha256(open(sb, 'rb').read()).hexdigest()
m = re.search(r'SUMMARY_B\.md\s+([0-9a-f]{64})', open(sb, encoding='utf-8', errors='replace').read())
chk(m is not None and m.group(1) != actual, 'B_STALE_SELF_SHA', 'reported=%s actual=%s' % (m.group(1) if m else 'NA', actual))

print('== audit N7 claim: non-slot 0x5d0610 calls 0x7c8b3d ==')
r = c.at(0x5d0626)
chk(r is not None and r[2] == 'call' and r[3] == '0x7c8b3d', 'NEIGHBOUR_REAL_CALL', str(r))

print('== audit C5: 23 COL-prefixed tables strict rule ==')
def col_chain(va):
    col = dword(va - 4)
    if col is None or not (0x7e1000 <= col < 0x811074): return None
    f = [dword(col + 4*i) for i in range(5)]
    if f[0] != 0 or any(x is None for x in f): return None
    p = f[3]
    if not (0x7e1000 <= p < 0xb79be4): return None
    nm = rb(p + 8, 48).split(b'\x00', 1)[0]
    if not (nm.startswith(b'.?AV') or nm.startswith(b'.?AU')): return None
    return (col, nm.decode('latin1'))
strict = []
for va in range(0x7ee800, 0x7eec00, 4):
    slots = [dword(va + 4*i) for i in range(7)]
    if all(0x401000 <= x <= 0x7e038d for x in slots) and col_chain(va):
        strict.append(va)
chk(len(strict) == 23, 'STRICT_TABLE_23', str(len(strict)))
for s in FUNCS:
    pairs = [(hex(t), [i for i in range(7) if dword(t + 4*i) == s]) for t in strict if s in [dword(t + 4*i) for i in range(7)]]
    chk(len(pairs) == 2, 'FUNC_TWO_TABLES_%x' % s, str(pairs))
s1 = dword(0x7eeaf4 + 4); s6 = dword(0x7eeaf4 + 24)
chk(s1 == 0x5d1460 and s6 == 0x5d07e0, 'FOURTH_SIB', '%#x %#x' % (s1, s6))

print('== SUMMARY ==')
print('AUDIT_RECOMPUTE %d PASS %d FAIL' % (P, F))
print('DONE')
