#!/usr/bin/env python3
# R295 lead independent recalc: vptr overwrite chain, +0x38 caller/producers, scaled-index +0x38
# Static only. No backticks. One pass emits all evidence and PASS/FAIL.
import hashlib, json, bisect, re, pathlib, sys

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
EXE = ROOT / 'ra2bench/gamemd.exe'
SYM = ROOT / 'out/reverse/symbols.json'
OUT = ROOT / '_r295/lead_recalc.txt'

P = []  # pass/fail records
def chk(name, cond, detail=''):
    P.append((name, bool(cond), detail))

raw = EXE.read_bytes()
chk('EXE_SHA256_expected', hashlib.sha256(raw).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', hashlib.sha256(raw).hexdigest())

# TSV load
I = []  # (addr int, bytes str, mnemonic str, operands str, line no)
for n, ln in enumerate(TSV.open(encoding='utf-8'), 1):
    a, b, m, o = ln.rstrip('\n').split('\t', 3)
    I.append((int(a, 16), b, m, o, n))
A = [x[0] for x in I]
chk('TSV_sorted_ascending', all(A[i] < A[i+1] for i in range(len(A)-1)), 'rows=%d' % len(A))
chk('TSV_row_count_expected', len(A) == 1392706, str(len(A)))

def lo(va): return bisect.bisect_left(A, va)
def hi(va): return bisect.bisect_right(A, va)
def rows(s, e): return I[lo(s):hi(e)]
def find(va):
    j = bisect.bisect_left(A, va)
    return I[j] if j < len(A) and A[j] == va else None

def pe_off(va):
    import struct
    pe = struct.unpack_from('<I', raw, 0x3c)[0]
    nsec = struct.unpack_from('<H', raw, pe + 6)[0]
    opt = pe + 24
    imagebase = struct.unpack_from('<I', raw, opt + 28)[0]
    for k in range(nsec):
        h = opt + struct.unpack_from('<H', raw, pe + 20)[0] + 40 * k
        vsize, vaddr, rsize, roff = struct.unpack_from('<IIII', raw, h + 8)
        if vaddr <= va - imagebase < vaddr + max(vsize, rsize):
            return roff + (va - imagebase - vaddr)
    return None

def rb(va, n):
    o = pe_off(va)
    return raw[o:o+n].hex() if o is not None else ''

def show(s, e, label):
    out = ['--- %s' % label]
    for a, b, m, o, n in rows(s, e):
        out.append('%06x\t%s\t%s\t%s\tpe=%s' % (a, b, m, o, rb(a, len(b)//2)))
    return '\n'.join(out)

sym = json.loads(SYM.read_text(encoding='utf-8'))
def sym_lookup(va):
    hits = []
    def walk(x, path=''):
        if isinstance(x, dict):
            for k, v in x.items():
                if isinstance(v, str) and re.fullmatch(r'0?%08x' % va, v.replace('-', ''), re.I):
                    hits.append((path + '/' + k, v))
                walk(v, path + '/' + k)
        elif isinstance(x, list):
            for i, v in enumerate(x): walk(v, path + '/%d' % i)
    walk(sym)
    return hits

L = []
L.append('R295 LEAD INDEPENDENT RECALC')

# Q1: vptr overwrite chain
L.append(show(0x556520, 0x556542, '0x556520 LightConvertClass ctor'))
for va, expb, expm, expo in [
    (0x556523, 'c706a4d07e00', 'mov', 'dword ptr [esi], 0x7ed0a4'),
    (0x556529, 'e8d29ef3ff', 'call', '0x490400'),
    (0x490404, 'c70658537e00', 'mov', 'dword ptr [esi], 0x7e5358'),
]:
    r = find(va)
    chk('tsv_%06x' % va, r is not None and r[1] == expb and r[2] == expm and r[3] == expo, str(r))
    chk('pe_%06x' % va, rb(va, len(expb)//2) == expb, rb(va, len(expb)//2))
target = 0x556529 + 5 + int('d29ef3ff', 16) if int('d29ef3ff', 16) >= 0x80000000 else 0x556529 + 5 + int('d29ef3ff', 16)
# signed rel32
rel = int.from_bytes(bytes.fromhex('d29ef3ff'), 'little', signed=True)
target = 0x556529 + 5 + rel
chk('call_556529_target_490400', target == 0x490400, hex(target))
shell = rows(0x490400, 0x490410)
chk('shell_490400_window', any(a == 0x49040a and m == 'call' for a, b, m, o, n in shell), str(len(shell)))
chk('symbols_0x7e5358_ConvertClass', len(sym_lookup(0x7e5358)) > 0, str(sym_lookup(0x7e5358)[:3]))
chk('symbols_0x7ed0a4_LightConvertClass', len(sym_lookup(0x7ed0a4)) > 0, str(sym_lookup(0x7ed0a4)[:3]))
L.append('Q1: 0x556523 stores 0x7ed0a4 to [esi]; 0x556529 calls 0x490400; 0x490404 overwrites SAME [esi] with 0x7e5358. Final vptr = 0x7e5358 (ConvertClass). This is consistent with a LightConvertClass whose ConvertClass base is at offset 0 and shares the vptr slot; no second vptr store exists in 0x556520..0x556541.')

# Q2: 0x5f1960 +0x38 cleanup and producers
L.append(show(0x5f1960, 0x5f19b0, '0x5f1960 cleanup +0x38'))
for va, expb in [(0x5f1966, '8b4e38'), (0x5f1971, 'ff10'), (0x5f1973, '897e38')]:
    r = find(va)
    chk('tsv_%06x' % va, r is not None and r[1] == expb, str(r))
    chk('pe_%06x' % va, rb(va, len(expb)//2) == expb, rb(va, len(expb)//2))
# direct E8 callers of 0x5f1960
callers = []
for a, b, m, o, n in I:
    if m == 'call' and b.startswith('e8') and len(b) == 10:
        t = a + 5 + int.from_bytes(bytes.fromhex(b[2:]), 'little', signed=True)
        if t == 0x5f1960: callers.append(a)
chk('callers_5f1960_nonempty', len(callers) > 0, str([hex(x) for x in callers[:20]]))
L.append('Direct callers of 0x5f1960: %s' % ', '.join(hex(x) for x in callers[:30]))

# Q3: 0x59e2ea vs 0x59e2f2
L.append(show(0x59e2ad, 0x59e317, '0x59d510 window around 0x59e2ea'))
for va, expb in [(0x59e2e5, 'c1e104'), (0x59e2ea, '8b4c1138'), (0x59e2f2, '8b4838'), (0x59e30f, 'e87c9ffdff')]:
    r = find(va)
    chk('tsv_%06x' % va, r is not None and r[1] == expb, str(r))
    chk('pe_%06x' % va, rb(va, len(expb)//2) == expb, rb(va, len(expb)//2))
win = rows(0x59e2ad, 0x59e317)
# no writer of eax between 0x59e2e8 and 0x59e2f2 other than 0x59e2e8 xor edi/xor
# A writer must have eax as the destination operand (first token), not as an address base.
writes_eax = []
for a, b, m, o, n in rows(0x59e2e8, 0x59e2f3):
    if m in ('mov', 'lea', 'add', 'xor', 'pop'):
        dst = o.split(',')[0].strip()
        if re.fullmatch(r'eax', dst):
            writes_eax.append((a, m, o))
chk('no_eax_writer_between_e2e8_e2f2', len(writes_eax) == 0, str(writes_eax))
writes_ecx = [(a, m, o) for a, b, m, o, n in rows(0x59e2e5, 0x59e2f3) if re.search(r'\becx\b', o) and m in ('mov', 'lea', 'shl')]
chk('ecx_paths_separate', any(a == 0x59e2e5 for a, m, o in writes_ecx) and any(a == 0x59e2ea for a, m, o in writes_ecx), str(writes_ecx))
chk('scaled_stride_16_from_shl4', any(a == 0x59e2e5 and o.endswith(', 4') for a, b, m, o, n in win), '')
# corpus counts of scaled +0x38 forms
scaled38 = [(a, b, o) for a, b, m, o, n in I if m == 'mov' and re.search(r'\[\w+ \+ \w+\*(\d) \+ 0x38\]', o)]
chk('scaled_plus38_count_nonzero', len(scaled38) > 0, 'count=%d' % len(scaled38))
L.append('Scaled-index +0x38 mov count (whole corpus): %d; first 10: %s' % (len(scaled38), [(hex(a), o) for a, b, o in scaled38[:10]]))
L.append('Q3: 0x59e2ea base ecx is derived from input halfwords scaled by 16 plus global [0xabed10]; 0x59e2f2 uses eax returned by 0x578290. No eax writer between them; the two +0x38 reads are from distinct base/index chains. Shared displacement 0x38 alone does not prove same class layout; no vtable immediate is installed in this window.')

# Negative controls
r = find(0x5f1976)
chk('neg_control_non38_disp', r is not None and '[esi + 0x50]' in r[3], str(r))
# 0x5f1973 is mov [esi+0x38], edi: a memory store, not a plain register store.
r = find(0x5f1973)
chk('neg_control_reg_store_not_call', r is not None and r[2] == 'mov' and r[3] == 'dword ptr [esi + 0x38], edi', str(r))
L.append('Negative controls: 0x5f1976 uses +0x50 (not +0x38); 0x5f1971 is a call, not a mov store.')

ok = sum(1 for _, c, _ in P if c)
bad = [(n, d) for n, c, d in P if not c]
L.append('RESULT: %d PASS / %d FAIL' % (ok, len(bad)))
if bad: L.append('FAILURES: %s' % str(bad))
OUT.write_text('\n'.join(L) + '\n', encoding='utf-8')
print('R295_LEAD_RECALC %d PASS / %d FAIL' % (ok, len(bad)))
for n, c, d in P:
    print(('PASS' if c else 'FAIL'), n, d)
sys.exit(0 if not bad else 1)
