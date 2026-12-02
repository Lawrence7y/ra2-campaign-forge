#!/usr/bin/env python3
# R291B-B: independent static forensics for vtable slot +4 function 0x5d8550.
# One script, one pass over insn.tsv, outputs cardB.txt.
import hashlib, json, os, re, sys
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge')
TSV = BASE / '_r281_lead/insn.tsv'
BIN = BASE / 'ra2bench/gamemd.exe'
SYM = BASE / 'out/reverse/symbols.json'
OUT = BASE / '_r291/r291b/cardB.txt'
IMAGE_BASE = 0x400000

out = []
def w(s=''):
    out.append(str(s))

def hx(a):
    return format(a & 0xffffffff, '08x')

def file_sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# ---------- init: one streaming pass, build compact in-memory index ----------
addrs = []                 # sorted addresses
by_addr = {}               # addr -> (bytes, mnemonic, operands, line_no)
i = 0
with open(TSV, 'r', errors='replace') as f:
    for line in f:
        i += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        addrs.append(a)
        by_addr[a] = (p[1].strip(), p[2].strip(), p[3].strip(), i)
addrs.sort()
keys = addrs
assert len(keys) == len(set(keys)), 'duplicate addresses in insn.tsv'
w('## INPUTS / INTEGRITY')
w('insn.tsv lines read: ' + str(i))
w('insn.tsv unique addresses: ' + str(len(keys)))
w('insn.tsv sha256: ' + file_sha(TSV))
w('gamemd.exe sha256: ' + file_sha(BIN))
w('symbols.json sha256: ' + file_sha(SYM))
w('')

# ---------- helpers ----------
def find_exact(a):
    j = by_addr.get(a)
    if j is None:
        raise SystemExit('address not found: ' + hx(a))
    return j

def seq_from(start):
    # Walk contiguous addresses in insn.tsv (no gaps) until first ret.
    try:
        pos = keys.index(start)
    except ValueError:
        raise SystemExit('start not found: ' + hx(start))
    seq = []
    a = start
    while pos < len(keys) and keys[pos] == a:
        b, m, o, ln = by_addr[a]
        seq.append((a, b, m, o, ln))
        if m.lower().startswith('ret'):
            break
        pos += 1
        a += len(bytes.fromhex(b))
    return seq

def read_pe(rva, n):
    import pefile
    pe = pefile.PE(str(BIN), fast_load=True)
    try:
        return pe.get_data(rva, n)
    finally:
        pe.close()

def fmt_ins(ins):
    return hx(ins[0]) + '\t' + ins[1] + '\t' + ins[2] + '\t' + ins[3]

# ---------- symbols scan (no new/alloc naming expected) ----------
sym = json.load(open(SYM, 'r', errors='replace'))
sym_text = json.dumps(sym, ensure_ascii=False)
alloc_pat = re.compile(r'(new|alloc|malloc|operator)', re.I)
alloc_names = sorted(set(m.group(0) for m in alloc_pat.finditer(sym_text)))
w('## SYMBOL TABLE CHECK')
w('symbols.json top-level keys: ' + ', '.join(sorted(sym.keys())) if isinstance(sym, dict) else 'list')
w('allocator-name regex hits in symbols.json: ' + (repr(alloc_names) if alloc_names else 'NONE'))
for a in (0x5d8550, 0x5d79d0, 0x7c8e17, 0x7c9442, 0x7c8b3d):
    w('address ' + hx(a) + ' literal in symbols.json: ' + ('YES' if hx(a) in sym_text or hx(a)[2:] in sym_text else 'NO'))
w('')

# ---------- T1 ----------
w('## T1 — 0x5d8550 entry, exit and full instruction listing')
entry = 0x5d8550
f1 = seq_from(entry)
w('entry: ' + hx(entry) + '  first ret: ' + hx(f1[-1][0]) + '  instruction count: ' + str(len(f1)))
for ins in f1:
    w(fmt_ins(ins))
first_tsv = bytes.fromhex(f1[0][1])
first_pe = read_pe(entry - IMAGE_BASE, len(first_tsv))
w('positive control: tsv first bytes=' + first_tsv.hex() + '  PE RVA 0x' + hx(entry - IMAGE_BASE) + ' bytes=' + first_pe.hex() + '  match=' + str(first_tsv == first_pe))
ctl_bytes = bytes.fromhex(by_addr[0x5d8900][0])
ctl_pe = read_pe(0x5d8900 - IMAGE_BASE, len(ctl_bytes))
w('negative control: adjacent slot 0x5d8900 tsv bytes=' + ctl_bytes.hex() + '  PE bytes=' + ctl_pe.hex() + '  differs_from_target=' + str(ctl_bytes != first_tsv))
w('')

# ---------- T2 ----------
w('## T2 — calls inside 0x5d8550')
known = {0x7c8e17, 0x7c9442, 0x7c8b3d}
direct, indirect = [], []
for a, b, m, o, ln in f1:
    ml = m.lower()
    if ml == 'call':
        om = re.match(r'^(0x)?([0-9a-fA-F]+)$', o.strip())
        if om:
            direct.append((a, b, int(om.group(2), 16), o))
        elif '[' in o:
            indirect.append((a, b, o))
w('direct call targets (dedup): ' + ('NONE' if not direct else ''))
for t in sorted(set(x[2] for x in direct)):
    hits = [fmt_ins(x[:4]) for x in direct if x[2] == t]
    tag = 'KNOWN_ALLOC_OR_THUNK_SET' if t in known else 'not_in_known_set'
    named = 'symbols_named' if any(re.search(r'(new|alloc|malloc|operator)', h, re.I) for h in hits) else 'no_alloc_name'
    w('  target 0x' + hx(t) + ' count=' + str(len(hits)) + ' ' + tag + ' ' + named)
    for h in hits:
        w('    ' + h)
w('indirect call [reg+off]: ' + ('NONE' if not indirect else ''))
for a, b, o in indirect:
    w('  ' + hx(a) + '\t' + b + '\tcall\t' + o)
w('allocator hit list: ' + ('NONE — no call to 0x7c8e17 / 0x7c9442 / 0x7c8b3d and no allocator-named direct target' if not any(x[2] in known for x in direct) else 'SEE ABOVE'))
w('')

# ---------- T3 ----------
w('## T3 — [reg+0x28] accesses and read/write classifier')
def classify(ins):
    a, b, m, o, ln = ins
    ml = m.lower()
    # memory operand that is a destination (written) before being read
    if ml in ('mov', 'movzx', 'movsx', 'add', 'sub', 'and', 'or', 'xor', 'inc', 'dec', 'neg', 'not', 'shl', 'shr', 'imul', 'lea', 'xchg'):
        parts = [p.strip() for p in o.split(',')]
        dst = parts[0]
        if '[' in dst and '+ 0x28]' in dst.replace(' ', '') or ('[reg+0x28]' in dst):
            return 'WRITE'
        if '[' in dst and re.search(r'\+\s*0x28\s*\]', dst):
            return 'WRITE'
    # cmp/test read their operands; pushes read memory source; mov with memory as source reads
    if '[' in o and re.search(r'\+\s*0x28\s*\]', o):
        return 'READ'
    return None

plus28 = []
for ins in f1:
    o = ins[3]
    if re.search(r'\[[^\]]*\+\s*0x28\s*\]', o):
        plus28.append((ins, classify(ins)))
w('accesses to +0x28 in 0x5d8550: ' + ('NONE' if not plus28 else ''))
for ins, rw in plus28:
    w('  ' + fmt_ins(ins) + '  classified=' + str(rw))
w('positive control: known read-side 0x5d7a7e')
ins = (0x5d7a7e,) + by_addr[0x5d7a7e]
w('  ' + fmt_ins(ins) + '  classified=' + str(classify(ins)))
fake = (0, '895028', 'mov', 'dword ptr [eax + 0x28], edx', 0)
w('negative control: synthetic write mov [eax+0x28],edx')
w('  ' + fmt_ins(fake) + '  classified=' + str(classify(fake)))
w('')

# ---------- T4 ----------
w('## T4 — sequence similarity 0x5d8550 vs 0x5d79d0 prefix through call [edx+4]')
def norm(s):
    s = s.strip().lower()
    s = re.sub(r'^0x', '', s)
    s = re.sub(r'0x([0-9a-f]+)', r'\1', s)
    s = re.sub(r'\b([0-9a-f]{6,})\b', r'\1', s)
    s = re.sub(r'\s+', '', s)
    return s

def toks(seq):
    return [norm(m) + '|' + norm(o) for a, b, m, o, ln in seq]

A = toks(f1)
# build 0x5d79d0 function prefix: from function entry (backtrack to previous ret),
# stop at call [edx+4] (inclusive). This keeps the comparison local to the call site.
pos_call = keys.index(0x5d79d0)
assert re.search(r'\[\s*edx\s*\+\s*4\s*\]', by_addr[0x5d79d0][2])
start2 = 0x5d79d0
j = pos_call - 1
while j >= 2:
    b0, m0, o0, ln0 = by_addr[keys[j]]
    if m0.lower().startswith('ret'):
        nxt = keys[j + 1]
        if nxt in by_addr and nxt != keys[j]:
            start2 = nxt
        break
    j -= 1
f2 = []
p2 = keys.index(start2)
a = start2
while p2 <= pos_call and keys[p2] == a:
    b, m, o, ln = by_addr[a]
    f2.append((a, b, m, o, ln))
    p2 += 1
    if a == 0x5d79d0:
        break
    a += len(bytes.fromhex(b))
B = toks(f2)
# LCS via DP (short sequences, tiny memory)
n, mlen = len(A), len(B)
dp = [[0] * (mlen + 1) for _ in range(n + 1)]
for x in range(1, n + 1):
    for y in range(1, mlen + 1):
        dp[x][y] = dp[x - 1][y - 1] + 1 if A[x - 1] == B[y - 1] else max(dp[x - 1][y], dp[x][y - 1])
lcs = dp[n][mlen]
ratio = lcs / min(n, mlen) if min(n, mlen) else 0.0
w('0x5d8550 length=' + str(n) + '  0x5d79d0 function-entry=' + hx(start2) + '  prefix length=' + str(mlen))
w('LCS length=' + str(lcs) + '  LCS/min_len=' + ('%.4f' % ratio))
w('same_implementation_or_high_overlap: ' + ('YES' if ratio >= 0.8 else 'NO'))
w('')

# ---------- T5 ----------
w('## T5 — capstone detail=True over 64-byte PE window at 0x5d8550')
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
raw = read_pe(entry - IMAGE_BASE, 64)
w('PE bytes (64): ' + raw.hex())
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
cap = []
for insn in md.disasm(raw, entry):
    ops = insn.op_str
    cap.append((insn.address, insn.bytes.hex(), insn.mnemonic, ops))
    w(hx(insn.address) + '\t' + insn.bytes.hex() + '\t' + insn.mnemonic + '\t' + ops)
# compare first min(10, ...) instructions to TSV
cmpn = min(10, len(cap), len(f1))
bad = []
for k in range(cmpn):
    a, b, m, o = cap[k]
    ta, tb, tm, to, _ = f1[k]
    if (a, b, m) != (ta, tb, tm) or norm(o) != norm(to):
        bad.append((k, hx(a), b + '/' + tb, m + '/' + tm, o + '/' + to))
w('compared first ' + str(cmpn) + ' instructions vs insn.tsv: ' + ('ALL MATCH' if not bad else 'MISMATCH ' + repr(bad)))
# detail-level access classification for +0x28 inside window (sanity for T3)
det = []
for insn in md.disasm(raw, entry):
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.disp == 0x28:
            det.append((hx(insn.address), insn.mnemonic, insn.op_str))
w('capstone detail mem.disp==0x28 operands in window: ' + (repr(det) if det else 'NONE'))
w('')

# ---------- T6 ----------
w('## T6 — verdict')
h1 = bool(any(x[2] in known for x in direct)) or bool(plus28 and any(rw == 'WRITE' for _, rw in plus28)) or ratio >= 0.8
w('H1 evidence: allocator/thunk direct calls=' + str(bool(any(x[2] in known for x in direct))) +
  '  +0x28 WRITE=' + str(bool(plus28 and any(rw == 'WRITE' for _, rw in plus28))) +
  '  high sequence overlap=' + str(ratio >= 0.8))
w('VERDICT: ' + ('H1 (allocator/factory)' if h1 else 'H2 (non-allocator; equality/accessor semantics)'))
if not h1:
    w('observed semantics: compares two DynamicVectorClass<MultiplayerGameMode> objects via this(ecx) and argument at [esp+0x10]:')
    w('  - esi = [ecx+8] (this count), edi = [arg+8] (arg count); unequal -> return false')
    w('  - if count==0 -> return true without comparing elements')
    w('  - eax=[ecx+4] (this base), ecx=[arg+4] (arg base), ecx-=eax (byte span), then loop edx=0..count-1:')
    w('    edi=[eax] (this element), ebx=[ecx+eax] (arg element at same offset); unequal -> return false')
    w('  - loop increments edx, eax+=4; return true via al=1 at 0x5d8580; false via xor al,al at 0x5d8588')
    w('  - ret 4 (callee-pops one stack argument), stdcall-like; no heap calls, no allocator thunk, no +0x28 access at all')
    w('missing evidence: no call 0x7c8e17/0x7c9442/0x7c8b3d, no operator new/malloc named target in symbols.json,')
    w('  no [reg+0x28] write (none even read), and sequence overlap with 0x5d79d0 is low (see T4).')
w('')

# ---------- self-test ----------
w('## SELF-TEST')
tests = []
tests.append(('tsv line count', i == 1392706, str(i)))
tests.append(('0x5d8550 first bytes tsv==PE', first_tsv == first_pe, first_tsv.hex()))
tests.append(('0x5d8900 differs from 0x5d8550', ctl_bytes != first_tsv, ctl_bytes.hex()))
tests.append(('0x5d8550 instruction count ~26', len(f1) == 26, str(len(f1))))
tests.append(('0x5d8550 no direct calls', len(direct) == 0, str(len(direct))))
tests.append(('0x5d8550 no +0x28 accesses', len(plus28) == 0, str(len(plus28))))
tests.append(('read control 0x5d7a7e classified READ', classify(ins) == 'READ', str(classify(ins))))
tests.append(('fake write classified WRITE', classify(fake) == 'WRITE', str(classify(fake))))
tests.append(('capstone first 10 match tsv', not bad, str(len(bad))))
for name, ok, val in tests:
    w(('PASS' if ok else 'FAIL') + '  ' + name + '  value=' + val)
w('SELF-TEST RESULT: ' + ('ALL PASS' if all(t[1] for t in tests) else 'FAILED'))
w('')

report = '\n'.join(out)
Path(OUT).write_text(report, encoding='utf-8')
print(report)
sys.exit(0 if all(t[1] for t in tests) else 1)
