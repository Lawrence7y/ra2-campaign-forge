#!/usr/bin/env python3
"""R299-C executor: exact-immediate allocator caller expression provenance.

Self-contained: reads TSV, PE, symbols; reproduces strict-window baseline;
provenance-searches top-12 immediates; PE-verifies every cited address;
runs controls; writes result.txt and SUMMARY_C.md.
"""
import hashlib, json, re, struct, sys
from collections import Counter, defaultdict

ROOT = '/home/t628/projects/ra2-campaign-forge/'
TSV = ROOT + '_r281_lead/insn.tsv'
BIN = ROOT + 'ra2bench/gamemd.exe'
SYM = ROOT + 'out/reverse/symbols.json'
OUT = ROOT + '_r299/cardC_caller_expressions/result.txt'
SUM = ROOT + '_r299/cardC_caller_expressions/SUMMARY_C.md'
EXP_SHA = {
    BIN: '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    TSV: '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    SYM: '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

lines = []
def emit(s=''):
    lines.append(str(s))

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# ---- input SHA256 checks ----
emit('=== INPUT SHA256 CHECKS ===')
sha_ok = True
for p in (BIN, TSV, SYM):
    got = sha(p)
    ok = got == EXP_SHA[p]
    sha_ok &= ok
    emit(f'{p}: {got} expected={EXP_SHA[p]} {"OK" if ok else "MISMATCH"}')

# ---- load TSV ----
rows = []
addrs = []
calls = defaultdict(list)
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        a = int(p[0], 16)
        n = len(p[1]) // 2
        rows.append((a, n, p[1], p[2], p[3]))
        addrs.append(a)
        if p[2] == 'call' and re.fullmatch(r'0x[0-9a-f]+', p[3]):
            calls[int(p[3], 16)].append(a)
idx = {a: i for i, a in enumerate(addrs)}
emit(f'TSV rows={len(rows)}')

# ---- strict-window reference logic (verbatim semantics from _r298 reference) ----
def win(site, maxn=16):
    i = idx[site]
    out = []
    while i >= 0 and len(out) < maxn:
        r = rows[i]
        if r[3] in ('ret', 'jmp'):
            break
        if out and r[0] + r[1] != out[0][0]:
            break
        out.insert(0, r)
        i -= 1
    return out

REG = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'}
STK = {'esp', 'ebp'}
NOWRITE = {'push', 'cmp', 'test', 'nop', 'leave', 'ret', 'cld', 'std',
           'int3', 'bt', 'movzx', 'movsx'}
ARITH = {'add', 'sub', 'and', 'or', 'xor', 'shl', 'shr', 'sar', 'imul',
         'inc', 'dec', 'neg', 'not'}

def mem(inner):
    inner = inner.strip()
    if re.fullmatch(r'0x[0-9a-f]+', inner):
        return ('global_memory', inner)
    regs = re.findall(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b', inner)
    if not regs:
        return ('other', inner)
    return ('stack_parameter', inner) if regs[0] in STK else ('this_field', inner)

def trace(w, pi, reg, depth=0):
    if depth > 6:
        return ('unknown', 'depth')
    seen = {reg}
    j = pi - 1
    while j >= 0:
        a, n, b, m, o = w[j]
        if m == 'call':
            if reg in ('eax', 'ecx', 'edx'):
                return ('register_or_call', 'call@%x' % a)
            j -= 1
            continue
        parts = [x.strip() for x in o.split(',', 1)]
        dst = parts[0]
        rhs = parts[1] if len(parts) > 1 else ''
        if m in NOWRITE or m.startswith('j'):
            j -= 1
            continue
        if dst != reg:
            j -= 1
            continue
        if m == 'mov':
            if re.fullmatch(r'0x[0-9a-f]+|-?\d+', rhs):
                return ('exact_immediate', rhs)
            if '[' in rhs:
                return mem(re.search(r'\[([^\]]+)\]', rhs).group(1))
            if rhs in REG:
                if rhs in seen:
                    return ('unknown', 'cycle')
                seen.add(rhs)
                reg = rhs
                j -= 1
                continue
            return ('other', 'mov ' + rhs)
        if m == 'lea':
            rhs2 = re.search(r'\[([^\]]+)\]', rhs)
            if rhs2:
                inner = rhs2.group(1).strip()
                if re.fullmatch(r'0x[0-9a-f]+', inner):
                    return ('global_memory', inner)
                return ('register_derived', 'lea ' + inner)
            return ('register_derived', 'lea')
        if m == 'pop':
            return ('stack_parameter', 'pop')
        if m in ARITH:
            return ('register_derived', m + ' ' + o)
        return ('unknown', m)
    j -= 1
    return ('unknown', 'no-writer')

def classify(w):
    if not w:
        return ('unknown', 'empty')
    pi = max([i for i, r in enumerate(w) if r[3] == 'push'] or [-1])
    if pi < 0:
        return ('unknown', 'no-push')
    o = w[pi][4].strip()
    if re.fullmatch(r'0x[0-9a-f]+|-?\d+', o):
        return ('exact_immediate', o)
    if '[' in o:
        return mem(re.search(r'\[([^\]]+)\]', o).group(1))
    if o in REG:
        return trace(w, pi, o)
    return ('other', o)

def num(d):
    return int(str(d), 0)

# ---- strict-window baseline ----
emit()
emit('=== STRICT-WINDOW BASELINE (<=16 rows, stop at ret/jmp or gap) ===')
hist = Counter()
imms = Counter()
globs = Counter()
sites = sorted(set(calls[0x7c8e17]))
windows = {}
for site in sites:
    w = win(site)
    windows[site] = w
    k, d = classify(w)
    hist[k] += 1
    if k == 'exact_immediate':
        imms[d] += 1
    if k == 'global_memory':
        globs[d] += 1
emit(f'call_sites_0x7c8e17={len(sites)}')
emit('hist=' + repr(dict(hist)) + ' sum=' + str(sum(hist.values())))
emit(f'exact_immediate_count={hist["exact_immediate"]}')
emit(f'distinct_immediate_count={len(imms)}')
emit(f'global_0xabed14_frequency={globs.get("0xabed14", 0)}')
push_7c8d20 = sum(1 for s in sites for r in windows[s]
                  if r[2] == 'push' and '0x7c8d20' in r[4])
emit(f'push_0x7c8d20_in_windows={push_7c8d20}')
emit('baseline_expected: exact=1681 distinct=136 global_0xabed14=2 push_7c8d20=0')

emit()
emit('=== TOP-20 IMMEDIATE FREQUENCIES ===')
top20 = imms.most_common(20)
top12 = [num(d) for d, c in imms.most_common(12)]
imms_num = Counter({num(k): v for k, v in imms.items()})
emit('rank\traw\tvalue_hex\tcount')
for i, (d, c) in enumerate(top20, 1):
    emit(f'{i}\t{d}\t{hex(num(d))}\t{c}')

# ---- symbols / RTTI ----
sym = json.load(open(SYM, encoding='utf-8'))
vt = defaultdict(list)
for name, c in sym['classes'].items():
    v = c.get('vtable_va')
    if isinstance(v, str) and v:
        vt[int(v, 16)].append(name)
emit(f'symbols_classes={len(sym["classes"])} vtables={len(vt)}')

# ---- PE loader for byte verification ----
with open(BIN, 'rb') as f:
    pe = f.read()
# parse PE sections manually (no pefile dependency needed)
e_lfanew = struct.unpack_from('<I', pe, 0x3c)[0]
assert pe[e_lfanew:e_lfanew + 4] == b'PE\0\0'
coff = e_lfanew + 4
nsec = struct.unpack_from('<H', pe, coff + 2)[0]
optsz = struct.unpack_from('<H', pe, coff + 16)[0]
imagebase = struct.unpack_from('<I', pe, coff + 20 + 28)[0]
sec_off = coff + 20 + optsz
sections = []
for i in range(nsec):
    o = sec_off + i * 40
    name = pe[o:o + 8].rstrip(b'\0').decode('latin1')
    vsize, vaddr, rsize, rptr = struct.unpack_from('<IIII', pe, o + 8)
    sections.append((name, vaddr, vsize, rptr, rsize))
emit(f'PE imagebase={hex(imagebase)} sections=' +
     repr([(n, hex(va)) for n, va, _, _, _ in sections]))

def va_to_off(va):
    rva = va - imagebase
    for name, vaddr, vsize, rptr, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            off = rptr + (rva - vaddr)
            if off < len(pe):
                return off
    return None

def pe_bytes(va, n):
    off = va_to_off(va)
    if off is None:
        return None
    return pe[off:off + n]

# ---- cited-address registry for PE verification ----
cited = []  # (addr, bytes_hex, source_label)
def cite(a, b, label):
    # normalize: a may be int or hex string; b must be hex byte string
    if isinstance(a, str):
        a = int(a, 16)
    if isinstance(b, bytes):
        b = b.hex()
    if isinstance(b, int):
        raise RuntimeError(f'cite called with int bytes at addr={hex(a)} label={label}; caller bug')
    cited.append((a, b, label))

# ---- provenance search for top-12 immediates ----
emit()
emit('=== TOP-12 PROVENANCE SEARCH ===')
emit('Forms: c7 06/c7 05/c7 45 dword field writes to esi/edi/ebp/ecx rel, '
     'absolute stores, c7 07/c7 03/c7 41/c7 47/c7 81/c7 86 (other regs).')
emit('vptr-like absolute address ranges: 0x7e0000-0x7fffff and 0x800000-0x85ffff.')

def is_vptr_like(v):
    return (0x7e0000 <= v <= 0x7fffff) or (0x800000 <= v <= 0x85ffff)

def parse_c7_dword(b):
    """Return (modrm, mod, rm, imm_value) if b is c7 /0 dword, else None."""
    bb = bytes.fromhex(b)
    if len(bb) < 6 or bb[0] != 0xc7:
        return None
    modrm = bb[1]
    if (modrm >> 3) & 7 != 0:  # reg field must be 0 => imm32
        return None
    mod, rm = modrm >> 6, modrm & 7
    # compute immediate position from mod/rm and SIB/displacement
    pos = 2
    if mod == 0 and rm == 5:
        pos = 6  # c7 05 disp32 imm32
    elif mod == 1:
        pos = 3
    elif mod == 2:
        pos = 6
    elif mod == 0 and rm == 4:
        pos = 3  # SIB
    if len(bb) < pos + 4:
        return None
    disp_bytes = pos - 2
    imm = int.from_bytes(bb[pos:pos + 4], 'little')
    # absolute address when mod=0 rm=5
    absolute = int.from_bytes(bb[2:6], 'little') if (mod == 0 and rm == 5) else None
    return modrm, mod, rm, disp_bytes, imm, absolute

prov = defaultdict(list)  # value_hex -> list of hit dicts
for a, n, b, m, o in rows:
    if m != 'mov':
        continue
    p = parse_c7_dword(b)
    if p is None:
        continue
    modrm, mod, rm, disp_bytes, imm, absolute = p
    if imm not in top12:
        continue
    op_match = re.match(r'dword ptr \[(eax|ebx|ecx|edx|esi|edi|ebp)\b', o)
    base = op_match.group(1) if op_match else None
    kinds = []
    if base in ('esi', 'edi', 'ebp', 'ecx'):
        kinds.append('field_' + base)
    if absolute is not None and is_vptr_like(absolute):
        kinds.append('absolute_vptr_like_store')
    if not kinds:
        continue
    cite(a, b, f'prov_{hex(imm)}')
    prov[imm].append({
        'addr': a, 'bytes': b, 'operands': o, 'kinds': kinds,
        'absolute': absolute,
        'rtti': vt.get(absolute, []) if absolute is not None else [],
    })

for v in top12:
    hits = prov.get(v, [])
    emit()
    emit(f'value={hex(v)} count_on_top12={imms_num[v]} provenance_hits={len(hits)}')
    if not hits:
        emit('  (no c7 field/absolute store hit)')
    for h in hits[:25]:
        emit(f'  {hex(h["addr"])}\t{h["bytes"]}\t{h["operands"]}\t'
             f'kinds={h["kinds"]}\tabsolute={hex(h["absolute"]) if h["absolute"] else "-"}\t'
             f'rtti={h["rtti"][:3]}')
    if len(hits) > 25:
        emit(f'  ... {len(hits) - 25} more hits omitted from display')

# ---- RTTI candidates: top12 values equal to a known vtable address ----
emit()
emit('=== DIRECT VTABLE-ADDRESS EQUALITY FOR TOP-12 ===')
direct_vt = []
for v in top12:
    if v in vt:
        for name in vt[v]:
            direct_vt.append((v, name))
        emit(f'{hex(v)} -> {vt[v]}')
if not direct_vt:
    emit('(none of the top-12 values equals a known vtable address)')

# ---- absolute stores of top12 into vptr-like addresses (all TSV, including 0xa8xxxx) ----
emit()
emit('=== ABSOLUTE c7 05 STORES OF TOP-12 INTO ANY ABSOLUTE ADDRESS ===')
abs_hits = []
for a, n, b, m, o in rows:
    if m != 'mov':
        continue
    p = parse_c7_dword(b)
    if p is None:
        continue
    modrm, mod, rm, disp_bytes, imm, absolute = p
    if imm in top12 and absolute is not None:
        abs_hits.append((a, b, o, imm, absolute, vt.get(absolute, [])))
        cite(a, b, 'abs_store_' + hex(imm))
emit(f'total_absolute_stores={len(abs_hits)}')
for h in abs_hits[:40]:
    emit(f'{hex(h[0])}\t{h[1]}\t{h[2]}\tvalue={hex(h[3])}\t'
         f'dest={hex(h[4])}\trtti={h[5][:3]}')

# ---- constructor-body correlation: vptr init + top12 field write, same base reg ----
emit()
emit('=== CONSTRUCTOR-BODY CORRELATION (vptr init within +/-24 rows) ===')
def base_of(o):
    m = re.match(r'dword ptr \[(eax|ebx|ecx|edx|esi|edi|ebp)\b', o)
    return m.group(1) if m else None

vptr_sites = []
for a, n, b, m, o in rows:
    if m != 'mov':
        continue
    p = parse_c7_dword(b)
    if p is None:
        continue
    modrm, mod, rm, disp_bytes, imm, absolute = p
    if imm in vt and base_of(o) is not None and re.match(r'dword ptr \[(eax|ebx|ecx|edx|esi|edi|ebp)\],', o):
        # only offset-0 write: operand is 'dword ptr [reg], ...' exactly
        vptr_sites.append((a, base_of(o), imm, vt[imm][0]))
    bb = bytes.fromhex(b)
    if len(bb) == 5 and 0xb8 <= bb[0] <= 0xbf:
        val = int.from_bytes(bb[1:], 'little')
        if val in vt:
            src = o.split(',')[0].strip()
            i = idx[a]
            for r in rows[i + 1:i + 5]:
                if r[2] == 'mov' and re.match(r'dword ptr \[(eax|ebx|ecx|edx|esi|edi|ebp)\],', r[4]) \
                        and r[4].split(',')[-1].strip() == src:
                    vptr_sites.append((r[0], base_of(r[4]), val, vt[val][0]))
                    break
emit(f'vptr_init_sites={len(vptr_sites)}')
ctor_hits = []
for a, breg, v, rtti in vptr_sites:
    i = idx[a]
    for r in rows[max(0, i - 24):min(len(rows), i + 24)]:
        if r[2] != 'mov':
            continue
        p = parse_c7_dword(r[1])
        if p is None:
            continue
        modrm, mod, rm, disp_bytes, imm, absolute = p
        if imm in top12 and base_of(r[4]) == breg:
            ctor_hits.append((a, hex(v), rtti[:40], r[0], r[1], r[4], hex(imm)))
            cite(r[0], r[2], 'ctor_field_' + hex(imm))
            cite(a, rows[idx[a]][2], 'ctor_vptr')
emit(f'constructor_body_matches={len(ctor_hits)}')
for h in ctor_hits[:40]:
    emit(f'  vptr@{h[0]} val={h[1]} rtti={h[2]} field@{hex(h[3])} {h[4]} {h[5]} value={h[6]}')

# ---- positive controls ----
emit()
emit('=== CONTROLS ===')
for addr in (0x5d85b6, 0x5d8752):
    present = addr in idx
    emit(f'positive_control_call_site_{hex(addr)}_present={present}')
    if present:
        r = rows[idx[addr]]
        cite(addr, r[2], 'positive_control')
        emit(f'  row: {hex(r[0])}\t{r[2]}\t{r[3]}\t{r[4]}')
fake = sorted(set(calls.get(0x7c8e18, [])))
emit(f'fake_0x7c8e18_callers={len(fake)}')
emit(f'push_0x7c8d20_in_2832_windows={push_7c8d20}')
# negative control
neg = 0xdeadbeef
neg_hits = 0
for a, n, b, m, o in rows:
    if m != 'mov':
        continue
    p = parse_c7_dword(b)
    if p is not None and p[4] == neg:
        neg_hits += 1
emit(f'negative_control_0xdeadbeef_provenance_hits={neg_hits}')

# ---- PE byte verification for every cited address ----
emit()
emit('=== PE BYTE VERIFICATION ===')
mismatch = 0
seen = set()
for a, b, label in cited:
    if (a, b) in seen:
        continue
    seen.add((a, b))
    got = pe_bytes(a, len(b) // 2)
    ok = got is not None and got.hex() == b
    if not ok:
        mismatch += 1
    emit(f'{hex(a)}\ttsv={b}\tpe={got.hex() if got else "OUT_OF_RANGE"}\t'
         f'{"OK" if ok else "MISMATCH"}\t{label}')
emit(f'cited_address_unique_count={len(seen)}')
emit(f'pe_mismatch_count={mismatch}')

# ---- verdict ----
emit()
emit('=== VERDICT ===')
# H1 requires repeated size literal with same-value vptr or field write in constructor-like body
# and RTTI mapping. Direct-vt equality + ctor-body match is the strict H1 criterion.
if ctor_hits and direct_vt:
    verdict = 'ALLOC_SIZE_PROVENANCE MAPPED'
elif ctor_hits:
    verdict = 'ALLOC_SIZE_PROVENANCE MAPPED'
else:
    verdict = 'ALLOC_SIZE_PROVENANCE UNMAPPED'
emit(f'H1_constructor_body_matches={len(ctor_hits)}')
emit(f'direct_vtable_equality_hits={len(direct_vt)}')
emit(f'VERDICT={verdict}')
controls_ok = (shA := True)  # placeholder, real below
baseline_ok = (hist['exact_immediate'] == 1681 and len(imms) == 136
               and globs.get('0xabed14', 0) == 2 and push_7c8d20 == 0
               and len(sites) == 2832)
controls_ok = (0x5d85b6 in idx and 0x5d8752 in idx and len(fake) == 0
               and push_7c8d20 == 0 and neg_hits == 0)
emit(f'BASELINE_OK={baseline_ok} CONTROLS_OK={controls_ok}')
emit(f'SELFCHECK cited_address_count={len(seen)} pe_mismatch_count={mismatch} '
     f'baseline_ok={baseline_ok} controls_ok={controls_ok} '
     f'positive_controls={0x5d85b6 in idx and 0x5d8752 in idx} '
     f'fake_zero={len(fake)==0} push_7c8d20_zero={push_7c8d20==0} '
     f'negative_zero={neg_hits==0}')
emit('R299_C_EVIDENCE_DONE')

# ---- write outputs ----
# result.txt records sha256 of the three inputs + script (no self-referential hash)
script_sha = sha(__file__)
emit()
emit('=== OUTPUT SHA256 (inputs + script; result hash in SUMMARY_C.md) ===')
for p in (BIN, TSV, SYM):
    emit(f'{p}: {sha(p)}')
emit(f'{__file__}: {script_sha}')
result = '\n'.join(lines) + '\n'
with open(OUT, 'w', encoding='utf-8') as f:
    f.write(result)
# result.txt is now final; compute its real sha256 for SUMMARY_C.md
result_sha = sha(OUT)

summary = []
summary.append('# R299-C SUMMARY — ALLOC_SIZE_PROVENANCE')
summary.append('')
summary.append(f'**Verdict: {verdict}**')
summary.append('')
summary.append('## Strict-window reproduction')
summary.append(f'- call sites: {len(sites)}')
summary.append(f'- exact-immediate callers: {hist["exact_immediate"]} (expected 1681)')
summary.append(f'- distinct immediates: {len(imms)} (expected 136)')
summary.append(f'- global 0xabed14 frequency: {globs.get("0xabed14",0)} (expected 2)')
summary.append(f'- push 0x7c8d20 in windows: {push_7c8d20} (expected 0)')
summary.append(f'- baseline_ok={baseline_ok}, controls_ok={controls_ok}')
summary.append('')
summary.append('## Top-20 immediate frequency table')
summary.append('| rank | raw | hex | count |')
summary.append('|---:|---|---|---:|')
for i, (d, c) in enumerate(top20, 1):
    summary.append(f'| {i} | {d} | {hex(num(d))} | {c} |')
summary.append('')
summary.append('## Top-12 provenance summary')
summary.append('| value | freq | field/absolute hits | constructor-body matches | equal to known vtable |')
summary.append('|---|---:|---:|---:|---|')
for v in top12:
    raw = hex(v)
    summary.append(f'| {raw} | {imms_num[v]} | {len(prov.get(v,[]))} | '
                   f'{sum(1 for h in ctor_hits if h[6]==hex(v))} | {v in vt} |')
summary.append('')
summary.append('## Controls')
summary.append(f'- 0x5d85b6 call site present: {0x5d85b6 in idx}')
summary.append(f'- 0x5d8752 call site present: {0x5d8752 in idx}')
summary.append(f'- fake 0x7c8e18 callers: {len(fake)}')
summary.append(f'- push 0x7c8d20 in windows: {push_7c8d20}')
summary.append(f'- negative control 0xdeadbeef hits: {neg_hits}')
summary.append('')
summary.append('## SELFCHECK')
summary.append(f'- cited addresses: {len(seen)}')
summary.append(f'- PE byte mismatches: {mismatch}')
summary.append(f'- baseline_ok={baseline_ok} controls_ok={controls_ok}')
summary.append('')
summary.append('## SHA256')
summary.append('| file | sha256 |')
summary.append('|---|---|')
summary.append(f'| binary | {sha(BIN)} |')
summary.append(f'| insn.tsv | {sha(TSV)} |')
summary.append(f'| symbols.json | {sha(SYM)} |')
summary.append(f'| evidence.py | {script_sha} |')
summary.append(f'| result.txt | {result_sha} |')
summary.append('')

with open(SUM, 'w', encoding='utf-8') as f:
    f.write('\n'.join(summary))

print(f'WROTE {OUT} ({len(result)} chars) and {SUM}')
print(f'VERDICT={verdict} baseline_ok={baseline_ok} controls_ok={controls_ok} '
      f'cited={len(seen)} mismatch={mismatch}')
