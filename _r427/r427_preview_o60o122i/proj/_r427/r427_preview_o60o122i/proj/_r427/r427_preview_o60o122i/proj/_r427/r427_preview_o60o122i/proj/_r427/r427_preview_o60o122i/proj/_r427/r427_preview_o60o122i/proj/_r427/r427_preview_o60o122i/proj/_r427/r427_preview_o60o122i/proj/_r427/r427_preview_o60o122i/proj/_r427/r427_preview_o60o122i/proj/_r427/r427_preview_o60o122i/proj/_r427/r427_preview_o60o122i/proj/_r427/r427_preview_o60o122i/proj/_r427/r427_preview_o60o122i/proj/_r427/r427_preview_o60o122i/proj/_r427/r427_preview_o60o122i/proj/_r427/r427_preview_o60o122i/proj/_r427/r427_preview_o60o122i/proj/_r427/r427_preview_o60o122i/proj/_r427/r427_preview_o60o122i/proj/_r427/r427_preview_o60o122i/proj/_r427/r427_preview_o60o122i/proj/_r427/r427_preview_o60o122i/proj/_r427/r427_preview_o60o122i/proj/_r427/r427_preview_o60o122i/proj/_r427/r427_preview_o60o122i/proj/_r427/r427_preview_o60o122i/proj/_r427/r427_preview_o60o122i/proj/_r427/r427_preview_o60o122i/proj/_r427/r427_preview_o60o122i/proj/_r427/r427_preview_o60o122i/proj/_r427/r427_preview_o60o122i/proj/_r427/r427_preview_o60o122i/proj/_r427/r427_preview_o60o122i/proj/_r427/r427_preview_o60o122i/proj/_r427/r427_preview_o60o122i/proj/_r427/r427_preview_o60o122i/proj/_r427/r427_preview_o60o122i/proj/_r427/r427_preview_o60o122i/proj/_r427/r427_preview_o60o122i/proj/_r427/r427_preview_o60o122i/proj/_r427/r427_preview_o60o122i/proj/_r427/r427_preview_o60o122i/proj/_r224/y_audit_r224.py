#!/usr/bin/env python3
# R224-AUDIT read-only audit: A1..A5 slot pairs, B reachability, C 0x7c7371.
import re, sys, hashlib, json
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

PATH = 'ra2bench/gamemd.exe'
EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw = open(PATH, 'rb').read()
print('[hash]', hashlib.sha256(raw).hexdigest(), 'MATCH' if hashlib.sha256(raw).hexdigest() == EXPECT else 'MISMATCH')

pe = pefile.PE(PATH, fast_load=True)
secs = {}
IB = pe.OPTIONAL_HEADER.ImageBase
for s in pe.sections:
    n = s.Name.rstrip(b'\0').decode()
    secs[n] = (IB + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, s.Misc_VirtualSize)
print('[sections]', json.dumps({k: v for k, v in secs.items()}, default=list))
TEXT = secs['.text']; RDATA = secs['.rdata']; DATA = secs['.data']

def va2off(va):
    for n, (v, o, rs, vs) in secs.items():
        if v <= va < v + max(rs, vs) and va - v < rs:
            return o + (va - v)
    return None

def read_dword(va):
    o = va2off(va)
    if o is None or o + 4 > len(raw):
        return None
    return int.from_bytes(raw[o:o + 4], 'little')

md = Cs(CS_ARCH_X86, CS_MODE_32)
# text window bytes helper
def code_at(va, n=16):
    o = va2off(va)
    return raw[o:o + n]
md.detail = False

def sweep(start, size, fn):
    off = va2off(start)
    if off is None:
        return
    end = off + size
    code = raw[off:end]
    for addr, sz, mn, op in md.disasm_lite(code, start):
        fn(addr, sz, mn, op)

MEMRE = re.compile(r'\[\s*([^\]]+)\]')
HEXRE = re.compile(r'([+\-]?)\s*0x([0-9a-fA-F]+)')

def memdisp(op):
    'return last displacement value (signed) of a memory operand, else None'
    m = MEMRE.search(op)
    if not m:
        return None
    inner = m.group(1)
    last = None
    for mm in HEXRE.finditer(inner):
        v = int(mm.group(2), 16)
        last = -v if mm.group(1) == '-' else v
    return last

# ---------------------------------------------------------------- window map
W0, W1 = 0x7c2000, 0x7c8500
M = {}           # addr -> (size, mnem, op_str)   linear-sweep grid inside window
extra_dec = []   # addresses decoded on demand (off the sweep grid)
def put(addr, sz, mn, op):
    M[addr] = (sz, mn, op)

sweep(W0, W1 - W0, put)
print('[window] linear-sweep instructions in [0x%x,0x%x): %d' % (W0, W1, len(M)))

def get(addr):
    if addr in M:
        return M[addr]
    if W0 <= addr < W1:
        o = va2off(addr)
        if o is not None:
            for a, s, mn, op in md.disasm_lite(raw[o:o + 16], addr):
                M[a] = (s, mn, op)
                extra_dec.append(a)
                return M[a]
    return None

# ------------------------------------------------------- A: slot references
SLOTS = (0x784, 0x788)
slot_hits = []   # (addr, mnem, op, slot, kind)
tables_disp = {} # disp -> [sites] for indirect jmp/call

def is_imm(tok):
    return re.fullmatch(r'0x[0-9a-fA-F]+', tok) is not None

def split_ops(op):
    # split on ", " at depth 0
    out, cur, d = [], '', 0
    for ch in op:
        if ch == '[':
            d += 1
        elif ch == ']':
            d -= 1
        if ch == ',' and d == 0:
            out.append(cur.strip()); cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out

e8e9 = []        # (addr, mnem, target) all direct rel call/jmp in .text
root_targets = set()
c_jcc_rel32 = []
for addr, sz, mn, op in md.disasm_lite(raw[va2off(TEXT[0]):va2off(TEXT[0]) + TEXT[2]], TEXT[0]):
    m = mn.lower()
    disp = None
    if '[' in op:
        disp = memdisp(op)
    if disp in SLOTS and ('[' in op):
        ops = split_ops(op)
        kind = 'other'
        if m in ('call', 'jmp'):
            kind = 'indirect_%s' % m
        elif m.startswith('mov') and len(ops) >= 2:
            src = ops[1]
            kind = 'write_imm' if is_imm(src) else 'write_%s' % ('mem' if '[' in src else 'reg')
        slot_hits.append((addr, mn, op, disp, kind))
    if m in ('call', 'jmp') and re.fullmatch(r'0x[0-9a-f]+', op):
        t = int(op, 16)
        if m == 'jmp' or True:
            e8e9.append((addr, m, t))
        if W0 <= t < W1:
            root_targets.add(t)
    if m == 'jmp' and 'ptr [' in op and disp is not None and disp > 0x400000:
        tables_disp.setdefault(disp, []).append(addr)

print('\n=== A. slot 0x784/0x788 references in .text (%d) ===' % len(slot_hits))
for a, mn, op, d, k in sorted(slot_hits):
    print('  0x%x  %-8s %-40s slot=0x%x  %s' % (a, mn, op, d, k))

def classify(d, kind):
    return [h for h in slot_hits if h[3] == d and h[4] == kind]

for d in SLOTS:
    ind = [h for h in slot_hits if h[3] == d and h[4].startswith('indirect')]
    wi = [h for h in slot_hits if h[3] == d and h[4] == 'write_imm']
    wo = [h for h in slot_hits if h[3] == d and h[4] not in ('write_imm',) and not h[4].startswith('indirect')]
    print('\n[A slot 0x%x] indirect call/jmp=%d %s' % (d, len(ind), [(hex(x[0]), x[1], x[2]) for x in ind]))
    print('[A slot 0x%x] write imm32=%d' % (d, len(wi)))
    for h in wi:
        ops = split_ops(h[2])
        print('   0x%x  %s  -> %s' % (h[0], h[2], ops[1] if len(ops) > 1 else '?'))
    print('[A slot 0x%x] write non-imm=%d %s' % (d, len(wo), [(hex(x[0]), x[1], x[2]) for x in wo]))

print('\n[A] .text direct call/jmp total=%d ; roots(e8/e9 target in window)=%d' % (len(e8e9), len(root_targets)))

# ------------------------------------------------------------- jump tables
TABLES = [0x7c6b58, 0x7c6b38, 0x7c7778, 0x7c7758, 0x7c7b3c, 0x7c7b1c, 0x7c7f10, 0x7c7ef0]
table_entries = {}
table_ranges = []
for base in TABLES:
    ents, i = [], 0
    while i < 512:
        v = read_dword(base + 4 * i)
        if v is None or not (TEXT[0] <= v < TEXT[0] + 0x400000):
            break
        ents.append(v); i += 1
    table_entries[base] = ents
    table_ranges.append((base, base + 4 * len(ents)))
print('\n[TABLES] dispatch sites referencing known tables / entries:')
for base in TABLES:
    print('  0x%x entries=%d range=0x%x..0x%x sites=%s' % (base, len(table_entries[base]),
          base, base + 4 * len(table_entries[base]), [hex(x) for x in tables_disp.get(base, [])]))
    print('     first=%s' % [hex(x) for x in table_entries[base][:12]])
print('[TABLES] all jmp-mem-with-abs-disp in .text: %s' % {hex(k): [hex(x) for x in v] for k, v in tables_disp.items()})

# ------------------------------------------------------------ B reachability
def in_table_range(a):
    for b, e in table_ranges:
        if b <= a < e:
            return True
    return False

CONDJ = re.compile(r'^(j[a-z]+|loop|loope|loopne|jecxz|jcxz)$')

def succ(addr, model):
    ins = get(addr)
    if ins is None:
        return []
    sz, mn, op = ins
    m = mn.lower()
    nxt = addr + sz
    if model['excl_tbl'] and in_table_range(nxt):
        nxt = None
    if m == 'call':
        if is_imm(op):
            t = int(op, 16)
            if model['excl_tbl'] and in_table_range(t):
                t = None
            r = [t] if (model['call_in'] and t) else []
            if nxt:
                r.append(nxt)
            return r
        return [nxt] if nxt else []
    if m == 'jmp':
        if is_imm(op):
            t = int(op, 16)
            return [] if (model['excl_tbl'] and in_table_range(t)) else [t]
        if 'ptr [' in op:
            d = memdisp(op)
            if model['tables'] and d in table_entries:
                return [e for e in table_entries[d]]
            return []
        return []
    if CONDJ.match(m) or m in ('jb', 'jae', 'je', 'jne', 'jz', 'jnz'):
        if is_imm(op):
            t = int(op, 16)
            r = [t] if not (model['excl_tbl'] and in_table_range(t)) else []
            if nxt:
                r.append(nxt)
            return r
        return [nxt] if nxt else []
    if m.startswith('ret') or m in ('int3', 'hlt'):
        if m.startswith('ret') and model['ret_fall']:
            return [nxt] if nxt else []
        return []
    return [nxt] if nxt else []

def closure(roots, model):
    seen = set()
    stack = [r for r in roots]
    while stack:
        a = stack.pop()
        if a in seen or not (W0 <= a < W1):
            continue
        seen.add(a)
        for s in succ(a, model):
            if s is not None and s not in seen:
                stack.append(s)
    return seen

TARGETS = sorted({0x7bf220, 0x7c39c0, 0x7c3d60, 0x7c3eb0, 0x7c4260, 0x7c43a0, 0x7c4730,
                  0x7c4b80, 0x7c4f90, 0x7c53a0, 0x7c57d0, 0x7c6d40, 0x7c6dd6, 0x7c6e94, 0x7c6fc8})
print('\n=== B. targets (%d) ===' % len(TARGETS))
for t in TARGETS:
    ins = M.get(t)
    refs = [a for a, m, tg in e8e9 if tg == t]
    intest = [b for b, e in table_entries.items() if t in e]
    print('  0x%x ins=%s refs=%s intable=%s' % (t, ins, [hex(x) for x in refs], [hex(x) for x in intest]))

base_model = dict(call_in=True, tables=True, ret_fall=False, excl_tbl=True)
models = {
    'M0_claimed(call_in,tables,ret_stop,excl_tbl)': dict(base_model),
    'M1_call_not_followed': dict(base_model, call_in=False),
    'M2_ret_fallthrough': dict(base_model, ret_fall=True),
    'M3_no_table_expansion': dict(base_model, tables=False),
    'M5_table_bytes_entered': dict(base_model, excl_tbl=False),
}
res = {}
for name, mdl in models.items():
    roots = set(root_targets) | {e for b in table_entries for e in table_entries[b]}
    s = closure(roots, mdl)
    hit = [t for t in TARGETS if t in s]
    res[name] = s
    print('\n[B %s] reachable_window_addrs=%d  targets_reachable=%d %s' % (name, len(s), len(hit), [hex(x) for x in hit]))

# M3 variant: extra roots from .rdata/.data dwords pointing into window
extra = {'rd': [], 'da': [], 'tx': []}
for name, sec, tag in (('.rdata', RDATA, 'rd'), ('.data', DATA, 'da'), ('.text', TEXT, 'tx')):
    v, o, rs, vs = sec
    n = rs // 4
    for i in range(n):
        d = int.from_bytes(raw[o + 4 * i:o + 4 * i + 4], 'little')
        if W0 <= d < W1:
            extra[tag].append((v + 4 * i, d))
print('\n[B M3 pointer-roots] .rdata=%d .data=%d .text=%d' % (len(extra['rd']), len(extra['da']), len(extra['tx'])))
roots3 = set(root_targets) | {e for b in table_entries for e in table_entries[b]}
roots3 |= {d for _, d in extra['rd']} | {d for _, d in extra['da']}
s3 = closure(roots3, base_model)
hit3 = [t for t in TARGETS if t in s3]
print('[B M3_pointer_roots(rd+da)] reachable=%d targets_reachable=%d %s' % (len(s3), len(hit3), [hex(x) for x in hit3]))
roots4 = roots3 | {d for _, d in extra['tx']}
s4 = closure(roots4, base_model)
hit4 = [t for t in TARGETS if t in s4]
print('[B M4_pointer_roots(rd+da+text)] reachable=%d targets_reachable=%d %s' % (len(s4), len(hit4), [hex(x) for x in hit4]))

# per-target: minimal evidence of unreachability - who points at it in imm form anywhere
print('\n[B] per-target summary (in M0): %s' % [(hex(t), t in res['M0_claimed(call_in,tables,ret_stop,excl_tbl)']) for t in TARGETS])

# --------------------------------------------------------- C: 0x7c7371 func
def dump(start, end, path):
    lines = []
    for addr, sz, mn, op in md.disasm_lite(raw[va2off(start):va2off(start) + (end - start)], start):
        lines.append('0x%08x  %-24s %s %s' % (addr, raw[va2off(addr):va2off(addr) + sz].hex(), mn, op))
    open(path, 'w').write('\n'.join(lines) + '\n')
    return len(lines)

nF = dump(0x7c7371, 0x7c8100, '_r224/y_audit_fn7c7371.asm')
print('\n[C] dumped 0x7c7371..0x7c8100 -> _r224/y_audit_fn7c7371.asm (%d lines)' % nF)

calls_7371 = [(a, m) for a, m, t in e8e9 if t == 0x7c7371]
print('[C1] call sites to 0x7c7371: %s' % [(hex(a), m) for a, m in calls_7371])
for a, m in calls_7371:
    print('[C1] context before 0x%x:' % a)
    prev = [x for x in sorted(M) if x < a][-14:]
    for p in prev:
        print('      0x%x %s %s' % (p, M[p][1], M[p][2]))
    print('      >> 0x%x %s %s' % (a, get(a)[1], get(a)[2]))
    nx = [x for x in sorted(M) if x > a][:5]
    for p in nx:
        print('      0x%x %s %s' % (p, M[p][1], M[p][2]))

# C2/C3/C4: keyword scan over function dump file
kws = ['ebp + 0x18]', 'ebp + 0x14]', 'ebp + 0x10]', 'ebp + 0xc]', 'ebp + 0x8]',
       'esi + 4', 'edi + 0x10', 'dec ebp', 'dec esi', '0x18]', '0x14]', '0x10]']
print('\n[C2/C3] keyword hits in function dump:')
for line in open('_r224/y_audit_fn7c7371.asm'):
    if any(k in line for k in ('ebp + 0x18]', 'esi + 4', 'edi + 0x10', 'dec ebp', 'ebp + 0x14]', 'ebp + 0x10]')):
        print('  ' + line.rstrip())

# epilogue check
print('\n[C3] bytes at 0x7c75cc..:')
for addr, sz, mn, op in md.disasm_lite(raw[va2off(0x7c75cc):va2off(0x7c75cc) + 40], 0x7c75cc):
    print('  0x%x %-20s %s %s' % (addr, raw[va2off(addr):va2off(addr) + sz].hex(), mn, op))

# all jcc referencing -0x... near cx==8 comparisons: print lines around cmp 8 / cmp 0x10
print('\n[C3] cmp/je lines mentioning 8 or 0x10 in dump (0x7c7371..0x7c7600):')
for line in open('_r224/y_audit_fn7c7371.asm'):
    a = int(line.split()[0], 16)
    if a <= 0x7c7650 and re.search(r'\b(cmp|je|jne|jz|jnz|ja|jb|jae|jbe|jg|jge|jl|jle)\b', line) and ('0x8' in line or ', 8' in line or '0x10' in line or '0x1' in line or '0x2' in line):
        print('  ' + line.rstrip())
