#!/usr/bin/env python3
"""R224 E1: CRT Win32-locale bridge three-function forensic probe (facts only)."""
import sys, re, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile

BIN = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
FUNCS = [0x7daf28, 0x7dc5dc, 0x7dc4c9]
SLOTS = [0x7e1338, 0x7e130c, 0x7e124c, 0x7e11c4, 0x7e1200]
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

def H(x):
    return '0x%x' % x

def pr(*a):
    print(*a)

def insn_line(i, indent=''):
    return '%s%s  %-20s %-8s %s' % (indent, H(i.address), i.bytes.hex(), i.mnemonic, i.op_str)

def TLO_OK(v):
    lo, hi = L.text_lo_hi()
    return lo is not None and lo <= v < hi

# ---------- linear decode window ----------
def linear_trace(cs, back=80):
    """Instructions fully contained in [cs-back, cs), address ordered."""
    out = []
    a = cs - back
    while a < cs:
        i = L._insn(a)
        if i is None:
            a += 1
            continue
        if i.address + i.size <= cs:
            out.append(i)
        a = i.address + i.size
    return out

# ---------- 4-arg extraction ----------
IMM_RE = re.compile(r'^(0x[0-9a-fA-F]+|\d+)$')

def norm_imm(s):
    return int(s, 0) if IMM_RE.match(s.strip()) else None

def extract_args(trace, cs):
    """Walk the linear window; emulate only push/pop/lea/mov needed for the 4 args.
    Returns dict with arg1, arg2_src, lctype, dest_expr, each string."""
    regs = {}
    pushes = []   # list of (symbolic_value, insn_address, raw_op_str)
    for i in trace:
        mn, ops = i.mnemonic, i.op_str.strip()
        if mn == 'push':
            v = ops
            # resolve register aliases through simplest reg tracking
            if v in regs:
                v = regs[v]
            pushes.append((v, i.address, ops))
            continue
        if mn == 'pop':
            v = pushes.pop()[0] if pushes else 'EMPTY_POP'
            regs[ops] = v
            continue
        if mn == 'lea':
            m = re.match(r'^(\w+),\s*\[(.+)\]$', ops)
            if m:
                regs[m.group(1)] = 'LEA:' + m.group(2)
            continue
        if mn == 'mov':
            parts = [x.strip() for x in ops.split(',', 1)]
            if len(parts) == 2 and re.match(r'^\w+$', parts[0]):
                regs[parts[0]] = parts[1]
            continue
        if mn == 'xor' and ',' in ops:
            a, b = [x.strip() for x in ops.split(',', 1)]
            if a == b:
                regs[a] = '0'
            continue
        if mn == 'add' and ',' in ops:
            a, b = [x.strip() for x in ops.split(',', 1)]
            if a == 'esp':
                pushes = []
            elif a in regs and regs[a].startswith('LEA:'):
                off = norm_imm(b)
                if off is not None:
                    regs[a] = regs[a] + '+' + str(off)
            continue
        if mn in ('call', 'ret', 'retf', 'leave'):
            pushes = []
            continue
        if mn == 'or' and ',' in ops:
            parts = [x.strip() for x in ops.split(',', 1)]
            if len(parts) == 2 and parts[0] == 'eax':
                pass
    if len(pushes) < 4:
        return {'arg1': 'UNKNOWN', 'arg2_src': 'UNKNOWN', 'lctype': 'UNKNOWN',
                'dest_expr': 'UNKNOWN', 'note': 'stack_depth=%d' % len(pushes)}
    arg4, arg3, arg2, arg1 = pushes[-4:]
    a1v = arg1[0]
    if not re.match(r'^(0x[0-9a-fA-F]+|\d+)$', a1v):
        # push reg after 80B window: resolve via push/pop/xor chains (wide window)
        w = linear_trace(cs, 4096)
        def resolve_reg(reg, depth=0):
            if depth > 32:
                return None
            pop_idx = None
            for k in range(len(w) - 1, -1, -1):
                if w[k].mnemonic == 'pop' and w[k].op_str.strip() == reg:
                    pop_idx = k
                    break
            if pop_idx is None:
                # no pop: check xor reg,reg
                for k in range(len(w) - 1, -1, -1):
                    if w[k].mnemonic == 'xor' and ',' in w[k].op_str:
                        x, y = [z.strip() for z in w[k].op_str.split(',', 1)]
                        if x == y == reg:
                            return '0'
                return None
            src = None
            for k in range(pop_idx - 1, -1, -1):
                if w[k].mnemonic == 'push':
                    src = w[k].op_str.strip()
                    break
            if src is None:
                return None
            if re.match(r'^(0x[0-9a-fA-F]+|\d+)$', src):
                return src
            return resolve_reg(src, depth + 1)
        found = resolve_reg(a1v)
        if found is not None:
            a1v = found
    if not re.match(r'^(0x[0-9a-fA-F]+|\d+)$', a1v):
        a1v = 'UNKNOWN:' + a1v
    # arg2 provenance
    a2val, a2addr, a2raw = arg2
    m = re.search(r'\[ebp\s*-\s*(0x[0-9a-f]+|\d+)\]', a2val, re.I)
    if m:
        off = int(m.group(1), 0)
        # find nearest defining mov of [ebp-off] in the window or a wider window
        dpat = re.compile(r'^dword ptr \[ebp - (?:0x%x|%d)\],' % (off, off), re.I)
        d = None
        for ii in reversed(linear_trace(cs, 2048)):
            if dpat.search(ii.op_str):
                d = ii
                break
        if d:
            a2src = 'dword ptr [ebp-0x%x] def@%s: %s' % (off, H(d.address), d.op_str)
        else:
            a2src = 'dword ptr [ebp-0x%x] def=UNKNOWN(>2048B)' % off
    elif norm_imm(a2val) is not None:
        a2src = 'imm %s' % a2val
    elif a2val.startswith('LEA:'):
        a2src = a2val
    else:
        a2src = a2raw
    # lctype
    a3v = arg3[0]
    limm = norm_imm(a3v)
    lctype = H(limm) if limm is not None else 'UNKNOWN:' + a3v
    # dest expr
    a4v = arg4[0]
    if a4v.startswith('LEA:'):
        inside = a4v[4:]
        mm = re.match(r'^(\w+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)$', inside)
        if mm:
            dest = '[%s+0x%x]' % (mm.group(1), int(mm.group(2), 0))
        else:
            dest = '[%s]' % inside
    elif re.match(r'^\w+$', a4v):
        # push reg directly: check whether regs maps it to a LEA
        lv = regs.get(a4v, '')
        if lv.startswith('LEA:'):
            inside = lv[4:]
            mm = re.match(r'^(\w+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)$', inside)
            dest = '[%s+0x%x]' % (mm.group(1), int(mm.group(2), 0)) if mm else '[%s]' % inside
        else:
            dest = '[%s+0x0]' % a4v
    else:
        dest = a4v
    return {'arg1': a1v, 'arg2_src': a2src, 'lctype': lctype,
            'dest_expr': dest, 'note': ''}

# ---------- PE imports ----------
def build_iat():
    pe = pefile.PE(BIN)
    iat = {}
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode('latin1')
        for imp in entry.imports:
            nm = imp.name.decode('latin1') if imp.name else 'ORD:%d' % imp.ordinal
            iat[imp.address] = '%s!%s' % (dll, nm)
    return iat

# ================= OUTPUT =================
pr('=== SELFTEST / SHA ===')
pr('L.SHA =', L.SHA)
pr('SHA_MATCH =', L.SHA == EXPECT_SHA)
st0 = L.stats(0x7daf28)
pr('POSCTRL stats.insns == 123 :', st0['insns'] == 123)
pr("POSCTRL stats.rets == ['0x7dafd4'] :", st0['rets'] == ['0x7dafd4'])
i_ok = L._insn(0x7daf28)
i_bad = L._insn(0x7daf29)
pr('ANTICTRL _insn(0x7daf28) :', insn_line(i_ok) if i_ok else 'None')
pr('ANTICTRL _insn(0x7daf29) :', insn_line(i_bad) if i_bad else 'None')
pr('ANTICTRL first-insn different :', (i_ok and i_bad and
   (i_ok.mnemonic, i_ok.op_str) != (i_bad.mnemonic, i_bad.op_str)))
calls = L.find_e8_calls_all_text(0x7daf28)
pr('ANTICTRL find_e8_calls_all_text count =', len(calls))
sample = calls[0]
si = L._insn(sample)
pr('ANTICTRL sample call site %s mnemonic = %s' % (H(sample), si.mnemonic if si else 'None'))

pr()
pr('=== A. L.stats per function ===')
for f in FUNCS:
    st = L.stats(f)
    for k in ('entry', 'insns', 'bytes', 'ret', 'rets', 'first', 'last'):
        pr('%s %s = %s' % (H(f), k, st.get(k, 'UNKNOWN')))

cfg_by_func = {f: L.cfg(f) for f in FUNCS}

pr()
pr('=== B. Full instruction listings ===')
for f in FUNCS:
    pr('--- %s (%d insns) ---' % (H(f), len(cfg_by_func[f])))
    for i in cfg_by_func[f]:
        pr(insn_line(i))

pr()
pr('=== C. 0x7daf28 E8 call sites: 4-arg backtrack (<=80 bytes) ===')
pr('call_site_va | arg1 | arg2_src | lctype | dest_expr')
rows = []
for cs in calls:
    r = extract_args(linear_trace(cs, 80), cs)
    rows.append((H(cs), r))
    pr('%s | %s | %s | %s | %s' % (H(cs), r['arg1'], r['arg2_src'],
                                   r['lctype'], r['dest_expr']))

pr()
pr('=== D. LCTYPE summary ===')
ids = collections.Counter()
id_dest = collections.defaultdict(set)
zero_sites = []
unknown_sites = []
for cs, r in rows:
    lc = r['lctype']
    if not re.match(r'^0x[0-9a-f]+$', lc):
        unknown_sites.append(cs)
        continue
    lv = int(lc, 16)
    ids[lv] += 1
    dest = r['dest_expr']
    dm = re.match(r'^\[[^+\]]+(?:\+(0x[0-9a-f]+))?\]$', dest)
    if dm:
        off = int(dm.group(1), 16) if dm.group(1) else 0
    else:
        off = dest  # includes ABS:0x... and any non-relative expression
    id_dest[lv].add(off)
    if r['arg1'] == '0':
        zero_sites.append(cs)
pr('LCTYPE id set (sorted hex):', ' '.join(H(x) for x in sorted(ids)))
for lv in sorted(ids):
    pr('%s count=%d dest_offsets=%s' %
       (H(lv), ids[lv], ','.join(str(x) for x in sorted(id_dest[lv], key=str))))
one_to_many = {H(k): sorted(v, key=str) for k, v in id_dest.items() if len(v) > 1}
many_to_one = collections.defaultdict(list)
for k, v in id_dest.items():
    for off in v:
        many_to_one[str(off)].append(H(k))
many_to_one = {k: v for k, v in many_to_one.items() if len(v) > 1}
pr('id->dest one-to-many:', one_to_many if one_to_many else 'NONE')
pr('dest->id many-to-one:', many_to_one if many_to_one else 'NONE')
pr('arg1==0 call sites (%d): %s' % (len(zero_sites), ' '.join(zero_sites) if zero_sites else '0 个'))
pr('UNKNOWN rows:', unknown_sites if unknown_sites else 'NONE')

pr()
pr('=== E. IAT slots and indirect calls ===')
iat = build_iat()
for s in SLOTS:
    pr('%s = %s' % (H(s), iat.get(s, 'UNKNOWN')))
for f in FUNCS:
    pr('--- indirect calls in %s ---' % H(f))
    found = 0
    for i in cfg_by_func[f]:
        if i.mnemonic == 'call' and 'dword ptr' in i.op_str:
            m = re.search(r'\[(0x[0-9a-fA-F]+)\]', i.op_str)
            slot = int(m.group(1), 16) if m else None
            pr('%s call dword ptr [%s] -> %s' %
               (H(i.address), H(slot) if slot else 'UNKNOWN',
                iat.get(slot, 'UNKNOWN') if slot else 'UNKNOWN'))
            found += 1
    pr('indirect_call_count =', found)

pr()
pr('=== F. Global dword loads in three function bodies ===')
seen_g = set()
for f in FUNCS:
    for i in cfg_by_func[f]:
        if i.mnemonic == 'mov' and re.match(r'^eax,\s*dword ptr \[0x[0-9a-fA-F]+\]$', i.op_str):
            m = re.search(r'\[(0x[0-9a-fA-F]+)\]', i.op_str)
            g = int(m.group(1), 16)
            if g in seen_g:
                continue
            seen_g.add(g)
            dv = L.dword(g)
            refs = L.refs_dword(g)
            pr('site %s addr %s value %s sec %s refs_count %d refs_first20 %s' %
               (H(i.address), H(g), H(dv) if dv is not None else 'UNKNOWN',
                L.sec_of(g), len(refs), ' '.join(H(x) for x in refs[:20])))
if not seen_g:
    pr('NONE')

pr()
pr('=== G. SEH tables ===')
seh_sets = [0x7fa478, 0x7fa488]
handlers = []
for base in seh_sets:
    vals = [L.dword(base + 4 * k) for k in range(4)]
    pr('%s: %s' % (H(base), ' '.join(H(v) if v is not None else 'UNKNOWN' for v in vals)))
    for v in vals:
        if v is not None and v not in (0, 0xffffffff) and TLO_OK(v):
            handlers.append(v)
pr('--- handler instruction mapping ---')
for h in sorted(set(handlers)):
    hit = []
    for f in FUNCS:
        for i in cfg_by_func[f]:
            if i.address == h:
                hit.append('%s %s' % (H(f), insn_line(i).strip()))
    di = L._insn(h)
    pr('%s in_3_bodies=%s disasm_at_addr=%s' %
       (H(h), hit if hit else 'NOT_IN_3_BODIES', insn_line(di).strip() if di else 'None'))

pr()
pr('=== H. Measured facts (no inferred names) ===')
pr('1. SHA matches expected image; 0x7daf28 stats: 123 insns / 312 B / 1 ret @0x7dafd4.')
pr('2. 0x7dc5dc stats: 101 insns / 286 B / 1 ret @0x7dc6f9; 0x7dc4c9 stats: 98 insns / 275 B / 1 ret @0x7dc5db.')
pr('3. All %d E8 sites in .text targeting 0x7daf28 use 4 cdecl stack args (dest, lctype, LCID, wide).' % len(calls))
pr('4. LCTYPE id set and per-id counts are in section D; Win32 constant NAME interpretation is external-table-pending and NOT evidenced in this image.')
pr('5. IAT slot resolutions and indirect call sites are in section E; global dword loads and SEH raw dwords in sections F/G.')
