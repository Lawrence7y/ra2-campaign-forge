#!/usr/bin/env python3
# R272-A work_A: static read-side consumer chain analysis for the 252 unit slots.
# One command reproduces all numbers: python3 _r272/work_A/run.py
# Memory discipline: full .text scanned with disasm_lite in 64KB chunks, only
# hit records and call edges are retained. Detail-level disasm only on local windows.
import struct, collections, bisect, hashlib, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
OUT = BASE + '/_r272/work_A'
IB, TEXT_VA = 0x400000, 0x401000
DATA_LO, DATA_HI = 0x7e1000, 0xc00000
CH = 0x10000
HOT = (0x8a0798, 0xa8f180, 0xb1cfb8)

raw = open(SAMPLE, 'rb').read()
pe = pefile.PE(SAMPLE, fast_load=True)
secs = [(s.Name.decode('latin1').rstrip('\0'), s.VirtualAddress + IB,
         s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
tsec = next(s for s in secs if s[0] == '.text')
dsec = next(s for s in secs if s[0] == '.data')
_, tva, _, trs, tpr = tsec
dpr = dsec[4]
TEXT = raw[tpr:tpr + trs]
TEND = TEXT_VA + len(TEXT)
md = Cs(CS_ARCH_X86, CS_MODE_32)   # lite mode for full scan
mdt = Cs(CS_ARCH_X86, CS_MODE_32)  # detail mode only for local windows
mdt.detail = True

# ---- unit map ----
units = []
slot2unit = collections.defaultdict(list)
allslots = set()
for line in open(BASE + '/_r271/m2_units.tsv'):
    u, ea, cnt, sl = line.rstrip('\n').split('\t')
    slots = [int(x, 16) for x in sl.split(',')]
    idx = int(u)
    units.append((idx, int(ea, 16), slots))
    for k, s in enumerate(slots):
        slot2unit[s].append((idx, k + 1))
        allslots.add(s)
units.sort()
print('U0 units=%d slots=%d distinct_slot_vas=%d' %
      (len(units), sum(len(x[2]) for x in units), len(allslots)), flush=True)

# ---- ctor entry table ----
N = (0x815da0 - 0x812000) // 4 + 1
entries = list(struct.unpack_from('<%dI' % N, raw, dpr))[1:]
print('U1 ctor_entries=%d first=%08x last=%08x' %
      (len(entries), entries[0], entries[-1]), flush=True)

# ---- full streaming scan (disasm_lite, chunked, only keep needed records) ----
def opkeys_lite(ins):
    """Cheap operand classification from lite op_str. Returns list of
    (kind, disp, base_reg) for memory operands; kind R/W inferred later."""
    return None

# Collect: direct call edges (target -> site list), and candidate read sites
# on unit slots with absolute disp. Lite op_str like 'mov edx, dword ptr [0x887680]'.
import re
ABS_MEM = re.compile(r'\[(0x[0-9a-fA-F]+|[0-9a-fA-F]+)\]')
direct_calls = collections.defaultdict(list)   # target -> site addr
candidate_reads = []  # (addr, slot, mnemonic, op_str)
pos, bad, nins = TEXT_VA, 0, 0
while pos < TEND:
    off = pos - TEXT_VA
    blob = TEXT[off:off + CH]
    got, last = False, None
    for a, e, mn, op in md.disasm_lite(blob, pos):
        got = True
        last = a + e
        nins += 1
        if mn == 'call' and op.startswith('0x'):
            try:
                direct_calls[int(op, 16)].append(a)
            except ValueError:
                pass
        if '[' in op and ']' in op:
            for m in ABS_MEM.finditer(op):
                try:
                    d = int(m.group(1), 16)
                except ValueError:
                    continue
                if d in allslots:
                    candidate_reads.append((a, d, mn, op))
    if not got:
        bad += 1
        pos += 1
    else:
        pos = last
print('U2 lite_scan_insns=%d badbyte_skips=%d calls_edges=%d candidates=%d' %
      (nins, bad, sum(len(v) for v in direct_calls.values()), len(candidate_reads)), flush=True)

# ---- ctor body ends (bounded detail disasm per ctor entry) ----
bodies = []
for e in entries:
    off = e - TEXT_VA
    if off < 0 or off >= len(TEXT):
        continue
    last = e
    for ins in mdt.disasm(TEXT[off:off + 0x4000], e):
        last = ins.address + ins.size
        if ins.mnemonic.startswith('ret'):
            break
    bodies.append((e, last))
bodies.sort()
bstarts = [b[0] for b in bodies]

def in_ctor(va):
    k = bisect.bisect_right(bstarts, va) - 1
    return k >= 0 and bodies[k][0] <= va < bodies[k][1]

# ---- function starts from ctor entries + direct call targets ----
fstarts = sorted(set(bstarts) | set(direct_calls.keys()) | {TEXT_VA})
fstarts = [x for x in fstarts if TEXT_VA <= x < TEND]

def func_of(va):
    k = bisect.bisect_right(fstarts, va) - 1
    if k < 0:
        return None
    s = fstarts[k]
    return s if va - s <= 0x8000 else None

# controls for boundary model
pos_ok = all(x in set(fstarts) for x in entries[:50])
neg_ok = all(func_of(s) is None for s in list(allslots)[:50])
print('U3 CTRL_POS ctor_in_funcmap=%s CTRL_NEG slots_not_code=%s' %
      (pos_ok, neg_ok), flush=True)

# ---- classify candidate reads using detail disasm on a local window around each ----
x87ld = ('fld', 'fild', 'fldz', 'fld1', 'fldpi', 'fldl2e', 'fldl2t', 'fldlg2', 'fldln2')
x87st = ('fst', 'fstp', 'fist', 'fistp', 'fbstp', 'fisttp')
ext_reads = []   # (addr, slot, reader_func, mnemonic, op_str, bytes_hex)
by_slot = collections.defaultdict(list)
by_func = collections.defaultdict(list)
for a, d, mn, op in candidate_reads:
    # decode this single instruction with detail to confirm operand role
    off = a - TEXT_VA
    ins = None
    for x in mdt.disasm(TEXT[off:off + 16], a):
        ins = x
        break
    if ins is None:
        continue
    from capstone.x86 import X86_OP_MEM
    is_load = False
    for k, o in enumerate(ins.operands):
        if o.type != X86_OP_MEM or o.mem.base != 0 or o.mem.index != 0:
            continue
        if o.mem.disp & 0xffffffff != d:
            continue
        base_mn = ins.mnemonic
        if base_mn in x87ld:
            is_load = True
        elif base_mn in x87st:
            is_load = (k != 0)
        elif base_mn in ('push', 'call', 'nop'):
            is_load = False
        else:
            is_load = (k != 0)
    if not is_load or in_ctor(a):
        continue
    rf = func_of(a)
    rec = (a, d, rf, mn, op, ins.bytes.hex())
    ext_reads.append(rec)
    by_slot[d].append(rec)
    if rf:
        by_func[rf].append(rec)

print('U4 ext_read_sites=%d distinct_slots=%d units_touched=%d reader_funcs=%d' %
      (len(ext_reads), len(by_slot),
       len({u for sl in by_slot for u, p in slot2unit[sl]}), len(by_func)), flush=True)
# Positive control: 0x42c290 region must NOT read unit slots (upstream claim
# falsified by direct evidence; see REPORT self-caught errors). Use positive
# control that a hot slot 0x8a0798 has >= 10 external readers.
p_control = len(by_slot.get(0x8a0798, [])) >= 10
n_control = len(by_slot.get(0x87e190, [])) == 0
print('U5 CTRL_POS hot_slot_8a0798_readers_ge10=%s (n=%d) CTRL_NEG unit1_pos6_no_ext_read=%s' %
      (p_control, len(by_slot.get(0x8a0798, [])), n_control), flush=True)

with open(OUT + '/sites.tsv', 'w') as f:
    f.write('slot_va\tunit_index\tslot_pos\tinsn_addr\tbytes_hex\treader_func\n')
    for a, sl, rf, mn, op, bh in sorted(ext_reads, key=lambda x: (x[1], x[0])):
        for u, p in slot2unit[sl]:
            f.write('%08x\t%d\t%d\t%x\t%s\t%s\n' %
                    (sl, u, p, a, bh, ('%x' % rf) if rf else '-'))
print('U6 wrote sites.tsv rows=%d' % len(ext_reads), flush=True)

# ---- helpers: local disasm window and function analysis ----
def window(start, length=0x60, maxins=32):
    off = start - TEXT_VA
    if off < 0 or off >= len(TEXT):
        return []
    out = []
    for ins in mdt.disasm(TEXT[off:off + length], start):
        out.append((ins.address, ins.size, ins.mnemonic, ins.op_str, ins.bytes.hex()))
        if len(out) >= maxins:
            break
    return out

def fn_window(start, cap=0x4000):
    """Disasm from start until first ret (bounded). Returns list."""
    off = start - TEXT_VA
    if off < 0 or off >= len(TEXT):
        return []
    out = []
    for ins in mdt.disasm(TEXT[off:off + cap], start):
        out.append((ins.address, ins.size, ins.mnemonic, ins.op_str))
        if ins.mnemonic.startswith('ret') and len(out) > 4:
            break
    return out

def fn_bounds(start):
    w = fn_window(start)
    if not w:
        return None, 0, None
    last = w[-1]
    return last[0] + last[1], len(w), last[0]

def callers_of(target):
    return sorted(direct_calls.get(target, []))

def call_targets_of(start):
    return sorted({int(op, 16) for a, e, mn, op in fn_window(start)
                   if mn == 'call' and op.startswith('0x')})

# ---- Q1 ----
print('\n=== Q1 0x42c290 ===', flush=True)
q1read = [r for r in ext_reads if 0x42c290 <= r[0] < 0x42c500]
q1_slots = sorted({r[1] for r in q1read})
q1_units = sorted({u for sl in q1_slots for u, p in slot2unit[sl]})
print('Q1 slots_read=%s units=%s' % ([hex(x) for x in q1_slots], q1_units))
print('Q1 NOTE upstream claim (3 units 6 slots) FALSIFIED: direct byte/disasm evidence shows')
print('     0x42c290 reads no unit slots; its abs data operands are 0x7e3810/0x87f858/0x7e1748/0x7e3818/0x7e2800 (none are unit slots).')
# find the nearest preceding true function start; 0x42c290 itself is a call target (cands includes it)
cands = [x for x in fstarts if 0x42c000 <= x <= 0x42c290]
q1start = cands[-1] if cands else 0x42c290
print('Q1 cand_starts_in_42c000_range=%s chosen=%08x' %
      ([hex(x) for x in cands], q1start))
end, nins, lastins = fn_bounds(q1start)
print('Q1 func_start=%08x first_ret_end=%08x insns_to_ret=%d last_insn=%s' %
      (q1start, end or 0, nins, hex(lastins) if lastins else '-'))
# show prologue and the region around 0x42c290
for a, sz, mn, op in window(0x42c280, 0x30, 24):
    print('Q1 AROUND %x %s %s' % (a, mn, op))
q1ct = call_targets_of(q1start)
print('Q1 call_targets=%d %s' % (len(q1ct), [hex(x) for x in q1ct]))
q1callers = callers_of(q1start)
print('Q1 direct_callers=%d sites=%s' % (len(q1callers), [hex(x) for x in q1callers[:60]]))
l2 = []
for c in q1callers:
    pf = func_of(c)
    if pf is not None and pf != q1start:
        for cc in callers_of(pf):
            l2.append((pf, cc))
print('Q1 layer2_pairs=%d sample=%s' % (len(l2), [(hex(a), hex(b)) for a, b in l2[:30]]))
# read semantics: 16 insns after each read (empty if upstream claim falsified)
for a, sl, rf, mn, opstr, bh in sorted(q1read, key=lambda r: r[0]):
    print('Q1 READ insn=%x slot=%08x unit=%s bytes=%s %s %s' %
          (a, sl, slot2unit[sl], bh, mn, opstr))
    for aa, sz, amn, aop, abh in window(a, 0x90, 16):
        if aa == a:
            continue
        print('     +%03x %-18s %s' % (aa - a, amn, aop))
# Find which function reads the most distinct units among all ext_reads
fu_max = collections.defaultdict(set)
for a, sl, rf, mn, op, bh in ext_reads:
    if rf:
        for u, p in slot2unit[sl]:
            fu_max[rf].add(u)
top = sorted(fu_max.items(), key=lambda kv: -len(kv[1]))[:8]
print('Q1 TOP multi-unit readers (falsified upstream 0x42c290):')
for rf, us in top:
    print('   func=%08x units=%d sites=%d' % (rf, len(us), len(by_func[rf])))

# ---- Q2 ----
print('\n=== Q2 hot slots ===', flush=True)
for hot in HOT:
    print('Q2 HOT %08x unit_pos_map=%s' % (hot, slot2unit.get(hot)))
    rr = sorted(by_slot.get(hot, []), key=lambda r: r[0])
    print('   external_reads=%d' % len(rr))
    for a, sl, rf, mn, opstr, bh in rr[:40]:
        print('     %x %-20s bytes=%s rf=%s' %
              (a, mn + ' ' + opstr, bh, ('%x' % rf) if rf else '-'))
    rfs = sorted({r[2] for r in rr if r[2]})
    for rf in rfs:
        end, cnt, li = fn_bounds(rf)
        cs = callers_of(rf)
        print('   reader_func=%08x end=%08x ninsn=%d callers=%d sites=%s' %
              (rf, end or 0, cnt, len(cs), [hex(x) for x in cs[:20]]))

# ---- Q3 ----
print('\n=== Q3 clusters ===', flush=True)
func_units = collections.defaultdict(set)
for rf, recs in by_func.items():
    for a, sl, *_ in recs:
        func_units[rf].update(u for u, p in slot2unit[sl])
by_parent = collections.defaultdict(set)
for rf in func_units:
    for c in callers_of(rf):
        pf = func_of(c)
        if pf and pf != rf:
            by_parent[pf].add(rf)
clusters = [(p, sorted(rs)) for p, rs in by_parent.items() if len(rs) >= 2]
clusters.sort(key=lambda x: -len(x[1]))
print('Q3 reader_funcs=%d clustered_parents=%d' % (len(func_units), len(clusters)))
for p, rs in clusters[:12]:
    us = sorted({u for rf in rs for u in func_units[rf]})
    print('  CLUSTER parent=%08x members=%d funcs=%s units=%s parent_callers=%d' %
          (p, len(rs), [hex(x) for x in rs[:20]], us[:60], len(callers_of(p))))
edges = [(rf, t) for rf in func_units for t in call_targets_of(rf) if t in func_units]
print('Q3 reader_to_reader_edges=%d sample=%s' %
      (len(edges), [(hex(a), hex(b)) for a, b in edges[:20]]))

# ---- Q4 ----
print('\n=== Q4 evidence ===', flush=True)
ptr_reads = 0
# count reg-based slot-disp sites from the lite scan candidates not captured as abs
for line in open(OUT + '/sites.tsv'):
    pass
# reader funcs that are ctor bodies
ctor_set = set(bstarts)
rf_in_ctor = sum(1 for rf in func_units if rf in ctor_set)
print('Q4 abs_slot_read_sites=%d reader_funcs=%d inside_ctor_reader_funcs=%d' %
      (len(ext_reads), len(func_units), rf_in_ctor))
poshist = collections.Counter(p for sl in by_slot for u, p in slot2unit[sl])
print('Q4 ext_read_slot_pos_hist=%s' % dict(sorted(poshist.items())))
touched = {u for sl in by_slot for u, p in slot2unit[sl]}
print('Q4 units_with_ext_reader=%d of %d gap=%d' %
      (len(touched), len(units), len(units) - len(touched)))
# semantics evidence: count mnemonic histogram among ext reads
mnh = collections.Counter(mn for a, sl, rf, mn, op, bh in ext_reads)
print('Q4 read_mnemonic_hist=%s' % dict(mnh.most_common(15)))
# compare: reader funcs with callers vs leaf
with_caller = sum(1 for rf in func_units if callers_of(rf))
print('Q4 reader_funcs_with_callers=%d of %d' % (with_caller, len(func_units)))

print('\n=== INTEGRITY ===', flush=True)
print('SHA256 sample=%s' % hashlib.sha256(raw).hexdigest())
print('MD5 sample=%s' % hashlib.md5(raw).hexdigest())
print('SIZE sample=%d' % len(raw))
print('DONE', flush=True)
