#!/usr/bin/env python3
# R272-B: static write-author forensics for 0x87beb8 and 0x8610b4..0x8650b8.
# One command reproduces every number in REPORT.md. Static only; no process is started.
import os, re, math, struct, hashlib, collections, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
OUT = BASE + '/_r272/work_B'
IB = 0x400000
TARGET = 0x87beb8
NEAR_LO, NEAR_HI = 0x87be80, 0x87bf00   # card-specified near window for 0x87beb8
TAB_LO, TAB_HI = 0x8610b4, 0x8650b8     # table to investigate (exclusive end)
CH = 0x10000                            # 64 KiB streaming chunk; never whole-.text detail

# ---- PE / raw bytes ----
pe = pefile.PE(SAMPLE, fast_load=True)
d0 = open(SAMPLE, 'rb').read()
sec_by_name = {s.Name.decode('latin1').rstrip('\x00'): s for s in pe.sections}
text_s, data_s = sec_by_name['.text'], sec_by_name['.data']
TEXT = d0[text_s.PointerToRawData:text_s.PointerToRawData + text_s.SizeOfRawData]
TEXT_VA = IB + text_s.VirtualAddress
TEND = TEXT_VA + len(TEXT)
DATA_RAW_LO = IB + data_s.VirtualAddress
DATA_RAW_HI = DATA_RAW_LO + data_s.SizeOfRawData     # only file-backed part of .data
DATA_VIRT_HI = DATA_RAW_LO + data_s.Misc_VirtualSize


def va_to_rawoff(va):
    if not (DATA_RAW_LO <= va < DATA_RAW_HI):
        return None
    return data_s.PointerToRawData + (va - DATA_RAW_LO)


print('SAMPLE size=%d md5=%s imagebase=%#x entry=%#x' %
      (len(d0), hashlib.md5(d0).hexdigest(), IB,
       IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint))
print('SECTIONS .text VA=%#x rawsz=%#x | .data VA=%#x rawsz=%#x virt=%#x' %
      (TEXT_VA, len(TEXT), DATA_RAW_LO, data_s.SizeOfRawData, data_s.Misc_VirtualSize))
print('DATA_FILE_BACKED=[%#x,%#x) TARGET_IN_RAW=%s TABLE_IN_RAW=%s' %
      (DATA_RAW_LO, DATA_RAW_HI, DATA_RAW_LO <= TARGET < DATA_RAW_HI,
       DATA_RAW_LO <= TAB_LO < DATA_RAW_HI))

# ---- raw initial values ----
o = va_to_rawoff(TARGET)
b4 = d0[o:o + 4]
print('RAW @%#x bytes=%s u32=%#x file_backed=yes' % (TARGET, b4.hex(), struct.unpack('<I', b4)[0]))
print('RAW @%#x..%#x:' % (TARGET - 8, TARGET + 16))
for va in range(TARGET - 8, TARGET + 16, 8):
    print('  %#x: %s' % (va, d0[va_to_rawoff(va):va_to_rawoff(va) + 8].hex(' ')))
print('TABLE_SIZE bytes=%d f32_slots=%d' % (TAB_HI - TAB_LO, (TAB_HI - TAB_LO) // 4))
onext = va_to_rawoff(TAB_HI)
print('NEXT_SEGMENT @%#x first8u32=%s first8f32=%s' %
      (TAB_HI,
       ' '.join('%08x' % struct.unpack_from('<I', d0, onext + 4*i)[0] for i in range(8)),
       ' '.join('%.9g' % struct.unpack_from('<f', d0, onext + 4*i)[0] for i in range(8))))

# ---- streaming lite disassembly of .text (no md.detail on whole range) ----
md = Cs(CS_ARCH_X86, CS_MODE_32)          # detail=False => disasm_lite
ins_list = []                              # (addr, size, mnemonic, op_str) only
pos, bad, nins = TEXT_VA, 0, 0
while pos < TEND:
    chunk = TEXT[pos - TEXT_VA:pos - TEXT_VA + CH]
    got = 0
    lastend = pos
    for a, sz, mn, op in md.disasm_lite(chunk, pos):
        ins_list.append((a, sz, mn, op))
        lastend = a + sz
        got += 1
    if got == 0:
        bad += 1
        pos += 1                            # resumable: skip 1 byte, never a chunk
    else:
        pos = lastend
    nins += got
print('SCAN insns=%d badbytes_skipped=%d chunks_max=%#x' % (nins, bad, CH))

starts = [x[0] for x in ins_list]
by_addr = {x[0]: x for x in ins_list}


def at(va):
    e = by_addr.get(va)
    return ('%s %s' % (e[2], e[3])) if e else '<no-insn-boundary>'


def ins_at(va):
    return by_addr.get(va)


def encl_fn(va):
    """Approx enclosing function: nearest prior ret/leave-ret boundary (card only needs an approximate owner)."""
    k = bisect.bisect_right(starts, va) - 1
    laststart = None
    for j in range(k, max(-1, k - 4096), -1):
        a, sz, mn, op = ins_list[j]
        if mn.startswith('ret') or mn == 'leave':
            laststart = ins_list[j + 1][0] if j + 1 <= k else None
            break
    return laststart


# ---- operand classifiers on lite text (regex; conservative & explicit) ----
HEX = r'(?:0x)?[0-9a-fA-F]+'
MEM_ABS = re.compile(r'\[\s*(?:(?:dword|word|byte|qword)\s+)?(?:ptr\s+)?(0x[0-9a-fA-F]+)\s*\]')
REG_MEM = re.compile(r'\[\s*(?:(?:dword|word|byte|qword)\s+)?(?:ptr\s+)?(\w{1,3})\s*(?:\+\s*(0x[0-9a-fA-F]+))?\s*\]')
MEM_SIB = re.compile(r'\[\s*(?:(?:dword|word|byte|qword)\s+)?(?:ptr\s+)?(\w{1,3})\s*\*\s*([1248])\s*(?:\+\s*(0x[0-9a-fA-F]+))?\s*\]')
IMM = re.compile(r'\b(0x[0-9a-fA-F]+)\b')
REGNAME = re.compile(r'^\s*(\w{1,3})\s*,\s*(.*)$')
ST_OP = re.compile(r'^(?:mov|movzx|movsx|movs|st|lea|add|sub|and|or|xor|inc|dec|neg|not|shl|shr|sar|rol|ror|imul|xchg|cmpxchg|bts|btr|bt)')
LD_OP = re.compile(r'^(?:mov|movzx|movsx|movs|ld|lea|add|sub|and|or|xor|inc|dec|neg|not|shl|shr|sar|rol|ror|imul|xchg|cmpxchg)')
X87_ST = ('fst', 'fstp', 'fist', 'fistp', 'fbstp', 'fisttp')
X87_LD = ('fld', 'fild')

# read-form guard: first operand looks like a register (not [..]) => write to memory destination
# Strict write-mnemonic whitelist. Positive control: 'mov [0x87beb8], eax'.
# Negative control: 'mov eax,[0x87beb8]', 'lea ecx,[0x87beb8]', 'fmul qword ptr [0x87bed0]',
# 'fld dword ptr [eax*4+0x8610b4]' must all be classified as non-writes.
WRITE_MN = re.compile(r'^(?:mov|movzx|movsx|movs|stos|st|add|sub|and|or|xor|inc|dec|neg|not|shl|shr|sar|rol|ror|imul|xchg|cmpxchg|bts|btr|bt|fst|fstp|fist|fistp|fbstp|fisttp|push|pop|call)(?:\.|$|\s)')

def is_mem_dest(mn, op, oi=0):
    parts = [p.strip() for p in op.split(',')]
    if oi >= len(parts):
        return False
    dst = parts[oi]
    if mn in X87_ST or mn.startswith('fst'):
        return True
    if mn.startswith('cmpxchg'):
        return oi == 1
    if not WRITE_MN.match(mn):
        return False
    if mn.startswith('push') or mn.startswith('pop') or mn.startswith('call'):
        return False
    return '[' in dst


def abs_targets(op):
    out = []
    for m in MEM_ABS.finditer(op):
        try:
            out.append(int(m.group(1), 16))
        except ValueError:
            pass
    return out


def sib_targets(op):
    out = []
    for m in MEM_SIB.finditer(op):
        try:
            out.append(int(m.group(3), 16) if m.group(3) else 0)
        except (ValueError, IndexError):
            pass
    return out


def width_of(mn, op):
    for t in ('byte', 'word', 'dword', 'qword'):
        if re.search(r'\b' + t + r'\b', op):
            return t
    if mn.startswith('movzx') or mn.startswith('movsx'):
        return 'byte/word-extend'
    return 'dword(default)'


# ---- dataflow: 2-instruction window, reg <- imm32 / lea(reg,[abs]), then [reg+disp] write ----
REG_ORDER = ['eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp']
REG_SET = set(REG_ORDER)


def consts_of(mn, op, mnem0):
    """Return {reg: absolute constant} established by this instruction; only trivial provable forms."""
    if mnem0.startswith('lea'):
        m = REGNAME.match(op)
        if m and MEM_ABS.fullmatch(m.group(2).strip()):
            return {m.group(1).lower(): int(MEM_ABS.fullmatch(m.group(2).strip()).group(1), 16)}
        return {}
    if mnem0 in ('mov', 'xor', 'push'):
        m = REGNAME.match(op)
        if m and m.group(1).lower() in REG_SET:
            r = m.group(1).lower()
            src = m.group(2).strip()
            im = IMM.fullmatch(src)
            if im:
                return {r: int(im.group(1), 16)}
            if mnem0 == 'xor' and src.lower() == r:
                return {r: 0}
            if src.lower() in REG_SET:
                return {r: None}      # reg-to-reg copy handled as unknown (keeps this a 2-insn window)
    return {}


# ---- single pass collecting all categories for both targets (and near-range) ----
RANGES = {'near': (NEAR_LO, NEAR_HI), 'table': (TAB_LO, TAB_HI)}
hits = {k: collections.defaultdict(list) for k in RANGES}   # range -> category -> records
abs_data_operands = 0
batch_sites = []       # (addr, mnemonic, op_str, kind, touched_ranges)

REP = re.compile(r'^rep\w*\s+(stos|movs|scas|lods)')
CALL = re.compile(r'\bcall\b')

for idx, (a, sz, mn, op) in enumerate(ins_list):
    mnem0 = mn.split('.')[0].lower()
    base_mn = mn[3:] if mn.startswith('rep') else mn
    # absolute data operand census (positive control: must include known reads at 0x7cbdb0 / 0x4cadff)
    for t in abs_targets(op) + sib_targets(op):
        if DATA_RAW_LO <= t < DATA_VIRT_HI:
            abs_data_operands += 1
    # batch writes: rep stos / memset / memcpy / call with dest in near-range
    if REP.match(mn) or 'memset' in op.lower() or 'memcpy' in op.lower():
        touched = [t for t in abs_targets(op) + sib_targets(op) if DATA_RAW_LO <= t < DATA_VIRT_HI]
        batch_sites.append((a, mn, op, 'rep/mem', touched))
    # (a)(b)(d) direct absolute writes, all widths, + SIB disp-only forms
    for oi in range(0, 1):
        for t in abs_targets(op) + sib_targets(op):
            for rname, (lo, hi) in RANGES.items():
                if lo <= t < hi:
                    w = is_mem_dest(mnem0, op, oi)
                    # determine width even for non-first operand
                    parts = [p.strip() for p in op.split(',')]
                    wd = width_of(mnem0, parts[oi] if oi < len(parts) else op)
                    hits[rname]['a_direct_write' if w else 'b_direct_read'].append((a, mn, op, wd, t))
    # (c) 2-instruction dataflow window
    if idx > 0:
        prev_a, prev_sz, prev_mn, prev_op = ins_list[idx - 1]
        # Bad-byte skips may make the neighboring decode non-contiguous; each
        # instruction is still a valid decode, so the 2-insn window remains sound.
        prev0 = prev_mn.split('.')[0].lower()
        env = consts_of(prev_mn, prev_op, prev0)
        if env:
            for m in REG_MEM.finditer(op):
                r = m.group(1).lower()
                if r in env and env[r] is not None:
                    disp = int(m.group(2), 16) if m.group(2) else 0
                    t = (env[r] + disp) & 0xffffffff
                    for rname, (lo, hi) in RANGES.items():
                        if lo <= t < hi:
                            w = is_mem_dest(mnem0, op, 0)
                            hits[rname]['c_window_write' if w else 'c_window_read'].append(
                                (a, mn, op, width_of(mnem0, op), t,
                                 '%#x: %s %s' % (prev_a, prev_mn, prev_op)))

# ---- x87 compare: count fld dword ptr [eax*4+0x8610b4] near known anchor 0x4cadff / 0x4cb0c1 ----
x87_tbl = []
for a, sz, mn, op in ins_list:
    if mn in X87_LD and TAB_LO <= sum(abs_targets(op)) < TAB_HI and 'eax' in op and '*4' in op:
        x87_tbl.append((a, mn, op))
print('X87_INDEXED_LOADS table=', len(x87_tbl))
for r in x87_tbl[:10]:
    print('  %#x  %s %s' % r)
print('KNOWN_ANCHORS  4cadff=%s | 4cb0c1=%s' % (at(0x4cadff), at(0x4cb0c1)))
print('KNOWN_87BEB8_READ 7cbdb0=%s (misaligned mid-insn; true read at 7cbdaf) | 7cbdaf=%s' % (at(0x7cbdb0), at(0x7cbdaf)))

# ---- completeness / control ----
known_anchors = []
for x in (0x4cadff, 0x4cb0c1, 0x7cbdaf):
    e = ins_at(x)
    known_anchors.append((x, e is not None))
print('CONTROL_POS anchors_found=%s (all True expected; 7cbdaf replaces misaligned 7cbdb0)' % known_anchors)
print('CONTROL_NEG sentinel_0xdeadbeef_abs=%d (must be 0)' %
      sum(1 for a, sz, mn, op in ins_list if 0xdeadbeef in abs_targets(op)))
print('CONTROL_NEG sentinel_0x87beb7_abs=%d (must be 0; misaligned decoy)' %
      sum(1 for a, sz, mn, op in ins_list if 0x87beb7 in abs_targets(op)))
print('ABS_DATA_OPERANDS=%d' % abs_data_operands)

# ---- report hits ----
for rname, cats in hits.items():
    print('=== RANGE %s [%#x,%#x) ===' % (rname, *RANGES[rname]))
    for cat in ('a_direct_write', 'b_direct_read', 'c_window_write', 'c_window_read'):
        L = cats[cat]
        print('  %-16s count=%d' % (cat, len(L)))
        for rec in L[:40]:
            if len(rec) == 6:
                a, mn, op, wd, t, prev = rec
                print('    %#x %s %s | w=%s t=%#x | prev=%s' % (a, mn, op, wd, t, prev))
            else:
                a, mn, op, wd, t = rec
                print('    %#x %s %s | w=%s t=%#x' % (a, mn, op, wd, t))
        if len(L) > 40:
            print('    ... (%d more)' % (len(L) - 40))
    print('  DISTINCT_WRITE_TARGETS=%s' %
          ' '.join('%#x' % t for t in sorted({r[4] for c in ('a_direct_write', 'c_window_write')
                                              for r in cats[c]})))

# writes outside the 0x7cbdaf..0x7cbddc window
win_lo, win_hi = 0x7cbdaf, 0x7cbddc
outside = [r for c in ('a_direct_write', 'c_window_write')
           for r in hits['near'][c] if not (win_lo <= r[0] < win_hi)]
print('TARGET_WRITES_OUTSIDE_INIT_FN=%d' % len(outside))
for r in outside[:40]:
    print('  %#x %s %s -> %#x' % (r[0], r[1], r[2], r[4]))

# batch-write census near the target (also: calls with abs operand in near range)
near_batch = [s for s in batch_sites if any(NEAR_LO <= t < NEAR_HI for t in s[4])]
print('BATCH_SITES_TOTAL=%d NEAR_TARGET_BATCH=%d' % (len(batch_sites), len(near_batch)))
for s in near_batch[:40]:
    print('  %#x %s %s -> %s' % (s[0], s[1], s[2], ','.join('%#x' % t for t in s[4])))
# any call whose operand is an absolute address in or adjacent to near range
call_near = [(a, mn, op, [t for t in abs_targets(op) if NEAR_LO - 0x200 <= t < NEAR_HI + 0x200])
             for a, sz, mn, op in ins_list if CALL.search(mn) and
             any(NEAR_LO - 0x200 <= t < NEAR_HI + 0x200 for t in abs_targets(op))]
print('CALLS_NEAR_TARGET=%d' % len(call_near))
for r in call_near[:40]:
    print('  %#x %s %s -> %s' % (r[0], r[1], r[2], ','.join('%#x' % t for t in r[3])))

# ---- Q4: closed-form residual table (first & last 64 f32), honest reporting ----
N = (TAB_HI - TAB_LO) // 4
tab = [struct.unpack_from('<f', d0, va_to_rawoff(TAB_LO) + 4*i)[0] for i in range(N)]
print('=== Q4 TABLE f32 first64 / last64 ===')
k = math.tan(tab[1])   # t[1]=atan(1*k) => k=tan(t[1]); index0=0 degenerate
print('ATAN_K_FROM_INDEX1=%.12g (tan(t[1]), t[1]=%.9g)' % (k, tab[1]))
print('IDX WORD F32 DECIMAL ATAN_RESID RATIONAL_RESID(k) MONOTONE_DELTA')
mono = True
for i in list(range(64)) + list(range(N - 64, N)):
    word = struct.unpack_from('<I', d0, va_to_rawoff(TAB_LO) + 4*i)[0]
    v = tab[i]
    rat = 1.0 / (1.0 + i * k) if (1.0 + i * k) else float('nan')
    delta = v - tab[i - 1] if i > 0 else float('nan')
    if i > 0 and delta < 0:
        mono = False
    print('%d %08x %.9g %.9g %.9g %.9g' %
          (i, word, v, v - math.atan(i * k), v - rat, delta))
print('MONOTONE_OVER_SAMPLED=%s' % mono)
# global fit diagnostics (full table, not just first/last 64)
max_atan = max(abs(tab[i] - math.atan(i * k)) for i in range(N))
rat_k = 1.0 / (N - 1) * (1.0 / tab[N - 1] - 1.0) if tab[N - 1] else float('nan')
max_rat = max(abs(tab[i] - (1.0 / (1.0 + i * rat_k))) for i in range(N)) if rat_k == rat_k else float('nan')
print('FULL_TABLE_ATAN_MAXABS=%.9g  RATIONAL_k=%.12g MAXABS=%.9g' % (max_atan, rat_k, max_rat))
print('TABLE_LAST=%dth %.9g atan(Inf)=%.9g diff=%.9g' %
      (N - 1, tab[-1], math.pi / 2, tab[-1] - math.pi / 2))
print('DONE')
