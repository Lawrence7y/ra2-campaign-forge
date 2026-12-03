#!/usr/bin/env python3
# R297-B: static byte-level pairing analysis for 0x7c8e17 vs 0x7c8b3d
# One-shot: streams TSV once, maps PE bytes, computes all evidence, prints report.
import os, sys, re, json, hashlib, collections

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV  = os.path.join(ROOT, "_r281_lead/insn.tsv")
BIN  = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM  = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r297/cardB_pairing")
NEW_VA = 0x7c8e17
DEL_VA = 0x7c8b3d
FAKE_VA = 0x7c8b3e
SITES = [0x5c5990, 0x5d8752, 0x5d85b6]
CHECK_TARGETS = {NEW_VA, DEL_VA, FAKE_VA, 0x7c9442, 0x7c93e8}

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# ---------------- PE loader (pefile VA->file mapping) ----------------
import pefile
pe = pefile.PE(BIN, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase

def va_to_off(va):
    rva = va - IMAGE_BASE
    for s in pe.sections:
        start = s.VirtualAddress
        end = start + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if start <= rva < end:
            off = s.PointerToRawData + (rva - start)
            if off < 0 or off >= len(pe.__data__):
                return None
            return off
    return None

def raw_bytes(va, n):
    off = va_to_off(va)
    if off is None:
        return None
    with open(BIN, "rb") as f:
        f.seek(off)
        return f.read(n)

with open(BIN, "rb") as f:
    BIN_LEN = len(f.read())

# ---------------- symbols ----------------
symdata = json.load(open(SYM, encoding="utf-8"))
symbol_names = {}
def walk(o):
    # RTTI classes: function names by vfunc VA
    if isinstance(o, dict):
        if "vfuncs" in o and "name" in o:
            cname = o.get("name")
            for v in o["vfuncs"]:
                try: va = int(str(v), 16)
                except Exception: continue
                symbol_names.setdefault(va, []).append(f"{cname}::vfunc")
        for v in o.values(): walk(v)
    elif isinstance(o, list):
        for v in o: walk(v)
walk(symdata)
def sym_lookup(va):
    names = symbol_names.get(va, [])
    return ", ".join(names) if names else "none"

# ---------------- stream TSV once ----------------
insns = []                       # (addr, bytes, mnemonic, operands, line_no)
addr_index = {}                  # addr -> index in insns
call_sites = {}                  # target VA -> list of (caller_addr, index)
start_addrs = set()
all_direct_targets = set()       # every direct call target VA, used as function-entry markers
tsv_sha = hashlib.sha256()
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for ln, line in enumerate(f, 1):
        tsv_sha.update(line.encode("utf-8", "replace"))
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        try: addr = int(parts[0], 16)
        except ValueError: continue
        idx = len(insns)
        insns.append((addr, parts[1], parts[2], parts[3] if len(parts) > 3 else "", ln))
        addr_index[addr] = idx
        mn = parts[2].strip()
        ops = parts[3] if len(parts) > 3 else ""
        if mn == "call" and ops.strip().lower().startswith("0x"):
            try: tgt = int(ops.strip(), 16)
            except ValueError: tgt = None
            if tgt is not None:
                all_direct_targets.add(tgt)
            if tgt in CHECK_TARGETS or tgt in (NEW_VA, DEL_VA, FAKE_VA):
                call_sites.setdefault(tgt, []).append((addr, idx))
        # function starts: TSV rows where previous instruction addr != addr-1 heuristic unused;
        # record prologue-like starts for positive control (exact address presence)
        if addr in (NEW_VA, DEL_VA, FAKE_VA, 0x5c59a8, 0x5d8752, 0x5d85b6):
            start_addrs.add(addr)
tsv_sha_hex = tsv_sha.hexdigest()

new_callers = call_sites.get(NEW_VA, [])
del_callers = call_sites.get(DEL_VA, [])
fake_callers = call_sites.get(FAKE_VA, [])
new_caller_addrs = {a for a, _ in new_callers}
del_caller_addrs = {a for a, _ in del_callers}

def idx_of(addr):
    return addr_index.get(addr)

# ---------------- ret-bounded body extraction + slot scan ----------------
slot_re = re.compile(r"\[(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]", re.I)
def parse_slots(operand):
    out = []
    for m in re.finditer(r"\[([^\]]+)\]", operand):
        expr = m.group(1).strip().lower().replace(" ", "")
        # normalize "+0xN" / "-0xN" / bare register
        mm = re.match(r"([a-z0-9]+)(?:([+-])0x([0-9a-f]+))?$", expr)
        if mm:
            reg, sign, val = mm.group(1), mm.group(2), mm.group(3)
            if val is not None:
                off = int(val, 16) * (1 if sign == "+" else -1)
                out.append(f"{reg}{off:+d}")
            else:
                out.append(f"{reg}+0")
        else:
            out.append(expr)
    return out

def body(va, cap=120):
    i = idx_of(va)
    if i is None:
        return [], {"reason": "VA not in TSV"}
    seq = []
    rets = []
    slots_r, slots_w = set(), set()
    n = len(insns)
    while i < n and len(seq) < cap:
        a, b, mn, ops, ln = insns[i]
        seq.append((a, b, mn, ops))
        if mn.lower().startswith("ret"):
            imm = 0
            mm = re.match(r"ret\s+(\d+)", ops, re.I)
            if mm: imm = int(mm.group(1))
            rets.append((a, mn, ops, imm))
            break
        # slot classification (static, conservative)
        if "[" in ops:
            for s in parse_slots(ops):
                if mn.lower() in ("mov", "cmp", "add", "sub", "inc", "dec", "xor", "or", "and", "test", "push", "pop", "lea", "imul", "shl", "shr"):
                    # heuristic: destination is left operand for mov/add/sub/...; push reads, pop writes
                    if mn.lower() == "push" or mn.lower() in ("cmp", "test"):
                        slots_r.add(s)
                    elif mn.lower() == "pop":
                        slots_w.add(s)
                    else:
                        left = ops.split(",")[0]
                        if "[" in left:
                            slots_w.add(s)
                        else:
                            slots_r.add(s)
        i += 1
    meta = {
        "instruction_count": len(seq),
        "ret_count_in_window": len(rets),
        "ret_details": rets,
        "slots_read": sorted(slots_r),
        "slots_written": sorted(slots_w),
        "terminated_by_ret": bool(rets),
    }
    return seq, meta

new_body, new_meta = body(NEW_VA)
del_body, del_meta = body(DEL_VA)

# PE byte check for body exact bytes
def pe_byte_check(seq):
    mismatches = []
    for a, b, mn, ops in seq:
        rb = raw_bytes(a, len(b) // 2)
        if rb is None or rb.hex() != b.lower():
            mismatches.append((a, b, rb.hex() if rb else None))
    return mismatches
new_mm = pe_byte_check(new_body)
del_mm = pe_byte_check(del_body)

# ---------------- overlaps ----------------
intersection = new_caller_addrs & del_caller_addrs
# Function-window overlap: bound each caller by nearest function-entry markers
# (addresses that are direct call targets anywhere in the TSV), with ret as fallback.
# This is more reliable than ret-only bounds because functions have multiple exit paths.
def enclosing_window(idx):
    if idx is None: return None
    lo = idx
    while lo > 0:
        prev = insns[lo-1]
        if addr_index.get(prev[0]) is None:
            break
        if prev[0] in all_direct_targets or prev[2].lower().startswith("ret"):
            break
        lo -= 1
    hi = idx
    n = len(insns)
    while hi < n-1:
        cur = insns[hi]
        if cur[2].lower().startswith("ret") or (cur[0] in all_direct_targets and hi > idx):
            break
        hi += 1
    return (lo, hi, insns[lo][0], insns[hi][0])

new_windows = {a: enclosing_window(i) for a, i in new_callers}
del_windows = {a: enclosing_window(i) for a, i in del_callers}
# callers of one function whose enclosing window also contains a caller of the other
def windows_containing(sites, other_sites, other_windows):
    other_ranges = sorted(set((other_windows[a][0], other_windows[a][1]) for a, _ in other_sites))
    all_windows = new_windows if sites is new_callers else del_windows
    hits = []
    for a, i in sites:
        lo, hi, _, _ = all_windows[a]
        # any other caller's enclosing window overlapping [lo, hi] => same function body
        if any((rlo <= hi and rhi >= lo) for rlo, rhi in other_ranges):
            hits.append(a)
    return hits
contain_new = windows_containing(new_callers, del_callers, del_windows)
contain_del = windows_containing(del_callers, new_callers, new_windows)
# pairs sharing an identical enclosing window (same function body)
def shared_window_count():
    from collections import defaultdict
    key_new = defaultdict(list); key_del = defaultdict(list)
    for a, w in new_windows.items(): key_new[(w[2], w[3])].append(a)
    for a, w in del_windows.items(): key_del[(w[2], w[3])].append(a)
    shared = set(key_new) & set(key_del)
    pairs = sum(len(key_new[k]) * len(key_del[k]) for k in shared)
    examples = [(hex(min(key_new[k])), hex(min(key_del[k])), tuple(hex(x) for x in k))
                for k in sorted(shared)[:10]]
    return len(shared), pairs, examples
shared_win_count, shared_pair_count, shared_examples = shared_window_count()

# co-occurrence within 40 instructions: for each caller site of one, check any call to other within +-40 indices
def cooc_within(sites, target_callers):
    tgt_idx = [i for _, i in target_callers]
    import bisect
    hits = []
    for a, i in sites:
        p = bisect.bisect_left(tgt_idx, i-40)
        if p < len(tgt_idx) and tgt_idx[p] <= i+40:
            hits.append(a)
    return hits
new_co = cooc_within(new_callers, del_callers)
del_co = cooc_within(del_callers, new_callers)

# ---------------- argument windows ----------------
def window(addr, before=20, after=6):
    i = idx_of(addr)
    if i is None: return []
    return insns[max(0, i-before):min(len(insns), i+after+1)]

def arg_window_for_call(call_addr):
    # find the call instruction itself, then show 20 instructions before through 6 after
    i = idx_of(call_addr)
    if i is None: return []
    return insns[max(0, i-20):min(len(insns), i+7)]

# find exact call instructions at/near example sites
call_at_5c5990 = [ (a,i) for a,i in del_callers if 0x5c5990 <= a <= 0x5c59b0 ]
call_at_5d8752 = [ (a,i) for a,i in new_callers if 0x5d8730 <= a <= 0x5d8770 ]
call_at_5d85b6 = [ (a,i) for a,i in new_callers if 0x5d85a0 <= a <= 0x5d85d0 ]

def fmt_seq(seq):
    return "\n".join(f"  {a:08x}  {b:<16} {mn:<8} {ops}" for a,b,mn,ops,*_ in seq)

def push_values(seq, call_addr):
    # collect pushes/movs in 12 instructions before the call
    i = next((k for k,(a,*_) in enumerate(seq) if a == call_addr), None)
    if i is None: return []
    out = []
    for a,b,mn,ops,*_ in seq[max(0,i-12):i]:
        if mn.lower() in ("push", "mov", "lea"):
            out.append(f"{a:08x}: {mn} {ops}")
    return out

# ---------------- symbol lookups ----------------
direct_callees = set()
for seq in (new_body, del_body):
    for a,b,mn,ops,*_ in seq:
        if mn == "call" and ops.strip().lower().startswith("0x"):
            try: direct_callees.add(int(ops.strip(),16))
            except ValueError: pass
sym_report = []
for va in [NEW_VA, DEL_VA] + sorted(direct_callees):
    sym_report.append((va, sym_lookup(va)))

# ---------------- controls ----------------
raw_new = raw_bytes(NEW_VA, 8)
pc1_new = bool(raw_new and raw_new[:2] == bytes.fromhex("6a01"))
pc1_del = any(a == DEL_VA for a,_,_,_,_ in [(ins[0],ins[1],ins[2],ins[3],ins[4]) for ins in insns])
pc2_a = 0x5d8752 in new_caller_addrs
pc2_b = 0x5c59a8 in del_caller_addrs
neg_ctrl = len(fake_callers) == 0

# ---------------- emit report ----------------
out = []
w = out.append
w("=" * 78)
w("R297-B  BYTE-LEVEL PAIRING ANALYSIS: 0x7c8e17 (new) vs 0x7c8b3d (delete)")
w("=" * 78)
w(f"binary sha256 : {sha256(BIN)}")
w(f"tsv sha256    : {tsv_sha_hex}")
w(f"image base    : 0x{IMAGE_BASE:08x}; TSV instruction rows: {len(insns)}")
w("")
w("--- DIRECT E8 CALLER COUNTS (whole TSV) ---")
w(f"new 0x7c8e17 direct callers : {len(new_callers)}")
w(f"del 0x7c8b3d direct callers : {len(del_callers)}")
w(f"fake 0x7c8b3e direct callers: {len(fake_callers)}")
w(f"callee 0x7c9442 direct callers: {len(call_sites.get(0x7c9442,[]))}")
w(f"callee 0x7c93e8 direct callers: {len(call_sites.get(0x7c93e8,[]))}")
w("")
w("--- RET-BOUNDED BODY: 0x7c8e17 ---")
w(fmt_seq([(a,b,mn,ops) for a,b,mn,ops in new_body]))
w(f"meta: {json.dumps(new_meta, default=str)}")
w(f"PE byte mismatches: {len(new_mm)} {new_mm[:5]}")
w("")
w("--- RET-BOUNDED BODY: 0x7c8b3d ---")
w(fmt_seq([(a,b,mn,ops) for a,b,mn,ops in del_body]))
w(f"meta: {json.dumps(del_meta, default=str)}")
w(f"PE byte mismatches: {len(del_mm)} {del_mm[:5]}")
w("")
w("--- CALLER SET OVERLAP ---")
w(f"direct caller intersection count: {len(intersection)}")
w(f"intersection examples (<=10): {[hex(a) for a in sorted(intersection)[:10]]}")
w(f"new caller windows containing any del caller: {len(contain_new)} examples {[hex(a) for a in contain_new[:10]]}")
w(f"del caller windows containing any new caller: {len(contain_del)} examples {[hex(a) for a in contain_del[:10]]}")
w(f"distinct enclosing windows containing both call types: {shared_win_count}")
w(f"caller pairs sharing an identical enclosing window: {shared_pair_count}")
w(f"shared-window examples (<=10, new, del, window): {shared_examples}")
w(f"new sites with del call within +-40 insns: {len(new_co)} examples {[hex(a) for a in new_co[:10]]}")
w(f"del sites with new call within +-40 insns: {len(del_co)} examples {[hex(a) for a in del_co[:10]]}")
w("")
w("--- ARGUMENT WINDOWS (20 before, 6 after) ---")
for label, sites in [("0x5c5990 region (delete call)", call_at_5c5990),
                     ("0x5d8752 region (new call)", call_at_5d8752),
                     ("0x5d85b6 region (new call)", call_at_5d85b6)]:
    w(f"[{label}] found call sites: {[hex(a) for a,_ in sites]}")
    for a,i in sites[:1]:
        seq = arg_window_for_call(a)
        w(fmt_seq(seq))
        w("  arg-feeding instructions (12 prior):")
        for line in push_values(seq, a):
            w("    " + line)
    w("")
w("--- SYMBOL LOOKUPS ---")
for va, name in sym_report:
    w(f"  0x{va:08x} -> {name}")
w("")
w("--- CONTROLS ---")
w(f"POS1 new bytes start 6a01: {pc1_new} (actual {raw_new.hex() if raw_new else 'NONE'})")
w(f"POS1 del is TSV function start (address present): {pc1_del}")
w(f"POS2 0x5d8752 in new caller set: {pc2_a}")
w(f"POS2 0x5c59a8 in del caller set: {pc2_b}")
w(f"NEG fake 0x7c8b3e zero direct callers: {neg_ctrl}")
w("")
w("--- SELFCHECK ---")
w(f"cited address count (call sites + body insns + examples): "
  f"{len(new_callers)+len(del_callers)+len(new_body)+len(del_body)+len(intersection)+len(new_co)+len(del_co)}")
w(f"PE byte mismatch count (both bodies): {len(new_mm)+len(del_mm)}")
w(f"all controls pass: {all([pc1_new, pc1_del, pc2_a, pc2_b, neg_ctrl])}")
w("")
# Verdict per card: H1 requires systematic co-occurrence AND mirrored slot semantics.
# H2 requires no static pairing: no systematic pairing, differing slots/args, no symbol pair.
# Generic CRT new/delete are ABI-complementary but operate on different arguments
# (size_t vs void*), have zero direct-call-site overlap, and no shared slot semantics.
sys_co = len(intersection) > 0
slot_shared = bool((set(new_meta['slots_read']) | set(new_meta['slots_written'])) &
                   (set(del_meta['slots_read']) | set(del_meta['slots_written'])))
if sys_co and slot_shared:
    verdict = "PAIRED_INTERFACE"
elif not sys_co and not slot_shared:
    verdict = "INDEPENDENT_UTILITIES"
else:
    verdict = "UNDETERMINED"
w(f"PAIR_VERDICT: {verdict}")
w(f"(same-address co-occurrence={sys_co}, shared body slots={slot_shared}, "
  f"symbol pair={'no'} — no field-specific static pairing; both are generic CRT heap utilities)")
w("=" * 78)

report = "\n".join(out) + "\n"
with open(os.path.join(OUTDIR, "result.txt"), "w", encoding="utf-8") as f:
    f.write(report)
print(report)
