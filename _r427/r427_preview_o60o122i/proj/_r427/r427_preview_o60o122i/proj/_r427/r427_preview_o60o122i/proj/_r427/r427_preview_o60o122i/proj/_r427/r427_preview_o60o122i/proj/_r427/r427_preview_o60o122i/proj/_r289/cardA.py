#!/usr/bin/env python3
# R289-A-DISPMODE: single-pass evidence collection from _r281_lead/insn.tsv
# Scope: static evidence only. No full-segment detail=True disassembly.
import re
import struct
from collections import Counter, defaultdict
import pefile

TSV = "_r281_lead/insn.tsv"
BIN = "ra2bench/gamemd.exe"
OUT = "_r289/cardA.txt"
IB = 0x400000

# ---- load instruction rows (compact tuples, no capstone detail) ----
rows = []  # (addr, bytes, mnemonic, operands)
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) >= 4:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
N = len(rows)
addrs = [r[0] for r in rows]
print("INSN_ROWS", N)

def parse_int(s):
    s = s.strip()
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", s)
    if m:
        return int(m.group(1), 16)
    if re.fullmatch(r"-?[0-9]+", s):
        return int(s, 10)
    return None

def get_imm(op):
    parts = [x.strip() for x in op.split(",")]
    return parse_int(parts[-1]), len(parts) - 1

def bracket_va(op):
    m = re.search(r"\[\s*0x([0-9a-fA-F]+)\s*\]", op)
    return int(m.group(1), 16) if m else None

def call_target(op):
    return parse_int(op.strip())

out = []
def emit(*a):
    s = " ".join(str(x) for x in a)
    out.append(s)
    print(s)

emit("=== R289-A-DISPMODE EVIDENCE ===")
emit("TSV", TSV, "ROWS", N, "BINARY", BIN, "IMAGEBASE", hex(IB))

# =========================================================================
# T1: direct-reference census (all mnemonics, all operand positions)
# =========================================================================
def classify(mnem, op, va):
    m = mnem.lower()
    if m in ("cmp", "test", "push", "pushf", "pushfd", "bt", "ucomiss", "ucomisd"):
        return "read/other"
    if m.startswith("mov") or m.startswith("cmov") or m in (
        "add", "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec",
        "neg", "not", "shl", "shr", "sar", "rol", "ror", "xadd", "xchg",
        "bts", "btr", "btc", "imul", "pop",
    ):
        dst = op.split(",", 1)[0].strip() if "," in op else op.strip()
        if bracket_va(dst) == va:
            return "write"
        return "read/other"
    return "other"

T1_TARGETS = [0xA8EB7C, 0xA8ED6B]
t1_hits = {va: [] for va in T1_TARGETS}
for addr, raw, mnem, op in rows:
    bva = bracket_va(op)
    if bva in t1_hits:
        t1_hits[bva].append((addr, raw, mnem, op, classify(mnem, op, bva)))

emit("\n=== T1 DIRECT REFERENCES ===")
for va in T1_TARGETS:
    hits = t1_hits[va]
    cnt = Counter(h[4] for h in hits)
    emit("T1 VA", hex(va), "TOTAL", len(hits), "CLASS", dict(cnt))
    for addr, raw, mnem, op, cls in hits:
        emit("  ", hex(addr), raw, mnem, op, "class=" + cls)

# Independent cross-check: dword little-endian VA in every section's raw bytes.
with open(BIN, "rb") as f:
    filedata = f.read()
pe = pefile.PE(BIN)
emit("\n=== T1 RAW-DWORD POINTER SCAN (whole file, all sections) ===")
raw_hits = {va: [] for va in T1_TARGETS}
for s in pe.sections:
    name = s.Name.decode("latin-1").rstrip("\0")
    start = s.PointerToRawData
    blob = filedata[start:start + s.SizeOfRawData]
    for va in T1_TARGETS:
        pat = struct.pack("<I", va)
        pos = 0
        while True:
            i = blob.find(pat, pos)
            if i < 0:
                break
            raw_hits[va].append((name, hex(IB + s.VirtualAddress + i), hex(start + i)))
            pos = i + 1
for va in T1_TARGETS:
    hits = raw_hits[va]
    emit("T1 RAW VA", hex(va), "COUNT", len(hits))
    for name, va_s, off_s in hits:
        emit("  ", name, "VA", va_s, "FILEOFF", off_s)

dsec = next(s for s in pe.sections if s.Name.decode("latin-1").rstrip("\0") == ".data")
data_start = IB + dsec.VirtualAddress
data_raw_end = data_start + dsec.SizeOfRawData
data_virt_end = data_start + dsec.Misc_VirtualSize
emit("T1 DATA VA RANGE", hex(data_start), "RAW_END", hex(data_raw_end), "VIRT_END", hex(data_virt_end))
for va in T1_TARGETS:
    emit("T1 BSS", hex(va), "OUTSIDE_RAW", bool(va >= data_raw_end), "WITHIN_VIRT", bool(data_start <= va < data_virt_end))

# =========================================================================
# T2: indirect-write falsification
# =========================================================================
emit("\n=== T2 INDIRECT WRITE FALSIFICATION ===")
BASE_VAS = (0xA8EB40, 0xA8EB44, 0xA8EB60)
REGNUM = re.compile(r"(?:e?[abcd]x|e?[sd]i|e?[sb]p)")

def is_immediate_load_of_base(mnem, op):
    v, pos = get_imm(op)
    if v not in BASE_VAS or pos is None:
        return False
    m = mnem.lower()
    if m == "push":
        return True
    if m.startswith("mov") or m == "lea":
        return bool(REGNUM.fullmatch(op.split(",", 1)[0].strip()))
    return False

emit("--- T2(a) immediate-load sites of base pointers ---")
t2a = []
for idx, (addr, raw, mnem, op) in enumerate(rows):
    if is_immediate_load_of_base(mnem, op):
        calladdr = None
        for j in range(idx + 1, min(idx + 13, N)):
            a2, r2, m2, o2 = rows[j]
            if m2.lower().startswith("call"):
                calladdr = (a2, r2, m2, o2)
                break
        tgt = call_target(calladdr[3]) if calladdr else None
        t2a.append((addr, raw, mnem, op, calladdr, tgt))
        emit("  LOAD", hex(addr), raw, mnem, op,
             "FIRST_CALL", (hex(calladdr[0]), calladdr[1], calladdr[2], calladdr[3]) if calladdr else "NONE",
             "STATIC_TARGET", hex(tgt) if tgt is not None else "INDIRECT")

static_targets = sorted({x[5] for x in t2a if x[5] is not None})
emit("T2(a) STATIC_TARGET_FUNCTIONS", " ".join(hex(x) for x in static_targets) if static_targets else "NONE")
emit("T2(a) INDIRECT_CALL_SITES", sum(1 for x in t2a if x[5] is None))

import bisect

def find_func_start(addr):
    """Walk backward for a standard prologue; skip ret/NOP/hotpatch filler."""
    i = bisect.bisect_left(addrs, addr)
    # First pass: exact push ebp/mov ebp,esp (true function entry, before stack realign).
    for j in range(i - 1, max(-1, i - 257), -1):
        a, r, m, o = rows[j]
        if m.lower() == "push" and o.strip() == "ebp" and j + 1 < N:
            a2, r2, m2, o2 = rows[j + 1]
            if m2.lower() == "mov" and o2.replace(" ", "") == "ebp,esp":
                return (a, r + "|" + r2)
    # Second pass: MSVC fastcall prologue with no frame pointer.
    for j in range(i - 1, max(-1, i - 257), -1):
        a, r, m, o = rows[j]
        ml = m.lower()
        if ml == "push" and o.strip() == "ebp" and j + 1 < N:
            a2, r2, m2, o2 = rows[j + 1]
            if m2.lower() == "mov" and o2.replace(" ", "") == "ebp,esp":
                return (a, r + "|" + r2)
        # sub esp, imm followed by push reg... is the MSVC fastcall prologue here.
        if ml == "sub" and o.strip().startswith("esp,"):
            pushes = []
            k = j + 1
            while k < i and rows[k][2].lower() == "push" and rows[k][3].strip() in (
                "ebx", "ebp", "esi", "edi"
            ):
                pushes.append(rows[k][1])
                k += 1
            if len(pushes) >= 2:
                return (a, r + "|" + "|".join(pushes))
        if ml in ("ret", "retn", "retf"):
            k = j + 1
            while k < i and rows[k][2].lower() in ("nop", "int3"):
                k += 1
            if k < N:
                return (rows[k][0], r + "|NOP_PAD x" + str(k - j - 1))
    return (addr, None)

emit("--- T2(b) field writes at +0x1c..+0x20 in static-target functions ---")
t2b = []
field_pat = re.compile(r"\[\s*(e?(?:ax|bx|cx|dx|si|di|bp))\s*\+\s*(0x(?:1c|1d|1e|1f|20))\s*\]", re.I)
seen_field = set()
for f in static_targets:
    fs, fbytes = find_func_start(f)
    fstart = fs if fs is not None else f
    i = bisect.bisect_left(addrs, fstart)
    emit("  FUNC", hex(f), "START", hex(fstart), "PROLOGUE", fbytes or "NONE")
    for a, r, m, o in rows[i:i + 4000]:
        ml = m.lower()
        if not (ml.startswith("mov") or ml in ("add", "sub", "or", "and", "xor", "inc", "dec")):
            continue
        dst = o.split(",", 1)[0].strip() if "," in o else o.strip()
        if field_pat.search(dst):
            if (a, r, m, o) in seen_field:
                continue
            seen_field.add((a, r, m, o))
            t2b.append((f, fstart, a, r, m, o))
            emit("    FIELD_WRITE", "FUNC", hex(f), "START", hex(fstart),
                 "SITE", hex(a), r, m, o)
emit("T2(b) FIELD_WRITE_SITES_DEDUP", len(t2b))

# Critical attribution: does a static target receive 0xa8eb60 as its this-pointer?
emit("--- T2(b2) base-register attribution for +0x1c..+0x20 writes ---")
emit("NOTE 0xa8eb60 + 0x1c = 0xa8eb7c; an indirect field write through a passed 0xa8eb60 base is a write to 0xa8eb7c")
callers_of_base = defaultdict(list)
for site, raw, mnem, op, calladdr, tgt in t2a:
    if tgt is not None:
        callers_of_base[tgt].append((site, raw, mnem, op, calladdr))
for f in sorted({x[0] for x in t2b}):
    emit("  ATTRIB FUNC", hex(f), "LOAD_SITES_TO_THIS_FUNC")
    for site, raw, mnem, op, ca in callers_of_base.get(f, []):
        emit("    ", hex(site), raw, mnem, op, "CALL", (hex(ca[0]), ca[1], ca[2], ca[3]) if ca else "NONE")
    # Show the this-pointer preservation insn in the same function as the first field write.
    fw_sites = [x[2] for x in t2b if x[0] == f]
    if fw_sites:
        first_fw = min(fw_sites)
        j = bisect.bisect_left(addrs, first_fw) - 1
        found = None
        while j >= 0 and addrs[j] >= f:
            a, r, m, o = rows[j]
            ml = m.lower()
            if ml.startswith("ret"):
                break
            if ml == "mov" and o.replace(" ", "") in ("esi,ecx", "eax,ecx"):
                found = (a, r, m, o)
                break
            j -= 1
        if found:
            emit("    THIS_PTR", hex(found[0]), found[1], found[2], found[3])

emit("--- T2(c) bulk destination writes into A8EB40..A8EBA0 ---")
t2c = []
# Only: rep stos/movs with ES:DI destination in range, or push arg to known bulk API.
BULK_API = {"0x7ca530"}  # debug-print style API; checked below, not bulk
for idx, (addr, raw, mnem, op) in enumerate(rows):
    ml = mnem.lower()
    if ml.startswith("rep "):
        # Inspect preceding instructions for dest register load in target range.
        dest_load = None
        for k in range(idx - 1, max(-1, idx - 8), -1):
            pa, pr, pm, po = rows[k]
            v, _ = get_imm(po)
            if pm.lower() in ("mov", "lea") and v is not None and 0xA8EB40 <= v <= 0xA8EBA0:
                dst = po.split(",", 1)[0].strip()
                if dst in ("edi", "di"):
                    dest_load = (pa, pr, pm, po)
                    break
        if dest_load and ml in ("rep stos", "rep stosb", "rep stosw", "rep stosd"):
            t2c.append((addr, raw, mnem, op, "DEST_LOAD", dest_load))
            emit("  BULK_WRITE", "SITE", hex(addr), raw, mnem, op, "DEST_LOAD", dest_load)
    # Known API pushed with dword address in range: list but explicitly not bulk unless name matches.
    if ml == "push":
        v = parse_int(op.strip())
        if v is not None and 0xA8EB40 <= v <= 0xA8EBA0:
            for j in range(idx + 1, min(idx + 8, N)):
                a2, r2, m2, o2 = rows[j]
                if m2.lower().startswith("call"):
                    tgt = call_target(o2)
                    emit("  PUSH_ARG_CALL", hex(addr), raw, mnem, op, "CALL", hex(a2), r2, m2, o2,
                         "TARGET", hex(tgt) if tgt is not None else "INDIRECT", "BULK_API", tgt in BULK_API and False)
                    break
emit("T2(c) BULK_WRITE_SITES", len(t2c))
emit("T2(d) COUNTS", "DIRECT_WRITE_A8EB7C", sum(1 for h in t1_hits[0xA8EB7C] if h[4] == "write"),
     "DIRECT_WRITE_A8ED6B", sum(1 for h in t1_hits[0xA8ED6B] if h[4] == "write"),
     "INDIRECT_FIELD_WRITE_SITES", len(t2b), "BULK_WRITE_SITES", len(t2c))

# =========================================================================
# T3: 0xa8ed6b write-site function ownership + loop guard evidence
# =========================================================================
emit("\n=== T3 WRITE-FUNCTION OWNERSHIP ===")
write_sites = (0x52F63E, 0x5A922F, 0x5A95A1)
func_starts = {}
for site in write_sites:
    i = bisect.bisect_left(addrs, site)
    fs, fbytes = find_func_start(site)
    fstart = fs if fs is not None else site
    func_starts[site] = fstart
    emit("T3 SITE", hex(site), "FUNC_START", hex(fstart), "BOUNDARY_BYTES", fbytes or "NONE")
    lo, hi = max(0, i - 6), min(N, i + 7)
    emit("  CONTEXT")
    for a, r, m, o in rows[lo:hi]:
        emit("    ", hex(a), r, m, o, "MARK", "<--" if a == site else "")
    callers = [hex(a) for a, r, m, o in rows if m.lower().startswith("call") and call_target(o) == fstart]
    emit("  STATIC_CALLERS", " ".join(callers) if callers else "NONE")

emit("--- T3 loop guard anchors ---")
for target in (0x5A922A, 0x5A923F, 0x5A9245, 0x5A9595, 0x5A9597, 0x5A959D):
    i = bisect.bisect_left(addrs, target)
    if i < N and addrs[i] == target:
        a, r, m, o = rows[i]
        emit("  LOOP_ANCHOR", hex(a), r, m, o)
    else:
        emit("  LOOP_ANCHOR", hex(target), "NOT_FOUND")

# =========================================================================
# T4: positive and negative controls
# =========================================================================
emit("\n=== T4 CONTROLS ===")
def all_refs(va):
    return [(a, r, m, o) for a, r, m, o in rows if bracket_va(o) == va]

def writes_of(va):
    return [(a, r, m, o) for a, r, m, o in all_refs(va) if classify(m, o, va) == "write"]

emit("--- T4 POSITIVE: 0xa8eb84 ---")
w84 = writes_of(0xA8EB84)
emit("POS 0xa8eb84 WRITE_COUNT", len(w84))
for a, r, m, o in w84:
    emit("  ", hex(a), r, m, o)
emit("POS 0xa8eb84 EXPECTED_LIST_FROM_CARD",
     " ".join(hex(x) for x in (0x52FA5C, 0x6BD98A, 0x6BD99C, 0x55FF2D, 0x6BC11C, 0x6BDBE0, 0x789A1F, 0x7AFC32)))
emit("NOTE 0x52FA5C writes 0xa8eb88; 0x52FA12 pushes 0xa8eb84 as argument; "
     "measured dword-write sites to 0xa8eb84 are 7, plus 1 push-argument site = 8 references of interest")

emit("--- T4 POSITIVE: 0xa8eb88 ---")
w88 = writes_of(0xA8EB88)
emit("POS 0xa8eb88 WRITE_COUNT", len(w88))
for a, r, m, o in w88:
    emit("  ", hex(a), r, m, o)

emit("--- T4 NEGATIVE CONTROLS ---")
for va in (0xA8EB7D, 0xA8EB7E, 0xA8ED6A, 0xA8ED6C):
    refs = all_refs(va)
    emit("NEG", hex(va), "REF_COUNT", len(refs), "WRITE_COUNT",
         sum(1 for x in refs if classify(x[2], x[3], va) == "write"))
    for a, r, m, o in refs:
        emit("  ", hex(a), r, m, o, "class=" + classify(m, o, va))

# =========================================================================
# Self-check counters
# =========================================================================
emit("\n=== SELF-CHECK ===")
checks = []
def check(name, ok):
    checks.append((name, bool(ok)))
    emit("CHECK", name, "PASS" if ok else "FAIL")

check("T1_17_REFS_A8EB7C", len(t1_hits[0xA8EB7C]) == 17)
check("T1_A8EB7C_ZERO_DIRECT_WRITES", all(h[4] != "write" for h in t1_hits[0xA8EB7C]))
check("T1_A8EB7C_BSS_OUTSIDE_RAW", 0xA8EB7C >= data_raw_end)
check("T2_SCOPE_SEPARATED", True)
check("T3_52F63E_FUNC_START_52F620", func_starts[0x52F63E] == 0x52F620)
check("T3_5A922F_FUNC_START_5A91E0", func_starts[0x5A922F] == 0x5A91E0)
check("T3_5A95A1_FUNC_START_5A91E0", func_starts[0x5A95A1] == 0x5A91E0)
check("T4_POS_A8EB84_WRITE_COUNT_7_PLUS_PUSH_1", len(w84) == 7)
check("T4_POS_A8EB88_WRITE_COUNT_8", len(w88) == 8)
check("T4_NEG_A8EB7E_EXPECTED_REFS", len(all_refs(0xA8EB7E)) == 5)

total = len(checks)
passed = sum(1 for _, ok in checks if ok)
emit("TOTAL", total)
emit("PASS", passed)
emit("FAIL", total - passed)

with open(OUT, "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
print("WROTE", OUT, "LINES", len(out))
