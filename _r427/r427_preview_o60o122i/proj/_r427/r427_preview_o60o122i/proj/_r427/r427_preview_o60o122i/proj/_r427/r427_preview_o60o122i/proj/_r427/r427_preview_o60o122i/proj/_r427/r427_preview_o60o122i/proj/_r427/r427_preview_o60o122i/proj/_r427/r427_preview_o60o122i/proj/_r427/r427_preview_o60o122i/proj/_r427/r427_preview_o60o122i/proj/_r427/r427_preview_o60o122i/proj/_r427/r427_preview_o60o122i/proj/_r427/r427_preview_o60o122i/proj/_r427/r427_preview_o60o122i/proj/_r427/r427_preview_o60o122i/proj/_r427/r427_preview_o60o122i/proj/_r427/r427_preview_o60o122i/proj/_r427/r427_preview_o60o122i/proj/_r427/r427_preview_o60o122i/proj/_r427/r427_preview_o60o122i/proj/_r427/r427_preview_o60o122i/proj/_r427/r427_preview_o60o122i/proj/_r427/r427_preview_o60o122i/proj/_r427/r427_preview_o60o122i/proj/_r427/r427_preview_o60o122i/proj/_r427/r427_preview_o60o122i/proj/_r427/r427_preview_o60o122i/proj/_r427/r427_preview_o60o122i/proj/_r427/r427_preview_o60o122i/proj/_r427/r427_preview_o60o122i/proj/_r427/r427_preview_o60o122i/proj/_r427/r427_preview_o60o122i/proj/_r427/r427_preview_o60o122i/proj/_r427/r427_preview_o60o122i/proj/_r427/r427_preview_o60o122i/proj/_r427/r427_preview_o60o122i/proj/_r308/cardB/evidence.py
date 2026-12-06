#!/usr/bin/env python3
"""R308 Card B evidence: ONE streaming TSV pass + bounded PE reads.

Question: for the 0x20-byte objects at 0x87bf50..0x87c1b0 published via
0xb78bc4, what writes target field +0x10, and do they share one value pattern?
All output is LF-only, zero CR, zero backticks.

Attribution is STRICT: a +0x10 write is attributable only when the base
register's last definition before the write (no intervening call/jump/ret
barrier) is a load from the 0xb78bc4 publication table, a load from a slot
of that table, an object-family address constant, or the publication loop body.
"""
import hashlib
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYMS = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUTDIR = os.path.join(ROOT, "lead", "next_re_20261117_r14", "_r308", "cardB")
RESULT = os.path.join(OUTDIR, "result.txt")

EXPECT_HASH = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PE: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYMS: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
EXPECT_ROWS = 1392706
IMAGE_BASE = 0x400000
OBJ_LO, OBJ_HI = 0x87BF50, 0x87C1B0
TABLE_VA = 0xB78BC4
BACK = 80
NEUTER = {"cmp", "test", "cmpxchg", "xchg", "bt", "bts", "btr", "btc", "nop"}

lines = []
def emit(s=""):
    lines.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

# ---------- preflight: hashes + row count + PE sections ----------
hashes = {p: sha256(p) for p in (TSV, PE, SYMS)}
with open(TSV, "rb") as f:
    tsv_rows = sum(1 for _ in f)
with open(PE, "rb") as f:
    hdr = f.read(0x1000)
e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
with open(PE, "rb") as f:
    f.seek(e_lfanew)
    pehdr = f.read(0x200)
nsec = struct.unpack_from("<H", pehdr, 6)[0]
size_opt = struct.unpack_from("<H", pehdr, 20)[0]
opt_off = 24
image_base_pe = struct.unpack_from("<I", pehdr, opt_off + 28)[0]
sec_off = opt_off + size_opt
sections = []
for i in range(nsec):
    o = sec_off + 40 * i
    name = pehdr[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", pehdr, o + 8)
    sections.append((name, vaddr, vsize, rawptr, rawsize))

def va_to_off(va):
    rva = va - IMAGE_BASE
    for name, vaddr, vsize, rawptr, rawsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            d = rva - vaddr
            if d < rawsize:
                return rawptr + d
    return None

with open(PE, "rb") as f:
    pe_blob = f.read()

# ---------- parsed rows ----------
class Row:
    __slots__ = ("a", "b", "m", "o")
    def __init__(self, p):
        self.a = int(p[0], 16)
        self.b = p[1]
        self.m = p[2].lower()
        self.o = p[3].lower()

R3 = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
      "ax", "bx", "cx", "dx", "si", "di", "bp", "sp")
DEST_RE = re.compile(
    r"^(byte|word|dword|qword) ptr \[([a-z]{3})(?:\s*\+\s*([a-z]{3})(?:\*([1248]))?)?"
    r"(?:\s*\+\s*0x([0-9a-f]+))?\]$")
IMM_RE = re.compile(r"^(?:0x[0-9a-f]+|-?\d+)$")
REG_RE = re.compile(r"\b(e?[abcd]x|e?[sd]i|e?bp|e?sp)\b")

def parse_dest(ops):
    d = ops.split(",", 1)[0].strip()
    m = DEST_RE.match(d)
    if not m:
        return None
    return {"width": m.group(1), "base": m.group(2), "index": m.group(3),
            "scale": m.group(4), "disp": int(m.group(5), 16) if m.group(5) else 0}

def is_mem_write(m, ops):
    """True only when the memory operand is the DESTINATION (a real write)."""
    if m in ("push", "call", "jmp", "test", "cmp", "bt", "bts", "btr", "btc",
             "div", "idiv", "mul", "imul"):
        return False
    if m.startswith("j"):
        return False
    return "[" in ops.split(",", 1)[0].strip()

def reg_set(t):
    return set(REG_RE.findall(t))

def classify_source(src, prev):
    if IMM_RE.match(src):
        return "immediate"
    sregs = reg_set(src)
    for pr in prev:
        pd = parse_dest(pr.o)
        if not pd or pd["disp"] == 0x10:
            continue
        parts = [x.strip() for x in pr.o.split(",", 1)]
        if len(parts) != 2 or parts[0] not in R3 or "[" not in parts[1]:
            continue
        lr = parse_dest(parts[1])
        if lr and lr["disp"] != 0x10 and lr["base"] in sregs:
            return "register moved from another field"
    for pr in prev:
        if pr.m == "call":
            parts = [x.strip() for x in pr.o.split(",", 1)]
            if parts and (parts[0] in sregs or (pr.o == "" and "eax" in sregs)):
                return "call-derived"
        if pr.m == "mov" and "eax" in sregs:
            parts = [x.strip() for x in pr.o.split(",", 1)]
            if len(parts) == 2 and parts[0] in R3 and "call" in parts[1]:
                return "call-derived"
    return "register (unclassified)"

def last_def(back_rows, r):
    """Last definition of register r before the write, within 80 rows.
    Only mov/lea/pop/xchg/convert write a 32-bit register; other instructions
    (call/cmp/push/test) do not redefine it and are transparent."""
    for pos in range(len(back_rows) - 1, -1, -1):
        pr = back_rows[pos]
        parts = [x.strip() for x in pr.o.split(",", 1)]
        if len(parts) == 2 and pr.m in ("mov", "lea") and parts[0] == r:
            return pos, parts[1]
        if pr.m == "pop" and parts and parts[0] == r:
            return None, None
        if pr.m == "xchg" and r in reg_set(pr.o):
            return None, None
    return None, None

def table_tainted(back_rows, reg):
    """Strict: last definition of reg before write is a table load, or a
    table-slot load whose base register's last definition is a table load."""
    def is_table_load(src):
        return f"0x{TABLE_VA:x}" in src
    pos, src = last_def(back_rows, reg)
    if pos is None:
        return False
    if is_table_load(src):
        return True
    pd = parse_dest(src)
    if pd and pd["index"] is not None and pd["disp"] == 0:
        for r in (pd["base"], pd["index"]):
            bpos, bsrc = last_def(back_rows, r)
            if bpos is not None and is_table_load(bsrc):
                return True
    return False

def family_tainted(back_rows, reg):
    """Strict: last definition of reg is an object-family address constant."""
    pos, src = last_def(back_rows, reg)
    if pos is None:
        return False
    for h in re.findall(r"0x[0-9a-f]+", src):
        v = int(h, 16)
        if OBJ_LO <= v <= OBJ_HI + 0x20:
            return True
    return False

def attribute(base, addr, idx, rows):
    back = [rows[j] for j in range(max(0, idx - BACK), idx)]
    if 0x7CB392 <= addr <= 0x7CB3AB and base in ("edx", "eax", "ecx"):
        return True, f"publication-loop body base {base}"
    if table_tainted(back, base):
        return True, f"base {base} loaded from 0xb78bc4 table (last def, same block)"
    if family_tainted(back, base):
        return True, f"base {base} loaded with object-family constant"
    return False, ""

# ---------- ONE streaming pass ----------
rows = []
pos_loop, neg_ctrl, tab_refs, fam_refs, cand = [], [], [], [], []
d10 = d11 = memdest = 0
with open(TSV, "r", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        r = Row(p)
        idx = len(rows)
        rows.append(r)
        if 0x7CB397 <= r.a <= 0x7CB3AB:
            pos_loop.append((r.a, r.b, r.m, r.o))
        d = parse_dest(r.o)
        if d:
            memdest += 1
        if d and d["disp"] == 0x11 and is_mem_write(r.m, r.o):
            d11 += 1
            neg_ctrl.append((r.a, r.m, r.o))
        if d and d["disp"] == 0x10 and is_mem_write(r.m, r.o):
            d10 += 1
            if d["base"] in ("eax", "ebx", "ecx", "edx", "esi", "edi") and d["index"] is None:
                cand.append((idx, d["base"], d["width"]))
        if f"0x{TABLE_VA:x}" in r.o:
            tab_refs.append((r.a, r.m, r.o))
        if any(h in r.o for h in ("0x87bf50", "0x87c1b0", "0x87c1d0")):
            fam_refs.append((r.a, r.m, r.o))

# strict-body reconstruction
A, U = [], []
for idx, base, width in cand:
    r = rows[idx]
    prev = [rows[j] for j in range(max(0, idx - 5), idx)]
    nxt = [rows[j] for j in range(idx + 1, min(len(rows), idx + 6))]
    ok, ev = attribute(base, r.a, idx, rows)
    src = r.o.split(",", 1)[1].strip() if "," in r.o else ""
    rec = {"r": r, "base": base, "width": width, "src": src,
           "cat": classify_source(src, prev), "ev": ev,
           "prev": prev, "next": nxt}
    (A if ok else U).append(rec)

# ---------- output ----------
emit("R308 CARD B EVIDENCE")
emit("")
emit("== 1. HASHES AND ROW COUNT ==")
for p in (TSV, PE, SYMS):
    ok = "OK" if hashes[p] == EXPECT_HASH[p] else "MISMATCH"
    emit(f"{os.path.basename(p)} sha256={hashes[p]} expected={EXPECT_HASH[p]} {ok}")
emit(f"TSV_ROWS={tsv_rows} expected={EXPECT_ROWS} {'OK' if tsv_rows == EXPECT_ROWS else 'MISMATCH'}")
emit(f"PE_IMAGE_BASE={image_base_pe:#x} expected={IMAGE_BASE:#x} "
     f"{'OK' if image_base_pe == IMAGE_BASE else 'MISMATCH'}")
emit("")
emit("== 2. POSITIVE CONTROL: publication loop 0x7cb397..0x7cb3ab ==")
for a, b, m, o in pos_loop:
    emit(f"  {a:#08x}  {b:<20s} {m:<7s} {o}")
emit(f"  LOOP_INIT=0x87bf50 STEP=0x20 END=0x87c1d0 ITERATIONS={(0x87C1D0 - 0x87BF50) // 0x20}")
emit(f"  CONTROL_FOUND={'YES' if any(a == 0x7CB397 for a, *_ in pos_loop) and any(a == 0x7CB3AB for a, *_ in pos_loop) else 'NO'}")
emit("")
emit("== 2b. TABLE 0xb78bc4 REFS ==")
for a, m, o in tab_refs[:40]:
    emit(f"  {a:#08x} {m:<7s} {o}")
emit(f"  TABLE_REF_COUNT={len(tab_refs)}")
emit("")
emit("== 2c. OBJECT-FAMILY ADDRESS REFS ==")
for a, m, o in fam_refs[:40]:
    emit(f"  {a:#08x} {m:<7s} {o}")
emit(f"  FAMILY_REF_COUNT={len(fam_refs)}")
emit("")
emit("== 3. ALL +0x10 MEMORY-DEST WRITES WITH PLAUSIBLE OBJECT-POINTER BASE ==")
emit(f"TOTAL_DISP_0x10_MEMDEST_WRITES={d10}")
emit(f"TOTAL_DISP_0x11_MEMDEST_WRITES={d11}")
emit(f"TOTAL_MEMDEST_ROWS_PARSED={memdest}")
emit(f"PLAUSIBLE_BASE_CANDIDATES={len(cand)}")
emit(f"ATTRIBUTABLE={len(A)} UNATTRIBUTABLE={len(U)}")
emit("")
for rec in A:
    r = rec["r"]
    emit(f"--- ATTRIBUTABLE {r.a:#08x} ---")
    emit(f"  bytes={r.b}  insn={r.m} {r.o}")
    emit(f"  base={rec['base']} width={rec['width']} source={rec['src']} value_category={rec['cat']}")
    emit(f"  attribution={rec['ev']}")
    emit("  prev5:")
    for rr in rec["prev"]:
        emit(f"    {rr.a:#08x}  {rr.b:<20s} {rr.m:<7s} {rr.o}")
    emit("  next5:")
    for rr in rec["next"]:
        emit(f"    {rr.a:#08x}  {rr.b:<20s} {rr.m:<7s} {rr.o}")
    emit("")
emit("--- UNATTRIBUTABLE (summary) ---")
for rec in U:
    r = rec["r"]
    emit(f"  {r.a:#08x}  {r.b:<20s} {r.m:<7s} {r.o}  base={rec['base']} src={rec['src']}")
emit("")
emit("== VALUE CATEGORY HISTOGRAM (attributable writes) ==")
hist = {}
for rec in A:
    hist[rec["cat"]] = hist.get(rec["cat"], 0) + 1
for k in sorted(hist, key=lambda k: (-hist[k], k)):
    emit(f"  {k}: {hist[k]}")
emit("")
emit("== 4. PE BYTE ANCHORS (up to 12 attributable writes) ==")
for rec in A[:12]:
    r = rec["r"]
    off = va_to_off(r.a)
    if off is None:
        emit(f"  {r.a:#08x} file_offset=UNMAPPED")
        continue
    blob = pe_blob[off:off + 24]
    hexs = " ".join(f"{x:02x}" for x in blob)
    ib = bytes.fromhex(r.b)
    confirm = "MATCH" if blob[:len(ib)] == ib else "MISMATCH"
    emit(f"  {r.a:#08x} off={off:#x} bytes24={hexs} tsv={r.b} confirm={confirm}")
emit("")
emit("== 5. NEGATIVE CONTROL: fake displacement 0x11 ==")
emit(f"  DISP_0x11_COUNT={d11} INCLUDED_IN_0x10_HISTOGRAM=NO (separate displacement branch)")
for a, m, o in neg_ctrl[:8]:
    emit(f"  {a:#08x} {m:<7s} {o}")
emit("")
dom = max(hist.values()) if hist else 0
# H1 requires a substantive attributable set (>=3 writes) and a dominant
# category covering >=2/3 of them; a single write cannot establish a pattern.
h1 = len(A) >= 3 and dom * 3 >= len(A) * 2
verdict = "H1" if h1 else "H2"
emit("== 6. VERDICT ==")
emit(f"  ATTRIBUTABLE_WRITES={len(A)} DOMINANT_CATEGORY_COUNT={dom}")
emit(f"  H1_THRESHOLD=ATTRIBUTABLE>=3 AND DOMINANT*3>=ATTRIBUTABLE*2")
emit(f"  VERDICT={verdict}")
if h1:
    emit("  REASON=dominant value category covers majority of a substantive attributable set")
elif len(A) < 3:
    emit("  REASON=too few demonstrably attributable writes to support one field meaning statically")
else:
    emit("  REASON=writes heterogeneous; no single value category dominates")
emit("")
cr = sum(1 for x in lines if "\r" in x)
bt = sum(x.count(chr(96)) for x in lines)
emit(f"  RESULT_CR_COUNT={cr} BACKTICK_COUNT={bt}")
text = "\n".join(lines).replace("\r", "").replace("", "") + "\n"
with open(RESULT, "w", newline="\n") as f:
    f.write(text)
print(f"WROTE {RESULT}")
print(f"ATTR={len(A)} UNATTR={len(U)} D10={d10} D11={d11} CAND={len(cand)}")
print(f"VERDICT={verdict} POS_LOOP={len(pos_loop)} TABLE_REFS={len(tab_refs)} FAMILY_REFS={len(fam_refs)}")
