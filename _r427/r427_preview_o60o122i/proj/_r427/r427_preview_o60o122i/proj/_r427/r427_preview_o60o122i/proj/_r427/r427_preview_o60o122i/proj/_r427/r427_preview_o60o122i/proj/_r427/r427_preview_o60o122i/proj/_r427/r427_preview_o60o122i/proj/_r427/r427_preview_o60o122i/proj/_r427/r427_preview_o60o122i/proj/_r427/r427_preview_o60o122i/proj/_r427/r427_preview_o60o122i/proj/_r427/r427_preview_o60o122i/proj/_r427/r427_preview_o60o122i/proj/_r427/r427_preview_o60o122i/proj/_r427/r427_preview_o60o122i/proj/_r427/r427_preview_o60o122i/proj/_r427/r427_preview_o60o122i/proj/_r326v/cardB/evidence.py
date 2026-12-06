#!/usr/bin/env python3
"""R326V Card B evidence: one streaming TSV pass plus bounded PE seeks."""
import os, re, json, hashlib, sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE  = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r326v/cardB/result.txt")

EXPECT = {
    "TSV": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "PE":  "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "SYM": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
IMAGE_BASE = 0x400000
TEXT_VA_START = 0x401000
TEXT_VA_END   = 0x401000 + 0x3df38d
TEXT_RAW_OFF  = 0x1000
TEXT_RAW_SIZE = 0x3e0000

VTABLES = [0x7e1afc, 0x7e1b04, 0x7e4e78, 0x7ea5f4,
           0x7ee184, 0x7ee258, 0x7ee370, 0x7ee390]
EXPECTED_COUNTS = [53, 44, 24, 31, 0, 0, 2, 6]
FAKE_VT = 0x7eafd

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()

def norm(s):
    return " ".join(s.strip().lower().split())

def final_source(ops):
    """Return last comma-separated operand, normalized, ignoring trailing comments."""
    parts = ops.split(",")
    return norm(parts[-1])

def dest_token(ops):
    """Return first comma-separated operand, normalized."""
    return norm(ops.split(",")[0])

# --- hashes ---------------------------------------------------------------
h_tsv, h_pe, h_sym = sha256(TSV), sha256(PE), sha256(SYM)

# --- symbols: confirm eight vtable values --------------------------------
sym = json.load(open(SYM, "r", encoding="utf-8"))
sym_vts = set()
_classes = sym.get("classes", {})
_iter = _classes.values() if isinstance(_classes, dict) else _classes
for cls in _iter:
    if not isinstance(cls, dict):
        continue
    v = cls.get("vtable_va")
    if v:
        try:
            sym_vts.add(int(v, 16))
        except Exception:
            pass
sym_vtable_confirm = {("0x%06x" % v): (v in sym_vts) for v in VTABLES}

# --- PE section check -----------------------------------------------------
# Verify .text header fields from raw PE bytes via pefile-free minimal read.
import struct
pe_hdr_off = None
with open(PE, "rb") as f:
    f.seek(0x3c)
    e_lfanew = struct.unpack("<I", f.read(4))[0]
    f.seek(e_lfanew + 4)
    machine, numsec = struct.unpack("<HH", f.read(4))
    f.seek(e_lfanew + 24)
    magic = struct.unpack("<H", f.read(2))[0]
    image_base_raw = struct.unpack("<I", f.read(28)[24:28])[0] if False else None
    # Optional header PE32: ImageBase at offset 28 from OptionalHeader start
    f.seek(e_lfanew + 24 + 28)
    image_base_raw = struct.unpack("<I", f.read(4))[0]
    # section headers start at e_lfanew + 24 + size_of_optional_header
    f.seek(e_lfanew + 20)
    size_opt = struct.unpack("<H", f.read(2))[0]
    sec_off = e_lfanew + 24 + size_opt
    f.seek(sec_off)
    secs = []
    for i in range(numsec):
        raw = f.read(40)
        name = raw[:8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsize, vaddr, rsize, raddr = struct.unpack("<IIII", raw[8:24])
        secs.append((name, vaddr, vsize, raddr, rsize))
text_sec = next((s for s in secs if s[0] == ".text"), None)
image_base_ok = (image_base_raw == IMAGE_BASE)
text_sec_ok = bool(text_sec and text_sec[1] == 0x1000 and text_sec[3] == 0x1000
                   and text_sec[4] >= 0x3df38d)

# --- streaming TSV pass ---------------------------------------------------
vtset = set(VTABLES)
vt_hex = {("0x%06x" % v): v for v in VTABLES}
# exact operand-token hit strings (case-insensitive), both 6 and 8 digit forms
def token_variants(v):
    return ("0x%06x" % v, "0x%08x" % v)

ret_rows = []          # list of (row_index, addr) for mnemonic == ret
all_rows = []          # (ri, addr, bytes, mnemonic, operands) -- only rows we may need
# We need: all rows to build ret boundaries and ret-bounded bodies with indirect sites
# and mov/lea loads. That is potentially large. Instead: one pass, storing compact
# rows for ret, mov, lea, call, jmp only (the instruction classes relevant to the
# analysis). Other rows are skipped from memory but their row index still counts.
relevant_mnemonics = {"ret", "call", "jmp", "mov", "lea"}
rows = []  # compact: (ri, addr_int, bytes_s, mn, ops_s)
mov_final_counts = {v: {"token_hits": 0, "stores": 0} for v in VTABLES}
fake_token_hits = 0
fake_variants = token_variants(FAKE_VT)
vt_variants = {v: token_variants(v) for v in VTABLES}
outside_lo, outside_hi = 0x5c0000, 0x5c2000

ri = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            ri += 1
            continue
        addr_s, b, mn, ops = parts[0], parts[1], parts[2], parts[3]
        try:
            addr = int(addr_s, 16)
        except Exception:
            ri += 1
            continue
        mn_l = mn.lower()
        ops_l = ops.lower()
        # exact token hits for vtables (count once per row per vtable if final source matches)
        if mn_l == "mov":
            fs = final_source(ops)
            for v in VTABLES:
                if fs in vt_variants[v]:
                    mov_final_counts[v]["token_hits"] += 1
                    if not (outside_lo <= addr < outside_hi):
                        mov_final_counts[v]["stores"] += 1
            ff = norm(ops.split(",")[-1])
            if ff in fake_variants:
                fake_token_hits += 1
        if mn_l in relevant_mnemonics:
            rows.append((ri, addr, b, mn_l, ops))
        ri += 1

total_rows = ri

# --- retained stores ------------------------------------------------------
stores = []
per_vtable_outside = {}
for v in VTABLES:
    cnt = mov_final_counts[v]["stores"]
    per_vtable_outside["0x%06x" % v] = cnt
    # collect the actual store rows
    for (r, addr, b, mn, ops) in rows:
        if mn == "mov" and final_source(ops) in vt_variants[v] and not (outside_lo <= addr < outside_hi):
            stores.append({
                "ri": r, "addr": addr, "bytes": b, "mn": mn, "ops": ops,
                "vt": v, "dest": dest_token(ops), "dst_norm": norm(dest_token(ops)),
                "src_final": final_source(ops),
            })
stores.sort(key=lambda x: x["ri"])
store_count = len(stores)

# --- ret boundaries & strict bodies --------------------------------------
# strict body = maximal range starting after a ret row and ending at next ret row inclusive
# using relevant rows only? No: define by ALL rows. But we only have relevant rows.
# We need ret row indices from all rows; ret is in relevant set so we have all ret rows.
ret_indices = [r for (r, a, b, mn, ops) in rows if mn == "ret"]
ret_indices.sort()
# Bodies: boundaries defined by ret rows. Body k covers rows (ret_indices[k-1]+1 .. ret_indices[k])
# with body 0 covering rows 0 .. ret_indices[0]. We only care about bodies containing stores.
# For a store at row ri, nearest preceding ret boundary = largest ret index < ri.
# Body start = that ret index + 1 (or 0), body end = next ret index >= ri.
def body_for_ri(ri):
    # largest ret index strictly less than ri
    import bisect
    pos = bisect.bisect_left(ret_indices, ri)  # first ret >= ri
    prev = ret_indices[pos - 1] if pos > 0 else None
    start = (prev + 1) if prev is not None else 0
    end = ret_indices[pos] if pos < len(ret_indices) else total_rows - 1
    return (start, end, end - start + 1)

store_bodies = {}
for st in stores:
    st["body"] = body_for_ri(st["ri"])
    key = st["body"]
    store_bodies.setdefault(key, []).append(st)
distinct_bodies = len(store_bodies)

# --- indirect call/jmp rows in relevant bodies ----------------------------
def extract_base(ops):
    """Extract base register from register-indirect operand.
    Returns normalized register name or None if not register-indirect."""
    o = norm(ops)
    if o.startswith("0x"):
        return None
    # skip relative short markers: 'short', 'near', 'far', or pure hex address without 0x handled above
    if o.startswith("short ") or o.startswith("near ") or o.startswith("far "):
        return None
    # skip pure numeric targets like '00401000' (8 hex digits)
    if re.fullmatch(r"[0-9a-f]{6,8}", o):
        return None
    # skip immediate-ish e.g. 'dword ptr [0x...]' with pure absolute address
    # register-indirect forms:
    #   eax / edi etc
    #   dword ptr [eax] / dword ptr [eax+4] / dword ptr [ebx*4+...] etc
    m = re.fullmatch(r"(?:dword|word|byte|qword) ptr \[([^\]]+)\]", o)
    if m:
        inner = m.group(1)
        # find a register in inner
        regs = re.findall(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)\b", inner)
        if regs:
            return regs[0]
        return None
    # plain register
    if re.fullmatch(r"(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)", o):
        return o
    # operand with trailing comment etc; try beginning token
    m2 = re.match(r"^((?:dword|word|byte|qword) ptr \[[^\]]+\])", o)
    if m2:
        return extract_base(m2.group(1))
    return None

REG_RE = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)\b")

body_indirects = {}  # body -> list of indirect row dicts
for body in store_bodies:
    start, end, cnt = body
    inds = []
    for (r, addr, b, mn, ops) in rows:
        if r < start or r > end:
            continue
        if mn.startswith("call") or mn.startswith("jmp"):
            base = extract_base(ops)
            if base is not None:
                inds.append({"ri": r, "addr": addr, "bytes": b, "mn": mn, "ops": ops, "base": base})
    body_indirects[body] = inds

# --- exact-match scans ----------------------------------------------------
# For each store-dest & indirect-base pair in same body, find explicit mov/lea
# rows before indirect site that load exact normalized dest into base register.
# Destination of load = base register. Source operand = exact dest text.
exact_matches = []
near_misses = 0
near_miss_examples = []
for body, sts in store_bodies.items():
    inds = body_indirects[body]
    start, end, cnt = body
    # all mov/lea rows in this body
    loads = [(r, addr, b, mn, ops) for (r, addr, b, mn, ops) in rows
             if start <= r <= end and mn in ("mov", "lea")]
    for st in sts:
        dst = st["dst_norm"]
        for ind in inds:
            base = ind["base"]
            for (r, addr, b, mn, ops) in loads:
                if r >= ind["ri"]:
                    continue  # must be before indirect site
                # load destination must be the base register
                load_dest = dest_token(ops)
                if norm(load_dest) != base:
                    continue
                # source operand(s): for mov dst, src; for lea dst, src
                src = norm(ops.split(",")[1]) if "," in ops else ""
                if src == dst:
                    exact_matches.append({
                        "store_ri": st["ri"], "store_addr": st["addr"], "vt": st["vt"],
                        "dest": dst, "body": body,
                        "load_ri": r, "load_addr": addr, "load_bytes": b,
                        "load_mn": mn, "load_ops": ops, "base": base,
                        "ind_ri": ind["ri"], "ind_addr": ind["addr"],
                        "ind_bytes": ind["bytes"], "ind_mn": ind["mn"],
                        "ind_ops": ind["ops"],
                    })
                else:
                    near_misses += 1
                    if len(near_miss_examples) < 20:
                        near_miss_examples.append({
                            "store_addr": "0x%x" % st["addr"], "dest": dst,
                            "load_addr": "0x%x" % addr, "load_ops": ops,
                            "base": base, "src": src, "ind_addr": "0x%x" % ind["addr"],
                        })
exact_match_count = len(exact_matches)

# --- PE anchors -----------------------------------------------------------
# verify raw bytes at VA-IMAGE_BASE for cited addresses
pe_f = open(PE, "rb")
def pe_anchor(va, byte_str):
    off = va - IMAGE_BASE
    if not (TEXT_VA_START <= va < TEXT_VA_END):
        return (False, "not in .text", "")
    if off < 0 or off + len(byte_str) > TEXT_RAW_OFF + TEXT_RAW_SIZE:
        return (False, "out of raw range", "")
    pe_f.seek(off)
    want = bytes.fromhex(byte_str)
    actual = pe_f.read(len(want))
    return (actual == want, want.hex(), actual.hex())

cited_addrs = []
for st in stores:
    cited_addrs.append(("store", st["addr"], st["bytes"]))
for body, inds in body_indirects.items():
    for ind in inds:
        cited_addrs.append(("indirect", ind["addr"], ind["bytes"]))
for em in exact_matches:
    cited_addrs.append(("exact_load", em["load_addr"], em["load_bytes"]))
pe_results = []
for kind, va, bstr in cited_addrs:
    ok, exp, act = pe_anchor(va, bstr)
    pe_results.append((kind, va, bstr, ok, exp, act))
pe_all_ok = all(x[3] for x in pe_results)

# --- verdict --------------------------------------------------------------
verdict = "H1" if exact_match_count > 0 else "H2"

# --- controls -------------------------------------------------------------
control_store_count = (store_count == 160)
control_vtable_counts = (per_vtable_outside == {("0x%06x" % v): EXPECTED_COUNTS[i]
                                                 for i, v in enumerate(VTABLES)})
control_fake = (fake_token_hits == 0)
control_hashes = (h_tsv == EXPECT["TSV"] and h_pe == EXPECT["PE"] and h_sym == EXPECT["SYM"])
control_rows = (total_rows == 1392706)

# --- emit result.txt ------------------------------------------------------
L = []
def w(s=""):
    L.append(s)

w("R326V CARD B EVIDENCE")
w("=" * 70)
w("")
w("CORPUS HASHES")
w("TSV sha256 " + h_tsv + " expected " + EXPECT["TSV"])
w("PE  sha256 " + h_pe + " expected " + EXPECT["PE"])
w("SYM sha256 " + h_sym + " expected " + EXPECT["SYM"])
w("TSV rows " + str(total_rows) + " expected 1392706")
w("PE image_base 0x%x expected 0x400000" % image_base_raw)
w("IMAGE_BASE_OK " + str(image_base_ok))
w("TEXT_SEC_OK " + str(text_sec_ok) + " sections " + repr(secs))
w("")
w("SYMBOL VTABLE CONFIRM (from symbols.json)")
for v in VTABLES:
    key = "0x%06x" % v
    w("  " + key + " present " + str(sym_vtable_confirm[key]))
w("")
w("PER-VTABLE OUTSIDE MOV STORE COUNTS (final source == vtable)")
for i, v in enumerate(VTABLES):
    key = "0x%06x" % v
    w("  " + key + " count=" + str(per_vtable_outside[key]) + " expected=" + str(EXPECTED_COUNTS[i]))
w("fake vtable 0x%06x exact-token hits %d expected 0" % (FAKE_VT, fake_token_hits))
w("")
w("RETAINED STORES")
w("count " + str(store_count) + " expected 160")
for st in stores:
    w("  store addr=0x%06x vt=0x%06x dest='%s' bytes='%s' mn='%s' ops='%s' body=(%d,%d,%d)" % (
        st["addr"], st["vt"], st["dest"], st["bytes"], st["mn"], st["ops"],
        st["body"][0], st["body"][1], st["body"][2]))
w("")
w("DISTINCT DESTINATIONS")
dests = sorted(set(st["dst_norm"] for st in stores))
w("distinct destination count " + str(len(dests)))
for d in dests:
    w("  dest '" + d + "'")
w("")
w("DISTINCT BODIES")
w("distinct body count " + str(distinct_bodies))
for body in sorted(store_bodies):
    sts = store_bodies[body]
    w("  body start_row=%d end_row=%d row_count=%d stores=%d" % (body[0], body[1], body[2], len(sts)))
w("")
w("REGISTER-INDIRECT CALL/JMP ROWS IN DISTINCT BODIES")
for body in sorted(body_indirects):
    inds = body_indirects[body]
    w("  body (%d,%d,%d) indirect_count=%d" % (body[0], body[1], body[2], len(inds)))
    for ind in inds:
        w("    addr=0x%06x bytes='%s' mn='%s' ops='%s' base='%s'" % (
            ind["addr"], ind["bytes"], ind["mn"], ind["ops"], ind["base"]))
w("")
w("EXACT MATCHES (dest loaded into indirect base before indirect site, same body)")
w("exact_match_count " + str(exact_match_count))
for em in exact_matches:
    w("  store=0x%06x vt=0x%06x dest='%s' body=(%d,%d,%d) load=0x%06x bytes='%s' mn='%s' ops='%s' base='%s' indirect=0x%06x bytes='%s' mn='%s' ops='%s'" % (
        em["store_addr"], em["vt"], em["dest"],
        em["body"][0], em["body"][1], em["body"][2],
        em["load_addr"], em["load_bytes"], em["load_mn"], em["load_ops"], em["base"],
        em["ind_addr"], em["ind_bytes"], em["ind_mn"], em["ind_ops"]))
w("")
w("NEAR MISSES (base register matches but source operand differs)")
w("near_miss_count " + str(near_misses))
for ex in near_miss_examples:
    w("  store=%s dest='%s' load=%s ops='%s' base='%s' src='%s' indirect=%s" % (
        ex["store_addr"], ex["dest"], ex["load_addr"], ex["load_ops"], ex["base"], ex["src"], ex["ind_addr"]))
w("")
w("PE ANCHORS")
w("cited_addresses " + str(len(pe_results)) + " all_ok " + str(pe_all_ok))
for kind, va, bstr, ok, exp, act in pe_results:
    w("  %s va=0x%06x expected_bytes=%s actual_bytes=%s ok=%s" % (kind, va, exp, act, ok))
w("")
w("CONTROLS")
w("store_count_160 " + str(control_store_count))
w("vtable_counts_match " + str(control_vtable_counts))
w("fake_vtable_zero " + str(control_fake))
w("hashes_match " + str(control_hashes))
w("rows_match " + str(control_rows))
w("")
w("VERDICT " + verdict)
w("VERDICT_BASIS exact_match_count=%d %s" % (
    exact_match_count, "greater_than_zero" if exact_match_count > 0 else "zero"))
w("SCOPE static operands only; no runtime claim, no object identity, no claim about assignment execution.")
w("")

data = "\n".join(L).replace("\r", "") + "\n"
# assert no CR and no backticks
assert "\r" not in data
assert chr(96) not in data
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(data)

# summary numbers to stdout
print("RESULT_WRITTEN", OUT)
print("store_count", store_count)
print("distinct_destinations", len(dests))
print("distinct_bodies", distinct_bodies)
print("exact_match_count", exact_match_count)
print("near_miss_count", near_misses)
print("pe_all_ok", pe_all_ok)
print("verdict", verdict)
print("controls", control_store_count, control_vtable_counts, control_fake, control_hashes, control_rows)
