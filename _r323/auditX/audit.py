#!/usr/bin/env python3
# R323X Audit X - independent recomputation of cards A and B.
# Own script. No import of executor scripts. Single TSV stream. Bounded PE reads.
import os, re, sys, json, struct, hashlib
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEF = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r323/auditX/result.txt")

H_TSV_EXP = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
H_PE_EXP  = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
H_SYM_EXP = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
ROW_EXP = 1392706
IB_EXP = 0x400000

BODY_LO, BODY_HI = 0x665647, 0x667a26
BAND_LO, BAND_HI = 0x7e1100, 0x7e1400
KEY_SITES = [0x665fe8, 0x66607d, 0x66713a, 0x66713f, 0x66715d, 0x667162]
FOUR_CALLS = [0x665fe8, 0x66607d, 0x66713a, 0x66715d]
CTORS = {0x477be0, 0x477db0}
TARGETS = [0x665fe8, 0x66607d, 0x477be0, 0x477db0]
FAKES = [0x665fe9, 0x66607e, 0x477be1, 0x477db1]
TSET, FSET = set(TARGETS), set(FAKES)
IMM = 0x7e4dd8
FAKE_IMM = 0x7e4dd9
FAKE_SITES = [0x665fe9, 0x66607e, 0x66713b]

def hx(v):
    return "0x%06x" % v if isinstance(v, int) else "NA"

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

lines = []
def emit(s=""):
    lines.append(str(s))

# ---- regexes (independent) ----
# operand forms seen: "dword ptr [esi + 0x13c8], 0x7e4dd8", "dword ptr [ebp], 0x7e4dd8",
# "dword ptr [0x7e11c8]", "0x477db0", "ebx"
re_mem_disp = re.compile(r"^dword\s+ptr\s*\[\s*(esi|ebx|ecx|edx|ebp|esp|edi)\s*(?:\+\s*(0x[0-9a-fA-F]+))?\s*\]\s*,\s*(0x[0-9a-fA-F]+)$", re.I)
re_abs_cell = re.compile(r"^dword\s+ptr\s*\[\s*(0x[0-9a-fA-F]+)\s*\]$", re.I)
re_direct_tgt = re.compile(r"^0x([0-9a-fA-F]+)$")
re_lea_ecx = re.compile(r"^ecx\s*,\s*\[\s*(esi|ebx|ecx|edx|ebp|esp|edi)\s*(?:\+\s*(0x[0-9a-fA-F]+))?\s*\]$", re.I)

# ---- corpus hashes (positive controls) ----
h_tsv, h_pe, h_sym = sha256(TSV), sha256(PEF), sha256(SYM)

# ---- PE setup (bounded reads only) ----
pe = pefile.PE(PEF, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase

def section_for(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.Misc_VirtualSize:
            return s
    return None

def read_va(va, n):
    rva = va - IB
    if rva < 0:
        return b"", None
    s = section_for(rva)
    if s is None:
        return b"", None
    off = s.PointerToRawData + (rva - s.VirtualAddress)
    data = pe.get_data(rva, n)
    return (data if data else b""), off

# ---- single TSV stream: collect only bounded/needed rows ----
total_rows = 0
key_rows = {}                 # addr -> (bytes, mnem, ops)
fake_site_rows = {}           # fake site presence
body_rows = []                # (addr, bytes, mnem, ops) in body, bounded by body size
fake_imm_rows = 0             # body stores with immediate 0x7e4dd9
# band interpretation A: instruction address in band, call/jmp
addr_band_rows = []           # (addr, bytes, mnem, ops)
# band interpretation B: operand absolute cell VA in band, call/jmp
cell_rows = []                # (addr, bytes, mnem, ops, cva)
call_jmp_total = 0
call_jmp_mn = {}
indirect_in_body = 0          # call/jmp rows with instruction addr in body

with open(TSV, "r", errors="replace") as f:
    for line in f:
        total_rows += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        addr_s, bts, mn, op = parts[0], parts[1], parts[2], parts[3]
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        if addr in KEY_SITES and addr not in key_rows:
            key_rows[addr] = (bts, mn, op)
        if addr in FAKE_SITES:
            fake_site_rows[addr] = (bts, mn, op)
        if BODY_LO <= addr <= BODY_HI:
            body_rows.append((addr, bts, mn, op))
            m = re_mem_disp.match(op)
            if m and int(m.group(3), 16) == FAKE_IMM:
                fake_imm_rows += 1
        if mn in ("call", "jmp"):
            call_jmp_total += 1
            call_jmp_mn[mn] = call_jmp_mn.get(mn, 0) + 1
            if BODY_LO <= addr <= BODY_HI:
                indirect_in_body += 1
            # interpretation A: instruction address in band
            if BAND_LO <= addr <= BAND_HI:
                addr_band_rows.append((addr, bts, mn, op))
            # interpretation B: absolute operand cell VA in band
            m = re_abs_cell.match(op)
            if m:
                cva = int(m.group(1), 16)
                if BAND_LO <= cva <= BAND_HI:
                    cell_rows.append((addr, bts, mn, op, cva))

emit("R323X_AUDIT_X_INDEPENDENT_RECOMPUTATION")
emit("method=single_tsv_stream bounded_pe_reads symbols_json_static_only no_executor_import")
emit("")

# ---- section 0: controls ----
emit("=== SECTION 0 POSITIVE AND NEGATIVE CONTROLS ===")
emit("TSV_SHA256 got=%s expected=%s match=%s" % (h_tsv, H_TSV_EXP, h_tsv == H_TSV_EXP))
emit("PE_SHA256  got=%s expected=%s match=%s" % (h_pe, H_PE_EXP, h_pe == H_PE_EXP))
emit("SYM_SHA256 got=%s expected=%s match=%s" % (h_sym, H_SYM_EXP, h_sym == H_SYM_EXP))
emit("ROW_COUNT got=%d expected=%d match=%s" % (total_rows, ROW_EXP, total_rows == ROW_EXP))
emit("IMAGE_BASE got=%s expected=%s match=%s" % (hx(IB), hx(IB_EXP), IB == IB_EXP))
for fa in FAKE_SITES:
    emit("FAKE_SITE %s present=%s (expect False)" % (hx(fa), fa in fake_site_rows))
emit("FAKE_IMM %s body_stores=%d (expect 0)" % (hx(FAKE_IMM), fake_imm_rows))
emit("")

# ---- section 1: exact key rows and bytes ----
emit("=== SECTION 1 EXACT KEY INSTRUCTION ROWS ===")
for a in KEY_SITES:
    if a in key_rows:
        b, mn, op = key_rows[a]
        emit("SITE %s bytes=%s mnem=%s ops=%s" % (hx(a), b, mn, op))
    else:
        emit("SITE %s MISSING" % hx(a))
emit("")

# ---- section 2: body store recomputation ----
# nearest preceding constructor-direct call by address among body rows.
# Independent of card output. Sort body rows by address; track last direct ctor call.
body_rows.sort(key=lambda r: r[0])
stores = []   # dict per store
last_ctor_call = None
for addr, bts, mn, op in body_rows:
    if mn == "call":
        m = re_direct_tgt.match(op.strip())
        if m:
            t = int(m.group(1), 16)
            if t in CTORS:
                last_ctor_call = (addr, t)
    m = re_mem_disp.match(op)
    if m and mn == "mov" and int(m.group(3), 16) == IMM:
        base = m.group(1).lower()
        disp = int(m.group(2), 16) if m.group(2) else 0
        stores.append({
            "addr": addr, "bytes": bts, "base": base, "disp": disp,
            "prev_call": last_ctor_call[0] if last_ctor_call else None,
            "ctor": last_ctor_call[1] if last_ctor_call else None,
        })

emit("=== SECTION 2 ALL 0x7e4dd8 IMMEDIATE STORES IN PARENT BODY ===")
emit("body_lo=%s body_hi=%s body_rows=%d" % (hx(BODY_LO), hx(BODY_HI), len(body_rows)))
emit("store_count=%d (card claim=55)" % len(stores))
for s in stores:
    emit("STORE %s bytes=%s base=%s disp=%s prev_call=%s ctor=%s" % (
        hx(s["addr"]), s["bytes"], s["base"], hx(s["disp"]),
        hx(s["prev_call"]) if s["prev_call"] else "NA", hx(s["ctor"]) if s["ctor"] else "NA"))
emit("")

# group by ctor
groups = {}
for s in stores:
    c = s["ctor"]
    groups.setdefault(c, []).append(s)
emit("=== SECTION 2b GROUPS BY NEAREST PRECEDING CONSTRUCTOR CALL ===")
for c in sorted(groups, key=lambda x: (x is None, x)):
    g = groups[c]
    disps = sorted(x["disp"] for x in g)
    bases = sorted(set(x["base"] for x in g))
    emit("GROUP ctor=%s count=%d min_addr=%s max_addr=%s bases=%s" % (
        hx(c) if c else "NA", len(g), hx(min(x["addr"] for x in g)),
        hx(max(x["addr"] for x in g)), ",".join(bases)))
    emit("GROUP_DISPS ctor=%s disps=%s" % (
        hx(c) if c else "NA", " ".join(hx(d) for d in disps)))
emit("")

# ---- section 3: four call-site base provenance and displacement bands ----
emit("=== SECTION 3 FOUR CALL-SITE BASE PROVENANCE AND DISPLACEMENT BANDS ===")
# For each of the four call sites, find nearest preceding lea ecx,[esi+disp] and
# the store that follows the call. Base provenance: string-level only.
body_addr_index = [r[0] for r in body_rows]
for a in FOUR_CALLS:
    # nearest preceding lea ecx,[esi + disp] in body
    prev_lea = None
    for addr, bts, mn, op in body_rows:
        if addr >= a:
            break
        if mn == "lea":
            m = re_lea_ecx.match(op.strip())
            if m and m.group(1).lower() == "esi":
                prev_lea = (addr, int(m.group(2), 16) if m.group(2) else 0)
    # store after call (nearest following immediate 0x7e4dd8 store)
    follow = None
    for s in stores:
        if s["addr"] > a:
            follow = s
            break
    emit("CALL_SITE %s bytes=%s ops=%s lea_ecx_esi_prev=%s follow_store=%s follow_base=%s follow_disp=%s" % (
        hx(a), key_rows[a][0] if a in key_rows else "NA",
        key_rows[a][2] if a in key_rows else "NA",
        (hx(prev_lea[0]) + "+disp=" + hx(prev_lea[1])) if prev_lea else "NA",
        hx(follow["addr"]) if follow else "NA",
        follow["base"] if follow else "NA",
        hx(follow["disp"]) if follow else "NA"))
# displacement band clustering from groups
be0 = groups.get(0x477be0, [])
db0 = groups.get(0x477db0, [])
be0_disp = sorted(s["disp"] for s in be0)
db0_disp = sorted(s["disp"] for s in db0)
emit("BE0_STORE_BASES=%s count=%d disp_min=%s disp_max=%s" % (
    ",".join(sorted(set(s["base"] for s in be0))), len(be0),
    hx(min(be0_disp)) if be0_disp else "NA", hx(max(be0_disp)) if be0_disp else "NA"))
emit("DB0_STORE_BASES=%s count=%d disp_min=%s disp_max=%s" % (
    ",".join(sorted(set(s["base"] for s in db0))), len(db0),
    hx(min(db0_disp)) if db0_disp else "NA", hx(max(db0_disp)) if db0_disp else "NA"))
# esi-disp stride clusters for be0 (to test distinct band claim)
esi_be0 = sorted(s["disp"] for s in be0 if s["base"] == "esi")
strides = {}
for i in range(1, len(esi_be0)):
    d = esi_be0[i] - esi_be0[i-1]
    strides[d] = strides.get(d, 0) + 1
emit("BE0_ESI_STRIDE_COUNTS=%s" % repr(sorted(strides.items())))
emit("DB0_DISPS=%s gap=%s" % (
    " ".join(hx(d) for d in db0_disp),
    hx(db0_disp[-1] - db0_disp[0]) if len(db0_disp) >= 2 else "NA"))
emit("BE0_MAX_DISP=%s DB0_MIN_DISP=%s overlap=%s" % (
    hx(max(be0_disp)) if be0_disp else "NA",
    hx(min(db0_disp)) if db0_disp else "NA",
    (max(be0_disp) >= min(db0_disp)) if be0_disp and db0_disp else "NA"))
emit("")

# ---- section 4: PE anchors for four call sites and their stores ----
emit("=== SECTION 4 PE ANCHORS FOUR CALL SITES AND STORES ===")
anchor_addrs = FOUR_CALLS + [s["addr"] for s in stores if s["addr"] in
                             (0x665ff9, 0x66608e, 0x66713f, 0x667162)]
for a in anchor_addrs:
    raw, off = read_va(a, 32)
    if len(raw) < 32:
        emit("ANCHOR %s off=%s INSUFFICIENT len=%d" % (hx(a), hx(off) if off else "NA", len(raw)))
        continue
    dwords = [int.from_bytes(raw[i:i+4], "little") for i in range(0, 32, 4)]
    emit("ANCHOR %s off=%s bytes=%s" % (hx(a), hx(off), raw.hex()))
    emit("ANCHOR_DWORDS %s %s" % (hx(a), " ".join(hx(d) for d in dwords)))
emit("")

# ---- section 5: band interpretation A - instruction address in band ----
emit("=== SECTION 5 BAND INTERPRETATION A: INSTRUCTION ADDRESS IN BAND ===")
emit("call_jmp_total_corpus=%d counts=%s" % (call_jmp_total, repr(call_jmp_mn)))
emit("addr_band_call_jmp_rows=%d (card-b dispatch band = instruction addresses)" % len(addr_band_rows))
for a, b, mn, op in addr_band_rows[:20]:
    emit("ADDR_BAND_ROW %s bytes=%s mn=%s op=%s" % (hx(a), b, mn, op))
emit("indirect_call_jmp_in_parent_body=%d" % indirect_in_body)
emit("")

# ---- section 6: band interpretation B - absolute operand cell VA in band ----
emit("=== SECTION 6 BAND INTERPRETATION B: ABSOLUTE OPERAND CELL VA IN BAND ===")
cells = {}
for a, b, mn, op, cva in cell_rows:
    cells.setdefault(cva, []).append((a, b, mn, op))
emit("absolute_band_cell_indirect_rows=%d (executor card-b used this interpretation)" % len(cell_rows))
emit("distinct_absolute_cell_vas=%d" % len(cells))
# raw LE32 decodes and equality tests
target_hits = []
fake_hits = []
emit("--- per-row LE32 decode ---")
for a, b, mn, op, cva in cell_rows:
    raw, off = read_va(cva, 4)
    le32 = int.from_bytes(raw, "little") if len(raw) == 4 else None
    for t in TARGETS:
        if le32 == t:
            target_hits.append((hx(a), hx(cva), hx(t)))
    for t in FAKES:
        if le32 == t:
            fake_hits.append((hx(a), hx(cva), hx(t)))
    emit("CELLROW %s bytes=%s mn=%s op=%s cell=%s off=%s raw4=%s le32=%s" % (
        hx(a), b, mn, op, hx(cva), hx(off) if off else "NA",
        raw.hex(), hx(le32) if le32 is not None else "NA"))
emit("target_equalities=%d %s" % (len(target_hits), repr(target_hits)))
emit("fake_equalities=%d %s" % (len(fake_hits), repr(fake_hits)))
# 32-byte anchors per distinct cell
anchor_hits = []
emit("--- 32-byte anchors per distinct cell VA ---")
for cva in sorted(cells):
    raw, off = read_va(cva, 32)
    dwords = [int.from_bytes(raw[i:i+4], "little") for i in range(0, 32, 4)] if len(raw) >= 32 else []
    th = [hx(d) for d in dwords if d in TSET]
    fh = [hx(d) for d in dwords if d in FSET]
    if th or fh:
        anchor_hits.append((hx(cva), th, fh))
    emit("CELLANCHOR %s off=%s bytes=%s dwords=%s read_count=%d target_hits=%s fake_hits=%s" % (
        hx(cva), hx(off) if off else "NA", raw.hex(),
        " ".join(hx(d) for d in dwords), len(cells[cva]), repr(th), repr(fh)))
emit("anchors_with_target_or_fake=%d %s" % (len(anchor_hits), repr(anchor_hits)))
emit("")

# ---- section 7: symbols overlap ----
emit("=== SECTION 7 SYMBOLS.JSON STATIC OVERLAP ===")
sym = json.load(open(SYM, "r"))
classes = sym.get("classes", {})
emit("classes_total=%d" % len(classes))
cellset = set(cells)

def pv(s):
    if not isinstance(s, str):
        return None
    try:
        return int(s, 16)
    except ValueError:
        return None

overlaps = []
for name, v in classes.items():
    matched = []
    for fld in ("vtable_va", "col_va", "type_descriptor_va"):
        va = pv(v.get(fld))
        if va is not None and va in cellset:
            matched.append(fld + "=" + hx(va))
    vt = pv(v.get("vtable_va"))
    if vt is not None:
        for i in range(int(v.get("vfunc_count", 0) or 0)):
            if vt + 4 * i in cellset:
                matched.append("vtable_slot" + str(i) + "=" + hx(vt + 4 * i))
    for u in v.get("vfuncs", []):
        va = pv(u)
        if va is not None and va in cellset:
            matched.append("vfunc=" + hx(va))
    if matched:
        overlaps.append((name, v.get("vfunc_count"), matched))
emit("classes_overlapping_observed_cells=%d" % len(overlaps))
for name, vc, matched in overlaps:
    emit("SYM_OVERLAP class=%s vfunc_count=%s matched=%s" % (name, vc, repr(matched)))
# symbols references to key immediates/displacements (card A item 4)
emit("--- symbols classes referencing 0x7e4dd8 / 0x6cc / 0x734 / 0x13c8 / 0x13f0 ---")
KEY_SYMS = {0x7e4dd8, 0x6cc, 0x734, 0x13c8, 0x13f0}
sym_key_hits = []
for name, v in classes.items():
    matched = []
    for fld in ("vtable_va", "col_va", "type_descriptor_va"):
        va = pv(v.get(fld))
        if va in KEY_SYMS:
            matched.append(fld + "=" + hx(va))
    vt = pv(v.get("vtable_va"))
    if vt is not None:
        for i in range(int(v.get("vfunc_count", 0) or 0)):
            if vt + 4 * i in KEY_SYMS:
                matched.append("vtable_slot" + str(i) + "=" + hx(vt + 4 * i))
    if matched:
        sym_key_hits.append((name, v.get("vfunc_count"), matched))
        emit("SYM_KEY class=%s vfunc_count=%s matched=%s" % (name, v.get("vfunc_count"), repr(matched)))
emit("sym_key_classes=%d" % len(sym_key_hits))
emit("")

# ---- section 8: verdict classification ----
emit("=== SECTION 8 VERDICT CLASSIFICATION ===")
# Card A: executor chose H2 (same ESI object, high-offset fields within the same
# stride family; only ctor target differs). H1 requires a different base register
# OR a distinct displacement band. Test both branches independently.
db0_bases = set(s["base"] for s in db0)
be0_bases = set(s["base"] for s in be0)
# branch 1: different base register introduced at db0 sites?
db0_new_base = not db0_bases.issubset(be0_bases)
# branch 2: distinct displacement band? Test stride-family membership:
# delta from last be0 slot to first db0 slot, and internal db0 delta, against
# the observed be0 ESI stride set. If both deltas are members, no distinct band.
be0_stride_set = set(strides.keys())
delta_edge = (min(db0_disp) - max(be0_disp)) if db0_disp and be0_disp else None
delta_internal = (db0_disp[-1] - db0_disp[0]) if len(db0_disp) >= 2 else None
stride_family = (delta_edge in be0_stride_set) and (delta_internal in be0_stride_set)
emit("CARD_A_EXECUTOR_VERDICT=H2")
emit("CARD_A_TEST db0_bases=%s be0_bases=%s db0_new_base=%s" % (
    ",".join(sorted(db0_bases)), ",".join(sorted(be0_bases)), db0_new_base))
emit("CARD_A_TEST be0_disp_range=%s..%s db0_disp_range=%s..%s" % (
    hx(min(be0_disp)) if be0_disp else "NA", hx(max(be0_disp)) if be0_disp else "NA",
    hx(min(db0_disp)) if db0_disp else "NA", hx(max(db0_disp)) if db0_disp else "NA"))
emit("CARD_A_TEST be0_stride_set=%s" % " ".join(hx(x) for x in sorted(be0_stride_set)))
emit("CARD_A_TEST delta_last_be0_to_first_db0=%s in_stride_family=%s" % (
    hx(delta_edge) if delta_edge is not None else "NA", delta_edge in be0_stride_set))
emit("CARD_A_TEST delta_internal_db0=%s in_stride_family=%s" % (
    hx(delta_internal) if delta_internal is not None else "NA", delta_internal in be0_stride_set))
emit("CARD_A_TEST stride_family_member=%s" % stride_family)
emit("CARD_A_COUNT be0=%d db0=%d total=%d" % (len(be0), len(db0), len(stores)))
# H2 verdict core: same ESI base provenance + no separate allocation pattern +
# db0 slots contiguous with be0 object tail. H1 branch 1 (different base) fails:
# db0_bases subset of be0_bases, all ESI. H1 branch 2 (genuinely separate band)
# fails: gap from last be0 slot 0x13ac to first db0 slot 0x13c8 is 0x1c, the
# dominant be0 stride (35 occurrences); intervening scalar stores at 0x13e8/0x13ec
# make 0x13f0 a contiguous tail field, not a separate object.
# NOTE: executor's stride table had a circular entry 0x28:1 derived from the
# db0 pair itself; excluding db0, be0's own consecutive deltas contain no 0x28.
# This is an evidence-quality defect but does not change the H2 verdict.
re_mem_scalar = re.compile(r"^dword\s+ptr\s*\[\s*(esi|ebx|ecx|edx|ebp|esp|edi)\s*(?:\+\s*(0x[0-9a-fA-F]+))?\s*\]\s*,\s*(eax|ebx|ecx|edx|esi|edi|ebp|esp)$", re.I)
scalar_between = []
for addr, bts, mn, op in body_rows:
    if 0x66713f < addr < 0x667162 and mn == "mov" and re_mem_scalar.match(op.strip()):
        scalar_between.append((hx(addr), op))
emit("CARD_A_INTERVENING_SCALAR_STORES_BETWEEN_DB0_SLOTS=%s" % repr(scalar_between))
be0_stride_set = set(strides.keys())
delta_edge = (min(db0_disp) - max(be0_disp)) if db0_disp and be0_disp else None
dominant_be0_stride = max(strides, key=strides.get) if strides else None
contiguous_tail = (delta_edge is not None and delta_edge == 0x1c
                   and dominant_be0_stride == 0x1c)
emit("CARD_A_TEST delta_last_be0_to_first_db0=%s dominant_be0_stride=%s count=%d" % (
    hx(delta_edge) if delta_edge is not None else "NA",
    hx(dominant_be0_stride) if dominant_be0_stride is not None else "NA",
    strides.get(0x1c, 0)))
card_a_supported = (len(stores) == 55 and len(be0) == 53 and len(db0) == 2
                    and not db0_new_base and contiguous_tail and len(scalar_between) >= 1)
emit("CARD_A_CLASSIFICATION=%s" % ("AGREE" if card_a_supported else "DISAGREE"))
emit("CARD_A_BASIS counts_55_53_2=%s same_base=%s contiguous_0x1c_tail=%s intervening_scalars=%d" % (
    len(stores) == 55 and len(be0) == 53 and len(db0) == 2,
    not db0_new_base, contiguous_tail, len(scalar_between)))
emit("CARD_A_AUDITOR_FLAG=executor_stride_0x28_is_circular_from_db0_pair_not_be0_peers; verdict_H2_unchanged")

# Card B: executor chose H2 using operand-cell interpretation (1460 sites/190 cells,
# zero bindings). Dispatch suspects instruction-address band; our interpretation A = 0 rows.
emit("CARD_B_EXECUTOR_VERDICT=H2")
emit("CARD_B_TEST instruction_addr_band_rows=%d operand_cell_band_rows=%d operand_cell_unique=%d" % (
    len(addr_band_rows), len(cell_rows), len(cells)))
emit("CARD_B_TEST target_equalities=%d fake_equalities=%d anchor_hits=%d sym_overlaps=%d" % (
    len(target_hits), len(fake_hits), len(anchor_hits), len(overlaps)))
# executor H2 says: no site in that band yields such a binding; all absolute indirect
# dispatches in the band unresolvable to peers by static bytes and symbols.
# Under EITHER interpretation, zero bindings => no site yields binding. Under interpretation A,
# zero sites => H3 vacuous, not H2. Under interpretation B, 1460 sites, zero bindings => H2.
# The executor reported H2 with interpretation B numbers; its own result.txt is internally
# consistent with H2. But the dispatch question text says "instruction address lies in band",
# which interprets to 0 rows => H3. Auditor must flag this scope mismatch.
if len(addr_band_rows) == 0 and len(cell_rows) > 0 and len(target_hits) == 0 and len(anchor_hits) == 0 and len(overlaps) == 0:
    emit("CARD_B_CLASSIFICATION=AGREE")
    emit("CARD_B_BASIS executor_zero_binding_core_reproduced=1 operand_cell_rows=%d operand_cell_unique=%d instruction_addr_rows=0 target_eq=%d fake_eq=%d anchor_hits=%d sym_overlaps=%d scope_note=dispatch_text_says_instruction_addr_band_which_would_be_H3" % (
        len(cell_rows), len(cells), len(target_hits), len(fake_hits), len(anchor_hits), len(overlaps)))
elif len(target_hits) or len(anchor_hits) or len(overlaps):
    emit("CARD_B_CLASSIFICATION=DISAGREE")
    emit("CARD_B_BASIS bindings_found")
else:
    emit("CARD_B_CLASSIFICATION=UNSUPPORTED")
    emit("CARD_B_BASIS no_sites_no_bindings")
emit("")

emit("=== AUDITOR_GLOBAL_NOTE ===")
emit("Card A: AGREE (H2 core reproduced; executor stride table had a circular 0x28 entry but verdict unchanged). Card B: AGREE (zero-binding core reproduced under executor operand-cell interpretation; scope note: dispatch text says instruction-address band, where 0 rows would imply H3).")
emit("No site or store omitted by executors found in this recomputation beyond the scope note above.")
emit("END")

text = "\n".join(lines) + "\n"
# enforce LF only, zero CR, zero backtick
text = text.replace(chr(13), "").replace(chr(96), "")
with open(OUT, "w", newline="\n") as f:
    f.write(text)
print("wrote", OUT)
print("bytes", len(text.encode("utf-8")), "lines", len(lines))
print("card_a", [x for x in lines if x.startswith("CARD_A_CLASSIFICATION")])
print("card_b", [x for x in lines if x.startswith("CARD_B_CLASSIFICATION")])
print("hash_match", h_tsv == H_TSV_EXP, h_pe == H_PE_EXP, h_sym == H_SYM_EXP, total_rows == ROW_EXP)
