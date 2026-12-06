#!/usr/bin/env python3
"""R297AK independent audit: recompute lead adjudication from insn.tsv and PE bytes.

Single streaming pass over insn.tsv, bounded PE seeks, one output file.
No gamemd launch, no whole-.text detail disassembly.
"""
import bisect
import hashlib
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r297ak/audit/audit_result.txt"

EXPECTED_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IB = 0x400000
MASK = 0xFFFFFFFF
LO, HI = 0x7E0000, 0x810000
TABLES = (0x7E195C, 0x7EDFAC, 0x7F108C)
WRAPPERS = (0x723EA0, 0x723EB0)
Fakes = (0x723EA1, 0x723EB1)

ST_RE = re.compile(r"^byte ptr \[(eax|ecx|edi|edx|esi) \+ 0x2d\], (0x[0-9a-f]+|[0-9]+|[a-z]{2})$")
IMMST_RE = re.compile(r"^dword ptr \[[^\]]+\], 0x([0-9a-f]+)$")

lines = []
def emit(s=""):
    lines.append(str(s))

def hx(v):
    return "0x%x" % v

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()

# ---------- PE section table: bounded header read only ----------
with open(PE, "rb") as f:
    header = f.read(0x400)
    e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
    f.seek(e_lfanew)
    pehdr = f.read(0x200)
    nsects = struct.unpack_from("<H", pehdr, 6)[0]
    optsz = struct.unpack_from("<H", pehdr, 20)[0]
    magic = struct.unpack_from("<H", pehdr, 24)[0]
    sections = []
    for i in range(nsects):
        off = e_lfanew + 24 + optsz + 40 * i
        f.seek(off)
        sh = f.read(40)
        name = sh[:8].split(b"\0")[0].decode("latin1")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", sh, 8)
        sections.append((name, vaddr, vsize, rawptr, rawsize))

def va_to_off(va):
    rva = va - IB
    for name, vaddr, vsize, rawptr, rawsize in sections:
        if vaddr <= rva < vaddr + vsize:
            off = rawptr + (rva - vaddr)
            if 0 <= off < rawsize:
                return off, name
    return None, "HEADER"

def pe_bytes(va, n):
    off, sec = va_to_off(va)
    if off is None:
        return "", sec, None
    with open(PE, "rb") as f:
        f.seek(off)
        return f.read(n).hex(), sec, off

# ---------- single streaming pass ----------
tsv_sha = sha256(TSV)
pe_sha = sha256(PE)
rows = []
ret_idx = []
store_rows = []          # (row_index, base, source)
edges = {}               # target -> [source addresses]
rows_count = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\r\n").split("\t")
        if len(p) < 4:
            continue
        try:
            va = int(p[0], 16)
        except ValueError:
            continue
        bs, mnem, ops = p[1], p[2], p[3]
        idx = len(rows)
        rows.append((va, bs, mnem, ops))
        rows_count += 1
        if mnem.startswith("ret"):
            ret_idx.append(idx)
        sm = ST_RE.match(ops) if mnem == "mov" else None
        if sm:
            store_rows.append((idx, sm.group(1), sm.group(2)))
        if len(bs) == 10 and bs[:2] in ("e8", "e9") and mnem in ("call", "jmp"):
            disp = struct.unpack("<i", bytes.fromhex(bs[2:]))[0]
            tgt = (va + 5 + disp) & MASK
            edges.setdefault(tgt, []).append(va)

addrs = [r[0] for r in rows]
by_addr = {r[0]: i for i, r in enumerate(rows)}

def body_of_idx(idx):
    li = bisect.bisect_right(ret_idx, idx) - 1
    st = ret_idx[li] + 1 if li >= 0 else 0
    en = ret_idx[li + 1] if li + 1 < len(ret_idx) else len(rows) - 1
    return st, en

def body_of_va(va):
    i = by_addr.get(va)
    if i is None:
        return None
    return body_of_idx(i)

def vptr_stores(st, en):
    out = []
    for i in range(st, en + 1):
        a, bs, m, o = rows[i]
        if m != "mov":
            continue
        mm = IMMST_RE.match(o)
        if not mm:
            continue
        lit = int(mm.group(1), 16)
        if LO <= lit <= HI:
            out.append((a, lit, bs, o))
    return out

# ---------- CLAIM 1: store census and ret-bounded bodies ----------
bodies = {}
for idx, base, src in store_rows:
    st, en = body_of_idx(idx)
    bodies.setdefault(st, en)
writer_ranges = [(rows[st][0], rows[en][0]) for st, en in bodies.items()]
with_vp_bodies = []
for st in sorted(bodies):
    vp = vptr_stores(st, bodies[st])
    if vp:
        with_vp_bodies.append((st, vp))

c1_store = len(store_rows)
c1_bodies = len(bodies)
c1_withvp = len(with_vp_bodies)
c1_ok = (c1_store == 34 and c1_bodies == 30 and c1_withvp == 16)

emit("R297AK_AUDIT_RESULT")
emit("source_tsv=" + TSV)
emit("source_pe=" + PE)
emit("tsv_sha256_observed=" + tsv_sha)
emit("tsv_sha256_expected=" + EXPECTED_TSV)
emit("tsv_sha256_match=" + ("PASS" if tsv_sha == EXPECTED_TSV else "FAIL"))
emit("pe_sha256_observed=" + pe_sha)
emit("pe_sha256_expected=" + EXPECTED_PE)
emit("pe_sha256_match=" + ("PASS" if pe_sha == EXPECTED_PE else "FAIL"))
emit("tsv_rows=" + str(rows_count))
emit("ret_rows=" + str(len(ret_idx)))
emit("decoded_e8e9_edges=" + str(sum(len(v) for v in edges.values())))
emit("")
emit("CLAIM1 store_census_and_writer_bodies")
emit("c1_nonstack_byte_stores_to_base_plus_2d=%d expected=34" % c1_store)
emit("c1_distinct_ret_bounded_bodies=%d expected=30" % c1_bodies)
emit("c1_writer_bodies_with_wide_vptr_store=%d expected=16" % c1_withvp)
for start, vp in with_vp_bodies:
    emit("  WRITER_BODY start=%s vptr_stores=%d first=%s first_bytes=%s" %
         (hx(start), len(vp), hx(vp[0][0]), vp[0][2]))
emit("c1_result=" + ("PASS" if c1_ok else "FAIL"))
emit("")

# ---------- CLAIM 2: wrapper in-edges ----------
def exact_edges(target):
    return list(edges.get(target, []))

wrap_counts = {}
for t in WRAPPERS + Fakes:
    wrap_counts[t] = exact_edges(t)
c2_ok = (len(wrap_counts[0x723EA0]) == 10 and
         len(wrap_counts[0x723EB0]) == 9 and
         len(wrap_counts[0x723EA1]) == 0 and
         len(wrap_counts[0x723EB1]) == 0)
emit("CLAIM2 wrapper_exact_decoded_in_edges")
for t in WRAPPERS + Fakes:
    es = wrap_counts[t]
    emit("  target=%s exact_e8e9_in_edges=%d" % (hx(t), len(es)))
    for src in sorted(es):
        i = by_addr.get(src)
        emit("    src=%s bytes=%s target=%s" % (hx(src), rows[i][1] if i is not None else "?", hx(t)))
    b, sec, off = pe_bytes(t, 8)
    emit("  pe_bytes_at_%s=%s section=%s file_off=%s" %
         (hx(t), b, sec, hx(off) if off is not None else "none"))
emit("c2_result=" + ("PASS" if c2_ok else "FAIL"))
emit("")

# ---------- CLAIM 3: caller bodies of the 19 direct edges ----------
callers = sorted(set(exact_edges(0x723EA0) + exact_edges(0x723EB0)))
caller_body_keys = {}
for va in callers:
    i = by_addr.get(va)
    if i is None:
        continue
    st, en = body_of_idx(i)
    caller_body_keys.setdefault(st, en)
caller_any_shared = []
caller_wide = {}
for st, en in sorted(caller_body_keys.items()):
    vps = vptr_stores(st, en)
    shared = [x for x in vps if x[1] in TABLES]
    caller_wide[st] = vps
    if shared:
        caller_any_shared.append(rows[st][0])
body_4b6c2c = body_of_va(0x4B6C2C)
vp_4b6c2c = vptr_stores(*body_4b6c2c) if body_4b6c2c else []
shared_4b6c2c = [x for x in vp_4b6c2c if x[1] in TABLES]
c3_ok = (len(callers) == 19 and len(caller_body_keys) == 12 and
         len(caller_any_shared) == 0 and len(vp_4b6c2c) == 18 and
         len(shared_4b6c2c) == 0)
emit("CLAIM3 caller_bodies_vptr_scope")
emit("c3_direct_callers=%d expected=19" % len(callers))
emit("c3_distinct_caller_bodies=%d expected=12" % len(caller_body_keys))
emit("c3_caller_bodies_with_any_of_3_shared_tables=%d expected=0" % len(caller_any_shared))
for t in TABLES:
    hits = []
    for st, en in caller_body_keys.items():
        for a, lit, bs, o in vptr_stores(st, en):
            if lit == t:
                hits.append(a)
    emit("  shared_table=%s caller_body_hits=%d sites=%s" %
         (hx(t), len(hits), " ".join(hx(x) for x in sorted(hits))))
emit("c3_body_0x4b6c2c_bounds=%s..%s" %
     (hx(rows[body_4b6c2c[0]][0]), hx(rows[body_4b6c2c[1]][0])))
emit("c3_body_0x4b6c2c_wide_vptr_stores=%d expected=18" % len(vp_4b6c2c))
for a, lit, bs, o in vp_4b6c2c:
    emit("  VPTR site=%s bytes=%s literal=%s operands=%s shared=%s" %
         (hx(a), bs, hx(lit), o, "yes" if lit in TABLES else "no"))
emit("c3_body_0x4b6c2c_shared_table_hits=%d expected=0" % len(shared_4b6c2c))
emit("c3_result=" + ("PASS" if c3_ok else "FAIL"))
emit("")

# ---------- CLAIM 4: 0x723e9e body edges ----------
b39 = body_of_va(0x723E9E)
lo, hi = rows[b39[0]][0], rows[b39[1]][0]
exact_start = sorted(edges.get(lo, []))
inrange = [(src, tgt) for tgt, srcs in edges.items() for src in srcs if lo <= tgt <= hi]
inrange_sorted = sorted(inrange)
has_4b74a7 = any(src == 0x4B74A7 for src, tgt in inrange)
c4_ok = (lo == 0x723E9E and hi == 0x723F6A and
         len(exact_start) == 0 and len(inrange) == 21 and has_4b74a7)
emit("CLAIM4 body_0x723e9e_edges")
emit("c4_body_bounds=%s..%s expected=0x723e9e..0x723f6a" % (hx(lo), hx(hi)))
emit("c4_exact_start_e8e9_in_edges=%d expected=0" % len(exact_start))
emit("c4_inrange_e8e9_edges=%d expected=21" % len(inrange))
for src, tgt in inrange_sorted:
    emit("  EDGE src=%s target=%s" % (hx(src), hx(tgt)))
emit("c4_contains_0x4b74a7_from_0x4b6c2c_body=%s" % ("PASS" if has_4b74a7 else "FAIL"))
bb, sec, off = pe_bytes(0x723E9E, 8)
emit("c4_pe_bytes_at_0x723e9e=%s section=%s file_off=%s" %
     (bb, sec, hx(off) if off is not None else "none"))
emit("c4_result=" + ("PASS" if c4_ok else "FAIL"))
emit("")

# ---------- CLAIM 5: scope reconciliation arithmetic ----------
writer_linked_extra = []
vp_starts = set(s for s, _ in with_vp_bodies)
for st in sorted(bodies):
    if st in vp_starts:
        continue
    start_va = rows[st][0]
    end_va = rows[bodies[st]][0]
    for tgt, srcs in edges.items():
        if not (start_va <= tgt <= end_va):
            continue
        for src in srcs:
            sb = body_of_va(src)
            if sb is None:
                continue
            # Only count vptr stores outside every writer body (Card A caller_key condition).
            outside = [x for x in vptr_stores(*sb)
                       if not any(lo <= x[0] <= hi for lo, hi in writer_ranges)]
            if outside:
                writer_linked_extra.append(start_va)
                break
        else:
            continue
        break
extra_uniq = sorted(set(writer_linked_extra))
combined = c1_withvp + len(extra_uniq)
c5_ok = (combined == 18 and len(extra_uniq) == 2)
emit("CLAIM5 scope_reconciliation")
emit("c5_wide_writers_local_vptr=%d" % c1_withvp)
emit("c5_writers_with_vptr_caller_inrange=%d starts=%s" %
     (len(extra_uniq), " ".join(hx(x) for x in extra_uniq)))
emit("c5_combined_wide=%d expected=18" % combined)
emit("c5_narrow_wrapper_caller_bodies_with_3_tables=0 of %d" % len(caller_body_keys))
emit("c5_cardA_H1_wide_scope=%s cardB_H2_narrow_scope=%s" %
     ("PASS" if combined == 18 else "FAIL",
      "PASS" if len(caller_any_shared) == 0 else "FAIL"))
emit("c5_no_factual_contradiction=%s" %
     ("PASS" if c5_ok and c1_ok and c2_ok and c3_ok and c4_ok else "FAIL"))
emit("c5_result=" + ("PASS" if c5_ok else "FAIL"))
emit("")

# ---------- controls ----------
pos_b, pos_sec, pos_off = pe_bytes(0x40100A, 10)
pos_raw = bytes.fromhex(pos_b) if pos_b else b""
pos_target = (0x40100A + 5 + struct.unpack("<i", pos_raw[1:5])[0]) & MASK if len(pos_raw) >= 5 else None
neg_b, neg_sec, neg_off = pe_bytes(0x6D024E, 1)
tsv_pos = rows[by_addr[0x40100A]] if 0x40100A in by_addr else None
tsv_neg = rows[by_addr[0x6D024E]] if 0x6D024E in by_addr else None
ctrl_ok = (pos_b[:10] == "e8f1600000" and pos_target == 0x407100 and
           neg_b == "8b" and tsv_pos is not None and tsv_pos[1] == "e8f1600000" and
           tsv_neg is not None and tsv_neg[1] == "8bc5")
emit("CONTROLS")
emit("positive_bytes_at_0x40100a=%s section=%s file_off=%s expected=e8f1600000" %
     (pos_b[:10], pos_sec, hx(pos_off) if pos_off is not None else "none"))
emit("positive_decode_target=%s expected=0x407100 result=%s" %
     (hx(pos_target) if pos_target is not None else "none",
      "PASS" if pos_target == 0x407100 else "FAIL"))
emit("positive_tsv_row=%s" % ("\t".join(str(x) for x in tsv_pos) if tsv_pos else "none"))
emit("negative_bytes_at_0x6d024e=%s section=%s file_off=%s expected=8b" %
     (neg_b, neg_sec, hx(neg_off) if neg_off is not None else "none"))
emit("negative_tsv_row=%s" % ("\t".join(str(x) for x in tsv_neg) if tsv_neg else "none"))
emit("controls_result=" + ("PASS" if ctrl_ok else "FAIL"))
emit("")

all_ok = c1_ok and c2_ok and c3_ok and c4_ok and c5_ok and ctrl_ok and tsv_sha == EXPECTED_TSV and pe_sha == EXPECTED_PE
emit("OVERALL_VERDICT=" + ("CONFIRMED" if all_ok else "REFUTED"))
emit("failed_items=" + ("none" if all_ok else ",".join(
    x for x, ok in [("sha", tsv_sha == EXPECTED_TSV and pe_sha == EXPECTED_PE),
                    ("claim1", c1_ok), ("claim2", c2_ok), ("claim3", c3_ok),
                    ("claim4", c4_ok), ("claim5", c5_ok), ("controls", ctrl_ok)] if not ok)))

text = "\n".join(lines) + "\n"
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)
print("wrote", OUT, "bytes", len(text.encode("utf-8")), "lines", len(lines))
print("cr_count", text.count("\r"), "backtick_count", text.count(chr(96)))
print("verdict", "CONFIRMED" if all_ok else "REFUTED")
