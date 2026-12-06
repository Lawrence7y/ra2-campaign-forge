#!/usr/bin/env python3
# R304 Card B evidence: single streaming TSV pass + bounded PE seeks.
import hashlib
import os
import struct

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r304/cardB/result.txt"
IMAGE_BASE = 0x400000
TEXT_RVA = 0x1000
TEXT_RAW = 0x1000
STORES = [0x410174, 0x41017b, 0x4101c2, 0x4101c9, 0x5be9bd, 0x6cfe3c]
FAKES = [0x410175, 0x5be9be, 0x6cfe3d]
STORE_BYTES = {
    0x410174: "c74008bc1f7e00",
    0x41017b: "c7400cb41f7e00",
    0x4101c2: "c74008bc1f7e00",
    0x4101c9: "c7400cb41f7e00",
    0x5be9bd: "c78618550000bc1f7e00",
    0x6cfe3c: "c707bc1f7e00",
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def signed32(v):
    return v - 0x100000000 if v & 0x80000000 else v


# Bounded PE seeks: 16-byte store anchors and 4-byte fake anchors.
pe_anchors = {}
with open(PE, "rb") as fh:
    for addr in STORES + FAKES:
        off = TEXT_RAW + (addr - IMAGE_BASE - TEXT_RVA)
        fh.seek(off)
        pe_anchors[addr] = fh.read(16).hex()

# Single streaming TSV pass. The only retained rows are a bounded window
# around the six stores (ret-boundary discovery happens inside the pass
# by keeping a small rolling tail of the most recent 256 addresses).
WIN_LO = 0x410160
WIN_HI = 0x6d0260
ROLL = 256
rows_window = {}
edge_targets = {a: 0 for a in STORES + FAKES}
edge_hits = {a: [] for a in STORES + FAKES}
e8e9_total = 0
e8e9_short = []
row_count = 0
store_rows = {}
prev_tail = []  # list of (addr, bytes, mnemonic, operands) in ascending order
first_addr = None
last_addr = None
nonhex_addr = []
nonmonotonic = []

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
    for line in fh:
        row_count += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        astr, bstr, mnem, ops = parts[0], parts[1], parts[2], parts[3]
        try:
            addr = int(astr, 16)
        except ValueError:
            nonhex_addr.append((row_count, astr))
            continue
        if first_addr is None:
            first_addr = addr
        if last_addr is not None and addr < last_addr:
            nonmonotonic.append((hex(last_addr), hex(addr)))
        last_addr = addr
        rec = (bstr, mnem, ops)
        if addr in STORES:
            store_rows[addr] = rec
        if WIN_LO <= addr <= WIN_HI:
            rows_window[addr] = rec
        prev_tail.append((addr, bstr, mnem, ops))
        if len(prev_tail) > ROLL:
            prev_tail.pop(0)
        if bstr.startswith("e8") or bstr.startswith("e9"):
            e8e9_total += 1
            if len(bstr) < 10 or bstr[:2] not in ("e8", "e9"):
                e8e9_short.append((astr, bstr))
                continue
            try:
                disp = signed32(int(bstr[2:10], 16))
            except ValueError:
                e8e9_short.append((astr, bstr))
                continue
            target = addr + len(bstr) // 2 + disp
            if target in edge_targets:
                edge_targets[target] += 1
                edge_hits[target].append((astr, bstr, mnem, ops, addr + len(bstr) // 2))

# Discover ret-terminated bodies from the bounded window, scanning backward
# from each store to the previous decoded ret and forward to the next decoded ret.
def is_ret(b):
    return b == "c3" or (b.startswith("c2") and len(b) == 6)


bodies = {}
for s in STORES:
    start = None
    for a in range(s - 1, WIN_LO - 1, -1):
        if a in rows_window and is_ret(rows_window[a][0]):
            start = a + 1
            break
    end = None
    for a in range(s + 1, WIN_HI + 1):
        if a in rows_window and is_ret(rows_window[a][0]):
            end = a
            break
    if start is None or end is None:
        bodies[s] = None
        continue
    body = [(a, rows_window[a][0], rows_window[a][1], rows_window[a][2])
            for a in range(start, end + 1) if a in rows_window]
    contiguous = (len(body) == end - start + 1)
    body_len_bytes = sum(len(r[1]) // 2 for r in body)
    bodies[s] = {
        "start": start,
        "end": end,
        "ret_bytes": rows_window[end][0],
        "ret_mnem": rows_window[end][1],
        "ret_ops": rows_window[end][2],
        "count": len(body),
        "bytes": body_len_bytes,
        "contiguous": contiguous,
        "rows": body,
    }

# E8/E9 rows inside each body: every one is checked against its computed target.
def e8e9_row(rec):
    return rec[1].startswith("e8") or rec[1].startswith("e9")


def target_of(a, rec):
    b = rec[1]
    if len(b) < 10 or b[:2] not in ("e8", "e9"):
        return None
    return a + len(b) // 2 + signed32(int(b[2:10], 16))


out = []
w = out.append
w("R304-CARD-B-EVIDENCE")
w("method: one streaming TSV pass + bounded PE seeks; no gamemd.exe launch; no whole-text detail disassembly")
w("tsv_path=" + TSV)
w("pe_path=" + PE)
w("tsv_sha256=" + sha256_file(TSV))
w("pe_sha256=" + sha256_file(PE))
w("image_base=0x%x" % IMAGE_BASE)
w("result_row_count=" + str(row_count))
w("first_addr=" + (hex(first_addr) if first_addr is not None else "none"))
w("last_addr=" + (hex(last_addr) if last_addr is not None else "none"))
w("nonhex_addr_count=" + str(len(nonhex_addr)))
w("nonmonotonic_count=" + str(len(nonmonotonic)))
w("decoded_e8_e9_total=" + str(e8e9_total))
w("short_e8_e9_rows=" + str(len(e8e9_short)))
w("short_e8_e9_sample=" + ";".join("%s:%s" % x for x in e8e9_short[:8]))
w("")

w("SECTION-1-REL32-TARGET-CENSUS")
w("targets checked: six stores plus three fake controls")
for a in STORES + FAKES:
    w("TARGET 0x%x count=%d" % (a, edge_targets[a]))
    for hit in edge_hits[a]:
        w("  SOURCE %s bytes=%s mnem=%s ops=%s next=%x" % hit)
w("")

w("SECTION-2-RET-BOUNDED-BODIES")
for s in STORES:
    bd = bodies[s]
    w("STORE 0x%x" % s)
    w("  tsv_row=" + ("%s\t%s\t%s\t%s" % (hex(s), store_rows[s][0], store_rows[s][1], store_rows[s][2]) if s in store_rows else "MISSING"))
    w("  pe_anchor16=" + pe_anchors[s])
    w("  expected_store_bytes=" + STORE_BYTES[s])
    if bd is None:
        w("  BODY boundary discovery failed")
        continue
    w("  function_start=0x%x ret_end=0x%x" % (bd["start"], bd["end"]))
    w("  instruction_count=%d byte_length=%d contiguous_rows=%s" % (bd["count"], bd["bytes"], bd["contiguous"]))
    w("  ret_opcode=%s mnem=%s ops=%s" % (bd["ret_bytes"], bd["ret_mnem"], bd["ret_ops"]))
    for (a, b, m, o) in bd["rows"]:
        w("  ROW 0x%x\t%s\t%s\t%s" % (a, b, m, o))
    w("")

w("SECTION-3-EDGE-CLASSIFICATION")
body_ips = {s: set(r[0] for r in bodies[s]["rows"]) for s in STORES if bodies[s]}
for s in STORES:
    bd = bodies[s]
    w("CLASSIFY 0x%x" % s)
    if bd is None:
        w("  classification=undetermined")
        continue
    in_body = [r for r in bd["rows"] if e8e9_row(r)]
    direct_into = []
    for (a, b, m, o) in in_body:
        t = target_of(a, (b, m, o))
        if t is not None and bd["start"] <= t <= bd["end"]:
            direct_into.append((a, b, t))
    w("  e8_e9_rows_inside_body=%d" % len(in_body))
    for (a, b, m, o) in in_body:
        t = target_of(a, (b, m, o))
        rel = "direct_edge_into_body" if (t is not None and bd["start"] <= t <= bd["end"]) else "not_into_body"
        w("  E8E9 0x%x bytes=%s mnem=%s ops=%s target=%s class=%s" % (a, b, m, o, hex(t) if t is not None else "unknown", rel))
    w("  direct_edges_into_body=%d" % len(direct_into))
    w("  in_edge_to_store=%s" % ("YES" if edge_targets[s] else "NO"))
    w("  in_edge_to_function_start=%s" % ("YES" if edge_targets[bd["start"]] else "NO") if bd["start"] in edge_targets else "  in_edge_to_function_start=NA")
    w("  store_reached_from_prior_row_by_fallthrough=%s" % ("YES" if any(r[0] < s for r in bd["rows"]) else "NO"))
    w("  verdict_for_body=direct_edge" if (direct_into or edge_targets[s]) else "  verdict_for_body=fallthrough_only")
    w("")

w("SECTION-4-PE-ANCHORS")
for s in STORES:
    exp = STORE_BYTES[s]
    ok = pe_anchors[s].startswith(exp)
    tsv_ok = s in store_rows and store_rows[s][0] == exp
    w("ANCHOR 0x%x pe16=%s expected_prefix=%s pe_match=%s tsv_match=%s" % (s, pe_anchors[s], exp, ok, tsv_ok))
w("")

w("SECTION-5-CONTROLS")
for s in FAKES:
    w("FAKE 0x%x decoded_direct_edge_count=%d pe16=%s" % (s, edge_targets[s], pe_anchors[s]))
w("positive_control_store_rows_present=" + str(sum(1 for s in STORES if s in store_rows)))
w("positive_control_store_bytes_match=" + str(sum(1 for s in STORES if s in store_rows and store_rows[s][0] == STORE_BYTES[s])))
w("positive_control_pe_prefix_match=" + str(sum(1 for s in STORES if pe_anchors[s].startswith(STORE_BYTES[s]))))
w("negative_controls_zero=" + str(sum(1 for s in FAKES if edge_targets[s] == 0)))
w("")

h1 = any(edge_targets[s] or (bodies[s] and any(e8e9_row(r) and target_of(r[0], (r[1], r[2], r[3])) is not None and bodies[s]["start"] <= target_of(r[0], (r[1], r[2], r[3])) <= bodies[s]["end"] for r in bodies[s]["rows"])) for s in STORES)
w("VERDICT " + ("H1" if h1 else "H2"))
w("H1_statement=at_least_one_store_body_has_decoded_direct_E8_or_E9_in_edge")
w("H2_statement=all_six_store_bodies_have_zero_decoded_direct_edges_and_apparent_reachability_is_fallthrough_only")

text = "\n".join(out) + "\n"
text = text.replace("\r", "")
assert "\r" not in text and "`" not in text
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print("wrote", OUT, "bytes", len(text.encode()), "lines", text.count("\n"), "verdict", "H1" if h1 else "H2")
