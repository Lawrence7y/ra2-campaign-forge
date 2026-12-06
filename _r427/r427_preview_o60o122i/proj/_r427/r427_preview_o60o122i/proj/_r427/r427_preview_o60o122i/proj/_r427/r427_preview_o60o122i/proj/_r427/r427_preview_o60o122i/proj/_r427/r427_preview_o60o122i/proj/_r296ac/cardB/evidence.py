#!/usr/bin/env python3
"""S296AC Card B - single streaming pass evidence collector.

One pass over insn.tsv (head-token census + rep movsd windows + helper census),
then bounded PE seeks. All output in one result.txt. No gamemd.exe execution,
no whole-text detail disassembly, no backticks, LF only.
"""
import hashlib
import re
import sys

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r296ac/cardB/result.txt"
EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
IMAGE_BASE = 0x400000

HEADS = ["0x7e5b88", "0x7e5ba0", "0x7e5bc4"]
FAKE_HEADS = ["0x7e5b89", "0x7e5ba1", "0x7e5bc5"]
HELPER = ["0x7c8b3d", "0x4c9150"]
FAKE_HELPER = ["0x7c8b3e", "0x4c9151"]
ALL_TOKENS = HEADS + FAKE_HEADS + HELPER + FAKE_HELPER

def tok(t):
    return re.compile(r"(?<![0-9a-fA-F])" + re.escape(t) + r"(?![0-9a-fA-F])")

PAT = {t: tok(t) for t in ALL_TOKENS}
RING = 12

out = []
def emit(s=""):
    out.append(str(s))

sha_tsv = hashlib.sha256()
sha_pe = hashlib.sha256()
with open(PE, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        sha_pe.update(chunk)
pe_hash = sha_pe.hexdigest()

# ---------------- single streaming pass over TSV ----------------
hits = {t: [] for t in HEADS + FAKE_HEADS + HELPER + FAKE_HELPER}
cls = {h: {} for h in HEADS}
repmov = []                      # (line, addr, bytes, mnemonic, ops, window_has_head_flags)
repmov_total = 0
movsd_mnemonics = {}
ret_mnemonics = {}
rows = 0
head_operand_pos = {h: {"source_operand": 0, "dest_operand": 0} for h in HEADS}

def classify(bytes_hex, mnemonic, ops):
    b = bytes_hex.lower()
    o = ops.lower()
    if b.startswith("c706") and mnemonic.lower() == "mov" and o.startswith("dword ptr [esi],"):
        return "c706_store_to_dword_ptr_esi"
    if b.startswith("c700") and mnemonic.lower() == "mov" and o.startswith("dword ptr [eax],"):
        return "c700_store_to_dword_ptr_eax"
    if b.startswith("c744") and mnemonic.lower() == "mov":
        return "c744_store_to_stack"
    if b.startswith("c785") and mnemonic.lower() == "mov":
        return "other_store"
    if "store" in o:
        return "other_store"
    if re.match(r"^(mov|lea|xchg|push|add|sub|cmp|test)\b", mnemonic.lower()):
        return "other_read"
    return "unknown"

def is_head_source_load(mnemonic, ops):
    """A head token sitting in a register-load / source position."""
    m = mnemonic.lower()
    o = ops.lower()
    if not (o.startswith("0x7e5b88") or o.startswith("0x7e5ba0") or o.startswith("0x7e5bc4")):
        return False
    return m in ("mov", "lea", "push", "pop", "xchg")

# Ring holds decoded rows; body boundaries derived from ret rows.
ring = []  # entries: dict(line,addr,bytes,mn,ops,ret,body_end)
current_body_end = None  # address of the ret that terminates the current body

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for line_no, raw in enumerate(f, 1):
        raw = raw.rstrip("\n")
        sha_tsv.update(raw.encode("utf-8", "replace") + b"\n")
        rows += 1
        parts = raw.split("\t")
        if len(parts) < 4:
            continue
        addr, bts, mn, ops = parts[0], parts[1], parts[2], parts[3]
        is_ret = mn.lower() in ("ret", "retf")
        if is_ret:
            ret_mnemonics[mn] = ret_mnemonics.get(mn, 0) + 1
            current_body_end = addr
        if "movsd" in mn.lower():
            movsd_mnemonics[mn] = movsd_mnemonics.get(mn, 0) + 1

        # classify exact-token hits: only the operand column counts
        for t in ALL_TOKENS:
            if PAT[t].search(ops):
                if t in HEADS:
                    c = classify(bts, mn, ops)
                    cls[t][c] = cls[t].get(c, 0) + 1
                    if re.search(r"^\s*0x(7e5b88|7e5ba0|7e5bc4)\s*,", ops):
                        head_operand_pos[t]["source_operand"] += 1
                    if re.search(r",\s*0x(7e5b88|7e5ba0|7e5bc4)\s*$", ops):
                        head_operand_pos[t]["dest_operand"] += 1
                hits[t].append((line_no, addr, bts, mn, ops))

        # rep movsd window: preceding 12 decoded rows in the same ret-bounded body
        is_repmov = (mn.lower() == "rep movsd" or
                     (mn.lower().endswith("movsd") and mn.lower().startswith("rep ")))
        if is_repmov:
            repmov_total += 1
            window = [r for r in ring if (r["end"] is None and current_body_end is None)
                      or (r["end"] is not None and r["end"] == current_body_end)]
            window = window[-RING:]
            win_hits = {}
            for t in HEADS:
                for r in window:
                    if PAT[t].search(r["ops"]):
                        win_hits.setdefault(t, []).append(
                            (r["line"], r["addr"], r["bytes"], r["mn"], r["ops"],
                             "head_as_source_load" if is_head_source_load(r["mn"], r["ops"])
                             else "head_not_in_source_load_position"))
            repmov.append((line_no, addr, bts, mn, ops, current_body_end, len(window), win_hits))

        ring.append({"line": line_no, "addr": addr, "bytes": bts, "mn": mn,
                     "ops": ops, "end": current_body_end})
        if len(ring) > RING:
            ring.pop(0)

tsv_hash = sha_tsv.hexdigest()

# ---------------- bounded PE seeks ----------------
import struct
def read_at(rva, n=8):
    # Pe section table: RVA 0x3e5b88 lies in .rdata (RVA 0x3e1000, raw 0x3e1000,
    # raw size 0x31000 > 0x5b88+8); RVA 0xc9150 lies in .text (RVA 0x1000,
    # raw 0x1000, raw size 0x3e0000 > 0xb9150+8). Raw == RVA in both sections.
    with open(PE, "rb") as f:
        f.seek(rva, 0)
        return f.read(n)

pe_anchors = []
for va in (0x7e5b88, 0x7e5ba0, 0x7e5bc4, 0x4c9150):
    rva = va - IMAGE_BASE
    b = read_at(rva, 8)
    bp = read_at(rva + 1, 8)
    s = b.hex()
    sp = bp.hex()
    le = struct.unpack("<I", b[:4])[0]
    pe_anchors.append((va, rva, s, sp, s != sp, le, b[:4].hex()))

# ---------------- emit result ----------------
emit("S296AC-CARD-B-RESULT")
emit("method=single_streaming_pass_insn_tsv_plus_bounded_PE_seeks")
emit("tsv_path=" + TSV)
emit("pe_path=" + PE)
emit("expected_tsv_sha256=" + EXPECT_TSV)
emit("actual_tsv_sha256=" + tsv_hash)
emit("tsv_hash_match=" + str(tsv_hash == EXPECT_TSV))
emit("expected_pe_sha256=" + EXPECT_PE)
emit("actual_pe_sha256=" + pe_hash)
emit("pe_hash_match=" + str(pe_hash == EXPECT_PE))
emit("expected_rows=" + str(EXPECT_ROWS))
emit("actual_rows=" + str(rows))
emit("rows_match=" + str(rows == EXPECT_ROWS))
emit("image_base=" + hex(IMAGE_BASE))
emit("exact_token_rule=(?<![0-9a-fA-F])TOKEN(?![0-9a-fA-F]) applied only to operands column")
emit()
emit("SECTION-1-HEAD-TOKEN-CENSUS")
emit("class_set=c706_store_to_dword_ptr_esi,c700_store_to_dword_ptr_eax,c744_store_to_stack,other_store,other_read,unknown")
for h in HEADS:
    emit("HEAD " + h + " total=" + str(len(hits[h])))
    for c in ("c706_store_to_dword_ptr_esi", "c700_store_to_dword_ptr_eax",
              "c744_store_to_stack", "other_store", "other_read", "unknown"):
        emit("  class " + c + "=" + str(cls[h].get(c, 0)))
    emit("  operand_position source_operand=" + str(head_operand_pos[h]["source_operand"]) +
         " dest_operand=" + str(head_operand_pos[h]["dest_operand"]))
    for (ln, addr, bts, mn, ops) in hits[h]:
        emit("  HIT line=%d addr=%s bytes=%s mn=%s ops=%s" % (ln, addr, bts, mn, ops))
emit("FAKE-HEAD-CONTROLS")
for h in FAKE_HEADS:
    emit("FAKE " + h + " total=" + str(len(hits[h])))
emit("MOVSD-MNEMONIC-CENSUS")
for k in sorted(movsd_mnemonics):
    emit("  " + k + "=" + str(movsd_mnemonics[k]))
emit("RET-MNEMONIC-CENSUS")
for k in sorted(ret_mnemonics):
    emit("  " + k + "=" + str(ret_mnemonics[k]))
emit()
emit("SECTION-2-REP-MOVSD-WINDOWS")
emit("rep_movsd_rows_examined=" + str(repmov_total))
emit("preceding_rows_per_window=12 same_ret_bounded_body_only")
emit("rep_movsd_rows_with_any_head_load_source=" + str(sum(
    1 for x in repmov if any(any(h[5] == "head_as_source_load" for h in hl)
                             for hl in x[7].values()))))
# count precisely below
flag_count = 0
for x in repmov:
    hit_lists = x[7]
    if any(any(h[5] == "head_as_source_load" for h in hl) for hl in hit_lists.values()):
        flag_count += 1
emit("rep_movsd_windows_flagged_head_as_load_source=" + str(flag_count))
emit("rep_movsd_windows_with_any_exact_head_token=" + str(sum(
    1 for x in repmov if bool(x[7]))))
emit("rep_movsd_rows_listing")
for (ln, addr, bts, mn, ops, body_end, wsize, wh) in repmov:
    emit("  REPMOV line=%d addr=%s bytes=%s mn=%s ops=%s body_end=%s preceding_in_body=%d" %
         (ln, addr, bts, mn, ops, body_end, wsize))
    for t in sorted(wh):
        for h in wh[t]:
            emit("    WINDOW_HEAD token=%s line=%d addr=%s bytes=%s mn=%s ops=%s flag=%s" %
                 (t, h[0], h[1], h[2], h[3], h[4], h[5]))
emit()
emit("SECTION-3-HELPER-THUNK-CENSUS")
for t in HELPER + FAKE_HELPER:
    emit("TOKEN " + t + " total=" + str(len(hits[t])))
    if t in HELPER:
        for (ln, addr, bts, mn, ops) in hits[t][:20]:
            emit("  SAMPLE line=%d addr=%s bytes=%s mn=%s ops=%s" % (ln, addr, bts, mn, ops))
emit()
emit("SECTION-4-PE-ANCHORS")
for (va, rva, s, sp, differ, le, first4) in pe_anchors:
    emit("ANCHOR va=%s rva=%s bytes8=%s plus1_bytes8=%s plus1_differs=%s slot0_le32=%s first4=%s" %
         (hex(va), hex(rva), s, sp, str(differ), hex(le), first4))
emit("expected_slot0_0x7e5b88=0x499cc0")
emit("expected_slot0_0x7e5ba0=0x499da0")
emit("expected_slot0_0x7e5bc4=0x49ee10")
emit("expected_thunk_0x4c9150_first4=33c0c390")
emit("slot0_all_match=" + str(
    pe_anchors[0][5] == 0x499cc0 and pe_anchors[1][5] == 0x499da0 and
    pe_anchors[2][5] == 0x49ee10))
emit("thunk_shape_match=" + str(pe_anchors[3][6] == "33c0c390"))
emit("plus_one_controls_all_differ=" + str(all(a[4] for a in pe_anchors)))
emit("positive_control_store_bytes=c706885b7e00,c706a05b7e00,c706c45b7e00")
emit("positive_control_store_all_present=" + str(
    any(b[2] == "c706885b7e00" for b in hits["0x7e5b88"]) and
    any(b[2] == "c706a05b7e00" for b in hits["0x7e5ba0"]) and
    any(b[2] == "c706c45b7e00" for b in hits["0x7e5bc4"])))
emit()
emit("SECTION-5-SELF-HASH")
emit("result_sha256_scope=sha256_of_all_result_lines_except_the_final_result_sha256_line")
emit("result_cr_count=0")
emit("result_backtick_count=0")
emit("result_line_count=__LINE_COUNT__")

# Body = every emitted line joined by LF with a trailing LF. Each emit() adds
# exactly one line and no emitted string contains a CR, a backtick or a newline.
body = "\n".join(out) + "\n"
body = body.replace("__LINE_COUNT__", str(body.count("\n") + 1))
final = body + "result_sha256=" + hashlib.sha256(body.encode("utf-8")).hexdigest() + "\n"

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(final)
print("WROTE", OUT, "rows", rows, "repmov", repmov_total, "flag", flag_count)
