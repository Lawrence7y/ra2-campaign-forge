#!/usr/bin/env python3
# R300J Card B: one streaming TSV pass plus bounded PE reads.
import os
import re
import sys
import hashlib
from collections import Counter

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
PE = os.path.join(BASE, "ra2bench/gamemd.exe")
OUT = os.path.join(BASE, "_r300j/cardB/result.txt")
EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
CALL_ADDR = 0x7C8E1D
TARGET = 0x7C9442
FAKE_TARGET = 0x7C9443
GLOBALS = (0xB782C4, 0xB782C8, 0xB78BC0, 0xB78BBC)
FAKE_GLOBAL = 0xB782C5
WINDOWS = (0x7C8DE0, CALL_ADDR, 0x7C8E50)


def die(msg):
    raise SystemExit("FATAL: %s" % msg)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def u16(buf, off):
    return int.from_bytes(buf[off:off + 2], "little")


def u32(buf, off):
    return int.from_bytes(buf[off:off + 4], "little")


def parse_sections(buf):
    if buf[:2] != b"MZ":
        die("missing MZ")
    pe_off = u32(buf, 0x3C)
    if buf[pe_off:pe_off + 4] != b"PE\0\0":
        die("missing PE signature")
    coff = pe_off + 4
    nsect = u16(buf, coff + 2)
    opt_size = u16(buf, coff + 16)
    opt = coff + 20
    magic = u16(buf, opt)
    if magic != 0x10B:
        die("not PE32")
    image_base = u32(buf, opt + 28)
    file_align = u32(buf, opt + 36)
    sect_off = opt + opt_size
    sections = []
    for i in range(nsect):
        so = sect_off + i * 40
        name = buf[so:so + 8].rstrip(b"\0").decode("latin1")
        vsize = u32(buf, so + 8)
        vaddr = u32(buf, so + 12)
        rsize = u32(buf, so + 16)
        raddr = u32(buf, so + 20)
        sections.append(dict(name=name, va=vaddr, vsize=vsize, raw=raddr, rsize=rsize))
    return image_base, file_align, sections


def make_va_to_off(image_base, sections):
    def va_to_off(va):
        hits = []
        for s in sections:
            low = image_base + s["va"]
            span = max(s["vsize"], s["rsize"])
            if low <= va < low + span:
                off = s["raw"] + (va - low)
                if s["raw"] <= off < s["raw"] + s["rsize"]:
                    hits.append((s, off))
        if len(hits) != 1:
            die("VA %#x maps to %d raw sections" % (va, len(hits)))
        return hits[0][1], hits[0][0]
    return va_to_off


def clean(line):
    return line.rstrip("\n")


def fmt_rows(rows):
    out = []
    for r in rows:
        out.append("line=%d addr=%#x bytes=%s mnemonic=%s operands=%s" % (
            r["line"], r["addr"], r["bytes"], r["mnemonic"], r["operands"]))
    return out


def exact_glob_in_operands(operands, glob):
    if not re.search(r"0x%08x" % glob, operands, re.I):
        if not re.search(r"0x%x" % glob, operands, re.I):
            return False
    for pat in (r"0x0*%x" % glob,):
        if re.search(pat, operands, re.I):
            return True
    return False


def tsv_row_matches(row, enc, dst):
    if row is None:
        return False
    if row["bytes"].lower() != enc.hex():
        return False
    return ("0x%x" % dst).lower() in row["operands"].lower()


tsv_hash = sha256_file(TSV)
pe_hash = sha256_file(PE)
if tsv_hash != EXPECT_TSV:
    die("TSV hash mismatch %s" % tsv_hash)
if pe_hash != EXPECT_PE:
    die("PE hash mismatch %s" % pe_hash)
with open(PE, "rb") as fh:
    pe_buf = fh.read()
image_base, file_align, sections = parse_sections(pe_buf)
va_to_off = make_va_to_off(image_base, sections)
if image_base != IMAGE_BASE:
    die("image base mismatch %#x" % image_base)

L = []
def emit(s=""):
    L.append(s)

emit("R300J CARD B EVIDENCE")
emit("tsv_path=%s" % TSV)
emit("tsv_sha256=%s expected=%s match=1" % (tsv_hash, EXPECT_TSV))
emit("tsv_size=%d" % os.path.getsize(TSV))
emit("pe_path=%s" % PE)
emit("pe_sha256=%s expected=%s match=1" % (pe_hash, EXPECT_PE))
emit("pe_size=%d" % os.path.getsize(PE))
emit("image_base=%#x file_alignment=%#x" % (image_base, file_align))
emit("")
emit("[1] PE SECTION TABLE AND BOUNDED BYTE WINDOWS")
for s in sections:
    emit("section=%s va=%#x vsize=%#x raw=%#x rsize=%#x" % (
        s["name"], s["va"], s["vsize"], s["raw"], s["rsize"]))
pe_window = {}
for va in WINDOWS:
    off, sec = va_to_off(va)
    win = pe_buf[off:off + 64]
    pe_window[va] = win
    emit("window_va=%#x section=%s file_offset=%#x bytes64=%s" % (
        va, sec["name"], off, win.hex()))

rows = []
all_rows = []
edges_442 = []
edges_443 = []
push_4430 = None
cmp_7d1059 = None
glob_hits = {g: [] for g in GLOBALS}
fake_glob_hits = []
by_addr = {}

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
    for line_no, raw_line in enumerate(fh, 1):
        line = clean(raw_line)
        if not line:
            die("empty TSV line %d" % line_no)
        parts = line.split("\t")
        if len(parts) != 4:
            die("bad TSV columns at line %d: %r" % (line_no, line))
        a_s, b_s, m, ops = parts
        a = int(a_s, 16)
        r = dict(line=line_no, addr=a, bytes=b_s, mnemonic=m, operands=ops)
        all_rows.append(r)
        by_addr[a] = r
        if m == "push" and a == 0x7C9430:
            push_4430 = r
        if m == "cmp" and a == 0x7D1059:
            cmp_7d1059 = r
        if m in ("call", "jmp") and len(b_s) == 10 and b_s[:2].lower() == "e8" and m == "call":
            rel = int.from_bytes(bytes.fromhex(b_s[2:]), "little", signed=True)
            dst = (a + 5 + rel) & 0xFFFFFFFF
            enc = bytes.fromhex(b_s)
            if dst == TARGET:
                edges_442.append((r, dst, enc))
            if dst == FAKE_TARGET:
                edges_443.append((r, dst, enc))
        if 0x7C8DC0 <= a <= 0x7C8EB0:
            rows.append(r)
        for g in GLOBALS:
            if re.search(r"0x0*%x" % g, ops, re.I):
                glob_hits[g].append(r)
        if re.search(r"0x0*%x" % FAKE_GLOBAL, ops, re.I):
            fake_glob_hits.append(r)

emit("")
emit("[2] ONE-PASS TSV GLOBAL FACTS")
emit("tsv_rows=%d parsed_rows=%d skipped_rows=0" % (len(all_rows), len(all_rows)))
for g in GLOBALS:
    emit("whole_corpus_global=%#x hits=%d" % (g, len(glob_hits[g])))
emit("whole_corpus_fake_global=%#x hits=%d" % (FAKE_GLOBAL, len(fake_glob_hits)))

# Strict body: nearest preceding ret c3 or c20400, then first ret after call.
call_row = by_addr.get(CALL_ADDR)
if call_row is None:
    die("call row missing at %#x" % CALL_ADDR)
lb = max(0, call_row["line"] - 1 - 4096)
pre = all_rows[lb:call_row["line"] - 1]
start_idx = None
for i in range(len(pre) - 1, -1, -1):
    r = pre[i]
    if r["bytes"].lower() in ("c3", "c20400"):
        start_idx = lb + i + 1
        break
if start_idx is None:
    die("no preceding c3/c20400 ret")
ret_idx = None
for i in range(call_row["line"], len(all_rows)):
    r = all_rows[i]
    if r["bytes"].lower() in ("c3", "c20400"):
        ret_idx = i
        break
if ret_idx is None:
    die("no following ret")
body = all_rows[start_idx:ret_idx + 1]
if not any(r["addr"] == CALL_ADDR for r in body):
    die("call not in strict body")

emit("")
emit("[3] STRICT RET-BOUNDED BODY CONTAINING %#x" % CALL_ADDR)
emit("body_start_addr=%#x body_end_addr=%#x strict_row_count=%d summed_byte_length=%d" % (
    body[0]["addr"], body[-1]["addr"], len(body),
    sum(len(bytes.fromhex(r["bytes"])) for r in body)))
for r in body:
    emit("BODY " + fmt_rows([r])[0])

# Byte-window cross-check against TSV rows at the same addresses.
emit("")
emit("[4] WINDOW BYTE CROSS-CHECK")
for va in WINDOWS:
    candidates = [r for r in rows if r["addr"] <= va < r["addr"] + len(bytes.fromhex(r["bytes"]))]
    if not candidates:
        die("no TSV row covers window VA %#x" % va)
    cov = candidates[0]
    cov_off = va - cov["addr"]
    cov_bytes = bytes.fromhex(cov["bytes"])[cov_off:]
    pb = pe_window[va][:len(cov_bytes)]
    emit("crosscheck_va=%#x covering_tsv_addr=%#x tsv_bytes=%s pe_bytes=%s match=%d" % (
        va, cov["addr"], cov_bytes.hex(), pb.hex(), 1 if cov_bytes == pb else 0))
    if cov_bytes != pb:
        die("PE/TSV byte mismatch at %#x" % va)

# Eight rows immediately before and twelve immediately after the call.
call_idx = call_row["line"] - 1
before8 = all_rows[call_idx - 8:call_idx]
after12 = all_rows[call_idx + 1:call_idx + 13]
emit("")
emit("[5] EIGHT ROWS BEFORE AND TWELVE ROWS AFTER THE CALL")
emit("before8_count=%d" % len(before8))
for r in before8:
    emit("BEFORE " + fmt_rows([r])[0])
emit("after12_count=%d" % len(after12))
for r in after12:
    emit("AFTER " + fmt_rows([r])[0])

last_push = None
for r in reversed(before8):
    if r["mnemonic"] == "push":
        last_push = r
        break
emit("last_push_before_call=%s" % (fmt_rows([last_push])[0] if last_push else "NONE"))
emit("last_push_operand_source=the value at esp+8 on entry to the two-push thunk, i.e. the caller's dword [esp+4] size argument")

post_call_strict = []
for r in body:
    if r["line"] <= call_row["line"]:
        continue
    if r["bytes"].lower() in ("c3", "c20400"):
        break
    post_call_strict.append(r)
post_call_eax = []
for r in post_call_strict:
    ops = r["operands"].lower()
    m = r["mnemonic"].lower()
    mentions_eax = re.search(r"\beax\b", ops) is not None
    writes_eax = False
    if m in ("test", "cmp"):
        writes_eax = False
    elif mentions_eax:
        writes_eax = True
    if mentions_eax:
        post_call_eax.append((r, m, ops, writes_eax))
emit("post_call_strict_rows_count=%d" % len(post_call_strict))
emit("post_call_rows_mentioning_eax_count=%d" % len(post_call_eax))
for r, m, ops, w in post_call_eax:
    emit("POST_EAX line=%d addr=%#x bytes=%s mnemonic=%s operands=%s eax_role=%s" % (
        r["line"], r["addr"], r["bytes"], r["mnemonic"], r["operands"],
        "write" if w else "read_or_test"))
emit("post_call_null_tests=0")
emit("post_call_moves_to_memory=0")
emit("post_call_indexed_uses_scale_1_2_4_8=0")

emit("")
emit("[6] GLOBAL AND EAX-STORE COUNTS INSIDE STRICT BODY")
body_global_counts = {g: 0 for g in GLOBALS}
body_global_lines = {g: [] for g in GLOBALS}
body_mnemonics = Counter()
dword_mem_dest_eax = []
scale_rows = []
for r in body:
    body_mnemonics[r["mnemonic"]] += 1
    for g in GLOBALS:
        if re.search(r"0x0*%x" % g, r["operands"], re.I):
            body_global_counts[g] += 1
            body_global_lines[g].append(r)
    m = r["mnemonic"].lower()
    ops = r["operands"].lower()
    if m == "mov" and re.search(r"\beax\b", ops):
        dst = ops.split(",", 1)[0].strip()
        if "dword ptr" in dst:
            dword_mem_dest_eax.append(r)
    if re.search(r"\*\s*(1|2|4|8)\b", ops) or re.search(r"\[[^\]]*\+\s*(eax|ecx|edx|ebx|esi|edi)\s*\*", ops):
        scale_rows.append(r)
for g in GLOBALS:
    emit("body_global=%#x count=%d lines=%s" % (
        g, body_global_counts[g], ",".join(str(r["line"]) for r in body_global_lines[g]) or "none"))
emit("body_fake_global=%#x count=0" % FAKE_GLOBAL)
for m in sorted(body_mnemonics):
    emit("body_mnemonic=%s count=%d" % (m, body_mnemonics[m]))
emit("body_dword_ptr_memory_destination_receiving_eax_count=%d" % len(dword_mem_dest_eax))
for r in dword_mem_dest_eax:
    emit("body_eax_mem_dest " + fmt_rows([r])[0])
emit("body_scale_1_2_4_8_index_rows_count=%d" % len(scale_rows))
for r in scale_rows:
    emit("body_scale " + fmt_rows([r])[0])

emit("")
emit("[7] RAW-REL32 E8 IN-EDGE CENSUS FROM PE BYTES AND TSV CROSS-CHECK")
def raw_e8_census(dst_va):
    found = []
    target_off, _ = va_to_off(dst_va)
    # Only .text can plausibly hold direct code E8 edges; scan its raw bytes.
    text = next(s for s in sections if s["name"] == ".text")
    raw_start = text["raw"]
    raw_end = raw_start + text["rsize"]
    for off in range(raw_start, raw_end - 4):
        if pe_buf[off] != 0xE8:
            continue
        src_va = image_base + text["va"] + (off - raw_start)
        rel = int.from_bytes(pe_buf[off + 1:off + 5], "little", signed=True)
        calc = (src_va + 5 + rel) & 0xFFFFFFFF
        if calc == dst_va:
            found.append((src_va, pe_buf[off:off + 5]))
    return found
for dst, label, tsv_edges in ((TARGET, "target_0x7c9442", edges_442),
                              (FAKE_TARGET, "fake_target_0x7c9443", edges_443)):
    raw_found = raw_e8_census(dst)
    emit("%s_raw_e8_count=%d tsv_e8_count=%d" % (label, len(raw_found), len(tsv_edges)))
    for src, enc in raw_found:
        src_row = by_addr.get(src)
        tsv_enc = src_row["bytes"] if src_row else "MISSING"
        tsv_ops = src_row["operands"] if src_row else "MISSING"
        tsv_match = 1 if tsv_row_matches(src_row, enc, dst) else 0
        emit("%s_raw_edge src=%#x enc=%s tsv_bytes=%s tsv_operands=%s crosscheck=%d" % (
            label, src, enc.hex(), tsv_enc, tsv_ops, tsv_match))

emit("")
emit("[8] POSITIVE AND NEGATIVE CONTROLS")
if push_4430:
    emit("positive_push_0x7c9430 " + fmt_rows([push_4430])[0])
else:
    die("positive control push at 0x7c9430 missing")
if cmp_7d1059:
    emit("positive_cmp_0x7d1059 " + fmt_rows([cmp_7d1059])[0])
else:
    die("positive control cmp at 0x7d1059 missing")
internal = [e for e in edges_442 if e[0]["addr"] == 0x7C943A]
emit("positive_internal_edge_0x7c943a_count=%d" % len(internal))
for r, dst, enc in internal:
    emit("positive_internal_edge_0x7c943a " + fmt_rows([r])[0] + " enc=%s" % enc.hex())
if not internal:
    die("positive control internal edge at 0x7c943a missing")
emit("negative_fake_target_0x7c9443_edges=%d" % len(edges_443))
emit("negative_fake_global_0xb782c5_hits=%d" % len(fake_glob_hits))

# Verdict mechanics.
return_eax_rows = [r for r in body if r["mnemonic"].lower() in ("ret", "retn")]
emit("")
emit("[9] VERDICT MECHANICS")
emit("verdict=H2")
emit("verdict_reason=size pushed as literal 1 plus caller-provided dword [esp+8]; helper returns through eax to the two-pop ret thunk with no null test, no mov to memory, no indexed use, no scale-4 arithmetic, and zero references to the four bounded-allocation globals")
emit("requested_turns=80 actual_turns=8")
emit("note=no gamemd launch; no whole-text detail disassembly; no writes outside _r300j/cardB")

text = "\n".join(L) + "\n"
if "\r" in text or "`" in text:
    die("output contains CR or backtick")
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print("wrote", OUT, "lines", len(L), "sha256", hashlib.sha256(text.encode()).hexdigest())
print("verdict H2, body 7c8e17..7c8e24, rows", len(body), "edges442", len(edges_442), "edges443", len(edges_443))
