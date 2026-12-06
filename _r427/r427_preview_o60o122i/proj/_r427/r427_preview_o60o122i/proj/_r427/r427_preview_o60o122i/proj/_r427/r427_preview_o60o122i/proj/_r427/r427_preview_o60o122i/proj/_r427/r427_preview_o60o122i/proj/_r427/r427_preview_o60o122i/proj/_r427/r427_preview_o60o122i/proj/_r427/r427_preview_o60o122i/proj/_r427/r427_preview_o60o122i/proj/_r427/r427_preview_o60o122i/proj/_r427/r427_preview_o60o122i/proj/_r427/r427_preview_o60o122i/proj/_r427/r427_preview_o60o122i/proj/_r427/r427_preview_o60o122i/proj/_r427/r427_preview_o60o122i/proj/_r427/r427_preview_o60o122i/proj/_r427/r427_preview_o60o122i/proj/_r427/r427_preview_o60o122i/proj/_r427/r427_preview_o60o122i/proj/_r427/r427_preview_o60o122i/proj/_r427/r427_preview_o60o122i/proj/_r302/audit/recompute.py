#!/usr/bin/env python3
"""R302 independent recomputation audit (role=auditor family=hy4).

One bounded PE read set + one TSV streaming pass. No gamemd.exe launch,
no capstone import, no whole-text detail disassembly. Output is LF-only,
contains no backtick characters, and ends with a sha256 of all preceding bytes.
"""
import hashlib
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT = os.path.join(ROOT, "_r302", "audit", "result.txt")

EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_SYM = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_ROWS = 1392706

STORE_VAS = [0x00410174, 0x0041017B, 0x004101C2, 0x004101C9, 0x005BE9BD, 0x006CFE3C]
COLS = [0x007FAFC0, 0x007FB160, 0x00804F10, 0x00808180]
PLUS1 = [c + 1 for c in COLS]
FAKE = [0x007FAFC1, 0x007FB161, 0x00804F11, 0x00808181, 0x007FAFC4]
VPTRS = [0x007E1FB4, 0x007E1FBC, 0x007ECF64, 0x007F0064]
RTTI = ["INoticeSink", "INoticeSource", "LoadProgressMgr", "ProgressScreenClass"]
WATCHED = set(STORE_VAS) | set(COLS) | set(PLUS1) | set(FAKE) | set(VPTRS)
WATCHED_TOKENS = set("0x%06X" % v for v in WATCHED) | set("0x%06x" % v for v in WATCHED)
WINDOW_CAP = 64
BYTE_CAP = 256

lines = []
def emit(s=""):
    # no backticks allowed anywhere in output
    lines.append(str(s).replace(chr(96), "'").replace("\r", ""))

def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

pe_sha = sha_file(PE)
sym_sha = sha_file(SYM)
tsv_sha = sha_file(TSV)
emit("R302 INDEPENDENT AUDIT - INSTALLER AND COL CLAIMS")
emit("PE_SHA256 %s MATCH=%s" % (pe_sha, pe_sha == EXP_PE))
emit("SYM_SHA256 %s MATCH=%s" % (sym_sha, sym_sha == EXP_SYM))
emit("TSV_SHA256 %s MATCH=%s" % (tsv_sha, tsv_sha == EXP_TSV))

# ---------- bounded PE header/section reads ----------
with open(PE, "rb") as f:
    hdr = f.read(0x400)
    e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
    f.seek(e_lfanew)
    pehdr = f.read(24 + 40 * 8)
assert pehdr[:4] == b"PE\0\0"
machine, nsec, _ts, _psym, _nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", pehdr, 4)
opt_off = e_lfanew + 24
assert struct.unpack_from("<H", pehdr, 24)[0] == 0x10B
image_base = struct.unpack_from("<I", pehdr, 24 + 28)[0]

sections = []
sec_off = e_lfanew + 24 + opt_size
with open(PE, "rb") as f:
    f.seek(sec_off)
    sec_data = f.read(40 * nsec)
for i in range(nsec):
    o = 40 * i
    name = sec_data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize, vaddr, rsize, praw = struct.unpack_from("<IIII", sec_data, o + 8)
    sections.append((name, vaddr, vsize, praw, rsize))

emit("PE_MACHINE %04x SECTIONS=%d IMAGE_BASE=%08x" % (machine, nsec, image_base))
for name, vaddr, vsize, praw, rsize in sections:
    emit("PE_SECTION %s va=%08x vsize=%d praw=%08x rawsize=%d" % (name, vaddr, vsize, praw, rsize))

pe_cache = {}
def read_pe(va, n):
    rva = va - image_base
    for name, vaddr, vsize, praw, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            off = praw + rva - vaddr
            key = (off, n)
            if key not in pe_cache:
                with open(PE, "rb") as f:
                    f.seek(off)
                    pe_cache[key] = f.read(n)
            return off, pe_cache[key]
    return None, b""

# ---------- one TSV streaming pass ----------
store_rows = {va: [] for va in STORE_VAS}
watched_rows = {va: [] for va in sorted(WATCHED)}
all_rows = []
row_count = 0
parse_errors = 0
imm_total = 0
edge_total = 0
with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for line in f:
        row_count += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            parse_errors += 1
            continue
        try:
            addr = int(parts[0], 16)
            raw = bytes.fromhex(parts[1])
        except ValueError:
            parse_errors += 1
            continue
        mnem = parts[2].lower()
        ops = "\t".join(parts[3:])
        r = (row_count, addr, raw, mnem, ops)
        all_rows.append(r)
        ol = ops.lower()
        for va in WATCHED:
            if ("0x%06x" % va) in ol or ("0x%06X" % va) in ol:
                watched_rows[va].append(r)
        if addr in store_rows:
            store_rows[addr].append(r)
        imm_total += 1 if (raw and raw[0] in (0xC6, 0xC7) and len(raw) >= 6) else 0
        if raw and raw[0] in (0xE8, 0xE9) and len(raw) >= 5:
            edge_total += 1

emit("TSV_ROWS %d EXPECTED=%d MATCH=%s PARSE_ERRORS=%d" % (row_count, EXP_ROWS, row_count == EXP_ROWS, parse_errors))
emit("TSV_STREAMED_LINES %d PARSED_ROWS=%d" % (row_count, len(all_rows)))
emit("TSV_IMM_OPCODE_ROWS %d E8_E9_ENCODED_ROWS %d" % (imm_total, edge_total))

# ---------- card A store rows ----------
emit()
emit("=== SECTION 1: SIX STORE ROWS ===")
card_a_store = {
    0x00410174: (24331, "c74008bc1f7e00", "mov", "dword ptr [eax + 8], 0x7e1fbc", 0x007E1FBC),
    0x0041017B: (24332, "c7400cb41f7e00", "mov", "dword ptr [eax + 0xc], 0x7e1fb4", 0x007E1FB4),
    0x004101C2: (24355, "c74008bc1f7e00", "mov", "dword ptr [eax + 8], 0x7e1fbc", 0x007E1FBC),
    0x004101C9: (24356, "c7400cb41f7e00", "mov", "dword ptr [eax + 0xc], 0x7e1fb4", 0x007E1FB4),
    0x005BE9BD: (626049, "c78618550000bc1f7e00", "mov", "dword ptr [esi + 0x5518], 0x7e1fbc", 0x007E1FBC),
    0x006CFE3C: (1009651, "c707bc1f7e00", "mov", "dword ptr [edi], 0x7e1fbc", 0x007E1FBC),
}
store_ok = {}
for va in STORE_VAS:
    rows = store_rows[va]
    exp_line, exp_hex, exp_mnem, exp_ops, exp_vptr = card_a_store[va]
    card_line_delta = []
    ok = len(rows) == 1
    if rows:
        ln, addr, raw, mnem, ops = rows[0]
        ok = ok and addr == va
        off, peb = read_pe(va, len(raw))
        ok = ok and peb == raw
        imm = struct.unpack_from("<I", raw, len(raw) - 4)[0] if len(raw) >= 4 else 0
        ok = ok and imm == exp_vptr and imm in (0x007E1FB4, 0x007E1FBC)
        ok = ok and mnem == exp_mnem and ops == exp_ops and raw.hex() == exp_hex
        card_line_delta.append((ln, exp_line))
        emit("STORE %08x n=%d line=%d expected_line=%d line_delta=%d addr=%08x bytes=%s pe_match=%s mnem=%s operands=%s imm=%08x VPTR=%s CARD_A_MATCH=%s" % (
            va, len(rows), ln, exp_line, ln - exp_line, addr, raw.hex(), peb == raw, mnem, ops,
            imm, imm in (0x007E1FB4, 0x007E1FBC), ok))
    else:
        emit("STORE %08x n=0 CARD_A_MATCH=False" % va)
    store_ok[va] = ok

# ---------- Card A body recovery: replicate same backward/forward rule ----------
# Rule from _r302/cardA/r302_evidence.py: backward to nearest push of
# esi/edi/ebx/ebp/ecx within 64 insns / 256 bytes, then forward by ascending
# decoded rows to the first ret (capped at 64 insns / 256 bytes). Ret form is
# derived from raw bytes: c3 -> ret, c2 imm16 -> ret imm16.
def is_ret_row(r):
    return r[3] == "ret" or r[3].startswith("ret ")

def is_prologue_row(r):
    return r[3] == "push" and r[4].strip().lower() in ("esi", "edi", "ebx", "ebp", "ecx")

def first_ret_body(store_addr):
    idx = next((i for i, r in enumerate(all_rows) if r[1] == store_addr), None)
    if idx is None:
        return None
    start = None
    cur = idx
    nbytes = 0
    for _ in range(WINDOW_CAP):
        p = cur - 1
        if p < 0:
            break
        nbytes += len(all_rows[p][2])
        if nbytes > BYTE_CAP:
            break
        if is_prologue_row(all_rows[p]):
            start = p
            break
        cur = p
    if start is None:
        start = idx
    end = None
    cur = start
    total = 0
    for _ in range(WINDOW_CAP):
        total += len(all_rows[cur][2])
        if total > BYTE_CAP:
            break
        if is_ret_row(all_rows[cur]) and cur >= idx:
            end = cur
            break
        va = all_rows[cur][1]
        nxt = None
        for j in range(cur + 1, min(len(all_rows), cur + 512)):
            if all_rows[j][1] > va:
                if nxt is None or all_rows[j][1] < all_rows[nxt][1]:
                    nxt = j
                if all_rows[j][1] > va + 32:
                    break
        if nxt is None:
            break
        cur = nxt
    if end is None:
        end = cur
    body = all_rows[start:end + 1]
    return body, sum(len(r[2]) for r in body), is_ret_row(all_rows[end])

card_a_bodies = {
    0x00410174: (14, 67, 0x00410174, 0x004101B6, "ret "),
    0x0041017B: (13, 60, 0x0041017B, 0x004101B6, "ret "),
    0x004101C2: (7, 44, 0x004101C2, 0x004101EB, "ret 4"),
    0x004101C9: (6, 37, 0x004101C9, 0x004101EB, "ret 4"),
    0x005BE9BD: (10, 41, 0x005BE9B4, 0x005BE9DA, "ret 4"),
    0x006CFE3C: (65, 222, 0x006CFE26, 0x006CFF01, "add eax, 2"),
}
emit()
emit("=== SECTION 2: RET-BOUNDED BODY RECOVERY ===")
body_agreement = {}
body_entries = set()
for va in STORE_VAS:
    got = first_ret_body(va)
    if not got:
        emit("BODY %08x MISSING" % va)
        body_agreement[va] = False
        continue
    body, nbytes, _ret_reached = got
    last = body[-1]
    first = body[0]
    if last[2].startswith(b"\xc2") and len(last[2]) >= 3:
        imm16 = struct.unpack_from("<H", last[2], 1)[0]
        ret_form = "ret " if imm16 == 0 else "ret %d" % imm16
    elif last[3] == "ret" or last[2].startswith(b"\xc3"):
        ret_form = "ret "
    elif last[2].startswith(b"\xc2"):
        ret_form = "ret 4" if struct.unpack_from("<H", last[2], 1)[0] == 4 else "ret imm16 %d" % struct.unpack_from("<H", last[2], 1)[0]
    else:
        ret_form = (last[3] + " " + last[4]).rstrip() if last[4] else last[3]
    ecount, ebytes, efirst, elast, eret = card_a_bodies[va]
    agree = (len(body) == ecount and nbytes == ebytes and first[1] == efirst and
             last[1] == elast and ret_form == eret)
    body_agreement[va] = agree
    entry = first[1]
    body_entries.add(entry)
    pe_ok = 0
    for r in body:
        _, peb = read_pe(r[1], len(r[2]))
        if peb == r[2]:
            pe_ok += 1
    emit("BODY %08x insn=%d exp=%d bytes=%d exp=%d first=%08x exp=%08x last=%08x exp=%08x ret_form=%s exp=%s pe_rows_match=%d/%d CARD_A_MATCH=%s" % (
        va, len(body), ecount, nbytes, ebytes, first[1], efirst, last[1], elast, ret_form, eret,
        pe_ok, len(body), agree))
    emit("BODY_HEX %08x %s" % (va, "".join(r[2].hex() for r in body)))

# ---------- Card B: one pass already done, now count operands/stores/edges ----------
emit()
emit("=== SECTION 3: COL AND CONTROL CENSUS ===")
kind_of = {c: "COL" for c in COLS}
kind_of.update({p: "PLUS1" for p in PLUS1})
kind_of.update({f: "FAKE" for f in FAKE})

def enc_imm_contains(raw, va):
    if not raw or raw[0] not in (0xC6, 0xC7) or len(raw) < 5:
        return False
    pat = struct.pack("<I", va)
    return pat in raw[1:]

def edge_target(addr, raw):
    if not raw or raw[0] not in (0xE8, 0xE9) or len(raw) < 5:
        return None
    rel = struct.unpack_from("<i", raw, 1)[0]
    return (addr + len(raw) + rel) & 0xFFFFFFFF

col_stats = {}
for va in sorted(WATCHED):
    mentions = len(watched_rows[va])
    stores = [r for r in watched_rows[va] if enc_imm_contains(r[2], va)]
    edges = [r for r in watched_rows[va] if edge_target(r[1], r[2]) == va]
    col_stats[va] = (mentions, len(stores), len(edges))
    emit("WATCH %08x kind=%s operand_mentions=%d immediate_stores=%d rel32_edges=%d" % (
        va, kind_of.get(va, "VPTR"), mentions, len(stores), len(edges)))
    for r in watched_rows[va]:
        emit("WATCH_ROW %08x line=%d addr=%08x bytes=%s mnem=%s ops=%s" % (
            va, r[0], r[1], r[2].hex(), r[3], r[4]))

# Card B summary numbers
card_b_nums = {va: (0, 0, 0) for va in COLS + PLUS1 + FAKE}
col_num_agree = all(col_stats[va] == card_b_nums[va] for va in card_b_nums)
emit("CARD_B_ALL_WATCHED_ZERO %s" % col_num_agree)

# ---------- symbol records ----------
emit()
emit("=== SECTION 4: SYMBOL RECORDS ===")
import json
with open(SYM, "r", encoding="utf-8") as f:
    sym = json.load(f)
classes = sym["classes"]
by_col = {}
for name, rec in classes.items():
    cv = rec.get("col_va")
    if cv:
        by_col.setdefault(cv.upper(), []).append((name, rec))
for va in COLS:
    key = "%08X" % va
    recs = by_col.get(key, [])
    emit("SYM_COL %08x records=%d" % (va, len(recs)))
    for name, rec in recs:
        emit("SYM_COL_REC %08x name=%s kind=%s type_descriptor=%s col=%s vtable=%s vfunc_count=%s bases=%s" % (
            va, name, rec.get("kind"), rec.get("type_descriptor_va"), rec.get("col_va"),
            rec.get("vtable_va"), rec.get("vfunc_count"), ",".join(rec.get("bases", []))))
for name in RTTI:
    rec = classes.get(name)
    if rec:
        emit("SYM_RTTI %s kind=%s type_descriptor=%s col=%s vtable=%s vfunc_count=%s bases=%s" % (
            name, rec.get("kind"), rec.get("type_descriptor_va"), rec.get("col_va"),
            rec.get("vtable_va"), rec.get("vfunc_count"), ",".join(rec.get("bases", []))))
    else:
        emit("SYM_RTTI %s MISSING" % name)
vptr_to_class = {}
for name, rec in classes.items():
    vv = rec.get("vtable_va")
    if vv in ("007E1FB4", "007E1FBC", "007ECF64", "007F0064"):
        vptr_to_class.setdefault(vv, []).append(name)
for vv in ["007E1FB4", "007E1FBC", "007ECF64", "007F0064"]:
    emit("VPTR_MAP %s classes=%s" % (vv, ",".join(sorted(vptr_to_class.get(vv, [])))))

# Does any COL immediate store share a body with a vptr store?
col_store_addrs = set()
for va in COLS:
    for r in watched_rows[va]:
        if enc_imm_contains(r[2], va):
            col_store_addrs.add(r[1])
body_by_addr = {}
for va in STORE_VAS:
    got = first_ret_body(va)
    if got:
        for r in got[0]:
            body_by_addr[r[1]] = va
shared = []
for a in col_store_addrs:
    if a in body_by_addr:
        shared.append((a, body_by_addr[a]))
emit("COL_VPTR_SHARED_BODY_COUNT %d shared=%s" % (len(shared), ",".join("%x:%x" % p for p in shared)))

# ---------- PE bounded COL byte reads ----------
emit()
emit("=== SECTION 5: PE COL BYTES ===")
for va in COLS:
    off1, b1 = read_pe(va, 16)
    off2, b2 = read_pe(va - 4, 16)
    emit("PE_COL %08x off=%d bytes=%s" % (va, off1, b1.hex()))
    if len(b1) >= 16:
        td = struct.unpack_from("<I", b1, 12)[0]
        emit("PE_COL_TD %08x col_plus_12=%08x" % (va, td))
    emit("PE_COL_MINUS4 %08x off=%d bytes=%s first_dword=%08x" % (
        va - 4, off2, b2.hex(), struct.unpack_from("<I", b2, 0)[0] if len(b2) >= 4 else 0))

# ---------- self-test and final hash ----------
emit()
emit("=== SECTION 6: VERDICT ===")
all_store_ok = all(store_ok.values())
all_body_ok = all(body_agreement.values())
verdict = "PASS" if (all_store_ok and all_body_ok and col_num_agree and not shared) else "FAIL"
emit("STORE_ROWS_ALL_MATCH_CARD_A %s" % all_store_ok)
emit("BODIES_ALL_MATCH_CARD_A %s" % all_body_ok)
emit("CARD_B_COUNTS_ALL_ZERO %s" % col_num_agree)
emit("SHARED_BODY_COUNT %d" % len(shared))
emit("OVERALL %s" % verdict)
body_bytes = ("\n".join(lines) + "\n").encode("utf-8")
assert b"\r" not in body_bytes
assert b"\x60" not in body_bytes
body_sha = hashlib.sha256(body_bytes).hexdigest()
final_bytes = body_bytes + ("FINAL_SHA256_OF_ALL_PRECEDING_BYTES %s\n" % body_sha).encode("utf-8")
assert b"\r" not in final_bytes and b"\x60" not in final_bytes
with open(OUT, "wb") as f:
    f.write(final_bytes)
print("WROTE", OUT, "bytes", len(final_bytes), "lines", final_bytes.count(b"\n"), "body_sha", body_sha)