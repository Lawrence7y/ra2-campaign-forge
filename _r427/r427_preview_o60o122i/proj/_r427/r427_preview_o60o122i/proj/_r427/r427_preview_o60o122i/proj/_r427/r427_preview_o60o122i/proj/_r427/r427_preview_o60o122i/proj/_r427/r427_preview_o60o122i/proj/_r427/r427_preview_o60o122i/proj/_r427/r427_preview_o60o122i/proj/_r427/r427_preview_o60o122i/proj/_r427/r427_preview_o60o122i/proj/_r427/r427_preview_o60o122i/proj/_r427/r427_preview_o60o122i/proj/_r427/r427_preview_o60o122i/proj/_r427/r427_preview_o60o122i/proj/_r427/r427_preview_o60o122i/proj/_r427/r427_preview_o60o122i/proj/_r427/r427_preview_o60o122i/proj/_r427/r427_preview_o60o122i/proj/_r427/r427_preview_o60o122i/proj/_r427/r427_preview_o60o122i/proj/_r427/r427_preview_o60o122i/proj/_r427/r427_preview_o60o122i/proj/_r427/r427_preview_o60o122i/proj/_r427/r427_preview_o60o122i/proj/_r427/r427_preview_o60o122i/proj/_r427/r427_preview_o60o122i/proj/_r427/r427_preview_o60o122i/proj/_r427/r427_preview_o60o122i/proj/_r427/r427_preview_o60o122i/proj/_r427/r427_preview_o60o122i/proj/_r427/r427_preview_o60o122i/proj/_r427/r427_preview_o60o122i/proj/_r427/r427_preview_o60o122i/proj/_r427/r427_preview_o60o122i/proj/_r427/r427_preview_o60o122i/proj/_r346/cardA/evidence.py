#!/usr/bin/env python3
# S346 R346 Card A executor. Static evidence only. One TSV stream, one PE parse, one output write.
import hashlib
import os
import re
import struct
from collections import deque

import pefile
import capstone

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT_DIR = os.path.join(ROOT, "_r346/cardA")
RESULT = os.path.join(OUT_DIR, "result.txt")

EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_EXE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706

TARGET = 0x7C9484
CALLEE = 0x7CFB13
FAKES = [0x7C9485, 0x7CFB14]
TRACKED = [0xB78B88, 0xB78B90, 0xB78B98]
PE_WINDOW = 24

# Vtable-like constants explicitly recorded in prior R17 rounds and lead artifacts.
KNOWN_VTABLE_LIKE = {
    0x7E195C, 0x7E1964, 0x7EDFAC, 0x7F108C, 0x7F9594,
    0x7E1FBC, 0x7E1FB4, 0x4C9150, 0x7ECF64, 0x7F0064,
    0x554400, 0x643E80, 0x7E5BC4, 0x7E5BE4, 0x7E5C04,
    0x7E5C24, 0x7EED20, 0x7EED40, 0x7EEE74, 0x7ECBFC,
    0x7ED92C, 0x7F0348,
}

# Known allocator or object-initializer entry points from prior R17 rounds.
# CALLEE is intentionally excluded from the H1 tally; it is the instruction under study.
KNOWN_ALLOC_INIT = {
    0x7C9430, 0x7C9442, 0x7D3374, 0x7D75E0, 0x6CFE20, 0x7D0A20,
}
KNOWN_IAT_ALLOC = {0x7E1278}
KNOWN_IMPORT_SLOT_RVA = {0x7E1278: 0x7E1278}

CAPSTONE_VERSION = capstone.__version__

WRITE_MNEMONICS = {
    "mov", "movabs", "movzx", "movsx", "or", "and", "add", "sub",
    "xor", "adc", "sbb", "shl", "shr", "sar", "rol", "ror", "xchg",
    "bts", "btr", "btc", "inc", "dec", "neg", "not",
}

TOKEN_RE_CACHE = {}


def hx(v):
    return "0x%x" % v


def token_re(val):
    key = val
    if key not in TOKEN_RE_CACHE:
        TOKEN_RE_CACHE[key] = re.compile(r"(?<![0-9A-Za-z_])0x%x(?![0-9A-Za-z_])" % val)
    return TOKEN_RE_CACHE[key]


def has_exact_token(text, val):
    return bool(token_re(val).search(text))


def is_ret(mn):
    return mn.startswith("ret")


def split_operands(op):
    if "," in op:
        dst, src = op.split(",", 1)
        return dst.strip(), src.strip()
    return op.strip(), ""


def bracketed(text):
    return "[" in text and "]" in text


def classify_global(mn, op, val):
    dst, src = split_operands(op)
    dst_hit = has_exact_token(dst, val)
    src_hit = has_exact_token(src, val)
    whole_hit = has_exact_token(op, val)
    if not whole_hit:
        return None
    dst_mem = dst_hit and bracketed(dst)
    src_mem = src_hit and bracketed(src)
    if mn in WRITE_MNEMONICS and dst_mem:
        return "WRITE_RMW" if src_mem else "WRITE"
    if dst_mem or src_mem:
        return "READ"
    return "IMMEDIATE_ADDRESS"


def fmt_row(row):
    a, bb, mn, op = row
    return "%08x  %-12s  %-6s  %s" % (a, bb, mn, op)


def decode_rel32(row):
    a, bb, mn, op = row
    if mn not in ("call", "jmp"):
        return None
    bb = bb.lower()
    if len(bb) < 10 or bb[:2] not in ("e8", "e9"):
        return None
    try:
        raw = bytes.fromhex(bb[:10])
    except ValueError:
        return None
    disp = struct.unpack("<i", raw[1:5])[0]
    return a + 5 + disp, disp


# ---------------- PE: one read, one parse, bounded reads ----------------
with open(EXE, "rb") as f:
    pe_raw = f.read()
pe_sha = hashlib.sha256(pe_raw).hexdigest()
pe = pefile.PE(data=pe_raw, fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.decode("utf-8", "replace").rstrip("\x00")
    sections.append({
        "name": name,
        "rva": s.VirtualAddress,
        "va": image_base + s.VirtualAddress,
        "fileoff": s.PointerToRawData,
        "rawsize": s.SizeOfRawData,
        "virt": s.Misc_VirtualSize,
    })


def va_to_off(va):
    for sec in sections:
        lo = sec["va"]
        span = max(sec["rawsize"], sec["virt"])
        if lo <= va < lo + span:
            off = sec["fileoff"] + (va - lo)
            if 0 <= off < len(pe_raw):
                return off, sec["name"]
    return None, None


def pe_bytes(va, n):
    off, _ = va_to_off(va)
    if off is None:
        return b""
    return pe_raw[off:off + n]


def import_slot_names(va):
    matches = []
    rva = KNOWN_IMPORT_SLOT_RVA.get(va, va - image_base)
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("utf-8", "replace")
        for imp in entry.imports:
            if imp.address == rva:
                name = imp.name.decode("utf-8", "replace") if imp.name else None
                matches.append((dll, name, imp.ordinal))
    return matches


# ---------------- TSV: exactly one streaming pass ----------------
h_tsv = hashlib.sha256()
physical_lines = 0
parsed_rows = 0
parse_failures = 0

target_rows = []
callee_rows = []
rel32_edges = []

current_segment = deque()
last_ret = None
target_seen = False
target_preceding_ret = None
target_body_start = None
body_rows = None
body_end_ret = None
segment_overflow = False
MAX_SEGMENT = 8192

with open(TSV, "rb") as f:
    for raw_line in f:
        physical_lines += 1
        h_tsv.update(raw_line)
        try:
            line = raw_line.decode("ascii")
            parts = line.rstrip("\r\n").split("\t", 3)
            if len(parts) < 4:
                raise ValueError("field count")
            addr = int(parts[0], 16)
            raw_hex = parts[1].strip().lower()
            raw_bytes = bytes.fromhex(raw_hex)
            mnemonic = parts[2].strip()
            operands = parts[3]
            parsed_rows += 1
        except Exception:
            parse_failures += 1
            continue

        row = (addr, raw_hex, mnemonic, operands)

        if addr == TARGET:
            target_rows.append(row)
        if addr == CALLEE:
            callee_rows.append(row)

        dec = decode_rel32(row)
        if dec is not None:
            rel32_edges.append((addr, raw_hex, mnemonic, dec[0], dec[1]))

        if is_ret(mnemonic):
            if target_seen and body_rows is None:
                body_rows = list(current_segment) + [row]
                body_end_ret = addr
            current_segment.clear()
            last_ret = addr
        else:
            current_segment.append(row)
            if len(current_segment) > MAX_SEGMENT:
                segment_overflow = True
            if addr == TARGET:
                target_seen = True
                target_preceding_ret = last_ret
                target_body_start = current_segment[0][0] if current_segment else addr

tsv_sha = h_tsv.hexdigest()

# ---------------- assemble output ----------------
out = []
A = out.append

A("S346 R346 CARD A EVIDENCE")
A("Question: exact ret-bounded body at 0x7c9484, its edges, and tracked-global construction state")
A("")
A("=== SOURCES AND HASHES ===")
A("TSV_PATH %s" % TSV)
A("TSV_SHA256_MEASURED %s" % tsv_sha)
A("TSV_SHA256_EXPECTED %s" % EXP_TSV)
A("TSV_SHA256_MATCH %s" % (tsv_sha == EXP_TSV))
A("EXE_PATH %s" % EXE)
A("EXE_SHA256_MEASURED %s" % pe_sha)
A("EXE_SHA256_EXPECTED %s" % EXP_EXE)
A("EXE_SHA256_MATCH %s" % (pe_sha == EXP_EXE))
A("TSV_PHYSICAL_LINES %d" % physical_lines)
A("TSV_PARSED_ROWS %d" % parsed_rows)
A("TSV_EXPECTED_ROWS %d" % EXP_ROWS)
A("TSV_ROW_COUNT_MATCH %s" % (parsed_rows == EXP_ROWS and physical_lines == EXP_ROWS))
A("TSV_PARSE_FAILURES %d" % parse_failures)
A("CAPSTONE_VERSION %s" % CAPSTONE_VERSION)
A("IMAGE_BASE %s" % hx(image_base))
A("SECTION_COUNT %d" % len(sections))
for sec in sections:
    A("SECTION %-8s VA %s RVA %s FILEOFF %s RAWSIZE %s VIRT %s" % (
        sec["name"], hx(sec["va"]), hx(sec["rva"]), hx(sec["fileoff"]),
        hx(sec["rawsize"]), hx(sec["virt"])))

A("")
A("=== ROW AT TARGET AND PE WINDOWS ===")
A("TARGET_ROW_COUNT %d" % len(target_rows))
for row in target_rows:
    A("TARGET_ROW %s" % fmt_row(row))

back_addr = TARGET - PE_WINDOW
back_bytes = pe_bytes(back_addr, PE_WINDOW)
fwd_bytes = pe_bytes(TARGET, PE_WINDOW)
A("PE_WINDOW_BACKWARD_24_START %s END %s BYTES %s" % (
    hx(back_addr), hx(TARGET - 1), back_bytes.hex()))
A("PE_WINDOW_FORWARD_24_START %s END %s BYTES %s" % (
    hx(TARGET), hx(TARGET + PE_WINDOW - 1), fwd_bytes.hex()))

target_pe_match = False
target_decoded = None
target_row_hex = ""
if len(target_rows) == 1:
    target_row_hex = target_rows[0][1]
    tb = bytes.fromhex(target_row_hex)
    target_pe_match = pe_bytes(TARGET, len(tb)) == tb
    target_decoded = TARGET + len(tb) + struct.unpack("<i", tb[1:5])[0]
    A("ASSERT_TSV_PE_AT_TARGET %s TSV %s PE %s" % (
        "PASS" if target_pe_match else "FAIL", target_row_hex, pe_bytes(TARGET, len(tb)).hex()))
else:
    A("ASSERT_TSV_PE_AT_TARGET FAIL target_row_count_not_one")

A("")
A("=== CALLEE ROW AND PE MATCH ===")
A("CALLEE_ROW_COUNT %d" % len(callee_rows))
for row in callee_rows:
    A("CALLEE_ROW %s" % fmt_row(row))
callee_pe_match = False
if len(callee_rows) == 1:
    cb = bytes.fromhex(callee_rows[0][1])
    callee_pe_match = pe_bytes(CALLEE, len(cb)) == cb
    A("ASSERT_TSV_PE_AT_CALLEE %s TSV %s PE %s" % (
        "PASS" if callee_pe_match else "FAIL", callee_rows[0][1], pe_bytes(CALLEE, len(cb)).hex()))
else:
    A("ASSERT_TSV_PE_AT_CALLEE FAIL callee_row_count_not_one")

A("")
A("=== RET-BOUNDED BODY CONTAINING TARGET ===")
A("PRECEDING_RET_ADDRESS %s" % (hx(target_preceding_ret) if target_preceding_ret is not None else "NONE"))
A("KNOWN_FUNCTION_BOUNDARY_USED NONE")
A("TARGET_BODY_START_CANDIDATE %s" % (hx(target_body_start) if target_body_start is not None else "NONE"))
A("BODY_SEGMENT_OVERFLOW %s" % segment_overflow)
if body_rows is None:
    A("BODY_UNRESOLVED 1")
    A("H3_BODY_BOUNDARY_AMBIGUOUS 1")
    body_start = target_body_start if target_body_start is not None else TARGET
    body_end = TARGET
    body_row_count = 0
else:
    body_start = body_rows[0][0]
    body_end = body_rows[-1][0]
    body_row_count = len(body_rows)
    A("BODY_UNRESOLVED 0")
    A("BODY_START %s" % hx(body_start))
    A("BODY_END_RET %s" % hx(body_end_ret if body_end_ret is not None else body_end))
    A("BODY_LAST_ROW %s" % hx(body_end))
    A("BODY_ROW_COUNT %d" % body_row_count)
    A("BODY_BYTE_LENGTH %d" % (body_end - body_start + 1))
    A("BODY_CONTAINS_TARGET %s" % any(r[0] == TARGET for r in body_rows))
    A("BODY_RETS %d" % sum(1 for r in body_rows if is_ret(r[2])))
    for row in body_rows:
        A("BODY %s" % fmt_row(row))

A("")
A("=== PLAUSIBLE ENTRY EDGES: ALL CORPUS E8/E9 TARGETS ===")
plausible = []
if body_rows is not None:
    plausible.append(("strict_body_start", body_start))
if target_body_start is not None and target_body_start != body_start:
    plausible.append(("target_body_start_candidate", target_body_start))
plausible.append(("target_address", TARGET))
if target_preceding_ret is not None:
    plausible.append(("byte_after_preceding_ret", target_preceding_ret + 1))

for label, val in plausible:
    hits = [e for e in rel32_edges if e[3] == val]
    A("ENTRY %s %s IN_EDGE_COUNT %d" % (label, hx(val), len(hits)))
    for src, bb, mn, tgt, disp in hits:
        A("ENTRY_EDGE %s SOURCE %s BYTES %s MNEM %s TARGET %s DISP %s" % (
            label, hx(src), bb, mn, hx(tgt), hx(disp)))
    if not hits:
        A("ENTRY_EDGE_ZERO %s %s" % (label, hx(val)))

A("ALL_E8_E9_EDGES_IN_CORPUS %d" % len(rel32_edges))

A("")
A("=== DIRECT E8/E9 EDGES EMITTED BY BODY ===")
all_callees = [e for e in rel32_edges if e[2] == "call" and e[3] == CALLEE]
A("ALL_DIRECT_CALL_EDGES_TO_CALLEE_COUNT %d" % len(all_callees))
for src, bb, mn, tgt, disp in all_callees:
    A("CALL_TO_CALLEE SOURCE %s BYTES %s TARGET %s DISP %s" % (
        hx(src), bb, hx(tgt), hx(disp)))

body_direct_edges = []
body_indirect_calls = []
if body_rows is not None:
    for row in body_rows:
        dec = decode_rel32(row)
        if dec is not None:
            body_direct_edges.append((row[0], row[1], row[2], dec[0], dec[1]))
        if row[2] == "call" and decode_rel32(row) is None:
            body_indirect_calls.append(row)

A("BODY_DIRECT_EDGE_COUNT %d" % len(body_direct_edges))
for src, bb, mn, tgt, disp in body_direct_edges:
    A("BODY_DIRECT_EDGE SOURCE %s BYTES %s MNEM %s TARGET %s DISP %s" % (
        hx(src), bb, mn, hx(tgt), hx(disp)))
if not body_direct_edges:
    A("BODY_DIRECT_EDGE_ZERO 0")

A("BODY_INDIRECT_CALL_COUNT %d" % len(body_indirect_calls))
for row in body_indirect_calls:
    A("BODY_INDIRECT_CALL %s" % fmt_row(row))

A("")
A("=== TRACKED GLOBAL REFERENCES INSIDE BODY ===")
tracked_total = 0
tracked_read = 0
tracked_write = 0
tracked_immediate = 0
for g in TRACKED:
    refs = []
    if body_rows is not None:
        for row in body_rows:
            cls = classify_global(row[2], row[3], g)
            if cls is not None:
                refs.append((row, cls))
    reads = sum(1 for r, c in refs if c == "READ")
    writes = sum(1 for r, c in refs if c in ("WRITE", "WRITE_RMW"))
    imms = sum(1 for r, c in refs if c == "IMMEDIATE_ADDRESS")
    tracked_total += len(refs)
    tracked_read += reads
    tracked_write += writes
    tracked_immediate += imms
    A("GLOBAL %s TOTAL %d READ %d WRITE %d IMMEDIATE_ADDRESS %d" % (
        hx(g), len(refs), reads, writes, imms))
    for row, cls in refs:
        A("GLOBAL_REF %s CLASS %s ROW %s" % (hx(g), cls, fmt_row(row)))
    if not refs:
        A("GLOBAL_ZERO_REF %s" % hx(g))
A("TRACKED_TOTAL_REFERENCES %d" % tracked_total)
A("TRACKED_TOTAL_READS %d" % tracked_read)
A("TRACKED_TOTAL_WRITES %d" % tracked_write)
A("TRACKED_TOTAL_IMMEDIATE_ADDRESS %d" % tracked_immediate)
if tracked_total == 0:
    A("TRACKED_ZERO_REFERENCES_EXPLICIT 1")
if tracked_write == 0:
    A("TRACKED_ZERO_WRITES_EXPLICIT 1")

A("")
A("=== VTABLE-LIKE IMMEDIATES INSIDE BODY ===")
A("KNOWN_VTABLE_LIKE_CONSTANT_COUNT %d" % len(KNOWN_VTABLE_LIKE))
A("KNOWN_VTABLE_LIKE_CONSTANTS %s" % " ".join(hx(v) for v in sorted(KNOWN_VTABLE_LIKE)))
vtable_hits = []
vtable_writes = 0
if body_rows is not None:
    for row in body_rows:
        a, bb, mn, op = row
        dst, src = split_operands(op)
        for m in re.finditer(r"0x([0-9A-Fa-f]{1,8})", op):
            val = int(m.group(1), 16)
            if val not in KNOWN_VTABLE_LIKE:
                continue
            token_text = m.group(0).lower()
            src_hit = token_re(val).search(src) is not None
            dst_hit = token_re(val).search(dst) is not None
            is_write = mn in WRITE_MNEMONICS and bracketed(dst) and src_hit and not dst_hit
            if is_write:
                vtable_writes += 1
            vtable_hits.append((a, bb, mn, op, val, is_write, token_text))
A("VTABLE_IMMEDIATE_HIT_COUNT %d" % len(vtable_hits))
A("VTABLE_IMMEDIATE_WRITE_COUNT %d" % vtable_writes)
for a, bb, mn, op, val, is_write, tok in vtable_hits:
    A("VTABLE_IMMEDIATE_HIT ADDR %s VALUE %s TOKEN %s WRITE %s ROW %s" % (
        hx(a), hx(val), tok, is_write, fmt_row((a, bb, mn, op))))
if not vtable_hits:
    A("VTABLE_IMMEDIATE_HITS_ZERO 0")

for iat in sorted(KNOWN_IAT_ALLOC):
    names = import_slot_names(iat)
    fallback_rva = KNOWN_IMPORT_SLOT_RVA[iat]
    off, sec_name = va_to_off(iat)
    raw32 = pe_raw[off:off + 4].hex() if off is not None else ""
    A("IAT_SLOT %s SECTION %s FILEOFF %s RAW32 %s FALLBACK_IMPORT_RVA %s" % (
        hx(iat), sec_name if sec_name else "UNMAPPED", hx(off) if off is not None else "UNMAPPED",
        raw32, hx(fallback_rva)))
    if names:
        for dll, api, ordinal in names:
            A("IAT_RESOLVE %s DLL %s API %s ORDINAL %s" % (
                hx(iat), dll, api if api else "UNNAMED", ordinal))
    else:
        A("IAT_RESOLVE %s UNRESOLVED" % hx(iat))

A("")
A("=== ALLOCATOR OR INITIALIZER CALLS INSIDE BODY ===")
alloc_calls = []
for src, bb, mn, tgt, disp in body_direct_edges:
    if tgt in KNOWN_ALLOC_INIT and tgt != CALLEE:
        alloc_calls.append((src, bb, mn, tgt, disp))
A("KNOWN_ALLOC_INIT_DIRECT_CALLS_EXCLUDING_CALLEE %d" % len(alloc_calls))
for src, bb, mn, tgt, disp in alloc_calls:
    A("KNOWN_ALLOC_INIT_CALL SOURCE %s BYTES %s TARGET %s" % (hx(src), bb, hx(tgt)))
iat_alloc_hits = []
for row in body_indirect_calls:
    for iat in KNOWN_IAT_ALLOC:
        if has_exact_token(row[3], iat):
            iat_alloc_hits.append((row, iat))
A("KNOWN_IAT_ALLOC_CALLS %d" % len(iat_alloc_hits))
for row, iat in iat_alloc_hits:
    A("KNOWN_IAT_ALLOC_CALL IAT %s ROW %s" % (hx(iat), fmt_row(row)))

A("")
A("=== CONTROLS ===")
A("POSCTRL_TSV_HASH %s" % ("PASS" if tsv_sha == EXP_TSV else "FAIL"))
A("POSCTRL_EXE_HASH %s" % ("PASS" if pe_sha == EXP_EXE else "FAIL"))
A("POSCTRL_TSV_ROW_COUNT %s physical=%d parsed=%d" % (
    "PASS" if parsed_rows == EXP_ROWS and physical_lines == EXP_ROWS else "FAIL",
    physical_lines, parsed_rows))
A("POSCTRL_TARGET_ROW_EXACTLY_ONCE %s count=%d" % (
    "PASS" if len(target_rows) == 1 else "FAIL", len(target_rows)))
call_bytes_ok = len(target_rows) == 1 and target_rows[0][1].lower() == "e88a660000"
A("POSCTRL_CALL_BYTES %s observed=%s expected=e88a660000" % (
    "PASS" if call_bytes_ok else "FAIL", target_rows[0][1] if target_rows else "NONE"))
call_target_ok = target_decoded == CALLEE
A("POSCTRL_DECODED_E8_TARGET %s observed=%s expected=%s" % (
    "PASS" if call_target_ok else "FAIL",
    hx(target_decoded) if target_decoded is not None else "NONE", hx(CALLEE)))
A("POSCTRL_PE_TSV_TARGET %s" % ("PASS" if target_pe_match else "FAIL"))
A("POSCTRL_PE_TSV_CALLEE %s" % ("PASS" if callee_pe_match else "FAIL"))
for fake in FAKES:
    n = sum(1 for e in rel32_edges if e[2] == "call" and e[3] == fake)
    A("NEGCTRL_FAKE_E8_TARGET %s COUNT %d %s" % (hx(fake), n, "PASS" if n == 0 else "FAIL"))
A("NEGCTRL_PARSE_FAILURES %d" % parse_failures)
A("NEGCTRL_SEGMENT_OVERFLOW %s" % segment_overflow)

A("")
A("=== VERDICT INPUTS ===")
boundary_ok = body_rows is not None and not segment_overflow and len(target_rows) == 1
state_construction = (
    tracked_write > 0 or
    vtable_writes > 0 or
    len(alloc_calls) > 0 or
    len(iat_alloc_hits) > 0
)
thin_forwarder = (
    boundary_ok and
    tracked_total == 0 and
    tracked_write == 0 and
    len(vtable_hits) == 0 and
    vtable_writes == 0 and
    len(alloc_calls) == 0 and
    len(iat_alloc_hits) == 0 and
    call_target_ok and
    call_bytes_ok and
    target_pe_match and
    callee_pe_match and
    len(all_callees) > 1
)
A("BOUNDARY_RESOLVED %s" % boundary_ok)
A("STATE_CONSTRUCTION_SIGNATURE %s" % state_construction)
A("MULTIPLE_DIRECT_CALLERS_TO_CALLEE %s count=%d" % (len(all_callees) > 1, len(all_callees)))
A("THIN_FORWARDER_CONDITIONS %s" % thin_forwarder)
if not boundary_ok:
    verdict = "H3"
elif state_construction:
    verdict = "H1"
elif thin_forwarder:
    verdict = "H2"
else:
    verdict = "H3"
A("VERDICT %s" % verdict)
A("VERDICT_REASON boundary=%s tracked_refs=%d tracked_writes=%d vtable_hits=%d vtable_writes=%d alloc_calls_excluding_callee=%d iat_alloc=%d callee_callers=%d" % (
    boundary_ok, tracked_total, tracked_write, len(vtable_hits), vtable_writes,
    len(alloc_calls), len(iat_alloc_hits), len(all_callees)))
A("")
A("NO_RUNTIME_CLAIM 1")
A("NO_HEAP_OBJECT_INFERENCE_FROM_STACK_SLOT 1")

os.makedirs(OUT_DIR, exist_ok=True)
text = "\n".join(out) + "\n"
if "\r" in text:
    raise SystemExit("CR byte in result")
if chr(96) in text:
    raise SystemExit("backtick in result")
with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)

pe.close()
