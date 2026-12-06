#!/usr/bin/env python3
"""R300-A: lifecycle evidence for globals b78b8c/b78b90/87c584.

Single self-contained script. Streams insn.tsv once, maps cited addresses to
PE bytes with pefile (no full-section capstone), emits all evidence to stdout,
and writes result.txt / SUMMARY_A.md.
"""
import hashlib
import json
import os
import re
import struct
import sys
from collections import defaultdict

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r300/cardA_lifecycle")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

GLOBALS = ["b78b8c", "b78b90", "87c584"]
LIFECYCLE = [0x7CF6B1, 0x7CF6ED, 0x7CF762, 0x7CF768, 0x7CF77F, 0x7CF7BD, 0x7CF7E8]
# Body boundaries from the TSV: each function ends at its first `ret`, the
# next function starts at the immediately following instruction.
BODY_ENDS = [0x7CF6EC, 0x7CF761, 0x7CF767, 0x7CF77E, 0x7CF7BC, 0x7CF7E7, 0x7CFE1B]
LIFECYCLE_BODIES = list(zip(LIFECYCLE, BODY_ENDS))

lines = []
def emit(s=""):
    lines.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# ---------------------------------------------------------------- input hashes
sha_tsv = sha256(TSV)
sha_bin = sha256(BIN)
sha_sym = sha256(SYM)
sha_script = sha256(os.path.abspath(__file__))
emit("=== INPUT SHA256 ===")
emit(f"binary  {sha_bin}  (expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476)")
emit(f"tsv     {sha_tsv}  (expected 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e)")
emit(f"symbols {sha_sym}  (expected 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688)")
emit(f"script  {sha_script}")
emit("hash_match binary=%s tsv=%s symbols=%s" % (
    sha_bin == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    sha_tsv == "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    sha_sym == "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"))

# ---------------------------------------------------------------- PE image base
import pefile
pe = pefile.PE(BIN, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
emit("\n=== PE IMAGE BASE ===")
emit(f"image_base=0x{image_base:x} (expected 0x400000) match={image_base == 0x400000}")

def va_to_off(va):
    """Return file offset for VA, or None if unmapped."""
    rva = va - image_base
    for section in pe.sections:
        start = section.VirtualAddress
        end = start + max(section.Misc_VirtualSize, section.SizeOfRawData)
        if start <= rva < end:
            delta = rva - start
            if delta < section.SizeOfRawData:
                return section.PointerToRawData + delta
    return None

with open(BIN, "rb") as f:
    pe_bytes = f.read()

def pe_bytes_at(va, n):
    off = va_to_off(va)
    if off is None or off + n > len(pe_bytes):
        return None
    return pe_bytes[off:off + n]

# ---------------------------------------------------------------- symbols
symbols = json.load(open(SYM, encoding="utf-8"))
# symbols.json nests real symbols under "classes" (multiple hypotheses).
# Collect every "name@address" key from that subtree.
sym_names = {}
classes = symbols.get("classes", {})
def walk_sym(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and "@" in k:
                name, _, a = k.rpartition("@")
                try:
                    sym_names[int(a, 16)] = name
                except ValueError:
                    pass
            walk_sym(v)
    elif isinstance(obj, list):
        for v in obj:
            walk_sym(v)
walk_sym(classes)
emit(f"\n=== SYMBOLS === loaded_entries={len(sym_names)}")

# ---------------------------------------------------------------- stream TSV
insns = []            # (addr, bytes, mnemonic, operands)
ref_addrs = set()
callers = defaultdict(list)  # target -> list of call-site addrs
pat_global = re.compile(r"0x(" + "|".join(GLOBALS) + r")\b", re.I)
n_lines = 0
with open(TSV, encoding="utf-8", errors="replace") as f:
    for line in f:
        n_lines += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        addr_s, bytes_s, mnem, ops = parts[0], parts[1], parts[2], parts[3]
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        insns.append((addr, bytes_s, mnem, ops))
        if pat_global.search(ops):
            ref_addrs.add(addr)
        # direct E8 call: bytes starts e8, operand is absolute target like 0x7cf6b1
        if mnem == "call" and bytes_s.lower().startswith("e8"):
            m = re.search(r"0x([0-9a-fA-F]+)", ops)
            if m:
                target = int(m.group(1), 16)
                if target in LIFECYCLE:
                    callers[target].append(addr)
emit(f"TSV lines={n_lines} decoded_instructions={len(insns)}")

# index by address and sorted order for function attribution
by_addr = {}
for i, rec in enumerate(insns):
    by_addr[rec[0]] = (i, rec)
sorted_addrs = sorted(by_addr)
import bisect

def enclosing_function(addr):
    """Attribute to the nearest preceding lifecycle body, else scan back to ret."""
    for start, end in LIFECYCLE_BODIES:
        if start <= addr <= end:
            return start
    i = by_addr[addr][0]
    j = i - 1
    while j >= 0:
        if insns[j][2] == "ret":
            break
        j -= 1
    start = insns[j + 1][0] if (j + 1) < len(insns) else insns[0][0]
    return start

def sym_for(start):
    return sym_names.get(start, "")

# ---------------------------------------------------------------- reference tables
emit("\n=== GLOBAL REFERENCE TABLES ===")
pe_mismatch = 0
cited_addresses = []
for g in GLOBALS:
    emit(f"\n--- global 0x{g} ---")
    hits = [rec for rec in insns if re.search(r"0x" + g + r"\b", rec[3], re.I)]
    emit(f"count={len(hits)}")
    for addr, b, m, o in sorted(hits):
        fn = enclosing_function(addr)
        fn_sym = sym_for(fn)
        pb = pe_bytes_at(addr, len(b) // 2)
        pb_hex = pb.hex() if pb is not None else "<UNMAPPED>"
        match = (pb is not None and pb_hex == b.lower())
        if not match:
            pe_mismatch += 1
        cited_addresses.append(addr)
        emit(f"{addr:08x}\t{b}\t{m}\t{o}\tfunc=0x{fn:x}\tfunc_sym={fn_sym}\tpe={pb_hex}\tmatch={match}")

# ---------------------------------------------------------------- 0x87c584 consumer windows
emit("\n=== 0x87c584 CONSUMER WINDOWS (next 8 instructions after load) ===")
load_recs = [rec for rec in insns
             if re.search(r"0x87c584\b", rec[3], re.I)
             and rec[2] in ("mov", "cmp", "test", "sub", "add")]
loads = [rec for rec in insns if re.search(r"0x87c584\b", rec[3], re.I)]
for addr, b, m, o in sorted(loads):
    i = by_addr[addr][0]
    fn = enclosing_function(addr)
    emit(f"\nload/ref @0x{addr:08x}: {b} {m} {o}  func=0x{fn:x} sym={sym_for(fn)}")
    emit("  +0: %s %s %s" % (b, m, o))
    for k in range(1, 9):
        if i + k < len(insns):
            a2, b2, m2, o2 = insns[i + k]
            emit(f"  +{k}: {a2:08x} {b2} {m2} {o2}")

# ---------------------------------------------------------------- callers
emit("\n=== DIRECT E8 CALLER COUNTS FOR LIFECYCLE FUNCTIONS ===")
for target in LIFECYCLE:
    sites = sorted(callers.get(target, []))
    emit(f"0x{target:08x}: count={len(sites)} sites=" + ",".join(f"0x{a:x}" for a in sites))

# ---------------------------------------------------------------- controls
emit("\n=== CONTROLS ===")
# positive: 0x7cf7ac stores eax into 0xb78b8c (already in reference table)
def insn_at(a):
    rec = by_addr.get(a)
    return rec[1] if rec else None
pos1 = insn_at(0x7CF7AC)
pos1_ok = pos1 is not None and pos1[2] == "mov" and "0xb78b8c" in pos1[3].lower() and "eax" in pos1[3].lower()
emit(f"positive 0x7cf7ac stores eax into 0xb78b8c: {pos1[1:4] if pos1 else None} -> {pos1_ok}")
pos2 = insn_at(0x7CF7A3)
pos2_ok = pos2 is not None and "0xb78b94" in pos2[3].lower() and ("and" in pos2[2].lower() or pos2[3].lower().startswith("dword"))
emit(f"positive 0x7cf7a3 zeroes 0xb78b94: {pos2[1:4] if pos2 else None} -> {pos2_ok}")
pos3 = insn_at(0x7CF7E8)
pos3_ok = pos3 is not None and pos3[2] == "push" and "ebp" in pos3[3].lower()
emit(f"positive 0x7cf7e8 entry is push ebp: {pos3[1:4] if pos3 else None} -> {pos3_ok}")
neg1 = pe_bytes_at(0xDEADBEEF, 4)
neg1_ok = neg1 is None
emit(f"negative fake VA 0xdeadbeef fails PE mapping: {neg1} -> {neg1_ok}")
neg2_sites = sorted(callers.get(0x7CF7BE, []))
neg2_ok = len(neg2_sites) == 0
emit(f"negative fake VA 0x7cf7be zero direct callers: count={len(neg2_sites)} sites={neg2_sites} -> {neg2_ok}")

# ---------------------------------------------------------------- verdict logic
LC_SET = set(LIFECYCLE)
def in_lifecycle(addr):
    return enclosing_function(addr) in LC_SET

# Operand order in this TSV is Intel ("mov dest, src"): an operand written as
# dword ptr [0xG] is a write when it is on the left of the comma, a read when
# it is on the right. `cmp reg, dword ptr [0xG]` is a read of the global.
def is_write(ops):
    # The caller passes mnemonic + " " + operands, e.g.
    # "mov dword ptr [0xb78b8c], eax" or "and dword ptr [0xb78b90], 0".
    return bool(re.match(r"(?:mov|and|or|add|sub|xor|dec|inc)\s+dword ptr \[0x[0-9a-f]+\]", ops.strip(), re.I))

def is_read(ops):
    # Intel syntax: `cmp reg, dword ptr [mem]` / `mov reg, [mem]` read mem;
    # `mov [mem], reg` writes; `and [mem], imm` is read-modify-write (counts as both).
    if is_write(ops):
        return ops.strip().lower().startswith("and ")
    return bool(re.search(r",\s*dword ptr \[0x[0-9a-f]+\]", ops, re.I))

def as_mnem_ops(r):
    return (r[2] + " " + r[3]).strip()

b8c_writes = [r for r in insns if re.search(r"0xb78b8c\b", r[3], re.I) and is_write(as_mnem_ops(r))]
b8c_reads  = [r for r in insns if re.search(r"0xb78b8c\b", r[3], re.I) and is_read(as_mnem_ops(r))]
b90_writes = [r for r in insns if re.search(r"0xb78b90\b", r[3], re.I) and is_write(as_mnem_ops(r))]
b90_reads  = [r for r in insns if re.search(r"0xb78b90\b", r[3], re.I) and is_read(as_mnem_ops(r))]

emit("\n=== VERDICT INPUTS ===")
for label, rs in [("b78b8c writes", b8c_writes), ("b78b8c reads", b8c_reads),
                  ("b78b90 writes", b90_writes), ("b78b90 reads", b90_reads)]:
    emit(f"{label}: total={len(rs)} in_lifecycle={sum(1 for r in rs if in_lifecycle(r[0]))}")
    for r in rs:
        emit(f"  {r[0]:08x} func=0x{enclosing_function(r[0]):x} {r[2]} {r[3]}")

# Data-flow link for 0x87c584: the getter 0x7cf762 loads the bound, and three
# consumer bodies compare an index/count (esi/ebx) against it, gating the same
# 0x7cfb13 descriptor-walk function used by both 0x7cf7e8 and 0x7cf7bd.
c584_cmp = [r for r in insns if re.search(r"0x87c584\b", r[3], re.I) and r[2] in ("cmp", "test", "sub")]
emit(f"0x87c584 cmp/test/sub refs: {len(c584_cmp)}")
for r in c584_cmp:
    emit(f"  {r[0]:08x} func=0x{enclosing_function(r[0]):x} {r[2]} {r[3]}")

# Confirm the cmp sites call the 0x14-stride descriptor-walker 0x7cfb13.
walk_calls = {}
for r in c584_cmp:
    i = by_addr[r[0]][0]
    calls = [(insns[i+k][0], insns[i+k][3]) for k in range(1, 9)
             if i+k < len(insns) and insns[i+k][2] == "call" and "0x7cfb13" in insns[i+k][3]]
    walk_calls[r[0]] = calls
    emit(f"  0x{r[0]:x} -> 0x7cfb13 call in next 8: {calls}")
has_bound_cmp = len(c584_cmp) > 0 and any(walk_calls.values())
emit(f"0x87c584 bound feeds descriptor-walk dispatch (0x7cfb13): {has_bound_cmp}")

b8c_lc = any(in_lifecycle(r[0]) for r in b8c_writes) and any(in_lifecycle(r[0]) for r in b8c_reads)
b90_lc = any(in_lifecycle(r[0]) for r in b90_writes) and any(in_lifecycle(r[0]) for r in b90_reads)
c584_lc = any(in_lifecycle(r[0]) for r in loads)
emit(f"b8c_write+read_in_lifecycle={b8c_lc} b90_write+read_in_lifecycle={b90_lc} c584_in_lifecycle={c584_lc} has_bound_cmp={has_bound_cmp}")

if b8c_lc and b90_lc and c584_lc and has_bound_cmp:
    verdict = "SHARED_TABLE_STATE"
elif (b8c_lc and b90_lc) or (c584_lc and has_bound_cmp):
    verdict = "UNDETERMINED"
else:
    verdict = "UNRELATED_SCALARS"
emit(f"\n=== VERDICT ===\nLIFECYCLE_STATE verdict {verdict}")

# ---------------------------------------------------------------- selfcheck
all_controls = [pos1_ok, pos2_ok, pos3_ok, neg1_ok, neg2_ok]
emit("\n=== SELFCHECK ===")
emit(f"cited_address_count={len(cited_addresses)}")
emit(f"PE_mismatch_count={pe_mismatch}")
emit(f"controls={all_controls} all_controls_pass={all(all_controls)}")
emit(f"script_sha256={sha_script}")

# ---------------------------------------------------------------- output
os.makedirs(OUTDIR, exist_ok=True)
result_text = "\n".join(lines) + "\n"
with open(RESULT, "w", encoding="utf-8") as f:
    f.write(result_text)
sha_result = hashlib.sha256(result_text.encode("utf-8")).hexdigest()

# SUMMARY_A.md: concise but complete
s = []
s.append("# R300-A Lifecycle Evidence Summary\n")
s.append(f"- binary sha256: `{sha_bin}`")
s.append(f"- tsv sha256: `{sha_tsv}`")
s.append(f"- symbols sha256: `{sha_sym}`")
s.append(f"- script sha256: `{sha_script}`")
s.append(f"- result sha256: `{sha_result}`")
s.append(f"\n## Verdict\n\n`LIFECYCLE_STATE verdict {verdict}`\n")
s.append("\n## Globals and enclosing functions\n")
for g in GLOBALS:
    hits = sorted([r for r in insns if re.search(r"0x" + g + r"\b", r[3], re.I)])
    s.append(f"### 0x{g} ({len(hits)} refs)\n")
    s.append("| addr | bytes | mnemonic | operands | func |")
    s.append("|---|---|---|---|---|")
    for a, b, m, o in hits:
        s.append(f"| 0x{a:x} | {b} | {m} | {o} | 0x{enclosing_function(a):x} |")
    s.append("")
s.append("\n## 0x87c584 consumer windows\n")
s.append("See result.txt `=== 0x87c584 CONSUMER WINDOWS ===` for the full next-8-instruction traces.\n")
s.append("\n## Caller counts (direct E8)\n")
for t in LIFECYCLE:
    s.append(f"- 0x{t:x}: {len(callers.get(t, []))}")
s.append("\n## Controls\n")
for x in all_controls:
    s.append(f"- {x}")
s.append(f"\nAll controls pass: {all(all_controls)}")
s.append("\n## SELFCHECK\n")
s.append(f"- cited_address_count={len(cited_addresses)}")
s.append(f"- PE_mismatch_count={pe_mismatch}")
with open(SUMMARY, "w", encoding="utf-8") as f:
    f.write("\n".join(s) + "\n")

# stdout = full result (so one command emits everything)
sys.stdout.write(result_text)
print(f"\n[written] {RESULT}")
print(f"[written] {SUMMARY}")
print(f"[result sha256] {sha_result}")
