#!/usr/bin/env python3
import hashlib
import os
import re
import struct
from collections import deque

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r296b/cardA"

EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
EXP_BASE = 0x400000

SITES = {
    "7c9473": "esi",
    "7d0f9a": "esi",
    "7d339b": "ebx",
}
EXPECT_OPS = {
    "7c9473": "esi, dword ptr [0x87c584]",
    "7d0f9a": "esi, dword ptr [0x87c584]",
    "7d339b": "ebx, dword ptr [0x87c584]",
}

WRITE_MNEMONICS = {
    "mov", "lea", "add", "sub", "and", "or", "xor",
    "inc", "dec", "imul", "shl", "shr", "sar", "pop", "xchg",
}

out = []


def emit(s):
    out.append(str(s))


def writes_reg(mnem, ops, reg):
    m = mnem.strip().lower()
    if m not in WRITE_MNEMONICS:
        return False
    ops = ops.strip()
    if not ops:
        return False
    parts = [p.strip() for p in ops.split(",")]
    if m == "xchg":
        return any(p == reg for p in parts)
    return parts[0] == reg


def classify(mnem, ops, reg):
    m = mnem.strip().lower()
    parts = [p.strip() for p in ops.split(",")]
    src = parts[1] if len(parts) > 1 else ""
    if m in ("mov", "lea"):
        if "[" in src:
            low = src.lower()
            if "esp" in low or "ebp" in low:
                return "stack slot"
            if re.match(r"dword ptr \[0x[0-9a-f]+\]", low):
                return "global"
            return "memory operand"
        if src:
            return "register"
        return "unknown"
    if m == "pop":
        return "stack slot"
    if m in ("add", "sub", "and", "or", "xor", "imul", "shl", "shr", "sar", "inc", "dec", "xchg"):
        return "arithmetic result or exchange"
    return "unknown"


# Single streaming pass over the TSV.
tsv_hash = hashlib.sha256()
row_count = 0
window = deque(maxlen=64)
compare = {}
prewin = {}
jumps = {}
pending = {}
neg74 = 0

with open(TSV, "r", encoding="utf-8", newline="") as fh:
    for line in fh:
        tsv_hash.update(line.encode("utf-8"))
        row_count += 1
        parts = line.rstrip("\n").split("\t", 3)
        if len(parts) < 4:
            continue
        addr_s, raw, mnem, ops = parts[0], parts[1], parts[2], parts[3]
        row = {"addr": addr_s, "raw": raw, "mnem": mnem, "ops": ops, "n": row_count}
        if addr_s == "7c9474" and "[0x87c584]" in ops:
            neg74 += 1
        if addr_s in SITES and mnem.strip().lower() == "cmp" and "[0x87c584]" in ops:
            compare[addr_s] = row
            prewin[addr_s] = list(window)
            pending[addr_s] = True
        else:
            for s in list(pending):
                mm = mnem.strip().lower()
                if mm.startswith("j") and mm != "jmp" and s not in jumps:
                    jumps[s] = row
                    del pending[s]
        window.append(row)

tsv_sha = tsv_hash.hexdigest()
pe_hash = hashlib.sha256()
with open(PE, "rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        pe_hash.update(chunk)
pe_sha = pe_hash.hexdigest()

# PE section table and bounded virtual-address reads.
with open(PE, "rb") as fh:
    dos = fh.read(0x40)
    pe_off = struct.unpack_from("<I", dos, 0x3C)[0]
    fh.seek(pe_off)
    fh.read(4)
    coff = fh.read(20)
    nsec = struct.unpack_from("<H", coff, 2)[0]
    opt_size = struct.unpack_from("<H", coff, 16)[0]
    opt = fh.read(opt_size)
    magic = struct.unpack_from("<H", opt, 0)[0]
    base = struct.unpack_from("<I", opt, 28)[0] if magic == 0x10B else struct.unpack_from("<Q", opt, 24)[0]
    sec_off = pe_off + 24 + opt_size
    fh.seek(sec_off)
    secdata = fh.read(nsec * 40)
    sections = []
    for i in range(nsec):
        b = secdata[i * 40:(i + 1) * 40]
        vsize, va, rsize, praw = struct.unpack_from("<IIII", b, 8)
        sections.append((va, vsize, rsize, praw))


def va_to_off(va):
    rva = va - base
    for sva, vsize, rsize, praw in sections:
        if sva <= rva < sva + max(vsize, rsize):
            return praw + (rva - sva)
    return None


def peek(va):
    off = va_to_off(va)
    if off is None:
        return "UNMAPPED"
    with open(PE, "rb") as f:
        f.seek(off)
        return f.read(16).hex()


# Header lines.
emit("TSV_SHA256 " + tsv_sha + " MATCH=" + str(tsv_sha == EXP_TSV))
emit("TSV_ROW_COUNT " + str(row_count) + " MATCH=" + str(row_count == EXP_ROWS))
emit("PE_SHA256 " + pe_sha + " MATCH=" + str(pe_sha == EXP_PE))
emit("IMAGE_BASE 0x%x MATCH=%s" % (base, str(base == EXP_BASE)))

pos_ok = all(compare.get(s, {}).get("ops", "").strip() == EXPECT_OPS[s] for s in SITES)
emit("POSITIVE_CONTROL compare_operands " + ("PASS" if pos_ok else "FAIL"))
for s in SITES:
    c = compare.get(s, {})
    got = c.get("ops", "<missing>")
    one = got.strip() == EXPECT_OPS[s]
    emit("POS_CONTROL_ROW site=0x%s got=%s expected=%s %s" % (s, got, EXPECT_OPS[s], "PASS" if one else "FAIL"))
emit("NEGATIVE_CONTROL fabricated_0x7c9474_hits=" + str(neg74) + " " + ("PASS" if neg74 == 0 else "FAIL"))

# Per-site analysis.
results = {}
for s in sorted(SITES):
    reg = SITES[s]
    c = compare.get(s)
    j = jumps.get(s)
    emit("=== SITE 0x%s reg=%s ===" % (s, reg))
    if c:
        emit("COMPARE addr=0x%s raw=%s mnem=%s ops=%s" % (c["addr"], c["raw"], c["mnem"], c["ops"]))
    else:
        emit("COMPARE MISSING")
    if j:
        emit("FIRST_JCC addr=0x%s raw=%s mnem=%s ops=%s" % (j["addr"], j["raw"], j["mnem"], j["ops"]))
    else:
        emit("FIRST_JCC MISSING")
    win = prewin.get(s, [])
    writes = []
    for i, r in enumerate(win):
        if writes_reg(r["mnem"], r["ops"], reg):
            dist = len(win) - i
            writes.append((dist, r))
    emit("WINDOW_ROWS " + str(len(win)))
    emit("WRITE_COUNT " + str(len(writes)))
    for dist, r in writes:
        emit("WRITE dist=%d rows_between=%d addr=0x%s mnem=%s ops=%s" % (dist, dist - 1, r["addr"], r["mnem"], r["ops"]))
    if writes:
        dist, r = writes[-1]
        src = classify(r["mnem"], r["ops"], reg)
        results[s] = {"dist": dist, "addr": r["addr"], "mnem": r["mnem"], "ops": r["ops"], "src": src}
        emit("NEAREST_DEFINER addr=0x%s mnem=%s ops=%s dist=%d rows_between=%d source_kind=%s" % (r["addr"], r["mnem"], r["ops"], dist, dist - 1, src))
    else:
        results[s] = None
        emit("NEAREST_DEFINER NONE")

emit("=== PE BOUNDED SEEKS (16 bytes) ===")
emit("PE_0x7c9473 " + peek(0x7C9473))
emit("PE_0x7c9474 " + peek(0x7C9474))
emit("PE_0x7d0f9a " + peek(0x7D0F9A))
emit("PE_0x7d0f9b " + peek(0x7D0F9B))
emit("PE_0x7d339b " + peek(0x7D339B))
for s in sorted(SITES):
    r = results.get(s)
    if r:
        emit("PE_DEF_0x%s %s" % (r["addr"], peek(int(r["addr"], 16))))

neg_pe_ok = (peek(0x7C9474) != peek(0x7C9473)) and (peek(0x7D0F9B) != peek(0x7D0F9A))
emit("PE_NEGATIVE_CONTROL " + ("PASS" if neg_pe_ok else "FAIL"))

sigs = []
for s in sorted(SITES):
    r = results.get(s)
    sigs.append((r["mnem"].strip().lower(), r["ops"].strip()) if r else ("none", "none"))
h2 = all(x == sigs[0] for x in sigs)
verdict = "H2" if h2 else "H1"
emit("VERDICT " + verdict + " definer_signatures=" + repr(sigs))

# Sha256-chained transcript: hash every line in order, then emit the digest last.
chain = hashlib.sha256()
for ln in out:
    chain.update(ln.encode("utf-8") + b"\n")
digest = chain.hexdigest()
out.append("CHAIN_DIGEST " + digest)

os.makedirs(OUTDIR, exist_ok=True)
for ln in out:
    print(ln)

# Plain-text summary.
summary = []
summary.append("Card A provenance summary")
summary.append("")
summary.append("TSV row count 1392706 sha256 match: " + str(tsv_sha == EXP_TSV) + "; PE sha256 match: " + str(pe_sha == EXP_PE) + "; image base match: " + str(base == EXP_BASE))
summary.append("")
for s in sorted(SITES):
    r = results.get(s)
    c = compare.get(s, {})
    if r:
        summary.append("Site 0x%s compares %s; nearest definer 0x%s: %s %s, row distance %d, rows between %d, source kind %s" % (s, SITES[s], r["addr"], r["mnem"], r["ops"], r["dist"], r["dist"] - 1, r["src"]))
    else:
        summary.append("Site 0x%s compares %s; nearest definer NONE" % (s, SITES[s]))
    cnt = len([1 for rr in prewin.get(s, []) if writes_reg(rr["mnem"], rr["ops"], SITES[s])])
    summary.append("Site 0x%s writes to %s inside the 64-row window: %d" % (s, SITES[s], cnt))
    if c:
        summary.append("Site 0x%s compare raw %s; first conditional jump %s %s at 0x%s" % (s, c["raw"], jumps.get(s, {}).get("mnem", "MISSING"), jumps.get(s, {}).get("ops", ""), jumps.get(s, {}).get("addr", "")))
    summary.append("")
summary.append("Positive control: " + ("PASS" if pos_ok else "FAIL"))
summary.append("TSV negative control (fabricated 0x7c9474 zero hits): " + ("PASS" if neg74 == 0 else "FAIL"))
summary.append("PE negative control (misaligned reads differ from aligned compares): " + ("PASS" if neg_pe_ok else "FAIL"))
summary.append("Verdict: " + verdict + (" (shared defining expression)" if h2 else " (distinct defining expressions)"))
summary.append("")
with open(os.path.join(OUTDIR, "SUMMARY_A.md"), "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(summary) + "\n")
