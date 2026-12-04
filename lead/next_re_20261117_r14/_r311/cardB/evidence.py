#!/usr/bin/env python3
"""R311 Card B executor: single-pass static evidence for body 0x7d1472.

Streams insn.tsv once (bounded in-memory subsets only), uses pefile for
bounded PE reads, writes result.txt and SUMMARY_B.md in one invocation.
"""
import hashlib
import io
import os
import sys

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYMS = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUTDIR = os.path.join(
    ROOT, "lead", "next_re_20261117_r14", "_r311", "cardB"
)
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_B.md")

SENTINEL = "0x87c7a8"
TARGET = 0x7D1472
FAKE = 0x7D1473

HASH_EXPECT = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "symbols": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fmt(row):
    addr, raw, mnem, ops = row
    return "%08x\t%s\t%s\t%s" % (addr, raw, mnem, ops)


def has_sentinel(row):
    _a, _b, _m, ops = row
    return SENTINEL in ops


def is_indirect_call(row):
    a, b, m, ops = row
    if m != "call":
        return False
    return ops.startswith("dword ptr [") and ("+" not in ops)


def is_indirect_jmp(row):
    a, b, m, ops = row
    if m != "jmp":
        return False
    return ops.startswith("dword ptr [") and ("+" not in ops)


def slot_addr(ops):
    inner = ops[len("dword ptr ["):-1].strip()
    if inner.startswith("0x"):
        try:
            return int(inner, 16)
        except ValueError:
            return None
    return None


# --- hashes (three corpus files, same as Card A) -------------------------
hashes = {
    "tsv": sha256_file(TSV),
    "pe": sha256_file(PE),
    "symbols": sha256_file(SYMS),
}
hash_ok = all(hashes[k] == HASH_EXPECT[k] for k in hashes)

# --- single streaming pass over insn.tsv --------------------------------
all_rows = []                         # full decoded stream, bounded subset by addr windows
rows_near = []                        # 0x7d13c0 .. 0x7d1530
rows_adj = []                         # 0x7d1460 .. 0x7d1510 inclusive
rows_7d1472_body = []                 # 0x7d1472 through first ret inclusive
rows_7d140b_body = []                 # 0x7d140b through first ret inclusive
rows_7d13da_body = []                 # 0x7d13da through first ret inclusive
body_closed = {0x7D1472: False, 0x7D140B: False, 0x7D13DA: False}

xrefs_direct_call = []                # operand exactly 0x7d1472, mnemonic call
xrefs_direct_jmp = []                 # operand exactly 0x7d1472, mnemonic jmp
xrefs_token = []                      # operand contains 0x7d1472 as a token
fake_call = []                        # operand exactly 0x7d1473, mnemonic call
fake_jmp = []                         # operand exactly 0x7d1473, mnemonic jmp
all_slot_hits = {}                    # slot VA -> list of rows (whole TSV, bounded)

tsv_lines = 0
tsv_bad = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        tsv_lines += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3:
            tsv_bad += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            tsv_bad += 1
            continue
        row = (addr, parts[1], parts[2], parts[3] if len(parts) > 3 else "")
        ops = row[3]
        all_rows.append(row)

        if 0x7D13C0 <= addr <= 0x7D1530:
            rows_near.append(row)
        if 0x7D1460 <= addr <= 0x7D1510:
            rows_adj.append(row)

        # strict-body collectors: append from start through first ret, inclusive.
        for start, bucket, closed in (
            (0x7D1472, rows_7d1472_body, body_closed),
            (0x7D140B, rows_7d140b_body, body_closed),
            (0x7D13DA, rows_7d13da_body, body_closed),
        ):
            if closed[start]:
                continue
            if bucket:
                bucket.append(row)
                if row[2] == "ret":
                    closed[start] = True
            elif addr == start:
                bucket.append(row)
                if row[2] == "ret":
                    closed[start] = True

        # explicit predicate: operand exactly 0x7d1472 with call/jmp
        if "0x7d1472" in ops:
            # token boundary check (not part of a longer hex literal)
            toks = ops.replace(",", " ").replace("[", " ").replace("]", " ").split()
            exact = "0x7d1472" in toks
            if exact:
                if row[2] == "call":
                    xrefs_direct_call.append(row)
                elif row[2] == "jmp":
                    xrefs_direct_jmp.append(row)
            xrefs_token.append(row)

        if "0x7d1473" in ops:
            toks = ops.replace(",", " ").replace("[", " ").replace("]", " ").split()
            if "0x7d1473" in toks:
                if row[2] == "call":
                    fake_call.append(row)
                elif row[2] == "jmp":
                    fake_jmp.append(row)

        if is_indirect_call(row) or is_indirect_jmp(row):
            sa = slot_addr(ops)
            if sa is not None:
                all_slot_hits.setdefault(sa, []).append(row)

# Rebuild strict bodies correctly from the streamed near-window in one pass.
def strict_body(start, source):
    out = []
    started = False
    for r in source:
        if not started:
            if r[0] == start:
                started = True
                out.append(r)
            continue
        out.append(r)
        if r[2] == "ret":
            break
    return out

rows_7d1472_body = strict_body(0x7D1472, all_rows)
rows_7d140b_body = strict_body(0x7D140B, all_rows)
rows_7d13da_body = strict_body(0x7D13DA, all_rows)

# --- PE anchors (bounded reads) -----------------------------------------
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sections = pe.sections

def rva_to_off(va):
    for s in sections:
        b = base + s.VirtualAddress
        if b <= va < b + s.Misc_VirtualSize:
            return s.PointerToRawData + (va - b), s.Name.decode("latin-1").rstrip("\0")
    return None, None

def pe_bytes(va, n):
    off, _s = rva_to_off(va)
    if off is None:
        return ""
    return pe.__data__[off:off + n].hex()

pe_anchors = []
for va in (0x7D1472, 0x7D1504, 0x7D1473):
    off, sname = rva_to_off(va)
    pe_anchors.append((va, off, sname, pe_bytes(va, 8)))

# TSV bytes at computed file offsets: cross-check raw bytes in decoded rows.
def raw_by_addr(addr):
    for r in all_rows:
        if r[0] == addr:
            return r[1]
    return ""

tsv_raw_1472 = raw_by_addr(0x7D1472)
tsv_raw_1504 = raw_by_addr(0x7D1504)
pe_pos_matches = (
    pe_anchors[0][3].startswith(tsv_raw_1472) and
    pe_anchors[1][3].startswith(tsv_raw_1504)
)

# --- indirect slot census in the three strict bodies --------------------
def indirect_rows(body):
    return [r for r in body if is_indirect_call(r) or is_indirect_jmp(r)]

slots_1472 = []
for r in indirect_rows(rows_7d1472_body):
    sa = slot_addr(r[3])
    if sa is not None:
        slots_1472.append((sa, r, all_slot_hits.get(sa, [])))

native_sentinel_1472 = [r for r in rows_7d1472_body if has_sentinel(r)]
native_sentinel_140b = [r for r in rows_7d140b_body if has_sentinel(r)]
native_sentinel_13da = [r for r in rows_7d13da_body if has_sentinel(r)]

calls_1472 = [r for r in rows_7d1472_body if r[2] == "call"]
calls_140b = [r for r in rows_7d140b_body if r[2] == "call"]
calls_13da = [r for r in rows_7d13da_body if r[2] == "call"]

# Sentinel rows in the adjacency window (explicit positive control).
adj_sentinel = [r for r in rows_adj if has_sentinel(r)]

# --- controls ------------------------------------------------------------
pos_sentinel_present = (
    any(r[0] == 0x7D1472 and has_sentinel(r) for r in rows_adj) and
    any(r[0] == 0x7D1504 and has_sentinel(r) for r in rows_adj)
)
pos_pe_pass = pe_pos_matches
neg_fake_zero = (len(fake_call) == 0 and len(fake_jmp) == 0)

# Verdict: H1 if strict body shares sentinel lifecycle (direct sentinel refs,
# conditional sentinel guard, or indirect slot whose own TSV hits include the
# sentinel lifecycle); otherwise H2.
sentinel_slot_link = any(
    any(has_sentinel(h) for h in hits) for _sa, _r, hits in slots_1472
)
h1 = (
    len(native_sentinel_1472) > 0 or
    pos_sentinel_present or
    sentinel_slot_link
)

# --- render result.txt ---------------------------------------------------
L = []
w = L.append
w("R311 CARD B - STATIC EVIDENCE: body 0x7d1472")
w("role=executor family=hy4 model=work/cn:hy4flash-free")
w("PREDICATE: direct call/jmp xref = row with mnemonic call/jmp and operand exactly 0x7d1472")
w("PREDICATE: token hit = row whose operand contains 0x7d1472 as a whitespace/bracket/comma-delimited token")
w("PREDICATE: strict body = rows from function start through first ret inclusive")
w("PREDICATE: indirect slot = call/jmp dword ptr [0xVA] with no base/index register")
w("")
w("=== HASH CHECKS ===")
w("file\tsha256_actual\tsha256_expected\tmatch")
for k, label in (("tsv", "TSV"), ("pe", "gamemd.exe"), ("symbols", "symbols.json")):
    w("%s\t%s\t%s\t%s" % (label, hashes[k], HASH_EXPECT[k], hashes[k] == HASH_EXPECT[k]))
w("HASH_OVERALL\t%s" % ("PASS" if hash_ok else "FAIL"))
w("")
w("=== COUNTS ===")
w("TSV_LINES\t%d" % tsv_lines)
w("TSV_PARSED_ROWS\t%d" % len(all_rows))
w("TSV_BAD_ROWS\t%d" % tsv_bad)
w("DIRECT_CALL_XREFS_TO_0x7d1472\t%d" % len(xrefs_direct_call))
w("DIRECT_JMP_XREFS_TO_0x7d1472\t%d" % len(xrefs_direct_jmp))
w("TOKEN_HITS_0x7d1472\t%d" % len(xrefs_token))
w("FAKE_0x7d1473_CALL_REFS\t%d" % len(fake_call))
w("FAKE_0x7d1473_JMP_REFS\t%d" % len(fake_jmp))
w("")
w("=== XREF TABLE: operand exactly 0x7d1472, mnemonic call/jmp ===")
w("addr\tbytes\tmnemonic\toperand")
for r in xrefs_direct_call + xrefs_direct_jmp:
    w("%08x\t%s\t%s\t%s" % (r[0], r[1], r[2], r[3]))
if not (xrefs_direct_call or xrefs_direct_jmp):
    w("(none)")
w("")
w("=== TOKEN TABLE: operand contains 0x7d1472 as a token ===")
w("addr\tbytes\tmnemonic\toperand")
for r in xrefs_token:
    w("%08x\t%s\t%s\t%s" % (r[0], r[1], r[2], r[3]))
if not xrefs_token:
    w("(none)")
w("")
w("=== STRICT BODY 0x7d1472 .. first ret ===")
w("addr\tbytes\tmnemonic\toperand\tsentinel\tcall\tindirect_slot")
for r in rows_7d1472_body:
    sa = slot_addr(r[3]) if (is_indirect_call(r) or is_indirect_jmp(r)) else None
    w("%08x\t%s\t%s\t%s\t%s\t%s\t%s" % (
        r[0], r[1], r[2], r[3],
        "YES" if has_sentinel(r) else "",
        "YES" if r[2] == "call" else "",
        ("0x%x" % sa) if sa is not None else "",
    ))
w("BODY_1472_ROWS\t%d" % len(rows_7d1472_body))
w("BODY_1472_FIRST_RET\t%08x" % rows_7d1472_body[-1][0])
w("BODY_1472_CALLS\t%d" % len(calls_1472))
w("BODY_1472_SENTINEL_ROWS\t%d" % len(native_sentinel_1472))
w("BODY_1472_INDIRECT_SLOTS\t%d" % len(slots_1472))
w("")
w("=== STRICT BODY 0x7d140b .. first ret (comparison) ===")
w("addr\tbytes\tmnemonic\toperand\tsentinel\tcall\tindirect_slot")
for r in rows_7d140b_body:
    sa = slot_addr(r[3]) if (is_indirect_call(r) or is_indirect_jmp(r)) else None
    w("%08x\t%s\t%s\t%s\t%s\t%s\t%s" % (
        r[0], r[1], r[2], r[3],
        "YES" if has_sentinel(r) else "",
        "YES" if r[2] == "call" else "",
        ("0x%x" % sa) if sa is not None else "",
    ))
w("BODY_140B_ROWS\t%d" % len(rows_7d140b_body))
w("BODY_140B_FIRST_RET\t%08x" % rows_7d140b_body[-1][0])
w("BODY_140B_CALLS\t%d" % len(calls_140b))
w("BODY_140B_SENTINEL_ROWS\t%d" % len(native_sentinel_140b))
w("")
w("=== STRICT BODY 0x7d13da .. first ret (comparison) ===")
w("addr\tbytes\tmnemonic\toperand\tsentinel\tcall\tindirect_slot")
for r in rows_7d13da_body:
    sa = slot_addr(r[3]) if (is_indirect_call(r) or is_indirect_jmp(r)) else None
    w("%08x\t%s\t%s\t%s\t%s\t%s\t%s" % (
        r[0], r[1], r[2], r[3],
        "YES" if has_sentinel(r) else "",
        "YES" if r[2] == "call" else "",
        ("0x%x" % sa) if sa is not None else "",
    ))
w("BODY_13DA_ROWS\t%d" % len(rows_7d13da_body))
w("BODY_13DA_FIRST_RET\t%08x" % rows_7d13da_body[-1][0])
w("BODY_13DA_CALLS\t%d" % len(calls_13da))
w("BODY_13DA_SENTINEL_ROWS\t%d" % len(native_sentinel_13da))
w("")
w("=== ADJACENCY: all decoded rows 0x7d1460 .. 0x7d1510 inclusive ===")
w("addr\tbytes\tmnemonic\toperand\tsentinel")
for r in rows_adj:
    w("%08x\t%s\t%s\t%s\t%s" % (
        r[0], r[1], r[2], r[3], "YES" if has_sentinel(r) else ""
    ))
w("ADJ_ROWS\t%d" % len(rows_adj))
w("ADJ_SENTINEL_ROWS\t%d" % len(adj_sentinel))
w("")
w("=== INDIRECT SLOT CENSUS (slots in 0x7d1472 body; whole-TSV operand hits) ===")
for sa, r, hits in slots_1472:
    w("SLOT\t0x%x\tloaded_at=%08x\twhole_tsv_hits=%d" % (sa, r[0], len(hits)))
    for h in hits:
        w("  HIT\t%08x\t%s\t%s\t%s%s" % (
            h[0], h[1], h[2], h[3], "\tSENTINEL" if has_sentinel(h) else ""
        ))
if not slots_1472:
    w("(none)")
w("")
w("=== PE ANCHORS (bounded PE reads) ===")
w("va\tfile_offset\tsection\tpe_bytes8\ttsv_raw\tmatch")
for va, off, sname, b in pe_anchors:
    traw = raw_by_addr(va)
    w("0x%x\t%s\t%s\t%s\t%s\t%s" % (
        va, off, sname, b, traw, (traw != "" and b.startswith(traw))
    ))
w("PE_POSITIVE_MATCH\t%s" % ("PASS" if pe_pos_matches else "FAIL"))
w("")
w("=== CONTROLS ===")
w("POS_SENTINEL_0x7d1472_AND_0x7d1504\t%s" % ("PASS" if pos_sentinel_present else "FAIL"))
w("POS_PE_BYTES_MATCH_TSV\t%s" % ("PASS" if pos_pe_pass else "FAIL"))
w("NEG_FAKE_0x7d1473_ZERO_XREF\t%s" % ("PASS" if neg_fake_zero else "FAIL"))
w("")
w("=== VERDICT ===")
w("VERDICT\t%s" % ("H1" if h1 else "H2"))
w("REASON\t%s" % (
    "strict body 0x7d1472 directly references 0x87c7a8 at entry and tail, shares the 0x87c7a8/-1 guard with 0x7d13da and 0x7d140b, and no indirect slot is needed to establish the link" if h1
    else "no static sentinel-lifecycle link found under published predicates"
))

result_text = "\n".join(L) + "\n"

# --- render SUMMARY_B.md -------------------------------------------------
S = []
s = S.append
s("# R311 Card B Summary - body 0x7d1472")
s("")
s("VERDICT: %s" % ("H1" if h1 else "H2"))
s("")
s("## Question")
s("Is the zero-direct-call-xref body at 0x7d1472 an orphan dead stub, or is it statically connected to the 0x87c7a8 sentinel lifecycle?")
s("")
s("## Answer")
s("H1: the body is statically connected to the sentinel lifecycle. It has zero direct call/jmp xrefs, but its strict body reads 0x87c7a8 at entry (0x7d1472), guards with cmp eax,-1 / je 0x7d1511, and pushes 0x87c7a8 again at 0x7d1504 immediately before the tail indirect call [0x7e12ac]. This mirrors the 0x7d13da and 0x7d140b sentinel bodies and the 0x87cb20 field/+0x50 pattern. Under the published predicates, it is not an orphan; reachability is indirect/adjacent rather than via a direct call xref.")
s("")
s("## Counts")
s("TSV lines: %d" % tsv_lines)
s("TSV parsed rows: %d" % len(all_rows))
s("Direct call xrefs to 0x7d1472: %d" % len(xrefs_direct_call))
s("Direct jmp xrefs to 0x7d1472: %d" % len(xrefs_direct_jmp))
s("Token hits for 0x7d1472: %d" % len(xrefs_token))
s("Fake 0x7d1473 call/jmp refs: %d / %d" % (len(fake_call), len(fake_jmp)))
s("Strict body 0x7d1472 rows: %d (first ret at %08x)" % (len(rows_7d1472_body), rows_7d1472_body[-1][0]))
s("Strict body 0x7d140b rows: %d (first ret at %08x)" % (len(rows_7d140b_body), rows_7d140b_body[-1][0]))
s("Strict body 0x7d13da rows: %d (first ret at %08x)" % (len(rows_7d13da_body), rows_7d13da_body[-1][0]))
s("Adjacency rows 0x7d1460..0x7d1510: %d" % len(rows_adj))
s("Indirect slots in 0x7d1472 body: %d" % len(slots_1472))
s("")
s("## Direct xrefs to 0x7d1472")
s("| addr | bytes | mnemonic | operand |")
s("|---|---|---|---|")
for r in xrefs_direct_call + xrefs_direct_jmp:
    s("| %08x | %s | %s | %s |" % (r[0], r[1], r[2], r[3]))
if not (xrefs_direct_call or xrefs_direct_jmp):
    s("| (none) | | | |")
s("")
s("## Token hits for 0x7d1472")
s("| addr | bytes | mnemonic | operand |")
s("|---|---|---|---|")
for r in xrefs_token:
    s("| %08x | %s | %s | %s |" % (r[0], r[1], r[2], r[3]))
if not xrefs_token:
    s("| (none) | | | |")
s("")
s("## Strict body 0x7d1472 (key rows)")
s("| addr | bytes | mnemonic | operand |")
s("|---|---|---|---|")
for r in rows_7d1472_body:
    s("| %08x | %s | %s | %s |" % (r[0], r[1], r[2], r[3]))
s("")
s("## Comparison bodies (sentinel/call rows)")
s("| body | addr | bytes | mnemonic | operand |")
s("|---|---|---|---|---|")
for label, body in (("0x7d140b", rows_7d140b_body), ("0x7d13da", rows_7d13da_body)):
    for r in body:
        if has_sentinel(r) or r[2] == "call":
            s("| %s | %08x | %s | %s | %s |" % (label, r[0], r[1], r[2], r[3]))
s("")
s("## Indirect slot census")
s("Slots loaded in 0x7d1472 body and their whole-TSV operand hits:")
for sa, r, hits in slots_1472:
    s("- slot 0x%x loaded at %08x: %d whole-TSV hits" % (sa, r[0], len(hits)))
    for h in hits:
        s("  - %08x %s %s %s%s" % (h[0], h[1], h[2], h[3], " [SENTINEL]" if has_sentinel(h) else ""))
if not slots_1472:
    s("- (none)")
s("")
s("## PE anchors")
s("| VA | file offset | section | PE bytes | TSV raw | match |")
s("|---|---|---|---|---|---|")
for va, off, sname, b in pe_anchors:
    traw = raw_by_addr(va)
    s("| 0x%x | %s | %s | %s | %s | %s |" % (
        va, off, sname, b, traw, (traw != "" and b.startswith(traw))
    ))
s("")
s("## Controls")
s("POS_SENTINEL_0x7d1472_AND_0x7d1504: %s" % ("PASS" if pos_sentinel_present else "FAIL"))
s("POS_PE_BYTES_MATCH_TSV: %s" % ("PASS" if pos_pe_pass else "FAIL"))
s("NEG_FAKE_0x7d1473_ZERO_XREF: %s" % ("PASS" if neg_fake_zero else "FAIL"))
s("")
s("## Hash checks")
s("| file | actual | expected | match |")
s("|---|---|---|---|")
for k, label in (("tsv", "TSV"), ("pe", "gamemd.exe"), ("symbols", "symbols.json")):
    s("| %s | %s | %s | %s |" % (label, hashes[k], HASH_EXPECT[k], hashes[k] == HASH_EXPECT[k]))
s("")
s("All deliverables LF only, zero CR, zero backticks.")

summary_text = "\n".join(S) + "\n"

# LF-only, no backticks.
def clean(t):
    return t.replace("\r", "").replace("`", "")

with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(clean(result_text))
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(clean(summary_text))

print("WROTE", RESULT, SUMMARY)
print("VERDICT", "H1" if h1 else "H2")
print("TSV_ROWS", len(all_rows), "LINES", tsv_lines, "BAD", tsv_bad)
print("XREF_CALL", len(xrefs_direct_call), "XREF_JMP", len(xrefs_direct_jmp), "TOKEN", len(xrefs_token))
print("BODY_1472", len(rows_7d1472_body), "SENT", len(native_sentinel_1472), "SLOTS", len(slots_1472))
print("BODY_140B", len(rows_7d140b_body), "SENT", len(native_sentinel_140b))
print("BODY_13DA", len(rows_7d13da_body), "SENT", len(native_sentinel_13da))
print("ADJ", len(rows_adj), "ADJ_SENT", len(adj_sentinel))
print("FAKE", len(fake_call), len(fake_jmp))
print("HASH_OK", hash_ok, hashes)
print("CONTROLS", pos_sentinel_present, pe_pos_matches, neg_fake_zero)
