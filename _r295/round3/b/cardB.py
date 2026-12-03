#!/usr/bin/env python3
# R295 round3 card B: six E8 callers of 0x5d7590 -- common dispatcher or distinct sites?
# Single-run, corpus-only static analysis (no capstone.detail=True over .text).
import os
import re
import sys
import bisect
import hashlib
import subprocess
from array import array
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
CORPUS = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEPATH = os.path.join(ROOT, "ra2bench/gamemd.exe")
ENTRY = 0x5D7590
EXPECTED_CALLERS = [0x5D7D5A, 0x5D7D86, 0x5D7DB2, 0x5D7DDE, 0x5D7E0A, 0x5D7E36]
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_CORPUS_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_LINES = 1392706
IMAGE_BASE = 0x400000
RET_BYTES = {"c3", "5bc3", "5fc3", "c9c3"}

REG_RE = re.compile(
    r"\b(?:eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp|"
    r"al|bl|cl|dl|ah|bh|ch|dh|xmm[0-7]|st(?:\([0-7]\))?)\b", re.I)
IMM_RE = re.compile(r"(?<![A-Za-z0-9_])(?:0[xX][0-9a-fA-F]+|-?\d+)(?![A-Za-z0-9_])")

def hx(x):
    return "0x%x" % x

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def normalize(ops):
    s = REG_RE.sub("REG", ops)
    return IMM_RE.sub("IMM", s)

def sig_of(rec, mask_rel=False):
    _lineno, bs, mn, ops = rec
    if mask_rel and len(bs) == 10 and bs[:2] == "e8":
        return "%s %s REL" % (mn, normalize(ops).strip())
    return "%s %s" % (mn, normalize(ops).strip())

def rawsig_of(bs, mask_rel=False):
    if mask_rel and len(bs) == 10 and bs[:2] == "e8":
        return bs[:2] + "REL"
    return bs

print("=== STEP 1: integrity ===")
pe_sha = sha256(PEPATH)
co_sha = sha256(CORPUS)
nlines = 0
with open(CORPUS, "rb") as f:
    for _ in f:
        nlines += 1
print("PE_SHA256       :", pe_sha, "expected", EXP_PE_SHA,
      "MATCH" if pe_sha == EXP_PE_SHA else "MISMATCH")
print("CORPUS_SHA256   :", co_sha, "expected", EXP_CORPUS_SHA,
      "MATCH" if co_sha == EXP_CORPUS_SHA else "MISMATCH")
print("CORPUS_LINES    :", nlines, "expected", EXP_LINES,
      "MATCH" if nlines == EXP_LINES else "MISMATCH")
integrity_ok = (pe_sha == EXP_PE_SHA and co_sha == EXP_CORPUS_SHA and nlines == EXP_LINES)

print("=== STEP 2: index + E8/E9 decode (single linear pass) ===")
va_index = {}                 # VA -> (line_no, bytes, mnemonic, operands)
vas = array("I")              # line_no-1 -> VA
ret_lines = array("I")        # line numbers with exact ret-boundary byte strings
ret_info = {}                 # line_no -> (VA, bytes)
edges = {"e8": [], "e9": []}  # (callerVA, line_no, rawbytes, mnem, ops, target)
dupe_va = 0
with open(CORPUS, "r", encoding="utf-8", errors="replace") as f:
    for lineno, raw in enumerate(f, 1):
        parts = raw.rstrip("\n").split("\t", 3)
        if len(parts) < 3:
            continue
        va = int(parts[0], 16)
        bs = parts[1].strip()
        mn = parts[2]
        ops = parts[3] if len(parts) > 3 else ""
        if va in va_index:
            dupe_va += 1
        va_index[va] = (lineno, bs, mn, ops)
        vas.append(va)
        if bs in RET_BYTES:
            ret_lines.append(lineno)
            ret_info[lineno] = (va, bs)
        if len(bs) == 10 and bs[:2] in ("e8", "e9"):
            rel = int.from_bytes(bytes.fromhex(bs[2:]), "little", signed=True)
            target = (va + 5 + rel) & 0xFFFFFFFF
            edges[bs[:2]].append((va, lineno, bs, mn, ops, target))
print("INDEX_VA_COUNT  :", len(va_index), "DUPLICATE_VA_LINES:", dupe_va)
print("E8_TOTAL        :", len(edges["e8"]), "E9_TOTAL:", len(edges["e9"]))
print("RET_BOUNDARY_TOTAL:", len(ret_lines))
e8_to_entry = [e for e in edges["e8"] if e[5] == ENTRY]
e9_to_entry = [e for e in edges["e9"] if e[5] == ENTRY]
print("E8_EDGES_TO_%s: %d (expected 6)" % (hx(ENTRY), len(e8_to_entry)))
print("E9_EDGES_TO_%s: %d (expected 0)" % (hx(ENTRY), len(e9_to_entry)))
for va, lineno, bs, mn, ops, target in e8_to_entry:
    exists = target in va_index
    print("  CALLER %s line=%d bytes=%s mnem=%s ops=%s -> target=%s target_in_corpus=%s"
          % (hx(va), lineno, bs, mn, ops, hx(target), exists))
caller_vas = [e[0] for e in e8_to_entry]
caller_lines = [e[1] for e in e8_to_entry]
print("CALLER_SET_EXPECTED_MATCH:",
      sorted(caller_vas) == sorted(EXPECTED_CALLERS))
print("ALL_TARGETS_EXACT_VA_IN_CORPUS:",
      all(e[5] in va_index for e in e8_to_entry))

def rec_at_line(ln):
    return va_index[vas[ln - 1]]

print("=== STEP 3: enclosing function boundaries ===")
funcs = []
for idx, (va, ln) in enumerate(zip(caller_vas, caller_lines), 1):
    j = bisect.bisect_left(ret_lines, ln) - 1   # nearest preceding ret
    prev_ret = ret_lines[j] if j >= 0 else None
    start_line = prev_ret + 1 if prev_ret is not None else 1
    start_va = vas[start_line - 1]
    k = bisect.bisect_right(ret_lines, ln)      # next following ret
    end_line = ret_lines[k] if k < len(ret_lines) else None
    end_va, end_bs = ret_info[end_line] if end_line is not None else (None, "")
    funcs.append(dict(caller=va, caller_line=ln, prev_ret=prev_ret,
                      start_line=start_line, start_va=start_va,
                      end_line=end_line, end_va=end_va, end_bs=end_bs,
                      backdist=(ln - prev_ret if prev_ret is not None else ln)))
    print("  #%d caller=%s line=%d prev_ret=%s start=%s(startline=%d) end=%s(%s,bytes=%s) backdist_lines=%d"
          % (idx, hx(va), ln,
             ("line%d@%s" % (prev_ret, hx(ret_info[prev_ret][0]))) if prev_ret else "NONE",
             hx(start_va), start_line,
             hx(end_va) if end_va is not None else "NONE",
             end_line if end_line is not None else "NONE", end_bs,
             ln - prev_ret if prev_ret else ln))
clusters = {}
for fct in funcs:
    clusters.setdefault(fct["start_va"], []).append(fct["caller"])
print("CLUSTER_COUNT_BY_FUNCTION_START:", len(clusters))
for st, members in sorted(clusters.items()):
    print("  cluster start=%s callers=%s" % (st, ",".join(hx(x) for x in members)))

print("=== STEP 4: 12-line windows, normalized signatures, byte deltas ===")
sigs = []
rawsigs = []
for fct in funcs:
    ln = fct["caller_line"]
    lo = ln - 11
    win = [rec_at_line(x) for x in range(lo, ln + 1)]
    s = [sig_of(r) for r in win]
    rs = [rawsig_of(r[1]) for r in win]
    sigs.append(s)
    rawsigs.append(rs)
    print("  --- caller %s window lines %d..%d ---" % (hx(fct["caller"]), lo, ln))
    for rec, sg in zip(win, s):
        print("    %s\t%s\t%s\t%s\t| %s" % (hx(rec[0]), rec[1], rec[2], rec[3], sg))
    print("    NORMALIZED_SIGNATURE: %s" % " ;; ".join(s))
    print("    RAW_WINDOW_SIGNATURE(call-rel32-masked): %s" % " ".join(rs))
identical_norm = all(s == sigs[0] for s in sigs)
identical_raw = all(r == rawsigs[0] for r in rawsigs)
first_div = next((i for i in range(1, len(sigs)) if sigs[i] != sigs[0]), None)
print("SIGNATURES_IDENTICAL_MODULO_STRIDE (normalized):", identical_norm)
print("RAW_WINDOWS_IDENTICAL_MODULO_STRIDE (e8 rel32 masked):", identical_raw)
print("FIRST_DIVERGING_CALLER_INDEX (0-based):", first_div)
deltas = [caller_vas[i + 1] - caller_vas[i] for i in range(len(caller_vas) - 1)]
print("CONSECUTIVE_BYTE_DELTAS:", " ".join("%d (%s)" % (d, hx(d)) for d in deltas))

print("=== STEP 5: E8 call targets inside each enclosing function ===")
per_func_targets = {}
for st, members in sorted(clusters.items()):
    fct = next(f for f in funcs if f["caller"] == members[0])
    lo, hi = fct["start_line"], fct["end_line"]
    inrange = [e for e in edges["e8"] if lo <= e[1] <= hi]
    tgts = [e[5] for e in inrange]
    per_func_targets[st] = tgts
    print("  function start=%s range_lines=%d..%d e8_count=%d" % (hx(st), lo, hi, len(tgts)))
    print("    targets: %s" % ", ".join("%s(line%d,crosscheck=%s)"
          % (hx(e[5]), e[1], "YES" if e[5] in va_index else "NO") for e in inrange))
sets_equal = len(set(tuple(v) for v in per_func_targets.values())) == 1
print("ALL_FUNCTIONS_SAME_E8_TARGET_SET:", sets_equal)

print("=== STEP 6: controls ===")
results = {}
# positive 1: corpus line at ENTRY exists and first 8 corpus bytes equal PE bytes at VA-ImageBase
entry_rec = va_index.get(ENTRY)
pe = pefile.PE(PEPATH, fast_load=True)
rva = ENTRY - IMAGE_BASE
off = pe.get_offset_from_rva(rva)
with open(PEPATH, "rb") as f:
    f.seek(off)
    pe_bytes = f.read(8)
acc = bytearray()
if entry_rec:
    v = ENTRY
    while len(acc) < 8 and v in va_index:
        rr = va_index[v]
        acc.extend(bytes.fromhex(rr[1]))
        # advance by actual instruction length in bytes
        v += len(rr[1]) // 2
corpus_bytes = bytes(acc[:8])
c1 = bool(entry_rec) and corpus_bytes == pe_bytes
results["P1_entry_line_and_PE_bytes"] = c1
print("P1 corpus_line@%s=%s PE_rva=%s file_off=%s PE8=%s CORPUS8=%s -> %s"
      % (hx(ENTRY), entry_rec[0] if entry_rec else "MISSING", hx(rva), hx(off),
         pe_bytes.hex(), corpus_bytes.hex(), "PASS" if c1 else "FAIL"))
# positive 2: known E8 caller 0x5d7d5a decodes to ENTRY
known = [e for e in edges["e8"] if e[0] == 0x5D7D5A]
c2 = len(known) == 1 and known[0][5] == ENTRY
results["P2_known_caller_decodes"] = c2
print("P2 known caller %s edges=%d target=%s -> %s"
      % (hx(0x5D7D5A), len(known), hx(known[0][5]) if known else "N/A",
         "PASS" if c2 else "FAIL"))
# positive 3: fabricated caller VA has zero corpus lines
fab_caller = 0x12345678
c3 = fab_caller not in va_index
results["P3_fabricated_caller_absent"] = c3
print("P3 fabricated caller %s in_index=%s -> %s"
      % (hx(fab_caller), fab_caller in va_index, "PASS" if c3 else "FAIL"))
# negative 1: fabricated target 0x5d7591 has zero E8/E9 edges
fab_target = 0x5D7591
n_fab = sum(1 for k in ("e8", "e9") for e in edges[k] if e[5] == fab_target)
c4 = n_fab == 0
results["N1_fabricated_target_zero_edges"] = c4
print("N1 fabricated target %s e8e9_edges=%d -> %s"
      % (hx(fab_target), n_fab, "PASS" if c4 else "FAIL"))
# negative 2: fabricated function start has zero callers
fab_start = 0x12345670
n_start = len(clusters.get(fab_start, []))
c5 = n_start == 0
results["N2_fabricated_start_zero_callers"] = c5
print("N2 fabricated start %s caller_count=%d -> %s"
      % (hx(fab_start), n_start, "PASS" if c5 else "FAIL"))
# structural expectations
c6 = len(e8_to_entry) == 6 and len(e9_to_entry) == 0 and integrity_ok
results["S1_structure_expectations"] = c6
print("S1 six_E8_zero_E9_integrity=%s -> %s" % (c6, "PASS" if c6 else "FAIL"))
all_ok = all(results.values())
print("ALL_CONTROLS:", "PASS" if all_ok else "FAIL")

# orphan check: this script spawns no background jobs; scan global table for stray cardB.py processes
ps_out = subprocess.run(["ps", "-eo", "pid=,ppid=,args="],
                        capture_output=True, text=True).stdout
orphans = []
for line in ps_out.splitlines():
    p = line.split(None, 2)
    if len(p) < 3 or "cardB.py" not in p[2]:
        continue
    if int(p[0]) == os.getpid():
        continue
    # only count a genuine python interpreter whose argv[1] is this script;
    # wrapper shell/claude lines merely quote the command text and must not match
    parts = p[2].split()
    if not parts or os.path.basename(parts[0]) not in ("python3", "python"):
        continue
    if len(parts) < 2 or os.path.basename(parts[1]) != "cardB.py":
        continue
    orphans.append(line.strip())
print("ORPHAN_CARDB_PROCESSES:", ",".join(orphans) if orphans else "NONE")

cluster_count = len(clusters)
if cluster_count == 1 and identical_norm and sets_equal:
    verdict = "H1"
elif cluster_count == 1:
    verdict = "H1"   # one enclosing function: common dispatcher regardless of internal variation
elif cluster_count >= 2:
    verdict = "H2"
else:
    verdict = "UNRESOLVED"
if not all_ok:
    verdict = "UNRESOLVED"
print("VERDICT: %s (cluster_count=%d, normalized_identical=%s, raw_identical=%s, same_target_set=%s, deltas=%s)"
      % (verdict, cluster_count, identical_norm, identical_raw, sets_equal,
         ",".join(hx(d) for d in deltas)))
print("DONE-B VERDICT=%s" % verdict)
sys.exit(0 if all_ok else 1)
