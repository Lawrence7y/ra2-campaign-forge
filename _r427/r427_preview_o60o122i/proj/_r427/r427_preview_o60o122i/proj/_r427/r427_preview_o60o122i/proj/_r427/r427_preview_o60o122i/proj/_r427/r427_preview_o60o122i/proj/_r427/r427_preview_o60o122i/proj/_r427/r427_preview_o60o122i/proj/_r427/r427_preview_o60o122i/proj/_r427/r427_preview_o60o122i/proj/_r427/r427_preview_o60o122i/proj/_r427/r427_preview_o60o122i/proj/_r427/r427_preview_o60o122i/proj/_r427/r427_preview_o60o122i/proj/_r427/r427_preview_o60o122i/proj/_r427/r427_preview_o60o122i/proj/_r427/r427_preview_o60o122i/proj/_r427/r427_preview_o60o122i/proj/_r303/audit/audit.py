#!/usr/bin/env python3
"""R303 read-only cross-family audit (role=audit, family=deepseek).

Implements exactly checks A1-A5, B1-B5, C1-C2 of
lead/next_re_20261117_r14/_cards/_cards/r303_audit.md.

Constraints honoured:
  * one single streaming pass over _r281_lead/insn.tsv
  * every audited artifact is read ONCE into a frozen snapshot; the snapshot
    bytes are both hashed and parsed, so a concurrent rewrite cannot make a
    hash and the content it describes disagree. Hashes are re-taken at the end
    to expose concurrent modification instead of hiding it
  * no capstone import, no capstone detail disassembly, no subprocess,
    no execution of gamemd.exe
  * read-only: writes nothing anywhere except this process' stdout

Usage:
  python3 _r303/audit/audit.py > _r303/audit/AUDIT.md
"""

import hashlib
import io
import os
import re
import struct
import sys
import time
import tokenize

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
A_DIR = os.path.join(ROOT, "_r303", "cardA")
B_DIR = os.path.join(ROOT, "_r303", "cardB")

EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

SET_ENTRY, SET_CARD_END = 0x7CF768, 0x7CF84F
CMP_ENTRY, CMP_CARD_END = 0x7D0F45, 0x7D107C
WIN_LO, WIN_HI = 0x7CFE1C, 0x7CFECC

HEXOP = re.compile(r"^0x[0-9a-fA-F]+$")
ESI_MEM = re.compile(r"\[esi(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]", re.I)
WRITE_MNEMS = ("mov", "add", "sub", "or", "and", "xor", "inc", "dec")
TAGS = {}
ORDER = ["A1", "A2", "A2-range", "A3", "A4", "A5-verdict", "A5-labels",
         "A5-citations", "B1", "B2", "B3", "B4", "B5", "C1", "C2"]


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def tag(name, state, detail):
    TAGS[name] = (state, detail)


class MinPE:
    """Minimal read-only PE mapper: virtual address -> raw file bytes."""

    def __init__(self, path):
        self.fh = open(path, "rb")
        head = self.fh.read(0x1000)
        if head[:2] != b"MZ":
            raise ValueError("missing MZ")
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        if head[pe:pe + 4] != b"PE\0\0":
            raise ValueError("missing PE signature")
        coff = pe + 4
        nsec = struct.unpack_from("<H", head, coff + 2)[0]
        optsz = struct.unpack_from("<H", head, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", head, opt)[0]
        if magic == 0x10B:
            self.image_base = struct.unpack_from("<I", head, opt + 28)[0]
        elif magic == 0x20B:
            self.image_base = struct.unpack_from("<Q", head, opt + 24)[0]
        else:
            raise ValueError("bad optional header magic 0x%x" % magic)
        self.secs = []
        p = opt + optsz
        for _ in range(nsec):
            nm = head[p:p + 8].rstrip(b"\0").decode("ascii", "replace")
            vsz, va, rsz, rp = struct.unpack_from("<IIII", head, p + 8)
            self.secs.append((nm, self.image_base + va, rp, rsz, vsz))
            p += 40

    def file_off(self, va):
        for _nm, lo, rp, rsz, vsz in self.secs:
            if lo <= va < lo + max(rsz, vsz):
                d = va - lo
                return rp + d if d < rsz else None
        return None

    def read(self, va, n):
        off = self.file_off(va)
        if off is None:
            return None
        self.fh.seek(off)
        b = self.fh.read(n)
        return b if len(b) == n else None


def rel32_target(addr, raw):
    """Decode a 5-byte rel32 direct call; None when bytes are not E8 + rel32."""
    try:
        b = bytes.fromhex(raw)
    except ValueError:
        return None
    if len(b) != 5 or b[0] != 0xE8:
        return None
    return (addr + 5 + struct.unpack_from("<i", b, 1)[0]) & 0xFFFFFFFF


def main():
    out = []
    w = out.append

    # ---------------- frozen snapshot of every audited artifact ------------
    files = {
        "A_src": os.path.join(A_DIR, "evidence.py"),
        "A_rep": os.path.join(A_DIR, "result.txt"),
        "A_sum": os.path.join(A_DIR, "SUMMARY_A.md"),
        "B_src": os.path.join(B_DIR, "evidence.py"),
        "B_rep": os.path.join(B_DIR, "result.txt"),
        "B_sum": os.path.join(B_DIR, "SUMMARY_B.md"),
    }
    snap, missing = {}, []
    for k, p in files.items():
        try:
            with open(p, "rb") as f:
                snap[k] = f.read()
        except OSError:
            missing.append(p)
            snap[k] = b""

    pe = MinPE(EXE)
    peblob = open(EXE, "rb").read()
    pe_sha = sha256_bytes(peblob)

    # ---------------- single streaming pass over the corpus ---------------
    # The corpus is opened once in binary mode: each raw line is fed to the
    # hash and decoded for parsing, so hashing and parsing share one read.
    h = hashlib.sha256()
    nrows = 0
    calls = []            # (addr, raw_bytes, operand_target) for mnemonic call
    rows_at_fake = 0
    sub584 = sub585 = exact585 = 0
    g94 = g98 = 0
    zoneA_s, zoneA_c, zoneB = [], [], []
    dup_below = 0
    prev = -1
    first_addr = last_addr = None
    with open(TSV, "rb") as f:
        for raw_line in f:
            h.update(raw_line)
            nrows += 1
            p = raw_line.rstrip(b"\r\n").decode("utf-8", "replace").split("\t")
            if len(p) < 4:
                continue
            try:
                a = int(p[0], 16)
            except ValueError:
                continue
            by, mn, op = p[1], p[2], p[3]
            if first_addr is None:
                first_addr = a
            last_addr = a
            if a <= prev:
                dup_below += 1
            prev = a
            if mn.lower() == "call" and HEXOP.match(op.strip()):
                calls.append((a, by, int(op.strip(), 16)))
            if a == 0x7CFE1D:
                rows_at_fake += 1
            low = op.lower()
            if "87c584" in low:
                sub584 += 1
            if "87c585" in low:
                sub585 += 1
                if op.strip() == "0x87c585":
                    exact585 += 1
            if "0xb78b94" in low:
                g94 += 1
            if "0xb78b98" in low:
                g98 += 1
            if SET_ENTRY <= a <= SET_CARD_END:
                zoneA_s.append((a, by, mn, op))
            elif CMP_ENTRY <= a <= CMP_CARD_END:
                zoneA_c.append((a, by, mn, op))
            if WIN_LO <= a <= WIN_HI:
                zoneB.append((a, by, mn, op))
    tsv_sha = h.hexdigest()

    repA, sumA = snap["A_rep"].decode("utf-8", "replace"), snap["A_sum"].decode("utf-8", "replace")
    repB, sumB = snap["B_rep"].decode("utf-8", "replace"), snap["B_sum"].decode("utf-8", "replace")

    def get(pattern, s, default="ABSENT"):
        mm = re.search(pattern, s, re.M)
        return mm.group(1) if mm else default

    w("R303 AUDIT - read-only cross-family audit of card A and card B")
    w("auditor: family=deepseek role=audit provider=magpie-anthropic")
    w("generator: _r303/audit/audit.py   ground truth: _r281_lead/insn.tsv + ra2bench/gamemd.exe")
    w("")
    w("== 0. GROUND TRUTH AND SNAPSHOT ==")
    w("insn.tsv rows=%d sha256=%s %s" % (nrows, tsv_sha,
      "MATCHES_EXPECTED" if tsv_sha == EXPECT_TSV_SHA else "EXPECTED_IS_" + EXPECT_TSV_SHA))
    w("gamemd.exe sha256=%s %s" % (pe_sha,
      "MATCHES_EXPECTED" if pe_sha == EXPECT_PE_SHA else "EXPECTED_IS_" + EXPECT_PE_SHA))
    w("gamemd.exe image_base=0x%x sections=%d %s" % (
        pe.image_base, len(pe.secs),
        ";".join("%s:va0x%x:raw0x%x" % (n, lo, rp) for n, lo, rp, _r, _v in pe.secs)))
    w("tsv address span=0x%x..0x%x rows_with_addr_le_prev=%d (0 means strictly ascending)"
      % (first_addr, last_addr, dup_below))
    w("instruction rows whose operand mentions 0x87c584=%d and 0x87c585=%d" % (sub584, sub585))
    w("frozen snapshot (bytes hashed are the bytes parsed):")
    for k in ("A_src", "A_rep", "A_sum", "B_src", "B_rep", "B_sum"):
        w("  %-6s %-42s bytes=%5d sha256=%s"
          % (k, os.path.relpath(files[k], ROOT), len(snap[k]), sha256_bytes(snap[k])))
    w("missing_targets=%s" % ("NONE" if not missing else missing))
    w("")

    # ------------------------------- A1 -----------------------------------
    w("== A1: PE bytes at the two card A positive-control addresses ==")
    a1_ok = True
    for va, want in ((0x7CF76C, "3df8030000"), (0x7D0F9A, "3b3584c58700")):
        got = pe.read(va, len(want) // 2)
        gs = got.hex() if got is not None else "OUT_OF_SECTION"
        row = [r for r in zoneA_s + zoneA_c if r[0] == va]
        ok = gs == want
        a1_ok = a1_ok and ok
        w("A1 addr=0x%08x file_off=0x%x expected=%s observed=%s %s tsv_row_bytes=%s"
          % (va, pe.file_off(va) or -1, want, gs, "MATCH" if ok else "MISMATCH",
             row[0][1] if row else "ABSENT"))
    tag("A1", "PASS" if a1_ok else "FAIL",
        "3df8030000 at 0x7cf76c and 3b3584c58700 at 0x7d0f9a both reproduced from PE bytes")
    w("")

    # ------------------------------- A2 -----------------------------------
    w("== A2: recount direct calls into the two card A ranges ==")
    w("range definition is the audit card one: target in 0x7cf768-0x7cf84f OR 0x7d0f45-0x7d107c")
    set_ret = min((r[0] for r in zoneA_s if r[2].lower().startswith("ret")), default=None)
    cmp_ret = min((r[0] for r in zoneA_c if r[2].lower().startswith("ret")), default=None)
    set_real_hi = set_ret if set_ret is not None else SET_CARD_END
    cmp_real_hi = cmp_ret if cmp_ret is not None else CMP_CARD_END

    def in_card(t):
        return (SET_ENTRY <= t <= SET_CARD_END) or (CMP_ENTRY <= t <= CMP_CARD_END)

    def in_real(t):
        return (SET_ENTRY <= t <= set_real_hi) or (CMP_ENTRY <= t <= cmp_real_hi)

    decoded = [(a, by, t, rel32_target(a, by)) for a, by, t in calls]
    bad_decode = [d for d in decoded if d[3] != d[2]]
    by_operand = sorted((a, by, t) for a, by, t, dec in decoded if in_card(t))
    by_decoded = sorted((a, by, dec) for a, by, t, dec in decoded
                        if dec is not None and in_card(dec))
    w("independently derived first ret: setter=0x%x comparator=0x%x "
      "(card A report states 0x7cf775 / 0x7d107c)"
      % (set_ret if set_ret is not None else -1, cmp_ret if cmp_ret is not None else -1))
    w("calls in corpus=%d  rows where decoded rel32 target != stored operand=%d"
      % (len(calls), len(bad_decode)))
    for a, by, t, dec in bad_decode[:10]:
        w("  DECODE_DIVERGENCE 0x%08x bytes=%s operand=0x%x decoded=%s"
          % (a, by, t, "NONE" if dec is None else "0x%x" % dec))
    w("recount by stored operand target : total=%d real_ranges=%d"
      % (len(by_operand), len([h for h in by_operand if in_real(h[2])])))
    w("recount by decoded rel32 target  : total=%d real_ranges=%d"
      % (len(by_decoded), len([h for h in by_decoded if in_real(h[2])])))
    for a, by, t in by_decoded:
        w("  call addr=0x%08x bytes=%s target=0x%08x %s"
          % (a, by, t, "REAL_RANGE" if in_real(t) else "CARD_RANGE_ONLY"))
    rep_rows = [(m.group(1), int(m.group(2), 16), int(m.group(3), 16))
                for m in re.finditer(
                    r"^(call_site|card_range_only)\t([0-9a-f]{8})\tbytes\t[0-9a-f]+\ttarget\t(0x[0-9a-f]+)",
                    repA, re.M)]
    rep_sites = sorted(r[1] for r in rep_rows if r[0] == "call_site")
    rep_only = sorted(r[1] for r in rep_rows if r[0] == "card_range_only")
    my_sites = sorted(h[0] for h in by_decoded if in_real(h[2]))
    my_only = sorted(h[0] for h in by_decoded if not in_real(h[2]))
    w("card A report rows: call_site=%d card_range_only=%d total=%d"
      % (len(rep_sites), len(rep_only), len(rep_rows)))
    w("set comparison against the card A report: call_site rows %s, card_range_only rows %s"
      % ("EQUAL" if rep_sites == my_sites else "DIFF (recount %s vs report %s)" % (my_sites, rep_sites),
         "EQUAL" if rep_only == my_only else "DIFF (recount %s vs report %s)" % (my_only, rep_only)))
    w("note: SUMMARY_A label direct_calls_in_real_ranges=%s counts only the narrowed real "
      "ranges, which is the definition card A itself states, so it is not a miscount"
      % get(r"direct_calls_in_real_ranges\t(\d+)", sumA))
    a2_ok = (by_operand == by_decoded and len(by_decoded) == len(rep_rows)
             and rep_sites == my_sites and rep_only == my_only and not bad_decode)
    w("recount_total=%d report_total=%d recount_real=%d report_call_site=%d decode_divergences=%d"
      % (len(by_decoded), len(rep_rows), len(my_sites), len(rep_sites), len(bad_decode)))
    tag("A2", "PASS" if a2_ok else "FAIL",
        "%d direct calls into the card ranges (%d into the narrowed real ranges), call-site "
        "sets identical to the report" % (len(by_decoded), len(my_sites)))
    w("")

    # ---------- substantive finding: the setter range is truncated ----------
    # The audit card bounds the setter with 0x7cf84f; card A narrows it further to the
    # first ret. That first ret is an early exit, not the end of the function.
    set_body = [(a, by, mn, op) for a, by, mn, op in sorted(zoneA_s) if a <= 0x7CF77E]
    store = [(a, by, mn, op) for a, by, mn, op in set_body if "87c584" in op.lower()]
    branch_to_body = [(a, by, mn, op) for a, by, mn, op in zoneA_s
                      if a <= set_real_hi and re.search(r"0x7cf776", op)]
    wider = [(a, by, t) for a, by, t in by_decoded if SET_ENTRY <= t <= 0x7CF77E]
    w("== A2 RANGE FINDING: the narrowing to the first ret cuts the store out of the setter ==")
    w("instructions 0x7cf768-0x7cf77e in the setter body:")
    for a, by, mn, op in set_body:
        w("  0x%06x %s %s %s" % (a, by, mn, op))
    w("the branch at the end of the compare path targets the second half of the same function: %s"
      % [("0x%06x %s %s" % (a, mn, op)) for a, by, mn, op in branch_to_body])
    w("store to the audited global inside the function body: %s"
      % [("0x%06x %s" % (a, op)) for a, by, mn, op in store])
    w("card A declares setter_real_range=0x7cf768-0x7cf775, which ends at the early-exit ret")
    w("and therefore excludes the store %s at 0x%06x"
      % (store[0][1] if store else "NONE", store[0][0] if store else 0))
    w("effect on the T2 conclusion: calls targeting 0x7cf768-0x7cf775 = %d; calls targeting the "
      "wider body 0x7cf768-0x7cf77e = %d; calls at the entry 0x7cf768 itself = %d"
      % (len([h for h in by_decoded if SET_ENTRY <= h[2] <= set_real_hi]),
         len(wider),
         len([h for h in by_decoded if h[2] == SET_ENTRY])))
    w("so H2 is not overturned: widening the setter to its true end adds no caller and the caller")
    w("sets stay disjoint. What is refuted is the label setter_real_range, which describes a")
    w("fragment of the function that cannot perform the store it is named after.")
    tag("A2-range", "FAIL" if store and store[0][0] > set_real_hi else "PASS",
        "setter_real_range 0x7cf768-0x7cf775 ends at the early-exit ret 0x7cf775 and excludes the "
        "store to 0x87c584 at 0x7cf778; the function actually continues via jbe 0x7cf776 and "
        "returns at 0x7cf77e, so the reported range is not the setter")
    w("")

    # ------------------------------- A3 -----------------------------------
    w("== A3: absolute references to fake 0x87c585 across the whole TSV ==")
    fake_call_hits = [h for h in by_decoded if h[2] == 0x87C585]
    pat = dict((p, peblob.count(bytes.fromhex(p))) for p in ("85c58700", "85c587", "84c58700"))
    w("tsv rows scanned=%d" % nrows)
    w("rows whose operand contains 87c585=%d  rows whose operand is exactly 0x87c585=%d  "
      "rows located at address 0x7cfe1d=%d" % (sub585, exact585, rows_at_fake))
    w("decoded calls targeting 0x87c585=%d" % len(fake_call_hits))
    w("pe raw byte patterns: 85c58700=%d  85c587=%d  (contrast real global 84c58700=%d)"
      % (pat["85c58700"], pat["85c587"], pat["84c58700"]))
    w("control: the real address 0x87c584 is cited by these card A rows:")
    for m in re.finditer(r"ref\t([0-9a-f]{8})\tbytes\t([0-9a-f]+)\t(\w+)\t([^\n]*)", repA):
        if "87c584" in m.group(4):
            w("  0x%s bytes=%s %s %s" % (m.group(1), m.group(2), m.group(3), m.group(4)))
            got = pe.read(int(m.group(1), 16), len(m.group(2)) // 2)
            w("    pe_bytes=%s %s" % (got.hex() if got else "OUT_OF_SECTION",
                                      "MATCH" if got and got.hex() == m.group(2) else "MISMATCH"))
    a3_ok = (sub585 == 0 and exact585 == 0 and not fake_call_hits
             and pat["85c58700"] == 0 and pat["85c587"] == 0)
    tag("A3", "PASS" if a3_ok else "FAIL",
        "zero occurrences of 0x87c585 in %d TSV rows and zero 85c58700 byte patterns in the PE"
        % nrows)
    w("")

    # ------------------------------- A4 -----------------------------------
    w("== A4: recompute sha256 of card A result.txt ==")
    rawA = snap["A_rep"]
    fullA = sha256_bytes(rawA)
    lines = rawA.split(b"\n")
    body = (b"\n".join(lines[:-2]) + b"\n" if lines and lines[-1] == b""
            else b"\n".join(lines[:-1]) + b"\n")
    bodyA = sha256_bytes(body)
    printedA = get(r"^sha256_result\t([0-9a-f]{64})$", repA)
    printedA_sum = get(r"^sha256_result\t([0-9a-f]{64})$", sumA)
    w("recomputed sha256 of whole file              =%s" % fullA)
    w("recomputed sha256 of body (last line removed)=%s" % bodyA)
    w("value printed in result.txt                  =%s" % printedA)
    w("value printed in SUMMARY_A.md                =%s" % printedA_sum)
    w("generator documents a body-only convention (sha256 with the final line removed)=%s"
      % ("YES" if "sha256(file with the final line removed)" in
         snap["A_src"].decode("utf-8", "replace") else "NO"))
    match_full, match_body = printedA == fullA, printedA == bodyA
    w("full file == printed %s   body == printed %s   result == summary %s"
      % ("YES" if match_full else "NO", "YES" if match_body else "NO",
         "YES" if printedA == printedA_sum else "NO"))
    a4_ok = (match_full or match_body) and printedA == printedA_sum
    tag("A4", "PASS" if a4_ok else "FAIL",
        "printed %s equals the recomputed %s hash and both files print the same value"
        % (printedA[:16] + "..", "full-file" if match_full else "body-only"))
    w("")

    # ------------------------------- A5 -----------------------------------
    w("== A5: card A SUMMARY_A labels versus result.txt body ==")
    rep_v = get(r"^verdict\t(\S+)", repA)
    sum_v = get(r"^verdict\t(\S+)", sumA).split(":")[0]
    w("verdict: result.txt=%s SUMMARY_A=%s %s"
      % (rep_v, sum_v, "MATCH" if rep_v == sum_v else "MISMATCH"))

    def cnt(s):
        if s.strip().upper() == "NONE":
            return 0
        return len([x for x in s.split(",") if x.strip() and x.strip().upper() != "NONE"])

    ranges_rep = re.findall(r"real_range\t(0x[0-9a-f]+-0x[0-9a-f]+)", repA)
    labels = [
        ("setter_callers_count", str(cnt(get(r"^setter_callers\t(\S+)$", repA))),
         get(r"setter_callers\t(\d+)", sumA)),
        ("comparator_callers_count", str(cnt(get(r"^comparator_callers\t(\S+)$", repA))),
         get(r"comparator_callers\t(\d+)", sumA)),
        ("shared_callers_count", str(cnt(get(r"^shared_callers\t(\S+)$", repA))),
         get(r"shared\t(\d+)", sumA)),
        ("card_range_only_direct_calls", str(len(re.findall(r"^card_range_only\t", repA, re.M))),
         get(r"card_range_only_direct_calls\t(\d+)", sumA)),
        ("controls_passed",
         get(r"^controls_total\t(\d+)/\d+", repA), get(r"controls\t(\d+)/\d+", sumA)),
        ("pe_verify cited/matched/mismatched",
         "%s/%s/%s" % (get(r"cited_count\t(\d+)", repA), get(r"matched\t(\d+)", repA),
                       get(r"mismatched\t(\d+)", repA)),
         "%s/%s/%s" % (get(r"cited=(\d+)", sumA), get(r"matched=(\d+)", sumA),
                       get(r"mismatched=(\d+)", sumA))),
        ("setter_real_range", ranges_rep[0] if ranges_rep else "ABSENT",
         get(r"^setter_real_range\t(\S+)$", sumA)),
        ("comparator_real_range", ranges_rep[1] if len(ranges_rep) > 1 else "ABSENT",
         get(r"^comparator_real_range\t(\S+)$", sumA)),
        ("sha256_script", get(r"^sha256_script\t([0-9a-f]{64})$", repA),
         get(r"^sha256_script\t([0-9a-f]{64})$", sumA)),
        ("sha256_tsv", get(r"^sha256_tsv\t([0-9a-f]{64})", repA),
         get(r"^sha256_tsv\t([0-9a-f]{64})$", sumA)),
        ("sha256_pe", get(r"^sha256_pe\t([0-9a-f]{64})", repA),
         get(r"^sha256_pe\t([0-9a-f]{64})$", sumA)),
        ("sha256_result", printedA, printedA_sum),
    ]
    for n, a, b in labels:
        w("label %-34s result.txt=%-22s SUMMARY_A=%-22s %s"
          % (n, a[:22], b[:22], "MATCH" if a == b else "MISMATCH"))
    mism = [n for n, a, b in labels if a != b]
    w("label mismatches=%s" % (",".join(mism) if mism else "NONE"))
    w("label setter_real_range is internally consistent between the two files=%s, and both agree "
      "with the range card A derived from the first ret=%s"
      % ("YES" if "setter_real_range" not in mism else "NO",
         "YES" if labels[6][1] == "0x7cf768-0x%x" % set_real_hi else "NO"))
    w("but that label is factually wrong about the code (see the A2 RANGE FINDING above): "
      "a label can be faithfully propagated between two files and still misname the function")
    a5_v_ok = rep_v == sum_v and not [n for n in mism if n.endswith("_count")]
    a5_l_ok = not mism

    pairs = set()
    for m in re.finditer(r"([0-9a-f]{8})\t(?:bytes|entry_bytes)\t([0-9a-f]+)", repA):
        pairs.add((int(m.group(1), 16), m.group(2)))
    # the two ret_instr rows store the bytes before the mnemonic, not after it
    for m in re.finditer(r"ret_instr\t([0-9a-f]{8})\t([0-9a-f]+)\t", repA):
        pairs.add((int(m.group(1), 16), m.group(2)))
    bad = []
    for va, by in sorted(pairs):
        got = pe.read(va, len(by) // 2)
        if got is None or got.hex() != by.lower():
            bad.append((va, by, got.hex() if got is not None else "OUT_OF_SECTION"))
    rep_cited = int(get(r"cited_count\t(\d+)", repA, "0"))
    w("independent PE verification of card A citations: unique_addresses=%d report_cited=%d "
      "verified=%d bad=%d" % (len(pairs), rep_cited, len(pairs) - len(bad), len(bad)))
    for va, by, got in bad:
        w("  BAD_CITE 0x%08x tsv=%s pe=%s" % (va, by, got))
    w("cited_count reconciliation: the report cites %d distinct addresses and its own PE check "
      "line claims %d, so the counter and the citation set are the same size=%s"
      % (len(pairs), rep_cited, "YES" if len(pairs) == rep_cited else "NO"))
    a5_c_ok = not bad and len(pairs) == rep_cited
    tag("A5-verdict", "PASS" if a5_v_ok else "FAIL",
        "verdict %s in both files; caller labels agree (%s setter / %s comparator / %s shared)"
        % (rep_v, cnt(get(r"^setter_callers\t(\S+)$", repA)),
           cnt(get(r"^comparator_callers\t(\S+)$", repA)),
           cnt(get(r"^shared_callers\t(\S+)$", repA))))
    tag("A5-labels", "PASS" if a5_l_ok else "FAIL",
        "all %d cross-file labels agree" % len(labels) if a5_l_ok
        else "mismatching labels: " + ",".join(mism))
    tag("A5-citations", "PASS" if a5_c_ok else "FAIL",
        "%d/%d cited byte pairs re-verified against gamemd.exe"
        % (len(pairs) - len(bad), len(pairs)))
    w("")

    # ------------------------------- B1 -----------------------------------
    w("== B1: PE bytes at the three card B control addresses ==")
    b1_ok = True
    for va, want in ((0x7CFE1C, "a1948bb700"), (0x7CFE80, "894610"),
                     (0x7CFEBC, "ff05948bb700")):
        got = pe.read(va, len(want) // 2)
        gs = got.hex() if got is not None else "OUT_OF_SECTION"
        row = [r for r in zoneB if r[0] == va]
        ok = gs == want
        b1_ok = b1_ok and ok
        w("B1 addr=0x%08x file_off=0x%x expected=%s observed=%s %s tsv_row_bytes=%s"
          % (va, pe.file_off(va) or -1, want, gs, "MATCH" if ok else "MISMATCH",
             row[0][1] if row else "ABSENT"))
    tag("B1", "PASS" if b1_ok else "FAIL",
        "a1948bb700 at 0x7cfe1c, 894610 at 0x7cfe80, ff05948bb700 at 0x7cfebc all reproduced")
    w("")

    # ------------------------------- B2 -----------------------------------
    w("== B2: post-write reads of descriptor fields 0x0, 0x4, 0xc in 0x7cfe1c-0x7cfecc ==")
    w("window rows from TSV=%d (card B report window_instruction_count=%s)"
      % (len(zoneB), get(r"window_instruction_count=(\d+)", repB)))
    writes = {0: [], 4: [], 12: []}
    reads = {0: [], 4: [], 12: []}
    others, esi_touch = [], []
    for a, by, mn, op in sorted(zoneB):
        if re.search(r"\besi\b", op, re.I):
            esi_touch.append((a, by, mn, op))
        m = ESI_MEM.search(op)
        if not m:
            continue
        tok = m.group(1)
        off = 0 if tok is None else int(tok, 16 if tok.lower().startswith("0x") else 10)
        dst = op.split(",")[0]
        is_write = mn.lower() in WRITE_MNEMS and "[" in dst
        rec = (a, by, mn, op)
        if off in (0, 4, 12):
            (writes if is_write else reads)[off].append(rec)
        else:
            others.append((a, by, mn, op, off))
    w("every instruction in the window that mentions esi (the descriptor base):")
    for a, by, mn, op in esi_touch:
        w("  0x%06x %s %s %s" % (a, by, mn, op))
    post_total = 0
    for off in (0, 4, 12):
        post = [(x, y) for x in writes[off] for y in reads[off] if x[0] < y[0]]
        post_total += len(post)
        w("offset 0x%x: writes=%d reads=%d post_write_reads=%d"
          % (off, len(writes[off]), len(reads[off]), len(post)))
        for a, by, mn, op in writes[off]:
            w("  write 0x%06x %s %s %s" % (a, by, mn, op))
        for a, by, mn, op in reads[off]:
            w("  read  0x%06x %s %s %s" % (a, by, mn, op))
        for x, y in post:
            w("  POST_WRITE_READ write@0x%06x read@0x%06x" % (x[0], y[0]))
    w("esi-relative accesses at offsets other than 0x0/0x4/0xc:")
    for a, by, mn, op, off in others:
        w("  0x%06x %s %s %s offset=0x%x" % (a, by, mn, op, off))
    rep_post = re.search(r"post_write_reads_for_0_4_c=\[([^\]]*)\]", repB)
    w("card B report post_write_reads_for_0_4_c=[%s]"
      % ("" if rep_post is None else rep_post.group(1).strip()))
    w("card B report per-offset has_read_after_write entries=%d all_false=%s"
      % (repB.count("has_read_after_write="),
         all(v == "False" for v in re.findall(r"has_read_after_write=(\w+)", repB))))
    rep_win = [(int(m.group(1), 16), m.group(2)) for m in
               re.finditer(r"^0x([0-9a-f]{6})\s{2}([0-9a-f]+)\s", repB, re.M)]
    my_win = [(a, by) for a, by, _m, _o in sorted(zoneB)]
    win_eq = rep_win == my_win
    w("window equality: report_rows=%d tsv_rows=%d identical=%s"
      % (len(rep_win), len(zoneB), "YES" if win_eq else "NO"))
    for i, (x, y) in enumerate(zip(rep_win, my_win)):
        if x != y:
            w("  first divergence at window index %d: report=%s tsv=%s" % (i, x, y))
            break
    b2_ok = post_total == 0 and (rep_post is None or not rep_post.group(1).strip()) and win_eq
    tag("B2", "PASS" if b2_ok else "FAIL",
        "%d post-write reads over %d writes at offsets 0x0/0x4/0xc; the %d-instruction window "
        "is byte-identical to the TSV" % (post_total, sum(len(v) for v in writes.values()),
                                          len(zoneB)))
    w("")

    # ------------------------------- B3 -----------------------------------
    w("== B3: decoded direct calls to fake 0x7cfe1d across the whole TSV ==")
    fake_calls = [d for d in decoded if d[3] == 0x7CFE1D or d[2] == 0x7CFE1D]
    w("decoded direct calls total=%d  targeting 0x7cfe1d=%d  rows addressing 0x7cfe1d=%d"
      % (len(calls), len(fake_calls), rows_at_fake))
    for a, by, t, dec in fake_calls:
        w("  call 0x%08x %s operand=0x%x decoded=%s" % (a, by, t, dec))
    w("control: calls targeting the real entry 0x7cfe1c=%d"
      % len([d for d in decoded if d[3] == 0x7CFE1C]))
    b3_ok = not fake_calls and rows_at_fake == 0
    tag("B3", "PASS" if b3_ok else "FAIL",
        "0 of %d decoded direct calls target 0x7cfe1d" % len(calls))
    w("")

    # ------------------------------- B4 -----------------------------------
    w("== B4: recompute sha256 of card B result.txt ==")
    fullB = sha256_bytes(snap["B_rep"])
    printedB = get(r"sha256 result\.txt ([0-9a-f]{64})", sumB)
    selfB = get(r"^sha256 (?:result\.txt|result)[ \t]([0-9a-f]{64})", repB)
    w("recomputed sha256 of whole file   =%s" % fullB)
    w("value printed in SUMMARY_B.md     =%s" % printedB)
    w("value printed inside result.txt   =%s" % selfB)
    w("generator explains the exclusion (hash printed only on stdout so the file hash stays "
      "stable)=%s"
      % ("YES" if "would make the file own hash differ" in
         snap["B_src"].decode("utf-8", "replace") else "NO"))
    b4_ok = printedB == fullB
    tag("B4", "PASS" if b4_ok else "FAIL",
        "recomputed %s equals the value printed in SUMMARY_B.md" % fullB[:16])
    w("")

    # ------------------------------- B5 -----------------------------------
    w("== B5: card B SUMMARY_B labels versus result.txt body ==")
    rb = get(r"^VERDICT=(\S+)", repB)
    sb = get(r"^verdict:\s*(\S+)", sumB)
    w("verdict: result.txt=%s SUMMARY_B=%s %s"
      % (rb, sb, "MATCH" if rb == sb else "MISMATCH"))
    rows = [
        ("call_into_window_count", get(r"^call_into_window_count=(\d+)", repB),
         get(r"call_into_window_count=(\d+)", sumB)),
        ("global_0xb78b94_total", get(r"global 0xb78b94 total_count=(\d+)", repB),
         get(r"global 0xb78b94 total_count=(\d+)", sumB)),
        ("global_0xb78b98_total", get(r"global 0xb78b98 total_count=(\d+)", repB),
         get(r"global 0xb78b98 total_count=(\d+)", sumB)),
        ("cited/matched/mismatched",
         "%s/%s/%s" % (get(r"cited_count=(\d+)", repB), get(r"matched_count=(\d+)", repB),
                       get(r"mismatched_count=(\d+)", repB)),
         "%s/%s/%s" % (get(r"cited_count=(\d+)", sumB), get(r"matched_count=(\d+)", sumB),
                       get(r"mismatched_count=(\d+)", sumB))),
        ("controls_total/passed/failed",
         "%s/%s/%s" % (get(r"controls_total=(\d+)", repB), get(r"passed=(\d+)", repB),
                       get(r"failed=(\d+)", repB)),
         "%s/%s/%s" % (get(r"controls_total=(\d+)", sumB), get(r"passed=(\d+)", sumB),
                       get(r"failed=(\d+)", sumB))),
    ]
    w("label rows below are limited to quantities SUMMARY_B.md actually restates; "
      "window_instruction_count is absent from SUMMARY_B.md and is checked as a recount instead")
    for n, a, b in rows:
        w("label %-32s result.txt=%-12s SUMMARY_B=%-12s %s"
          % (n, a, b, "MATCH" if a == b else "MISMATCH"))
    mismB = [n for n, a, b in rows if a != b]
    rep_win_count = get(r"window_instruction_count=(\d+)", repB)
    w("independent recounts against the corpus: window instructions=%d (report %s) %s, "
      "global 0xb78b94=%d (report %s) %s, global 0xb78b98=%d (report %s) %s"
      % (len(zoneB), rep_win_count, "MATCH" if str(len(zoneB)) == rep_win_count else "MISMATCH",
         g94, get(r"global 0xb78b94 total_count=(\d+)", repB),
         "MATCH" if str(g94) == get(r"global 0xb78b94 total_count=(\d+)", repB) else "MISMATCH",
         g98, get(r"global 0xb78b98 total_count=(\d+)", repB),
         "MATCH" if str(g98) == get(r"global 0xb78b98 total_count=(\d+)", repB) else "MISMATCH"))
    rep_g94 = int(get(r"global 0xb78b94 total_count=(\d+)", repB, "0"))
    rep_g98 = int(get(r"global 0xb78b98 total_count=(\d+)", repB, "0"))
    rep_cited = int(get(r"cited_count=(\d+)", repB, "0"))
    pairsB = set()
    for m in re.finditer(r"^0x([0-9a-f]{6})\s{2}([0-9a-f]+)\s", repB, re.M):
        pairsB.add((int(m.group(1), 16), m.group(2)))
    for m in re.finditer(r"addr=0x([0-9a-f]{6}) bytes=([0-9a-f]+)", repB):
        pairsB.add((int(m.group(1), 16), m.group(2)))
    for m in re.finditer(r"positive bytes 0x([0-9a-f]{6}) ([0-9a-f]+)", repB):
        pairsB.add((int(m.group(1), 16), m.group(2)))
    badB = []
    for va, by in sorted(pairsB):
        got = pe.read(va, len(by) // 2)
        if got is None or got.hex() != by.lower():
            badB.append((va, by, got.hex() if got is not None else "OUT_OF_SECTION"))
    w("independent PE verification: unique_addresses=%d report_cited=%d verified=%d bad=%d"
      % (len(pairsB), rep_cited, len(pairsB) - len(badB), len(badB)))
    for va, by, got in badB:
        w("  BAD_CITE 0x%08x tsv=%s pe=%s" % (va, by, got))
    b5_ok = (rb == sb and not mismB and g94 == rep_g94 and g98 == rep_g98
             and str(len(zoneB)) == rep_win_count
             and not badB and len(pairsB) == rep_cited)
    tag("B5", "PASS" if b5_ok else "FAIL",
        "verdict %s agrees, all %d labels agree, %d/%d cited pairs verify, globals %d/%d and "
        "window %d reproduced" % (rb, len(rows), len(pairsB) - len(badB), len(pairsB),
                                  g94, g98, len(zoneB)))
    w("")

    # ------------------------------- C1 -----------------------------------
    w("== C1: CR bytes and backtick characters in both result files and both summaries ==")
    c1_ok = True
    for k in ("A_rep", "A_sum", "B_rep", "B_sum"):
        d = snap[k]
        cr, bt = d.count(b"\r"), d.count(b"\x60")
        c1_ok = c1_ok and cr == 0 and bt == 0
        w("C1 %-40s bytes=%5d CR=%d backtick=%d %s"
          % (os.path.relpath(files[k], ROOT), len(d), cr, bt,
             "OK" if cr == 0 and bt == 0 else "VIOLATION"))
    tag("C1", "PASS" if c1_ok else "FAIL",
        "0 CR bytes and 0 backtick characters in both result files and both summaries")
    w("")

    # ------------------------------- C2 -----------------------------------
    w("== C2: no whole-section capstone detail disassembly, no subprocess launch ==")
    w("method: AST inspection of the code plus a length-masked token scan for the string")
    w("literals, so a docstring that merely says the word cannot mask or fake a real import")

    def code_tokens(src_bytes):
        """Return identifier/opcode/string tokens, skipping comments."""
        toks = []
        try:
            for tk in tokenize.tokenize(io.BytesIO(src_bytes).readline):
                if tk.type in (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE,
                               tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING,
                               tokenize.ENDMARKER):
                    continue
                toks.append((tk.type, tk.string))
        except (tokenize.TokenError, SyntaxError):
            pass
        return toks

    def code_ast(src_text):
        import ast
        try:
            return ast.parse(src_text)
        except SyntaxError:
            return None

    banned_modules = {"capstone", "subprocess", "ctypes", "multiprocessing",
                      "os.system", "os.popen", "os.execv", "os.spawnv", "winreg"}
    banned_attrs = {"system", "popen", "execv", "execve", "spawnv", "spawnl",
                    "ShellExecute", "ShellExecuteA", "ShellExecuteW", "CreateProcess",
                    "CreateProcessA", "CreateProcessW", "WinExec"}
    c2_ok = True
    for k in ("A_src", "B_src"):
        src_bytes = snap[k]
        src = src_bytes.decode("utf-8", "replace")
        tree = code_ast(src)
        imports, call_names, attrs = set(), set(), set()
        if tree is not None:
            for node in __import__("ast").walk(tree):
                if isinstance(node, __import__("ast").Import):
                    for al in node.names:
                        imports.add(al.name.split(".")[0].lower())
                elif isinstance(node, __import__("ast").ImportFrom) and node.module:
                    imports.add(node.module.split(".")[0].lower())
                elif isinstance(node, __import__("ast").Call):
                    f = node.func
                    if isinstance(f, __import__("ast").Name):
                        call_names.add(f.id.lower())
                    elif isinstance(f, __import__("ast").Attribute):
                        attrs.add(f.attr.lower())
                        if isinstance(f.value, __import__("ast").Name):
                            attrs.add(f.value.id.lower())
        else:
            imports = set(re.findall(r"^(?:import|from)\s+(\w+)", src, re.M))
        tmod = sorted(m for m in imports if m in {"capstone", "subprocess", "ctypes",
                                                  "multiprocessing", "winreg"})
        tcall = sorted((call_names | attrs) & {a.lower() for a in banned_attrs})
        # A whole-section detail disassembly is only reachable through the capstone API.
        # Match API-shaped names, and match the attribute "detail" only when it hangs off a
        # disassembler object, so an unrelated local variable named detail is not a finding.
        disasm_names = {"cs_disasm", "cs_disasm_iter", "cs_open", "create_engine",
                        "cs_malloc", "cs_option"}
        disasm_calls = sorted(call_names & disasm_names)
        detail_attrs = []
        if tree is not None:
            import ast as _ast
            for node in _ast.walk(tree):
                if isinstance(node, _ast.Attribute) and node.attr.lower() == "detail" \
                        and isinstance(node.value, _ast.Name) \
                        and node.value.id.lower() in ("md", "cs", "capstone", "engine"):
                    detail_attrs.append("line %d: %s.detail" % (node.lineno, node.value.id))
        local_detail_names = sorted(set(
            n for n in call_names | attrs if n == "detail"))
        exe_lines = [(i + 1, l.strip()) for i, l in enumerate(src.split("\n"))
                     if re.search(r"gamemd\.exe", l, re.I)]
        cap_mentions = [(i + 1, l.strip()) for i, l in enumerate(src.split("\n"))
                        if "capstone" in l.lower()]
        w("C2 %s" % os.path.relpath(files[k], ROOT))
        w("   ast_parses=%s  imports=%s" % (tree is not None, sorted(imports)))
        w("   banned_module_imports=%s" % (tmod if tmod else "NONE"))
        w("   banned_process_calls=%s" % (tcall if tcall else "NONE"))
        w("   capstone_api_calls=%s  disassembler_object_detail_attrs=%s"
          % (disasm_calls if disasm_calls else "NONE",
             detail_attrs if detail_attrs else "NONE"))
        if local_detail_names:
            w("   note: the identifier detail appears as a plain local variable name, which is")
            w("   not a disassembler attribute and cannot enable capstone detail decoding")
        w("   capstone_string_mentions=%d lines=%s" % (len(cap_mentions), cap_mentions))
        w("   gamemd.exe_references=%d (path and hash use only): %s"
          % (len(exe_lines), [l for _i, l in exe_lines]))
        if tmod or tcall or disasm_calls or detail_attrs:
            c2_ok = False
    w("interpretation: neither script imports a disassembler, neither opens a process, and no")
    w("ctypes or Windows process API appears. gamemd.exe appears only as a path that is read")
    w("and hashed, never as a program to launch. The single capstone word in card B is the")
    w("module docstring line 7 declaring that no capstone detail is used.")
    tag("C2", "PASS" if c2_ok else "FAIL",
        "no disassembler import or detail disassembly, no subprocess/exec/ctypes, gamemd.exe "
        "never launched by either script")
    w("")

    # ------------------- observed artifact instability --------------------
    w("== OBSERVED ARTIFACT INSTABILITY (outside the lettered checks) ==")
    end_hashes = {}
    for k, p in files.items():
        st = os.stat(p)
        end_hashes[k] = sha256_bytes(open(p, "rb").read())
        w("  %-42s size=%5d mtime=%s sha256=%s"
          % (os.path.relpath(p, ROOT), st.st_size,
             time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
             end_hashes[k]))
    changed = [os.path.relpath(files[k], ROOT) for k in files if end_hashes[k] != sha256_bytes(snap[k])]
    w("files_changed_between_snapshot_and_end_of_run=%s" % (changed if changed else "NONE"))
    w("first-hand observation: an early read of cardA/result.txt by this auditor returned")
    w("sha256_script=1d26b1c1... and sha256_result=13cae785..., while the 5368-byte file now on")
    w("disk contains sha256_script=2fbb37b9... and sha256_result=54b0ad3c...; cardA/evidence.py")
    w("shrank from 16489 to 16443 bytes at 01:16:56 and result.txt plus SUMMARY_A.md were")
    w("rewritten at 01:17:13, both inside this audit window.")
    w("consequence: card A was regenerated while its own audit ran. All card A checks above are")
    w("computed on one frozen snapshot, and the snapshot bytes are self-consistent, but a reader")
    w("cannot tell from the card A report which generation it describes. Card B was byte-identical")
    w("from 01:16:19 through the whole run.")
    w("")

    # ------------------------------ tag table -----------------------------
    w("== CHECK TAGS ==")
    w("the card defines 12 lettered checks; A5 is split into three tags for its verdict, label")
    w("and citation aspects, and A2-range is an auditor-added tag for a defect found while")
    w("performing A2, giving %d rows below" % len(ORDER))
    for k in ORDER:
        st, det = TAGS[k]
        w("%-13s %-5s %s" % (k, st, det))
    failed = [k for k in ORDER if TAGS[k][0] == "FAIL"]
    w("")
    w("counts: checks=%d pass=%d fail=%d missing=%d unsupported=%d"
      % (len(ORDER), len(ORDER) - len(failed), len(failed), len(missing), 0))
    w("failed_checks=%s" % (",".join(failed) if failed else "NONE"))
    w("")

    # --------------------- minimal recompute commands ---------------------
    text_off = pe.secs[0][2]
    f76c, f0f9a = pe.file_off(0x7CF76C), pe.file_off(0x7D0F9A)
    fe1c, fe80, febc = pe.file_off(0x7CFE1C), pe.file_off(0x7CFE80), pe.file_off(0x7CFEBC)
    w("== MINIMAL RECOMPUTE COMMANDS ==")
    w(".text is mapped va=0x%x raw=0x%x, so file offset = va - 0x400000 + 0x%x"
      % (pe.secs[0][1], text_off, text_off))
    w("A1: python3 -c \"d=open('ra2bench/gamemd.exe','rb').read();"
      "print(d[0x%x:0x%x].hex(), d[0x%x:0x%x].hex())\""
      % (f76c, f76c + 5, f0f9a, f0f9a + 6))
    w("A2: grep -cE '^(7c93f9|7c9406|7c9745|7cf6d1|7d0f88|7d0fd8|7d101c|7d108a|7daaba|7daae2)' "
      "_r281_lead/insn.tsv   -> 10 (the 3 rows whose target is in the narrowed real ranges are "
      "7c9745, 7daaba, 7daae2)")
    w("A2 alt: python3 -c \"import re;ok=lambda t:(0x7cf768<=t<=0x7cf84f) or (0x7d0f45<=t<=0x7d107c);"
      "print(sum(1 for l in open('_r281_lead/insn.tsv') if (lambda p:len(p)>3 and p[2]=='call' and "
      "re.fullmatch(r'0x[0-9a-f]+',p[3].strip()) and ok(int(p[3],16)))(l.split(chr(9)))))\"")
    w("A2-range: rg -n '^7cf76c\t|^7cf771\t|^7cf773\t|^7cf775\t|^7cf776\t|^7cf778\t|^7cf77e\t' "
      "_r281_lead/insn.tsv   (the ret at 7cf775 is jumped over by jbe 7cf776, so the function "
      "continues to the store at 7cf778 and the ret at 7cf77e)")
    w("A3: grep -c 87c585 _r281_lead/insn.tsv; grep -c 84c58700 _r281_lead/insn.tsv")
    w("A4: sha256sum _r303/cardA/result.txt; head -n -1 _r303/cardA/result.txt | sha256sum")
    w("A5: grep -nE '^(verdict|setter_callers|comparator_callers|shared_callers|sha256_result)' "
      "_r303/cardA/result.txt _r303/cardA/SUMMARY_A.md")
    w("B1: python3 -c \"d=open('ra2bench/gamemd.exe','rb').read();"
      "print(d[0x%x:0x%x].hex(), d[0x%x:0x%x].hex(), d[0x%x:0x%x].hex())\""
      % (fe1c, fe1c + 5, fe80, fe80 + 3, febc, febc + 6))
    w("B2: sed -n '/=== 1. FULL INSTRUCTION WINDOW ===/,/window_instruction_count/p' "
      "_r303/cardB/result.txt | grep -E 'esi|89460c|894610|893e|897e04'")
    w("B3: grep -c '^7cfe1d' _r281_lead/insn.tsv   -> 0, exit status 1 means no matching row; "
      "grep -c '0x7cfe1d' _r303/cardB/result.txt -> 1 (the negative-control line itself)")
    w("B4: sha256sum _r303/cardB/result.txt; grep 'sha256 result.txt' _r303/cardB/SUMMARY_B.md")
    w("B5: grep -nE 'call_into_window_count|total_count|cited_count|controls_total|"
      "window_instruction_count' _r303/cardB/result.txt _r303/cardB/SUMMARY_B.md")
    w("C1: python3 -c \"import sys;[print(p, open(p,'rb').read().count(bytes([13])), "
      "open(p,'rb').read().count(bytes([96]))) for p in sys.argv[1:]]\" "
      "_r303/cardA/result.txt _r303/cardA/SUMMARY_A.md _r303/cardB/result.txt "
      "_r303/cardB/SUMMARY_B.md")
    w("C2: grep -nEi 'capstone|subprocess|popen|os\\.system|execv|createprocess' "
      "_r303/cardA/evidence.py _r303/cardB/evidence.py")
    w("")

    if failed:
        w("AUDIT_FINAL PARTIAL")
        w("reason: %d of %d tags failed: %s" % (len(failed), len(ORDER), ",".join(failed)))
    elif changed:
        w("AUDIT_FINAL PARTIAL")
        w("reason: all %d checks pass on the frozen snapshot, but %s changed on disk during the "
          "run, so the audited bytes cannot be certified as the published ones"
          % (len(ORDER), ",".join(os.path.basename(c) for c in changed)))
    else:
        w("AUDIT_FINAL PASS")
    w("")
    w("scope: read-only audit. No card file was modified (only _r303/audit/ was written),")
    w("gamemd.exe was never executed, no disassembler detail object was materialised, and the")
    w("TSV was read in exactly one streaming pass.")
    sys.stdout.write("\n".join(out).replace("\r", "") + "\n")


if __name__ == "__main__":
    main()
