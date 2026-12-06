#!/usr/bin/env python3
"""R303 Card A: static byte evidence for callers of the 0x87c584 setter/comparator.

Streams _r281_lead/insn.tsv exactly once into a compact row-index view (no
detail-capable disassembler), derives function ranges from the first ret after
each entry, collects direct calls into those ranges, enclosing entries, guards,
indirect calls inside the ranges, PE verification, and controls.

Outputs (LF-only, zero backticks):
  _r303/cardA/result.txt
  _r303/cardA/SUMMARY_A.md
"""

import hashlib
import os
import re
import struct

TSV = "_r281_lead/insn.tsv"
PE = "ra2bench/gamemd.exe"
SELF = os.path.abspath(__file__)
RESULT = "_r303/cardA/result.txt"
SUMMARY = "_r303/cardA/SUMMARY_A.md"

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
EXPECTED_IMAGEBASE = 0x400000

SETTER_ENTRY = 0x7CF768
COMP_ENTRY = 0x7D0F45
CARD_SETTER_END = 0x7CF84F
CARD_COMP_END = 0x7D107C
SHARED_ADDR = 0x87C584
FAKE_ADDR = 0x87C585

HEX_OPERAND = re.compile(r"^0x[0-9a-fA-F]+$")
REG32 = re.compile(r"^(e(?:ax|bx|cx|dx|si|di|bp|sp))$", re.I)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Row:
    __slots__ = ("a", "b", "m", "o", "line")

    def __init__(self, a, b, m, o, line):
        self.a, self.b, self.m, self.o, self.line = a, b, m, o, line


class MinimalPE:
    def __init__(self, path):
        with open(path, "rb") as f:
            head = f.read(0x1000)
        if head[:2] != b"MZ":
            raise ValueError("missing MZ")
        pe_off = struct.unpack_from("<I", head, 0x3C)[0]
        if head[pe_off:pe_off + 4] != b"PE\0\0":
            raise ValueError("missing PE signature")
        coff = pe_off + 4
        nsec = struct.unpack_from("<H", head, coff + 2)[0]
        opt_size = struct.unpack_from("<H", head, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", head, opt)[0]
        if magic == 0x10B:
            image_base = struct.unpack_from("<I", head, opt + 28)[0]
        elif magic == 0x20B:
            image_base = struct.unpack_from("<Q", head, opt + 24)[0]
        else:
            raise ValueError("bad magic 0x%x" % magic)
        self.image_base = image_base
        self.sections = []
        p = opt + opt_size
        for _ in range(nsec):
            name = head[p:p + 8].rstrip(b"\0").decode("ascii", "replace")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", head, p + 8)
            self.sections.append((image_base + vaddr, image_base + vaddr + max(vsize, rsize) - 1,
                                  rptr, rsize, name))
            p += 40
        self._f = open(path, "rb")

    def read_va(self, va, nbytes):
        for lo, hi, rptr, rsize, _ in self.sections:
            if lo <= va <= hi:
                off = rptr + (va - lo)
                if off + nbytes <= rptr + rsize:
                    self._f.seek(off)
                    return self._f.read(nbytes)
        return None


def scan_tsv(path):
    by_addr = {}
    abs_ops = {}
    nrows = 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            nrows += 1
            line = raw.rstrip("\n")
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            try:
                a = int(parts[0], 16)
            except ValueError:
                continue
            b, m, o = parts[1], parts[2], parts[3]
            by_addr[a] = Row(a, b, m, o, line)
            if HEX_OPERAND.match(o):
                t = int(o, 16)
                abs_ops[t] = abs_ops.get(t, 0) + 1
    return by_addr, abs_ops, nrows


def first_ret(by_addr, start, end):
    for a in sorted(k for k in by_addr if start <= k <= end):
        if by_addr[a].m.lower().startswith("ret"):
            return by_addr[a]
    return None


def enclosing_entry(by_addr, call_addr, low, high):
    """Nearest preceding function entry from the closest ret boundary.

    Walk backward to the nearest ret before call_addr, then take the first
    prologue instruction after that ret: push r32, or xor r32,r32 followed by
    push (a common tiny-function prologue in this corpus).
    """
    addrs = [a for a in by_addr if low <= a <= high and a < call_addr]
    if not addrs:
        return None
    addrs.sort()
    ret_idx = None
    for i in range(len(addrs) - 1, -1, -1):
        if by_addr[addrs[i]].m.lower().startswith("ret"):
            ret_idx = i
            break
    start = ret_idx + 1 if ret_idx is not None else 0
    for i in range(start, len(addrs)):
        a = addrs[i]
        r = by_addr[a]
        if r.m.lower() == "push" and REG32.match(r.o):
            return r
        if (r.m.lower() == "xor" and re.match(r"^\w+, \w+$", r.o)
                and i + 1 < len(addrs)):
            nxt = by_addr[addrs[i + 1]]
            if nxt.m.lower() == "push" and nxt.a == a + 2:
                return r
    return by_addr[addrs[start]] if start < len(addrs) else None


def guards(by_addr, entry, call):
    return [by_addr[a] for a in sorted(k for k in by_addr if entry <= k <= call)
            if by_addr[a].m.lower() in ("cmp", "test")]


def fmt(r):
    return "%s\t%s\t%s\t%s" % ("%08x" % r.a, r.b, r.m, r.o)


SHARED_REFS = (0x7C9473, 0x7CF762, 0x7CF778, 0x7D0F9A, 0x7D339B)


def main():
    out = []
    w = out.append
    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    self_sha = sha256_file(SELF)
    cited = {}

    def cite(r):
        cited[r.a] = r.b

    w("R303 CARD A - STATIC BYTE EVIDENCE")
    w("generator\t" + SELF)
    w("sha256_script\t" + self_sha)
    w("sha256_tsv\t" + tsv_sha + "\texpected\t" + EXPECTED_TSV_SHA +
      ("\tPASS" if tsv_sha == EXPECTED_TSV_SHA else "\tFAIL"))
    w("sha256_pe\t" + pe_sha + "\texpected\t" + EXPECTED_PE_SHA +
      ("\tPASS" if pe_sha == EXPECTED_PE_SHA else "\tFAIL"))

    by_addr, abs_ops, nrows = scan_tsv(TSV)
    w("tsv_rows\t%d\texpected\t%d\t%s" % (nrows, EXPECTED_ROWS,
      "PASS" if nrows == EXPECTED_ROWS else "FAIL"))
    w("tsv_stream_count\t1")

    pe = MinimalPE(PE)
    w("pe_imagebase\t0x%x\texpected\t0x%x\t%s" % (pe.image_base, EXPECTED_IMAGEBASE,
      "PASS" if pe.image_base == EXPECTED_IMAGEBASE else "FAIL"))
    w("pe_sections\t" + ";".join("%s:0x%x-0x%x" % (nm, lo, hi)
                                for lo, hi, _p, _s, nm in pe.sections))

    # requirement 1: first ret -> real function ranges
    w("")
    w("== FUNCTION RANGES (first ret) ==")
    ranges = {}
    for label, entry, card_end in (("SETTER", SETTER_ENTRY, CARD_SETTER_END),
                                   ("COMPARATOR", COMP_ENTRY, CARD_COMP_END)):
        r = first_ret(by_addr, entry, card_end)
        w("%s\tcard_range\t0x%x-0x%x\tentry\t0x%x" % (label, entry, card_end, entry))
        if r is None:
            w("%s\tNO_RET_FOUND" % label)
            continue
        ranges[label] = (entry, r.a)
        w("%s\tfirst_ret\t0x%x\tret_instr\t%s\tret_bytes\t%s\treal_range\t0x%x-0x%x"
          % (label, r.a, fmt(r), r.b, entry, r.a))
        cite(r)
    s_lo, s_hi = ranges.get("SETTER", (SETTER_ENTRY, CARD_SETTER_END))
    c_lo, c_hi = ranges.get("COMPARATOR", (COMP_ENTRY, CARD_COMP_END))
    w("note\treal_range = entry through first ret inclusive; card_range is the candidate window")

    def kind_real(t):
        s = s_lo <= t <= s_hi
        c = c_lo <= t <= c_hi
        if s and c:
            return "BOTH"
        if s:
            return "SETTER"
        if c:
            return "COMPARATOR"
        return None

    def kind_card(t):
        s = SETTER_ENTRY <= t <= CARD_SETTER_END
        c = COMP_ENTRY <= t <= CARD_COMP_END
        if s and c:
            return "BOTH"
        if s:
            return "SETTER"
        if c:
            return "COMPARATOR"
        return None

    # requirement 2: all direct calls into either REAL range
    w("")
    w("== DIRECT CALLS INTO EITHER REAL FUNCTION RANGE ==")
    call_sites = []
    card_only = []
    for a in sorted(by_addr):
        r = by_addr[a]
        if r.m.lower() != "call" or not HEX_OPERAND.match(r.o):
            continue
        t = int(r.o, 16)
        kr = kind_real(t)
        kc = kind_card(t)
        if kr is None and kc is None:
            continue
        ent = enclosing_entry(by_addr, a, 0x7C0000, 0x7DB000)
        ent_s = "%08x" % ent.a if ent else "UNKNOWN"
        ent_b = ent.b if ent else ""
        if kr is not None:
            w("call_site\t%s\tbytes\t%s\ttarget\t0x%x\tclassification\t%s\tmnemonic\t%s\toperands\t%s\tenclosing_entry\t%s\tentry_bytes\t%s"
              % ("%08x" % a, r.b, t, kr, r.m, r.o, ent_s, ent_b))
            call_sites.append((r, t, kr, ent))
        else:
            w("card_range_only\t%s\tbytes\t%s\ttarget\t0x%x\tcard_classification\t%s\toutside_real_setter\t(real first_ret 0x%x)\tenclosing_entry\t%s\tentry_bytes\t%s"
              % ("%08x" % a, r.b, t, kc, s_hi, ent_s, ent_b))
            card_only.append((r, t, kc, ent))
        cite(r)
        if ent:
            cite(ent)
    if not call_sites:
        w("NONE")

    w("")
    w("== CALLER CLASSIFICATION (real ranges) ==")
    callers = {}
    for r, t, kind, ent in call_sites:
        if ent:
            callers.setdefault(ent.a, set()).add(kind)
    for key in sorted(callers):
        kinds = callers[key]
        s, c = "SETTER" in kinds or "BOTH" in kinds, "COMPARATOR" in kinds or "BOTH" in kinds
        cls = "SHARED" if (s and c) else ("SETTER_ONLY" if s else "COMPARATOR_ONLY")
        e = by_addr[key]
        w("caller_entry\t%08x\tentry_bytes\t%s\tclass\t%s\tkinds\t%s"
          % (key, e.b, cls, ",".join(sorted(kinds))))
        cite(e)
    if not callers:
        w("NONE")

    # requirement 3: guards, and indirect calls in target ranges
    w("")
    w("== CMP/TEST GUARDS FROM ENTRY TO CALL (real ranges) ==")
    for r, t, kind, ent in call_sites:
        if not ent:
            continue
        w("call\t%08x\ttarget\t0x%x\tclassification\t%s\tentry\t%08x"
          % (r.a, t, kind, ent.a))
        gl = guards(by_addr, ent.a, r.a)
        if not gl:
            w("\tNO_CMP_OR_TEST")
        for g in gl:
            w("\tguard\t%s\tbytes\t%s\t%s\t%s"
              % ("%08x" % g.a, g.b, g.m, g.o))
            cite(g)
    if not call_sites:
        w("NONE")

    w("")
    w("== INDIRECT/REGISTER CALLS INSIDE REAL TARGET FUNCTION RANGES ==")
    any_ind = False
    for label in ("SETTER", "COMPARATOR"):
        if label not in ranges:
            continue
        lo, hi = ranges[label]
        for a in sorted(k for k in by_addr if lo <= k <= hi):
            r = by_addr[a]
            if r.m.lower() != "call" or HEX_OPERAND.match(r.o):
                continue
            any_ind = True
            w("%s\t%s\tbytes\t%s\tmnemonic\t%s\toperands\t%s"
              % (label, "%08x" % a, r.b, r.m, r.o))
            cite(r)
    if not any_ind:
        w("NONE")
    w("note\tindirect/register calls have no static target; dynamic landing points excluded")

    w("")
    w("== ABSOLUTE REFERENCES TO 0x87C584 / 0x87C585 ==")
    w("shared_addr\t0x%x\tabsolute_references\t%d" % (SHARED_ADDR, abs_ops.get(SHARED_ADDR, 0)))
    for a in SHARED_REFS:
        r = by_addr.get(a)
        if r:
            w("\tref\t%s\tbytes\t%s\t%s\t%s" % ("%08x" % a, r.b, r.m, r.o))
            cite(r)

    # requirement 4 is emitted after controls so every cited row is included.

    # requirement 5: controls
    w("")
    w("== CONTROLS ==")
    c1 = pe.read_va(0x7CF76C, 5)
    c1_ok = c1 is not None and c1.hex() == "3df8030000"
    w("positive_1\taddr\t0x7cf76c\texpected\t3df8030000\tobserved\t%s\t%s"
      % (c1.hex() if c1 else "OUT_OF_SECTION", "PASS" if c1_ok else "FAIL"))
    c2 = pe.read_va(0x7D0F9A, 6)
    c2_ok = c2 is not None and c2.hex() == "3b3584c58700"
    w("positive_2\taddr\t0x7d0f9a\texpected\t3b3584c58700\tobserved\t%s\t%s"
      % (c2.hex() if c2 else "OUT_OF_SECTION", "PASS" if c2_ok else "FAIL"))
    for a in (0x7CF76C, 0x7D0F9A):
        r = by_addr.get(a)
        if r:
            w("\tpositive_tsv\t%s\tbytes\t%s" % ("%08x" % a, r.b))
            cite(r)
    fake_refs = abs_ops.get(FAKE_ADDR, 0)
    c3_ok = fake_refs == 0
    w("negative_1\tfake_addr\t0x87c585\tabsolute_references\t%d\t%s"
      % (fake_refs, "PASS" if c3_ok else "FAIL"))
    total = int(c1_ok) + int(c2_ok) + int(c3_ok)
    w("controls_total\t%d/3\t%s" % (total, "PASS" if total == 3 else "FAIL"))

    # Verify every cited instruction, including the positive-control rows above.
    w("")
    w("== PE BYTE VERIFICATION (final, includes controls) ==")
    matched, mismatches = 0, []
    for a, b in sorted(cited.items()):
        pb = pe.read_va(a, len(b) // 2)
        if pb is not None and pb.hex() == b.lower():
            matched += 1
        else:
            mismatches.append((a, b, pb.hex() if pb is not None else "OUT_OF_SECTION"))
    w("cited_count\t%d\tmatched\t%d\tmismatched\t%d\t%s"
      % (len(cited), matched, len(mismatches), "PASS" if not mismatches else "FAIL"))
    for a, b, pb in mismatches:
        w("MISMATCH\t0x%x\ttsv_bytes\t%s\tpe_bytes\t%s" % (a, b, pb))

    # verdict
    setter_callers, comp_callers = set(), set()
    for r, t, kind, ent in call_sites:
        if not ent:
            continue
        if kind in ("SETTER", "BOTH"):
            setter_callers.add(ent.a)
        if kind in ("COMPARATOR", "BOTH"):
            comp_callers.add(ent.a)
    shared = setter_callers & comp_callers
    verdict = "H2" if not shared else "H1"
    w("")
    w("== VERDICT ==")
    w("setter_callers\t" + (",".join("0x%x" % a for a in sorted(setter_callers)) or "NONE"))
    w("comparator_callers\t" + (",".join("0x%x" % a for a in sorted(comp_callers)) or "NONE"))
    w("shared_callers\t" + (",".join("0x%x" % a for a in sorted(shared)) or "NONE"))
    w("verdict\t" + verdict)
    w("reason\t" + ("no direct call target lies in both real function ranges; "
                   "setter (first ret 0x%x) and comparator (first ret 0x%x) have disjoint "
                   "immediate caller sets and independent guards" % (s_hi, c_hi)
                   if verdict == "H2" else "at least one shared immediate caller"))

    # sha256_result = hash of the report body (all lines before this line).
    # This is self-verifiable: sha256(file with the final line removed) == value.
    body = ("\n".join(out) + "\n").replace("\r", "").replace("`", "'")
    result_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
    text = body + "sha256_result\t" + result_sha + "\n"
    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)

    summary = [
        "R303 CARD A SUMMARY",
        "verdict\t" + verdict + (": disjoint immediate callers, independent guards" if verdict == "H2"
                                 else ": shared immediate caller"),
        "setter_real_range\t0x%x-0x%x" % (s_lo, s_hi),
        "comparator_real_range\t0x%x-0x%x" % (c_lo, c_hi),
        "direct_calls_in_real_ranges\t%d\tsetter_callers\t%d\tcomparator_callers\t%d\tshared\t%d"
        % (len(call_sites), len(setter_callers), len(comp_callers), len(shared)),
        "card_range_only_direct_calls\t%d" % len(card_only),
        "controls\t%d/3" % total,
        "pe_verify\tcited=%d\tmatched=%d\tmismatched=%d" % (len(cited), matched, len(mismatches)),
        "sha256_script\t" + self_sha,
        "sha256_tsv\t" + tsv_sha,
        "sha256_pe\t" + pe_sha,
        "sha256_result\t" + result_sha,
    ]
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(summary) + "\n")

    print("VERDICT\t" + verdict)
    print("ranges\tsetter=0x%x-0x%x\tcomparator=0x%x-0x%x" % (s_lo, s_hi, c_lo, c_hi))
    print("direct_calls_real=%d\tcard_range_only=%d\tshared_callers=%d"
          % (len(call_sites), len(card_only), len(shared)))
    print("pe_verify\tcited=%d\tmatched=%d\tmismatched=%d" % (len(cited), matched, len(mismatches)))
    print("controls\t%d/3" % total)
    print("sha256_script\t" + self_sha)
    print("sha256_tsv\t" + tsv_sha)
    print("sha256_pe\t" + pe_sha)
    print("sha256_result\t" + result_sha)
    print("paths\t%s\t%s\t%s" % (SELF, RESULT, SUMMARY))


if __name__ == "__main__":
    main()
