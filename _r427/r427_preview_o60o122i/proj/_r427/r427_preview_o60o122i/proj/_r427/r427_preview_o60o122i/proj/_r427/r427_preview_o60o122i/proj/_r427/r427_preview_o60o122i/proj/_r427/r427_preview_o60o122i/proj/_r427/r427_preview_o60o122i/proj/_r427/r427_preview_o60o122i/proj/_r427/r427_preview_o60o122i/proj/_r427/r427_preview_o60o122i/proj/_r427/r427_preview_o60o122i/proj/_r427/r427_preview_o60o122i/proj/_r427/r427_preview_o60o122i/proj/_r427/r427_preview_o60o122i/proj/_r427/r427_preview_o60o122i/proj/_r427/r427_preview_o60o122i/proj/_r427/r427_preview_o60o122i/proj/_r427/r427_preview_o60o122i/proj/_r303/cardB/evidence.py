#!/usr/bin/env python3
"""R303 Card B: single-pass static byte evidence for the 0x7cfe1c builder.

Streams _r281_lead/insn.tsv once, extracts the instruction window, records
descriptor field accesses / calls / global references, verifies cited addresses
against ra2bench/gamemd.exe PE bytes, and hashes script + inputs + report.
No capstone detail; no PE execution; no modification of prior round artifacts.
"""
import hashlib
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SCRIPT = os.path.abspath(__file__)
REPORT = os.path.join(ROOT, "_r303", "cardB", "result.txt")

START = 0x7CFe1C
END = 0x7CFECC
WIN_HI = 0x7CFECD  # exclusive: first ret at or after 0x7cfecc ends the window
GL94 = 0xB78B94
GL98 = 0xB78B98
IMAGE_BASE = 0x400000
TSV_EXPECT = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXE_EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

HEXRE = re.compile(r"0x([0-9a-fA-F]+)")
MEMRE = re.compile(r"\bdword ptr \[([^]]+)\]")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def parse_operand_addr(op):
    m = HEXRE.search(op or "")
    return int(m.group(1), 16) if m else None


def mem_operand(op):
    m = MEMRE.search(op or "")
    return m.group(1).strip() if m else None


def analyze_mem_expr(expr, aliases):
    """Return (base_reg, offset) for [base+offset], considering esi aliases.

    Direct absolute forms such as 0xb78b94 yield base=None. A register alias
    of esi is recognized when the exact register name appears in aliases.
    """
    e = (expr or "").replace(" ", "").lower()
    if not e:
        return None, None
    if e.startswith("0x") or e.isdigit():
        try:
            return None, int(e, 16) if e.startswith("0x") else int(e, 10)
        except ValueError:
            return None, None
    parts = re.split(r"([+-])", e)
    regs = re.findall(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", e)
    if not regs:
        return None, None
    base = None
    for r in regs:
        if r in ("esi",) or r in aliases:
            base = r
            break
    if base is None:
        return base, None
    off = 0
    # Sum signed numeric terms; ignore register terms and scale multipliers.
    for tok in re.findall(r"[+-](?:0x[0-9a-f]+|\d+)", e):
        off += int(tok, 0)
    # Handle a leading bare numeric (rare in "[reg]" forms).
    if e.startswith("0x") or e[0].isdigit():
        lead = re.match(r"(0x[0-9a-f]+|\d+)", e)
        if lead:
            off += int(lead.group(1), 0)
    return base, off


def load_sections(path):
    with open(path, "rb") as fh:
        dos = fh.read(0x40)
        lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
        fh.seek(lfanew + 4)  # skip PE signature
        coh = fh.read(20)
        nsect = struct.unpack_from("<H", coh, 2)[0]
        optsz = struct.unpack_from("<H", coh, 16)[0]
        fh.seek(lfanew + 24 + 28)
        image_base = struct.unpack_from("<I", fh.read(4))[0]
        fh.seek(lfanew + 24 + optsz)
        secs = []
        for _ in range(nsect):
            raw = fh.read(40)
            name = raw[:8].rstrip(b"\0").decode("ascii", "replace")
            vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", raw, 8)
            secs.append((name, vaddr, vsize, raddr, rsize))
    with open(path, "rb") as fh:
        blob = fh.read()
    return secs, image_base, blob


def va_to_file(va, secs, image_base, blob):
    rva = va - image_base
    for name, vaddr, vsize, raddr, rsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            delta = rva - vaddr
            if delta >= rsize:
                return None
            return raddr + delta
    return None


def compare_bytes(va, raw, secs, image_base, blob):
    want = bytes.fromhex(raw)
    off = va_to_file(va, secs, image_base, blob)
    if off is None or off + len(want) > len(blob):
        return False, "OUT_OF_RANGE"
    got = blob[off:off + len(want)]
    return got == want, got.hex()


def main():
    window = []
    total_rows = 0
    call_into_window = []
    direct_calls_fake = 0
    g94_count = 0
    g98_count = 0
    g94_lines = []
    g98_lines = []

    with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
        for line in fh:
            line = line.rstrip("\n").rstrip("\r")
            total_rows += 1
            q = line.split("\t")
            if len(q) < 4:
                continue
            try:
                addr = int(q[0], 16)
            except ValueError:
                continue
            raw, mnem, ops = q[1], q[2], q[3]
            rec = (addr, raw, mnem, ops)

            if START <= addr < WIN_HI:
                window.append(rec)

            # Direct calls anywhere in TSV: operand is a bare 0x... target.
            if mnem == "call" and re.fullmatch(r"0x[0-9a-fA-F]+", ops.strip()):
                tgt = int(ops.strip(), 16)
                if START <= tgt < WIN_HI and addr < START:
                    call_into_window.append(rec)
                if addr == 0x7CFE1D:
                    direct_calls_fake += 1

            if "0xb78b94" in ops.lower():
                g94_count += 1
                g94_lines.append(rec)
            if "0xb78b98" in ops.lower():
                g98_count += 1
                g98_lines.append(rec)

    window.sort(key=lambda r: r[0])
    # The requirement: first ret at or after 0x7cfecc truncates the window.
    cut = None
    for i, r in enumerate(window):
        if r[0] >= END and r[2] == "ret":
            cut = i + 1
            break
    if cut is not None:
        window = window[:cut]

    out = []
    def w(s=""):
        out.append(str(s))

    w("R303 CARD B STATIC BYTE EVIDENCE")
    w("task: descriptor builder at 0x7cfe1c - same-function consumer vs outward handoff")
    w("corpus: _r281_lead/insn.tsv streamed once; rows=%d" % total_rows)
    w("window: 0x%x .. 0x%x inclusive (first ret at or after 0x7cfecc)" % (START, END))
    w("")

    w("=== 1. FULL INSTRUCTION WINDOW ===")
    for a, raw, mnem, ops in window:
        w("0x%06x  %-18s %-6s %s" % (a, raw, mnem, ops))
    w("window_instruction_count=%d" % len(window))
    w("")

    # Alias tracking: registers loaded from esi by mov reg, esi.
    alias_at = {}
    aliases = set()
    reads = {0: [], 4: [], 12: []}
    writes = {0: [], 4: [], 12: []}
    other_esi_access = []
    for a, raw, mnem, ops in window:
        alias_at[a] = set(aliases)
        expr = mem_operand(ops)
        base, off = analyze_mem_expr(expr, aliases)
        if base is not None and off in reads:
            item = (a, raw, mnem, ops, base)
            if mnem in ("mov", "cmp", "test", "add", "sub", "or", "and", "xor", "inc", "dec", "push") and re.search(r"\[", ops):
                # Heuristic: destination operand before comma decides read vs write.
                dst = ops.split(",")[0]
                is_write = mnem in ("mov", "add", "sub", "or", "and", "xor", "inc", "dec") and re.search(r"\[", dst)
                if is_write:
                    writes[off].append(item)
                else:
                    reads[off].append(item)
            else:
                reads[off].append(item)
        elif base is not None:
            other_esi_access.append((a, raw, mnem, ops, off))
        # Update alias set after the instruction is classified.
        m = re.fullmatch(r"mov\s+(\w+),\s*esi", ops, re.I)
        if m and mnem == "mov":
            aliases.add(m.group(1).lower())
        m2 = re.fullmatch(r"mov\s+esi,\s*(\w+)", ops, re.I)
        if m2 and mnem == "mov":
            aliases.discard(m2.group(1).lower())

    w("=== 2. DESCRIPTOR FIELD ACCESSES (offsets 0, 4, 0xc on esi or esi alias) ===")
    for off in (0, 4, 12):
        w("offset 0x%x:" % off)
        for label, seq in (("write", writes[off]), ("read", reads[off])):
            for a, raw, mnem, ops, base in seq:
                phase = "post-write" if any(wa < a for wa, _, _, _, _ in writes[off]) else "pre-write"
                w("  %s %s addr=0x%06x bytes=%s mnem=%s ops=%s base=%s" %
                  (label, phase, a, raw, mnem, ops, base))
        w("  has_read_after_write=%s" % any(
            any(wa < ra for wa, _, _, _, _ in writes[off]) for ra, _, _, _, _ in reads[off]))
    w("other_esi_relative_accesses:")
    for a, raw, mnem, ops, off in other_esi_access:
        w("  0x%06x bytes=%s mnem=%s ops=%s offset=%s" % (a, raw, mnem, ops, off))
    w("")

    w("=== 3. DIRECT CALLS IN WINDOW AND RE-ENTRY ===")
    supplies = []
    for a, raw, mnem, ops in window:
        if mnem == "call" and re.fullmatch(r"0x[0-9a-fA-F]+", ops.strip()):
            w("call addr=0x%06x bytes=%s mnem=%s target=%s ops=%s" %
              (a, raw, mnem, ops.strip(), ops))
            # Nearest preceding push/mov mentioning esi.
            for pa, praw, pmnem, pops in reversed(window):
                if pa >= a:
                    continue
                if pmnem in ("push", "mov") and re.search(r"\besi\b", pops, re.I):
                    supplies.append((a, pa, praw, pmnem, pops))
                    break
    for a, pa, praw, pmnem, pops in supplies:
        w("  esi-supply for call 0x%06x: addr=0x%06x bytes=%s mnem=%s ops=%s" %
          (a, pa, praw, pmnem, pops))
    w("direct_call_count_in_window=%d" % len(supplies))
    w("all_calls_in_window (including indirect) and nearest preceding esi push/mov:")
    for a, raw, mnem, ops in window:
        if mnem != "call":
            continue
        direct = bool(re.fullmatch(r"0x[0-9a-fA-F]+", ops.strip()))
        w("  call addr=0x%06x bytes=%s form=%s ops=%s" %
          (a, raw, "direct" if direct else "indirect", ops))
        for pa, praw, pmnem, pops in reversed(window):
            if pa >= a:
                continue
            if pmnem in ("push", "mov") and re.search(r"\besi\b", pops, re.I):
                w("    nearest_esi_supply addr=0x%06x bytes=%s mnem=%s ops=%s" %
                  (pa, praw, pmnem, pops))
                break
    w("direct_calls_elsewhere_targeting_window:")
    for a, raw, mnem, ops in call_into_window:
        w("  addr=0x%06x bytes=%s mnem=%s target=%s ops=%s" %
          (a, raw, mnem, ops.strip(), ops))
    w("call_into_window_count=%d" % len(call_into_window))
    w("")

    w("=== 4. GLOBAL ABSOLUTE REFERENCES ===")
    for label, val, lines in (("0xb78b94", GL94, g94_lines), ("0xb78b98", GL98, g98_lines)):
        w("global %s total_count=%d" % (label, len(lines)))
        for a, raw, mnem, ops in lines:
            if START <= a < WIN_HI:
                w("  inside_window addr=0x%06x bytes=%s mnem=%s ops=%s" % (a, raw, mnem, ops))
    w("note: counts are literal absolute references only; no runtime identity inferred")
    w("")

    secs, image_base, blob = load_sections(EXE)
    cited = sorted(set([r[0] for r in window] +
                       [r[0] for r in call_into_window] +
                       [r[0] for r in [x for x in g94_lines + g98_lines if START <= x[0] < WIN_HI]] +
                       [0x7CFE1C, 0x7CFE80, 0x7CFEBC]))
    by_addr = {r[0]: r for r in window}
    for r in call_into_window:
        by_addr.setdefault(r[0], r)
    for r in g94_lines + g98_lines:
        by_addr.setdefault(r[0], r)
    matched = 0
    mismatches = []
    for va in cited:
        rec = by_addr.get(va)
        if rec is None:
            # Control addresses are in window by construction.
            mismatches.append((va, "NO_BYTES"))
            continue
        ok, detail = compare_bytes(va, rec[1], secs, image_base, blob)
        if ok:
            matched += 1
        else:
            mismatches.append((va, detail))
    w("=== 5. PE BYTE VERIFICATION ===")
    w("image_base=0x%x sections=%d" % (image_base, len(secs)))
    w("cited_count=%d matched_count=%d mismatched_count=%d" %
      (len(cited), matched, len(mismatches)))
    for va, detail in mismatches:
        w("MISMATCH 0x%06x %s" % (va, detail))
    w("")

    w("=== 6. CONTROLS ===")
    results = []
    for va, want in ((0x7CFE1C, "a1948bb700"), (0x7CFE80, "894610"), (0x7CFEBC, "ff05948bb700")):
        ok, detail = compare_bytes(va, want, secs, image_base, blob)
        results.append(ok)
        w("positive bytes 0x%06x %s %s" % (va, want, "PASS" if ok else "FAIL"))
    neg = direct_calls_fake == 0
    results.append(neg)
    w("negative fake 0x7cfe1d direct_call_count=%d %s" % (direct_calls_fake, "PASS" if neg else "FAIL"))
    passed = sum(results)
    w("controls_total=4 passed=%d failed=%d overall=%s" %
      (passed, 4 - passed, "PASS" if passed == 4 else "FAIL"))
    w("")

    sh = {os.path.basename(SCRIPT): sha256(SCRIPT),
          "insn.tsv": sha256(TSV),
          "gamemd.exe": sha256(EXE)}
    w("=== 7. HASHES ===")
    for k in ("insn.tsv", "gamemd.exe", os.path.basename(SCRIPT)):
        w("sha256 %s %s" % (k, sh[k]))
    w("expected_insn_tsv %s %s" % (TSV_EXPECT, "PASS" if sh["insn.tsv"] == TSV_EXPECT else "FAIL"))
    w("expected_gamemd_exe %s %s" % (EXE_EXPECT, "PASS" if sh["gamemd.exe"] == EXE_EXPECT else "FAIL"))

    has_post_read = []
    for off in (0, 4, 12):
        if any(any(wa < ra for wa, _, _, _, _ in writes[off]) for ra, _, _, _, _ in reads[off]):
            has_post_read.append(off)
    w("")
    w("=== VERDICT INPUTS ===")
    w("post_write_reads_for_0_4_c=%s" % [hex(x) for x in has_post_read])
    w("field_0x10_read_at_0x7cfec2_and_return_esi_at_0x7cfec8")
    if has_post_read:
        w("VERDICT=H1")
    else:
        w("VERDICT=H2")

    text = "\n".join(out).replace("\r", "") + "\n"
    assert chr(96) not in text
    with open(REPORT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    # The report hash is emitted only on stdout: writing it into the report
    # would make the file own hash differ from the printed value.
    report_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    sys.stdout.write(text)
    sys.stdout.write("sha256 result.txt %s\n" % report_sha)


if __name__ == "__main__":
    main()
