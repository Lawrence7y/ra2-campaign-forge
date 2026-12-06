#!/usr/bin/env python3
import os
import re
import sys
import hashlib

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
PE = os.path.join(BASE, "ra2bench/gamemd.exe")
OUT = os.path.join(BASE, "_r296u/cardA/result.txt")

IMAGE_BASE = 0x400000
TARGET = 0x7c9442
FAKE_TARGET = 0x7c9443
BODY_START = 0x7c9442

EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706

STACK_RE = re.compile(r"\[esp\s*\+\s*(4|8)\]")
DIRECT_IMM_RE = re.compile(r"^0x[0-9a-fA-F]+$")
RET_WORDS = ("ret", "retn")


def is_ret(mnem):
    return (mnem.split()[0] if mnem else "") in RET_WORDS


def fmt(addr, raw, mnem, ops):
    return "%08x\t%s\t%s\t%s" % (addr, raw, mnem, ops)


def rowdict(line_no, addr, raw, mnem, ops):
    return {"line": line_no, "addr": addr, "raw": raw, "mnem": mnem, "ops": ops}


def rowstr(r):
    return "L%d\t%s" % (r["line"], fmt(r["addr"], r["raw"], r["mnem"], r["ops"]))


def sha_file_chunked(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def main():
    lines = []
    add = lines.append

    add("S296U-R28-A EVIDENCE REPORT")
    add("TSV_PATH=" + TSV)
    add("PE_PATH=" + PE)
    add("IMAGE_BASE=0x%x" % IMAGE_BASE)
    add("TARGET_BRIDGE=0x%x" % TARGET)
    add("FAKE_TARGET=0x%x" % FAKE_TARGET)
    add("")

    # ---------- single streaming pass over insn.tsv ----------
    tsv_hash = hashlib.sha256()
    prev10 = []
    last_ret = None
    hits = []
    anchor_rows = {}
    body_rows = []
    body_started = False
    body_done = False
    row_count = 0
    decode_e8e9 = 0

    targets = {TARGET: [], FAKE_TARGET: []}

    with open(TSV, "rb") as f:
        for line_no, rawline in enumerate(f, 1):
            tsv_hash.update(rawline)
            row_count += 1
            parts = rawline.rstrip(b"\n").rstrip(b"\r").split(b"\t")
            if len(parts) != 4:
                continue
            addr_s, raw_s, mnem_s, ops_s = parts
            try:
                addr = int(addr_s, 16)
            except ValueError:
                continue
            raw = raw_s.decode("ascii", "replace")
            mnem = mnem_s.decode("ascii", "replace")
            ops = ops_s.decode("ascii", "replace")
            r = rowdict(line_no, addr, raw, mnem, ops)

            if addr in (0x7c8e1d, 0x7c941f, 0x7c9420, 0x7c9442, 0x7c9443, 0x7c945d, 0x7c945e):
                anchor_rows[addr] = r

            # body capture: strictly ascending TSV, start at exact bridge entry
            if not body_started and addr == BODY_START:
                body_started = True
            if body_started and not body_done:
                body_rows.append(r)
                if is_ret(mnem):
                    body_done = True

            # decoded E8/E9 rel32 target computation
            computed = None
            if mnem in ("call", "jmp") and len(raw) == 10 and raw[:2].lower() in ("e8", "e9"):
                try:
                    rel = int.from_bytes(bytes.fromhex(raw[2:]), "little", signed=True)
                    computed = (addr + 5 + rel) & 0xffffffff
                    decode_e8e9 += 1
                except ValueError:
                    computed = None
            if computed in targets:
                targets[computed].append({
                    "row": r,
                    "prev10": list(prev10),
                    "prev_ret": last_ret,
                    "following_ret": None,
                    "computed": computed,
                })
                hits.append(targets[computed][-1])

            # assign following ret to all pending hits
            if is_ret(mnem):
                for h in hits:
                    if h["following_ret"] is None and h["row"]["line"] < line_no:
                        h["following_ret"] = r
                last_ret = r

            prev10.append(r)
            if len(prev10) > 10:
                prev10.pop(0)

    tsv_sha = tsv_hash.hexdigest()

    add("== SECTION 1: decoded direct E8/E9 hit census ==")
    add("TSV_ROWS=%d" % row_count)
    add("DECODED_E8E9_ROWS=%d" % decode_e8e9)
    add("HIT_COUNT_TARGET_0x7c9442=%d" % len(targets[TARGET]))
    add("HIT_COUNT_FAKE_0x7c9443=%d" % len(targets[FAKE_TARGET]))
    add("")
    for h in targets[TARGET]:
        r = h["row"]
        add("HIT line=%d addr=%08x bytes=%s mnem=%s operands=%s computed_target=0x%x" %
            (r["line"], r["addr"], r["raw"], r["mnem"], r["ops"], h["computed"]))
        add("  TSV_OPERAND_TARGET=%s" % r["ops"])
        add("  PRECEDING_10_ROWS:")
        for p in h["prev10"]:
            add("    " + rowstr(p))
        add("  NEAREST_PRECEDING_RET:")
        add("    " + (rowstr(h["prev_ret"]) if h["prev_ret"] else "NONE"))
        add("  FOLLOWING_RET:")
        add("    " + (rowstr(h["following_ret"]) if h["following_ret"] else "NONE"))
        add("")
    if not targets[TARGET]:
        add("NO_DECODED_HITS")
        add("")
    if targets[FAKE_TARGET]:
        add("FAKE_TARGET_UNEXPECTED_HITS:")
        for h in targets[FAKE_TARGET]:
            add("  " + rowstr(h["row"]))
    else:
        add("FAKE_TARGET_0x7c9443=ZERO_HITS (negative control OK)")
    add("")

    add("== SECTION 2: ret-bounded bridge body ==")
    add("BODY_START_EXPECTED=0x%x" % BODY_START)
    add("BODY_FIRST_ROW=%s" % (rowstr(body_rows[0]) if body_rows else "NONE"))
    add("BODY_INSTRUCTION_COUNT=%d" % len(body_rows))
    add("BODY_ROWS:")
    for r in body_rows:
        add("  " + rowstr(r))
    last = body_rows[-1] if body_rows else None
    add("BODY_LAST_ROW=%s" % (rowstr(last) if last else "NONE"))
    add("BODY_RET_BYTES=%s" % (last["raw"] if last else "NONE"))
    add("")

    add("== SECTION 3: body stack operands and direct calls ==")
    stack_hits = []
    direct_calls = []
    indirect_calls = []
    for r in body_rows:
        for m in STACK_RE.finditer(r["ops"]):
            stack_hits.append((r, int(m.group(1))))
        if r["mnem"] == "call":
            op = r["ops"].strip()
            if DIRECT_IMM_RE.match(op):
                direct_calls.append((r, int(op, 16)))
            else:
                indirect_calls.append((r, op))
    cnt4 = sum(1 for _, off in stack_hits if off == 4)
    cnt8 = sum(1 for _, off in stack_hits if off == 8)
    add("STACK_REF_COUNT_ESP_PLUS_4=%d" % cnt4)
    add("STACK_REF_COUNT_ESP_PLUS_8=%d" % cnt8)
    add("STACK_REF_TOTAL=%d" % len(stack_hits))
    for r, off in stack_hits:
        add("  STACK_REF offset=%d %s" % (off, rowstr(r)))
    add("DIRECT_CALL_COUNT=%d" % len(direct_calls))
    targets_count = {}
    for r, t in direct_calls:
        targets_count[t] = targets_count.get(t, 0) + 1
    for t in sorted(targets_count):
        add("  DIRECT_CALL_TARGET=0x%x COUNT=%d" % (t, targets_count[t]))
    for r, t in direct_calls:
        add("  DIRECT_CALL %s" % rowstr(r))
    add("INDIRECT_CALL_COUNT=%d" % len(indirect_calls))
    for r, op in indirect_calls:
        add("  INDIRECT_CALL %s" % rowstr(r))
    add("")

    add("== SECTION 4: byte anchors from TSV and PE ==")
    for a in (0x7c941f, 0x7c9420, 0x7c9442, 0x7c9443, 0x7c945d, 0x7c945e):
        r = anchor_rows.get(a)
        add("TSV_ANCHOR 0x%08x %s" % (a, rowstr(r) if r else "MISSING"))
    add("")

    # ---------- bounded PE seeks ----------
    try:
        import pefile
        pe = pefile.PE(PE, fast_load=True)
        sections = []
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin1", "replace")
            sections.append({
                "name": name,
                "va": s.VirtualAddress,
                "vsize": s.Misc_VirtualSize,
                "rawsize": s.SizeOfRawData,
                "rawptr": s.PointerToRawData,
            })

        def va_to_off(va):
            rva = va - IMAGE_BASE
            for s in sections:
                span = max(s["vsize"], s["rawsize"])
                if s["va"] <= rva < s["va"] + span:
                    return s, s["rawptr"] + (rva - s["va"])
            return None, None

        add("== SECTION 5: PE section lookup and bounded byte seeks ==")
        add("PE_SECTION_COUNT=%d" % len(sections))
        for s in sections:
            add("  SECTION name=%s VA=0x%x VSIZE=0x%x RAWSIZE=0x%x RAWPTR=0x%x" %
                (s["name"], s["va"], s["vsize"], s["rawsize"], s["rawptr"]))
        for va in (0x7c9442, 0x7c941f, 0x7c945d):
            s, off = va_to_off(va)
            if s is None or off is None:
                add("PE_LOOKUP 0x%08x FAILED" % va)
                continue
            with open(PE, "rb") as f:
                f.seek(off)
                b = f.read(16)
                f.seek(off + 1)
                b1 = f.read(16)
            add("PE_LOOKUP 0x%08x section=%s rva=0x%x file_offset=0x%x bytes=%s plus1_bytes=%s" %
                (va, s["name"], va - IMAGE_BASE, off, b.hex(), b1.hex()))
        add("")
    except Exception as e:
        add("PE_SECTION_LOOKUP_ERROR=%s" % e)
        add("")

    pe_sha = sha_file_chunked(PE)

    add("== SECTION 6: hashes and controls ==")
    add("TSV_SHA256=%s" % tsv_sha)
    add("TSV_SHA256_EXPECTED=%s" % EXPECT_TSV_SHA)
    add("TSV_SHA256_MATCH=%s" % (tsv_sha == EXPECT_TSV_SHA))
    add("TSV_ROWS_EXPECTED=%d" % EXPECT_ROWS)
    add("TSV_ROWS_ACTUAL=%d" % row_count)
    add("TSV_ROWS_MATCH=%s" % (row_count == EXPECT_ROWS))
    add("PE_SHA256=%s" % pe_sha)
    add("PE_SHA256_EXPECTED=%s" % EXPECT_PE_SHA)
    add("PE_SHA256_MATCH=%s" % (pe_sha == EXPECT_PE_SHA))
    h = anchor_rows.get(0x7c8e1d)
    add("POSITIVE_CONTROL_THUNK_CALL=%s" % (rowstr(h) if h else "MISSING"))
    thunk_expected = "007c8e1d\te820060000\tcall\t0x7c9442"
    add("POSITIVE_CONTROL_EXPECTED=%s" % thunk_expected)
    add("POSITIVE_CONTROL_MATCH=%s" % (bool(h) and fmt(h["addr"], h["raw"], h["mnem"], h["ops"]) == thunk_expected))
    add("POSITIVE_CONTROL_BODY_RET=%s" % (last["raw"] if last else "NONE"))
    add("POSITIVE_CONTROL_BODY_RET_MATCH=%s" % (bool(last) and last["raw"] == "c3"))
    add("NEGATIVE_CONTROL_FAKE_TARGET_HITS=%d" % len(targets[FAKE_TARGET]))
    a1 = anchor_rows.get(0x7c941f)
    a2 = anchor_rows.get(0x7c9420)
    add("NEGATIVE_CONTROL_PLUS1_TSV_7c941f_vs_7c9420=%s vs %s" %
        (a1["raw"] if a1 else "MISSING", a2["raw"] if a2 else "MISSING"))
    add("")

    body_text = "\n".join(lines) + "\n"
    result_sha = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
    lines.append("RESULT_TEXT_SHA256=%s (computed over all preceding lines)" % result_sha)

    with open(OUT, "w", newline="\n", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print("WROTE", OUT)
    print("ROWS", row_count, "HITS", len(targets[TARGET]), "FAKE", len(targets[FAKE_TARGET]))
    print("BODY_LEN", len(body_rows), "STACK4", cnt4, "STACK8", cnt8)
    print("DIRECT_CALL_TARGETS", sorted(targets_count.items()))
    print("TSV_SHA", tsv_sha, "PE_SHA", pe_sha, "RESULT_SHA", result_sha)


if __name__ == "__main__":
    main()
