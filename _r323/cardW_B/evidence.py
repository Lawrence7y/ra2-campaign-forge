#!/usr/bin/env python3
"""R323W card B: static evidence for parent ret body vptr slot stores.

Single-pass stream over _r281_lead/insn.tsv with a bounded backward window.
All output is generated in one run into result.txt and SUMMARY_W_B.md.
"""
import os
import re
import statistics
import sys
from collections import Counter

ROOT = os.getcwd()
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r323", "cardW_B")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_W_B.md")

BODY_LO = 0x665647
BODY_HI = 0x667a26
CTOR = 0x477be0
FAKE_IMM = 0x7e4dd9
REAL_IMM = 0x7e4dd8
IMAGE_BASE = 0x400000
TEXT_RVA = 0x1000
TEXT_RAW = 0x1000
BASES = {"esi", "ebx", "edi", "ebp", "ecx"}
WINDOW = 12

STORE_RE = re.compile(
    r"^dword ptr \[(" + "|".join(BASES) + r")(?:\s*\+\s*(0x[0-9a-fA-F]+))?\], (0x[0-9a-fA-F]+)$"
)
CALL_RE = re.compile(r"^0x([0-9a-fA-F]+)$")


def parse_row(line):
    parts = line.rstrip("\n").split("\t")
    if len(parts) != 4:
        return None
    try:
        addr = int(parts[0], 16)
        raw = bytes.fromhex(parts[1])
    except ValueError:
        return None
    return addr, parts[1], parts[2], parts[3], raw


def parse_store(ops):
    m = STORE_RE.match(ops)
    if not m:
        return None
    base = m.group(1)
    disp = int(m.group(2), 16) if m.group(2) else 0
    imm = int(m.group(3), 16)
    return base, disp, imm


def encode_form(raw, base):
    # The corpus uses c786 + disp32 for mod=10 and c746/c74b/c747/c74d/c749
    # with disp8 for mod=01. Derive from ModRM byte at raw[1] when present.
    if len(raw) < 2:
        return "unknown"
    modrm = raw[1]
    mod = modrm >> 6
    if mod == 2:
        return "mod=10 disp32"
    if mod == 1:
        return "mod=01 disp8"
    if mod == 0:
        return "mod=00 no-disp"
    return "mod=11 register"


def is_write_to(opstr, reg):
    # Direct writes to a 32-bit GPR. Exclude comparisons and reads.
    m = re.match(r"^([a-z]{2,4})\s+([^,]+),\s*([^,]+)$", opstr)
    if not m:
        return False
    mn, dst, src = m.group(1), m.group(2).strip(), m.group(3).strip()
    if mn in ("cmp", "test", "push", "pop", "call", "ret", "nop", "lea"):
        return False
    if mn.startswith("mov") or mn.startswith("add") or mn.startswith("sub") or \
       mn.startswith("and") or mn.startswith("or") or mn.startswith("xor") or \
       mn.startswith("inc") or mn.startswith("dec") or mn.startswith("imul"):
        return dst == reg
    return False


def signed_disp8(raw):
    if len(raw) < 3:
        return None
    return int.from_bytes(raw[2:3], "little", signed=True) & 0xffffffff


def main():
    os.makedirs(OUTDIR, exist_ok=True)

    ring = []
    stores = []
    fake_hits = []
    positive_parser = False
    total_rows = 0
    body_rows = 0

    with open(TSV, "r", encoding="utf-8", newline="") as fh:
        for line in fh:
            total_rows += 1
            row = parse_row(line)
            if row is None:
                continue
            addr, hexbytes, mn, ops, raw = row
            in_body = BODY_LO <= addr <= BODY_HI
            if in_body:
                body_rows += 1

            decoded = parse_store(ops) if (in_body and mn == "mov") else None
            if decoded:
                base, disp, imm = decoded
                rec = {
                    "addr": addr, "hexbytes": hexbytes, "raw": raw,
                    "base": base, "disp": disp, "imm": imm,
                    "form": encode_form(raw, base),
                    "context": [dict(r) for r in ring[-WINDOW:]],
                }
                if imm == REAL_IMM:
                    stores.append(rec)
                elif imm == FAKE_IMM:
                    fake_hits.append(rec)
                if addr == 0x665ff9 and imm == REAL_IMM:
                    positive_parser = True

            cm = CALL_RE.match(ops)
            if in_body and mn == "call" and cm and int(cm.group(1), 16) == CTOR:
                ring.append({"addr": addr, "hexbytes": hexbytes, "mn": mn,
                             "ops": ops, "raw": raw, "kind": "ctor_call",
                             "target": int(cm.group(1), 16)})
            else:
                ring.append({"addr": addr, "hexbytes": hexbytes, "mn": mn,
                             "ops": ops, "raw": raw, "kind": "other"})
            if len(ring) > WINDOW + 1:
                del ring[0:len(ring) - (WINDOW + 1)]

    # Backward scan over recorded contexts.
    for rec in stores:
        ctx = rec["context"]
        ctor_call = None
        call_idx = None
        write_rec = None
        write_idx = None
        for i in range(len(ctx) - 1, -1, -1):
            c = ctx[i]
            if c["kind"] == "ctor_call" and ctor_call is None:
                ctor_call = c
                call_idx = i
            if is_write_to(c["ops"], rec["base"]) and write_rec is None:
                write_rec = c
                write_idx = i
        rec["ctor_call"] = ctor_call
        rec["call_rows_back"] = (len(ctx) - 1 - call_idx) if call_idx is not None else None
        rec["call_bytes_back"] = (rec["addr"] - ctor_call["addr"]) if ctor_call else None
        rec["base_write"] = write_rec
        rec["write_rows_back"] = (len(ctx) - 1 - write_idx) if write_idx is not None else None
        rec["write_bytes_back"] = (rec["addr"] - write_rec["addr"]) if write_rec else None
        # A different 477be0 call intervening means the nearest call is not the
        # chosen one; by definition nearest is unique, so this is 0 when found.
        other_calls = [c for c in ctx if c["kind"] == "ctor_call" and
                       c["addr"] != (ctor_call["addr"] if ctor_call else None)]
        rec["different_ctor_intervenes"] = bool(ctor_call and other_calls)

    distances = sorted(r["call_bytes_back"] for r in stores if r["call_bytes_back"] is not None)
    dist_counts = Counter(distances)
    med = statistics.median(distances) if distances else None

    store_deltas = [stores[i]["addr"] - stores[i - 1]["addr"]
                    for i in range(1, len(stores))]
    call_addrs = [r["ctor_call"]["addr"] for r in stores if r["ctor_call"]]
    call_deltas = [call_addrs[i] - call_addrs[i - 1]
                   for i in range(1, len(call_addrs))]
    paired = [r for r in stores if r["ctor_call"]]
    disp_same_order = all(
        paired[i]["disp"] > paired[i - 1]["disp"] for i in range(1, len(paired))
    ) if paired else False
    call_same_order = all(
        paired[i]["ctor_call"]["addr"] > paired[i - 1]["ctor_call"]["addr"]
        for i in range(1, len(paired))
    ) if paired else False

    with_call = sum(1 for r in stores if r["ctor_call"])
    without_call = len(stores) - with_call
    distinct_disp = len({r["disp"] for r in stores})
    base_counts = dict(Counter(r["base"] for r in stores))
    form_counts = dict(Counter(r["form"] for r in stores))

    # PE verification by RVA -> raw mapping, ImageBase 0x400000, .text raw 0x1000.
    with open(PE, "rb") as fh:
        pe_bytes = fh.read()
    pe_match = 0
    pe_mismatch = []
    for r in stores:
        rva = r["addr"] - IMAGE_BASE
        off = r["hexbytes"] and (TEXT_RAW + (rva - TEXT_RVA))
        if off is not None and 0 <= off < len(pe_bytes) - len(r["raw"]) and \
           pe_bytes[off:off + len(r["raw"])] == r["raw"]:
            pe_match += 1
        else:
            pe_mismatch.append(r["addr"])

    t1 = next(r for r in stores if r["addr"] == 0x665ff9)
    t2 = next(r for r in stores if r["addr"] == 0x66608e)
    ctx1 = t1["context"]
    ctx2 = t2["context"]
    # Byte-identical apart from displacement: compare mnemonic/opcode shape
    # with all immediate disp32 bytes normalized.
    # The two target stores should share the same 12-row code shape once
    # displacements/immediates are normalized. Compare mnemonic and opcode
    # template (hex with disp32 blanked) but not operand text, because the
    # surrounding vptr-adjacent stores intentionally target different slots.
    def norm_shape(c):
        h = c["hexbytes"]
        if len(h) >= 12 and h[:4] in ("c786", "8d86", "89ae", "89be", "899e", "897d", "895d", "c745"):
            h = h[:4] + "????????" + h[12:]
        return (c["mn"], h)
    ctx_same = [norm_shape(c) for c in ctx1] == [norm_shape(c) for c in ctx2]
    ctx_exact = [c["hexbytes"] for c in ctx1] == [c["hexbytes"] for c in ctx2]

    lines = []
    add = lines.append
    add("R323W CARD B RESULT")
    add("mode=STATIC corpus=_r281_lead/insn.tsv pe=ra2bench/gamemd.exe")
    add(f"total_rows={total_rows} body_rows={body_rows}")
    add(f"body_lo=0x{BODY_LO:x} body_hi=0x{BODY_HI:x} ctor=0x{CTOR:x} window_rows={WINDOW}")
    add(f"store_count={len(stores)} distinct_disp={distinct_disp} fake_0x7e4dd9_count={len(fake_hits)}")
    add(f"base_counts={base_counts} form_counts={form_counts}")
    add(f"positive_parser_0x665ff9={'PASS' if positive_parser else 'FAIL'}")
    add("")
    add("SECTION 1 STORES")
    for r in stores:
        cb = "none" if not r["ctor_call"] else f"{r['call_bytes_back']}B"
        wb = "none" if not r["base_write"] else f"{r['write_bytes_back']}B"
        add(f"{r['addr']:08x} disp=0x{r['disp']:x} base={r['base']} form={r['form']} bytes={r['hexbytes']} "
            f"ctor_back={cb} "
            f"rows_back={'none' if r['call_rows_back'] is None else r['call_rows_back']} "
            f"basewrite_back={wb}")
    add("")
    add("SECTION 2 CALL DISTANCES")
    add("distances_bytes_sorted=" + ",".join(str(x) for x in distances))
    add(f"min={min(distances) if distances else 'n/a'} max={max(distances) if distances else 'n/a'} "
        f"median={med if med is not None else 'n/a'}")
    add("duplicates=" + ("none" if all(v == 1 for v in dist_counts.values()) else
        ",".join(f"{k}x{v}" for k, v in sorted(dist_counts.items()) if v > 1)))
    add(f"with_ctor_call={with_call} without_ctor_call={without_call}")
    add("different_ctor_intervenes_count=" + str(sum(1 for r in stores if r["different_ctor_intervenes"])))
    add("")
    add("SECTION 3 REPEATED IDIOM TEST")
    add("slot_addr_deltas=" + ",".join(str(x) for x in store_deltas))
    add("call_addr_deltas=" + ",".join(str(x) for x in call_deltas))
    add(f"slot_deltas_all_equal={len(set(store_deltas)) == 1 if store_deltas else False}")
    add(f"call_deltas_all_equal={len(set(call_deltas)) == 1 if call_deltas else False}")
    add(f"displacement_order_follows_call_order={disp_same_order and call_same_order}")
    add("")
    add("SECTION 4 TARGET CONTEXTS")
    for label, r in (("0x665ff9", t1), ("0x66608e", t2)):
        add(f"target={label} disp=0x{r['disp']:x} form={r['form']} bytes={r['hexbytes']}")
        for c in r["context"]:
            add(f"  {c['addr']:08x} {c['hexbytes']} {c['mn']} {c['ops']}")
    add(f"context_byte_identical_apart_from_disp={ctx_same}")
    add(f"context_exact_byte_identical={ctx_exact}")
    add("")
    add("SECTION 5 PE RAW VERIFICATION")
    add(f"cited={len(stores)} pe_match={pe_match} pe_mismatch={len(pe_mismatch)}")
    if pe_mismatch:
        add("mismatches=" + ",".join(format(x, "x") for x in pe_mismatch))
    add("")
    add("SECTION 6 CONTROLS")
    add(f"fake_immediate_0x7e4dd9_store_count={len(fake_hits)}")
    add("positive_parser_test=PASS" if positive_parser else "positive_parser_test=FAIL")
    add("lf_only=pending")
    add("")

    with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))

    verdict = ("one repeated constructor idiom at regular strides"
               if len(set(call_deltas)) == 1 and len(set(store_deltas)) == 1
               else "distinct field groups / irregular constructor repetition")

    summary = []
    s = summary.append
    s("# R323W Card B Summary")
    s("")
    s(f"- store_count: {len(stores)}; distinct displacements: {distinct_disp}")
    s(f"- fake immediate 0x7e4dd9 decoded stores: {len(fake_hits)}")
    s(f"- stores with 0x477be0 call within 12 rows: {with_call}; without: {without_call}")
    s(f"- call-to-slot byte distances: min={min(distances) if distances else 'n/a'} "
      f"max={max(distances) if distances else 'n/a'} median={med if med is not None else 'n/a'}")
    s(f"- slot address deltas constant: {len(set(store_deltas)) == 1 if store_deltas else False}; "
      f"call address deltas constant: {len(set(call_deltas)) == 1 if call_deltas else False}")
    s(f"- displacement order follows call order: {disp_same_order and call_same_order}")
    s(f"- target contexts byte-identical apart from displacement: {ctx_same}")
    s(f"- PE raw verification: cited={len(stores)} match={pe_match} mismatch={len(pe_mismatch)}")
    s(f"- verdict: {verdict}")
    s(f"- outputs: {RESULT}, {SUMMARY}")
    s("")

    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(summary))

    # Final control pass over both output files.
    for path in (RESULT, SUMMARY):
        with open(path, "rb") as fh:
            data = fh.read()
        cr = data.count(b"\r")
        bt = data.count(bytes([96]))
        if cr or bt:
            data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").replace(bytes([96]), b"'")
            with open(path, "wb") as fh:
                fh.write(data)
    with open(RESULT, "r", encoding="utf-8", newline="") as fh:
        txt = fh.read()
    txt = txt.replace("lf_only=pending", "lf_only=PASS cr=0 backtick=0")
    with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(txt)

    print(f"rows={total_rows} body_rows={body_rows} stores={len(stores)} fake={len(fake_hits)} "
          f"with_call={with_call} without={without_call} dist_min={min(distances) if distances else 'na'} "
          f"dist_max={max(distances) if distances else 'na'} pe_match={pe_match} "
          f"pe_mismatch={len(pe_mismatch)} ctx_same={ctx_same} verdict={verdict}")


if __name__ == "__main__":
    main()
