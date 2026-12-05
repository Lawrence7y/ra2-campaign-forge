#!/usr/bin/env python3
"""R323V Card A: one-pass static evidence for peer addresses 0x665fe8 / 0x66607d.

Performs exactly one streaming TSV pass, bounded chunked PE reads, one bounded
symbols.json load, and writes a single result.txt. No runtime claims.
"""
import hashlib
import json
import os
import re
from collections import deque

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead", "insn.tsv")
PEFILE = os.path.join(BASE, "ra2bench", "gamemd.exe")
SYMFILE = os.path.join(BASE, "out", "reverse", "symbols.json")
OUTDIR = os.path.join(BASE, "_r323", "cardV_A")
RESULT = os.path.join(OUTDIR, "result.txt")

PEER_A = 0x665FE8
PEER_B = 0x66607D
TARGETS = {PEER_A: "peerA_665fe8", PEER_B: "peerB_66607d"}
KNOWN = [PEER_A, PEER_B, 0x665FF9, 0x66608E]
FAKES = [0x665FE9, 0x66607E]
IMAGE_BASE = 0x400000
WIN_LO = 0x663FE8
WIN_HI = 0x66807D
REG_RE = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b")
HEX_RE = re.compile(r"0x([0-9a-fA-F]+)")
IMM_RE = re.compile(r"^\s*0x[0-9a-fA-F]+\s*$")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def regs_in(ops):
    return set(REG_RE.findall(ops.lower()))


WRITE_MNEMS = {
    "mov", "movzx", "movsx", "lea", "xor", "add", "sub", "and", "or",
    "adc", "sbb", "inc", "dec", "neg", "not", "shl", "shr", "sal", "sar",
    "rol", "ror", "imul", "mul", "pop", "xchg", "bswap", "bsf", "bsr",
}


def dest_regs(row):
    m = row["mnem"].lower()
    ops = row["ops"]
    first = ops.split(",", 1)[0].strip().lower()
    out = set()
    if m in WRITE_MNEMS:
        if first in regs_in(first):
            out.add(first)
        if m == "xchg" and len(ops.split(",", 1)) == 2:
            second = ops.split(",", 1)[1].strip().lower()
            if second in regs_in(second):
                out.add(second)
    elif m.startswith("cmov") or m.startswith("set"):
        if first in regs_in(first):
            out.add(first)
    return out


def prior_writes(recent, base_regs, targets):
    """Nearest prior decoded row writing each base register, at most 3 rows."""
    found = []
    seen = set()
    for row in reversed(recent):
        dr = dest_regs(row)
        hit = dr & base_regs
        if not hit:
            continue
        for reg in sorted(hit):
            key = (reg, row["addr"])
            if key in seen:
                continue
            seen.add(key)
            resolved = None
            for hv in HEX_RE.findall(row["ops"]):
                try:
                    val = int(hv, 16)
                except ValueError:
                    continue
                if val in targets:
                    resolved = val
            found.append({
                "addr": row["addr"], "bytes": row["bytes"],
                "mnem": row["mnem"], "ops": row["ops"],
                "register": reg, "loads_target": resolved,
            })
            if len(found) >= 3:
                return found
    return found


def classify_body(sites, window_rows):
    """Bounding 'strict ret body' = rows between ret rows within the scan window.

    Flags are computed over the containing body of each site. A body is strict
    only when it is bounded by a decoded ret on both sides within the window.
    """
    ret_addrs = [r["addr"] for r in window_rows if r["mnem"].lower().startswith("ret")]
    addrs = [r["addr"] for r in window_rows]
    for site in sites:
        a = site["addr"]
        prior_rets = [x for x in ret_addrs if x < a]
        next_rets = [x for x in ret_addrs if x >= a]
        body_lo = max(prior_rets) if prior_rets else None
        body_hi = min(next_rets) if next_rets else None
        strict = body_lo is not None and body_hi is not None
        flags = {"w6cc": False, "w734": False, "call477be0": False}
        if strict:
            for row in window_rows:
                if body_lo < row["addr"] <= body_hi:
                    low = row["ops"].lower()
                    if "0x6cc" in low:
                        flags["w6cc"] = True
                    if "0x734" in low:
                        flags["w734"] = True
                    if row["mnem"].lower() == "call" and "0x477be0" in low:
                        flags["call477be0"] = True
        site["body_lo"] = body_lo
        site["body_hi"] = body_hi
        site["strict_ret_body"] = strict
        site["body_flags"] = flags


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    lines = []
    add = lines.append

    tsv_hash = sha256_file(TSV)
    pe_hash = sha256_file(PEFILE)
    sym_hash = sha256_file(SYMFILE)

    operand_refs = []
    self_rows = []
    direct_e8 = []
    known_rows = {}
    fake_rows = []
    indirect_total = 0
    indirect_near = []
    window_rows = []
    recent = deque(maxlen=192)
    row_count = 0
    colon_count = 0

    with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
        for raw in fh:
            row_count += 1
            text = raw.rstrip("\n").rstrip("\r")
            parts = text.split("\t")
            if len(parts) < 4:
                colon_count += 1
                continue
            addr_s, bytes_s, mnem, ops = parts[0], parts[1], parts[2], parts[3]
            try:
                addr = int(addr_s, 16)
            except ValueError:
                colon_count += 1
                continue
            row = {"addr": addr, "addr_s": addr_s, "bytes": bytes_s,
                   "mnem": mnem, "ops": ops}

            if addr in KNOWN:
                known_rows[addr] = row
                if addr in TARGETS:
                    self_rows.append(row)
            if addr in FAKES:
                fake_rows.append(row)

            for hv in HEX_RE.findall(ops):
                try:
                    val = int(hv, 16)
                except ValueError:
                    continue
                if val in TARGETS:
                    operand_refs.append({
                        "addr": addr, "bytes": bytes_s, "mnem": mnem,
                        "ops": ops, "target": val,
                        "self_row": (addr == val),
                    })

            lowmn = mnem.lower()
            if (lowmn == "call" and bytes_s.lower().startswith("e8")
                    and IMM_RE.match(ops)):
                try:
                    val = int(ops.strip()[2:], 16)
                except ValueError:
                    val = None
                if val in TARGETS:
                    direct_e8.append(row)

            if lowmn in ("call", "jmp") and not IMM_RE.match(ops):
                indirect_total += 1
                bases = regs_in(ops)
                priors = prior_writes(recent, bases, TARGETS)
                if WIN_LO <= addr <= WIN_HI:
                    resolved = None
                    for pw in priors:
                        if pw["loads_target"] is not None:
                            resolved = pw["loads_target"]
                            break
                    indirect_near.append({
                        "addr": addr, "bytes": bytes_s, "mnem": mnem,
                        "ops": ops, "base_regs": sorted(bases),
                        "prior_writes": priors,
                        "statically_resolved_target": resolved,
                    })

            if WIN_LO <= addr <= WIN_HI:
                window_rows.append(row)
            recent.append(row)

    classify_body(indirect_near, window_rows)

    # Bounded PE reads: chunked literal scan plus exact 64-byte anchors.
    le_hits = {PEER_A: [], PEER_B: []}
    le_total = {PEER_A: 0, PEER_B: 0}
    pats = {
        PEER_A: PEER_A.to_bytes(4, "little"),
        PEER_B: PEER_B.to_bytes(4, "little"),
    }
    with open(PEFILE, "rb") as fh:
        offset = 0
        tail = b""
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            buf = tail + chunk
            base_off = offset - len(tail)
            for target, pat in pats.items():
                start = 0
                while True:
                    idx = buf.find(pat, start)
                    if idx < 0:
                        break
                    le_total[target] += 1
                    le_hits[target].append(base_off + idx)
                    start = idx + 1
            tail = buf[-3:]
            offset += len(chunk)

    import pefile
    pe = pefile.PE(PEFILE, fast_load=True)
    sections = []
    for s in pe.sections:
        name = s.Name.decode("ascii", "replace").rstrip("\0")
        sections.append({
            "name": name, "va": IMAGE_BASE + s.VirtualAddress,
            "rva": s.VirtualAddress, "vsize": s.Misc_VirtualSize,
            "raw_ptr": s.PointerToRawData, "raw_size": s.SizeOfRawData,
        })

    def offset_to_section(off):
        for s in sections:
            if s["raw_ptr"] <= off < s["raw_ptr"] + s["raw_size"]:
                return s["name"], s["rva"] + (off - s["raw_ptr"])
        return "header_or_unmapped", off

    anchors = {}
    for addr in (PEER_A, PEER_B, 0x665FF9, 0x66608E):
        rva = addr - IMAGE_BASE
        anchors[addr] = pe.get_data(rva, 64).hex()

    # Bounded symbols.json read: one load, only VA equality checks.
    with open(SYMFILE, "r", encoding="utf-8") as fh:
        sym = json.load(fh)
    va_re = re.compile(r"^[0-9a-fA-F]{8}$")
    sym_matches = {a: [] for a in KNOWN}
    va_count = 0
    classes = sym.get("classes", {})
    for cname, cval in classes.items():
        if not isinstance(cval, dict):
            continue
        for key, val in cval.items():
            if isinstance(val, str) and va_re.match(val):
                va_count += 1
                v = int(val, 16)
                if v in sym_matches:
                    sym_matches[v].append("%s.%s" % (cname, key))
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, str) and va_re.match(item):
                        va_count += 1
                        v = int(item, 16)
                        if v in sym_matches:
                            sym_matches[v].append("%s.%s" % (cname, key))

    add("=== R323V CARD A EVIDENCE ===")
    add("corpus_tsv_sha256 " + tsv_hash)
    add("pe_sha256 " + pe_hash)
    add("symbols_sha256 " + sym_hash)
    add("tsv_row_count " + str(row_count))
    add("tsv_unparsed_rows " + str(colon_count))
    add("image_base 0x%x" % IMAGE_BASE)
    add("")
    add("=== SECTION TABLE ===")
    for s in sections:
        add("%s va=0x%x rva=0x%x vsize=0x%x raw=0x%x rawsize=0x%x"
            % (s["name"], s["va"], s["rva"], s["vsize"], s["raw_ptr"], s["raw_size"]))
    add("")
    add("=== 1 OPERAND REFERENCES TO TARGETS ===")
    add("operand_reference_count " + str(len(operand_refs)))
    for r in operand_refs:
        add("ref addr=%s bytes=%s mnem=%s ops=%s target=0x%x self=%s"
            % (r["addr"], r["bytes"], r["mnem"], r["ops"], r["target"],
               "yes" if r["self_row"] else "no"))
    add("self_row_count " + str(len(self_rows)))
    for r in self_rows:
        add("self addr=%s bytes=%s mnem=%s ops=%s"
            % (r["addr"], r["bytes"], r["mnem"], r["ops"]))
    add("")
    add("=== 2 DIRECT E8 CALLS TO TARGETS ===")
    add("direct_e8_count " + str(len(direct_e8)))
    for r in direct_e8:
        add("direct addr=%s bytes=%s mnem=%s ops=%s"
            % (r["addr"], r["bytes"], r["mnem"], r["ops"]))
    add("")
    add("=== 3 REGISTER-INDIRECT CALL/JMP ROWS ===")
    add("indirect_total_count " + str(indirect_total))
    add("near_window [0x%x,0x%x] sample_cap 40" % (WIN_LO, WIN_HI))
    add("near_window_rows_total " + str(len(indirect_near)))
    add("near_window_sample_count " + str(min(40, len(indirect_near))))
    add("body_definition rows between decoded ret rows within scan window; strict means bounded both sides")
    for r in indirect_near[:40]:
        add("indirect addr=0x%x bytes=%s mnem=%s ops=%s bases=%s resolved=%s strict_body=%s body=[%s,%s] flags=%s"
            % (r["addr"], r["bytes"], r["mnem"], r["ops"],
               ",".join(r["base_regs"]),
               ("0x%x" % r["statically_resolved_target"]) if r["statically_resolved_target"] is not None else "none",
               "yes" if r["strict_ret_body"] else "no",
               ("0x%x" % r["body_lo"]) if r["body_lo"] is not None else "none",
               ("0x%x" % r["body_hi"]) if r["body_hi"] is not None else "none",
               ",".join("%s=%s" % (k, "yes" if v else "no") for k, v in r["body_flags"].items())))
        for pw in r["prior_writes"]:
            add("  prior_write addr=0x%x bytes=%s mnem=%s ops=%s reg=%s loads_target=%s"
                % (pw["addr"], pw["bytes"], pw["mnem"], pw["ops"],
                   pw["register"],
                   ("0x%x" % pw["loads_target"]) if pw["loads_target"] is not None else "none"))
    resolved_sites = [r for r in indirect_near if r["statically_resolved_target"] is not None]
    add("statically_resolved_indirect_count " + str(len(resolved_sites)))
    for r in resolved_sites:
        add("resolved addr=0x%x target=0x%x" % (r["addr"], r["statically_resolved_target"]))
    split_sites = [r for r in indirect_near
                   if r["strict_ret_body"] and any(r["body_flags"].values())]
    add("strict_body_with_distinguishing_flag_count " + str(len(split_sites)))
    for r in split_sites[:20]:
        add("split_candidate addr=0x%x target=%s flags=%s"
            % (r["addr"],
               ("0x%x" % r["statically_resolved_target"]) if r["statically_resolved_target"] is not None else "none",
               ",".join("%s=%s" % (k, "yes" if v else "no") for k, v in r["body_flags"].items())))
    add("")
    add("=== 4 RAW LE32 PE LITERAL OCCURRENCES ===")
    for target in (PEER_A, PEER_B):
        add("target 0x%x pattern %s total %d listed %d"
            % (target, pats[target].hex(), le_total[target],
               min(200, len(le_hits[target]))))
        for off in le_hits[target][:200]:
            sec, rva = offset_to_section(off)
            add("  file_off=0x%x rva=0x%x va=0x%x section=%s"
                % (off, rva, IMAGE_BASE + rva, sec))
    add("")
    add("=== 5 PARENT-SLOT STORES AND PE ANCHORS ===")
    for addr in (0x665FF9, 0x66608E):
        r = known_rows.get(addr)
        if r is None:
            add("store addr=0x%x TSV_ROW_MISSING" % addr)
        else:
            add("store addr=0x%x bytes=%s mnem=%s ops=%s"
                % (r["addr"], r["bytes"], r["mnem"], r["ops"]))
        add("anchor addr=0x%x rva=0x%x len64 %s" % (addr, addr - IMAGE_BASE, anchors[addr]))
    add("anchor_665fe8_len64 " + anchors[PEER_A])
    add("anchor_66607d_len64 " + anchors[PEER_B])
    add("")
    add("=== 6 SYMBOLS MAPPING (VA EQUALITY ONLY) ===")
    add("va_fields_scanned " + str(va_count))
    for addr in KNOWN:
        add("symbol 0x%x matches %d %s"
            % (addr, len(sym_matches[addr]), ",".join(sym_matches[addr][:8])))
    add("")
    add("=== 7 CONTROLS ===")
    add("POSITIVE corpus_sha256_match " + ("yes" if tsv_hash == "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e" else "no"))
    add("POSITIVE pe_sha256_match " + ("yes" if pe_hash == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476" else "no"))
    add("POSITIVE symbols_sha256_match " + ("yes" if sym_hash == "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688" else "no"))
    add("POSITIVE row_count_exact " + ("yes" if row_count == 1392706 else "no"))
    for addr in KNOWN:
        r = known_rows.get(addr)
        add("POSITIVE exact_row_0x%x %s" % (addr,
            ("yes " + r["bytes"] + " " + r["mnem"] + " " + r["ops"]) if r else "no"))
    row_a = known_rows.get(PEER_A)
    match_ok = False
    if row_a is not None:
        blen = len(row_a["bytes"])
        match_ok = anchors[PEER_A][:blen] == row_a["bytes"].lower()
    self_rows_are_targets = all(r["addr"] in TARGETS for r in self_rows)
    add("POSITIVE pe_anchor_0x665fe8_matches_tsv_bytes " + ("yes" if match_ok else "no"))
    add("POSITIVE self_rows_are_exactly_targets " + ("yes" if self_rows_are_targets else "no"))
    add("NEGATIVE fake_rows_0x665fe9_count " + str(len([r for r in fake_rows if r["addr"] == 0x665FE9])))
    add("NEGATIVE fake_rows_0x66607e_count " + str(len([r for r in fake_rows if r["addr"] == 0x66607E])))
    add("NEGATIVE direct_e8_target_count " + str(len(direct_e8)))
    add("")
    add("=== VERDICT INPUTS ===")
    add("operand_refs_to_targets " + str(len(operand_refs)))
    add("direct_e8_to_targets " + str(len(direct_e8)))
    add("indirect_sites_resolvable_to_target " + str(len(resolved_sites)))
    add("indirect_sites_resolvable_and_splitting " + str(len(
        [r for r in resolved_sites if r["strict_ret_body"] and any(r["body_flags"].values())])))
    add("indirect_total_all_corpus " + str(indirect_total))
    add("indirect_near_window " + str(len(indirect_near)))
    add("target_le32_literal_total_0x665fe8 " + str(le_total[PEER_A]))
    add("target_le32_literal_total_0x66607d " + str(le_total[PEER_B]))
    add("end_of_evidence")

    text = "\n".join(lines) + "\n"
    with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("wrote", RESULT, "lines", len(lines))


if __name__ == "__main__":
    main()
