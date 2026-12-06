import bisect
import hashlib
import os
import re
import struct
import sys

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE_PATH = os.path.join(ROOT, "ra2bench", "gamemd.exe")
PRIOR = os.path.join(ROOT, "_r357", "cardA", "result.txt")
OUTDIR = os.path.join(ROOT, "_r358", "cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_PRIOR = "6be360ee6ef187c5da25d3f5bc898fb78364d78649dd1047f2e05ce74dda548e"
EXPECT_ROWS = 1392706
EXPECT_IMAGE_BASE = 0x400000
FAKE_BASE = 0xB73709
FAKE_CLUSTER_THRESHOLD = 24
FAKE_MNEMONIC = "fake_mov_abs"
REQUESTED_TURNS = 80
ACTUAL_TURNS = 8

HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")
WRITE_RE = re.compile(r"^\s*(?:(byte|word|dword)\s+)?ptr\s*\[\s*(0x[0-9a-fA-F]+)\s*\]\s*,\s*(0x[0-9a-fA-F]+|-?\d+)\s*$")
IMM_RE = re.compile(r"0x[0-9a-fA-F]+|-?\d+")
CALL_LEA_HEX_RE = re.compile(r"0x([0-9a-fA-F]+)")

os.makedirs(OUTDIR, exist_ok=True)


def hx(v):
    return "0x%08x" % v


def normalize_ops(ops, target_va):
    s = ops
    for token in (hx(target_va), ("%08x" % target_va), hex(target_va)):
        s = s.replace(token, "GLOBAL")
        s = s.replace(token.upper(), "GLOBAL")
    def repl(m):
        t = m.group(0)
        try:
            v = int(t, 16) if t.lower().startswith("0x") else int(t, 10)
        except Exception:
            return t
        return "IMM" if -0x10000 <= v <= 0xFFFF else t
    return IMM_RE.sub(repl, s)


def load_bases():
    with open(PRIOR, "rb") as f:
        prior_bytes = f.read()
    prior_hash = hashlib.sha256(prior_bytes).hexdigest()
    text = prior_bytes.decode("utf-8", "replace")
    seen = set()
    bases = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] == "global" and HEX_RE.match(parts[1]):
            va = int(parts[1], 16)
            if va not in seen:
                seen.add(va)
                bases.append(va)
    bases.sort()
    if len(bases) != 18:
        raise SystemExit("prior global count is %d, expected 18" % len(bases))
    return bases, prior_hash


def parse_pe():
    with open(PE_PATH, "rb") as f:
        raw = f.read()
    pe_hash = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(data=raw, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        sections.append({
            "name": name,
            "va": image_base + s.VirtualAddress,
            "vsize": s.Misc_VirtualSize,
            "raw_ptr": s.PointerToRawData,
            "raw_size": s.SizeOfRawData,
            "chars": s.Characteristics,
        })
    return raw, pe_hash, image_base, sections


def section_for_va(va, image_base, sections):
    rva = va - image_base
    for s in sections:
        if s["va"] - image_base <= rva < s["va"] - image_base + max(s["vsize"], s["raw_size"]):
            return s
    return None


def pe_memory_bytes(raw, va, size, image_base, sections):
    s = section_for_va(va, image_base, sections)
    if s is None:
        return None, "no-section", ""
    off_in_sec = va - s["va"]
    if off_in_sec + size <= s["raw_size"]:
        off = s["raw_ptr"] + off_in_sec
        return raw[off:off + size], s["name"], "raw"
    return b"\x00" * size, s["name"] + ":uninit", "uninit"


def scan_tsv(bases):
    pat_to_idx = {struct.pack("<I", va): i for i, va in enumerate(bases)}
    va_to_idx = {va: i for i, va in enumerate(bases)}
    fake_pat = struct.pack("<I", FAKE_BASE)
    xref_rows = [[] for _ in bases]
    write_rows = [[] for _ in bases]
    call_lea_rows = [[] for _ in bases]
    call_lea_seen = [set() for _ in bases]
    rets = []
    lines = 0
    failures = 0
    fake_hits = 0
    h = hashlib.sha256()
    with open(TSV, "rb") as f:
        for bline in f:
            lines += 1
            h.update(bline)
            try:
                line = bline.decode("utf-8").rstrip("\n")
                parts = line.split("\t", 3)
                if len(parts) != 4:
                    raise ValueError("columns")
                addr_s, bytes_s, mnem, ops = parts
                addr = int(addr_s, 16)
                raw_bytes = bytes.fromhex(bytes_s)
            except Exception:
                failures += 1
                continue
            mnem_l = mnem.lower()
            if mnem_l.startswith("ret"):
                rets.append((addr, addr + len(raw_bytes)))
            if fake_pat in raw_bytes:
                fake_hits += 1
            hit_indices = []
            for pat, idx in pat_to_idx.items():
                if pat in raw_bytes:
                    hit_indices.append(idx)
            for idx in hit_indices:
                row = (addr, bytes_s, mnem, ops)
                xref_rows[idx].append(row)
                if (mnem_l == "mov" or mnem_l.startswith("mov")):
                    m = WRITE_RE.match(ops)
                    if m and int(m.group(2), 16) == bases[idx]:
                        write_rows[idx].append(row)
                if mnem_l in ("call", "lea"):
                    key = (addr, bytes_s, mnem, ops)
                    if key not in call_lea_seen[idx]:
                        call_lea_seen[idx].add(key)
                        call_lea_rows[idx].append(row)
            if mnem_l in ("call", "lea"):
                for m in CALL_LEA_HEX_RE.finditer(ops):
                    try:
                        val = int(m.group(1), 16)
                    except Exception:
                        continue
                    idx = va_to_idx.get(val)
                    if idx is None:
                        continue
                    key = (addr, bytes_s, mnem, ops)
                    if key not in call_lea_seen[idx]:
                        call_lea_seen[idx].add(key)
                        call_lea_rows[idx].append(key)
    rets.sort()
    return {
        "tsv_hash": h.hexdigest(),
        "lines": lines,
        "failures": failures,
        "fake_hits": fake_hits,
        "xref_rows": xref_rows,
        "write_rows": write_rows,
        "call_lea_rows": call_lea_rows,
        "rets": rets,
    }


def main():
    bases, prior_hash = load_bases()
    pe_raw, pe_hash, image_base, sections = parse_pe()
    scan = scan_tsv(bases)
    rets = scan["rets"]
    ret_addrs = [a for a, _ in rets]
    ret_ends = [e for _, e in rets]

    def window_for(addr):
        j = bisect.bisect_left(ret_addrs, addr)
        start = ret_ends[j - 1] if j > 0 else 0
        if j < len(ret_addrs) and ret_addrs[j] == addr:
            end = ret_ends[j]
        elif j < len(ret_addrs):
            end = ret_addrs[j]
        else:
            end = 0x100000000
        return (start, end)

    clusters = []
    cur = [0]
    for i in range(1, len(bases)):
        if bases[i] - bases[cur[-1]] <= 0x40:
            cur.append(i)
        else:
            clusters.append(cur)
            cur = [i]
    clusters.append(cur)

    base_info = []
    for i, va in enumerate(bases):
        neigh = None
        for j, other in enumerate(bases):
            if j == i:
                continue
            if abs(other - va) <= 0x40 and (neigh is None or abs(other - va) < abs(neigh - va)):
                neigh = other
        d4, sec_name, read_mode = pe_memory_bytes(pe_raw, va, 4, image_base, sections)
        d8, _, _ = pe_memory_bytes(pe_raw, va, 8, image_base, sections)
        call_rows = scan["call_lea_rows"][i]
        call_in_window = sum(1 for row in call_rows if window_for(row[0])[0] <= row[0] < window_for(row[0])[1])
        base_info.append({
            "va": va,
            "bucket": va & ~7,
            "neighbor": neigh,
            "section": sec_name,
            "read_mode": read_mode,
            "d4": d4.hex() if d4 else "",
            "d8": d8.hex() if d8 else "",
            "section_ok": section_for_va(va, image_base, sections) is not None,
            "xrefs": len(scan["xref_rows"][i]),
            "writes": len(scan["write_rows"][i]),
            "call_lea": len(call_rows),
            "call_lea_window": call_in_window,
        })

    cluster_reports = []
    max_distinct = 0
    max_window = None
    for ci, cluster in enumerate(clusters):
        cluster_set = set(cluster)
        window_rows = {}
        for idx in cluster:
            for row in scan["write_rows"][idx]:
                w = window_for(row[0])
                window_rows.setdefault(w, []).append((idx, row))
        windows = []
        for w, rows in sorted(window_rows.items()):
            distinct_idxs = sorted(set(idx for idx, _ in rows))
            distinct = len(distinct_idxs)
            if distinct > max_distinct:
                max_distinct = distinct
                max_window = w
            windows.append({"start": w[0], "end": w[1], "distinct": distinct, "bases": [bases[i] for i in distinct_idxs], "rows": rows})
        cluster_reports.append({"index": ci, "bases": [bases[i] for i in cluster], "windows": windows})

    fake_writer_matches = sum(1 for rows in scan["write_rows"] for row in rows if row[2] == FAKE_MNEMONIC)
    max_cluster_size = max(len(c) for c in clusters)
    top3_bases = sum(sorted((len(c) for c in clusters), reverse=True)[:3])
    h1_clustering = top3_bases >= 12 and len(clusters) <= 3
    h1_writer = max_distinct >= 3
    h1 = h1_clustering and h1_writer
    controls = {
        "hash_tsv": scan["tsv_hash"] == EXPECT_TSV,
        "hash_pe": pe_hash == EXPECT_PE,
        "hash_prior": prior_hash == EXPECT_PRIOR,
        "row_count": scan["lines"] == EXPECT_ROWS,
        "parse_failures_zero": scan["failures"] == 0,
        "image_base": image_base == EXPECT_IMAGE_BASE,
        "pe_section_membership": all(x["section_ok"] for x in base_info),
        "fake_base_no_operand_match": scan["fake_hits"] == 0,
        "fake_cluster_unreachable": max_cluster_size < FAKE_CLUSTER_THRESHOLD,
        "fake_writer_zero": fake_writer_matches == 0,
    }
    controls_all = all(controls.values())
    if not controls_all:
        verdict = "H3"
    elif h1:
        verdict = "H1"
    else:
        verdict = "H2"

    out = []
    a = out.append
    a("R358_CARD_A_EVIDENCE")
    a("## 1 provenance")
    a("tsv_path\t%s" % TSV)
    a("pe_path\t%s" % PE_PATH)
    a("prior_path\t%s" % PRIOR)
    a("tsv_sha256\t%s" % scan["tsv_hash"])
    a("tsv_expected_sha256\t%s" % EXPECT_TSV)
    a("tsv_hash_match\t%s" % controls["hash_tsv"])
    a("pe_sha256\t%s" % pe_hash)
    a("pe_expected_sha256\t%s" % EXPECT_PE)
    a("pe_hash_match\t%s" % controls["hash_pe"])
    a("prior_sha256\t%s" % prior_hash)
    a("prior_expected_sha256\t%s" % EXPECT_PRIOR)
    a("prior_hash_match\t%s" % controls["hash_prior"])
    a("tsv_physical_lines\t%d" % scan["lines"])
    a("tsv_parsed_rows\t%d" % (scan["lines"] - scan["failures"]))
    a("tsv_parse_failures\t%d" % scan["failures"])
    a("image_base\t%08x" % image_base)
    a("image_base_match\t%s" % controls["image_base"])
    a("section_count\t%d" % len(sections))
    a("section\tname\tva\tvirtual_size\traw_pointer\traw_size\tcharacteristics")
    for s in sections:
        a("section\t%s\t%08x\t%08x\t%08x\t%08x\t%08x" % (s["name"], s["va"], s["vsize"], s["raw_ptr"], s["raw_size"], s["chars"]))
    a("## 2 base verification")
    a("base_count\t%d" % len(bases))
    a("global\tva\tbucket8\tneighbor_40\tsection\tread_mode\tdword4_le\tqword8_le\tsection_ok")
    for x in base_info:
        a("global\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" % (hx(x["va"]), hx(x["bucket"]), hx(x["neighbor"]) if x["neighbor"] is not None else "none", x["section"], x["read_mode"], x["d4"], x["d8"], x["section_ok"]))
    a("## 3 per-base operand and write counts")
    a("global\tva\tbucket8\tneighbor_40\twhole_corpus_operand_rows\tabsolute_write_rows\tcall_or_lea_rows\tcall_or_lea_in_window")
    for x in base_info:
        a("global\t%s\t%s\t%s\t%d\t%d\t%d\t%d" % (hx(x["va"]), hx(x["bucket"]), hx(x["neighbor"]) if x["neighbor"] is not None else "none", x["xrefs"], x["writes"], x["call_lea"], x["call_lea_window"]))
    a("## 4 clusters and writer windows")
    a("cluster_count\t%d" % len(clusters))
    a("cluster_sizes\t%s" % ",".join(str(len(c)) for c in clusters))
    a("top3_cluster_bases\t%d" % top3_bases)
    a("max_distinct_cluster_bases_written_in_one_window\t%d" % max_distinct)
    a("max_window\t%s" % ("%08x-%08x" % max_window if max_window else "none"))
    a("cluster\tindex\tsize\tbases\twriter_windows")
    for cr in cluster_reports:
        a("cluster\t%d\t%d\t%s\t%d" % (cr["index"], len(cr["bases"]), ",".join(hx(v) for v in cr["bases"]), len(cr["windows"])))
        if not cr["windows"]:
            a("cluster_writer\tnone")
        for w in cr["windows"]:
            a("cluster_window\tcluster\t%d\tstart\t%08x\tend\t%08x\tdistinct_bases\t%d\tbases\t%s" % (cr["index"], w["start"], w["end"], w["distinct"], ",".join(hx(v) for v in w["bases"])))
            for idx, row in w["rows"]:
                addr, bytes_s, mnem, ops = row
                a("writer_row\tcluster\t%d\taddr\t%08x\tbytes\t%s\tmnemonic\t%s\toperands\t%s\ttarget_va\t%s\tnormalized\t%s" % (cr["index"], addr, bytes_s, mnem, ops, hx(bases[idx]), normalize_ops(ops, bases[idx])))
    a("## 5 fake controls")
    a("fake_base\t%s" % hx(FAKE_BASE))
    a("fake_base_bytes_nonzero\t%s" % (struct.pack("<I", FAKE_BASE).hex() != "00000000"))
    a("fake_base_exact_operand_rows\t%d" % scan["fake_hits"])
    a("fake_base_negative_control\t%s" % controls["fake_base_no_operand_match"])
    a("fake_cluster_threshold\t%d" % FAKE_CLUSTER_THRESHOLD)
    a("max_cluster_size\t%d" % max_cluster_size)
    a("fake_cluster_unreachable\t%s" % controls["fake_cluster_unreachable"])
    a("fake_writer_mnemonic\t%s" % FAKE_MNEMONIC)
    a("fake_writer_mnemonic_matches\t%d" % fake_writer_matches)
    a("fake_writer_negative_control\t%s" % controls["fake_writer_zero"])
    a("## 6 controls and verdict")
    for k, v in controls.items():
        a("control\t%s\t%s" % (k, v))
    a("controls_all_pass\t%s" % controls_all)
    a("h1_clustering\t%s" % h1_clustering)
    a("h1_writer\t%s" % h1_writer)
    a("requested_turns\t%d" % REQUESTED_TURNS)
    a("actual_turns\t%d" % ACTUAL_TURNS)
    a("VERDICT\t%s" % verdict)

    with open(RESULT, "w", newline="\n") as f:
        f.write("\n".join(out) + "\n")

    s = []
    b = s.append
    b("# R358 Card A summary")
    b("")
    b("VERDICT: %s" % verdict)
    b("")
    b("## Hashes and controls")
    b("")
    b("| item | value |")
    b("| --- | --- |")
    b("| TSV sha256 | %s |" % scan["tsv_hash"])
    b("| PE sha256 | %s |" % pe_hash)
    b("| prior sha256 | %s |" % prior_hash)
    b("| TSV physical lines | %d |" % scan["lines"])
    b("| parse failures | %d |" % scan["failures"])
    b("| image base | %08x |" % image_base)
    b("| all controls pass | %s |" % controls_all)
    b("| requested turns | %d |" % REQUESTED_TURNS)
    b("| actual turns | %d |" % ACTUAL_TURNS)
    b("")
    b("Decision basis: top-3 cluster bases %d, cluster count %d, max distinct cluster bases written in one ret-bounded window %d, window %s." % (top3_bases, len(clusters), max_distinct, ("%08x-%08x" % max_window if max_window else "none")))
    b("")
    b("## Complete 18-base table")
    b("")
    b("| VA | bucket8 | neighbor within 0x40 | section | operand rows | absolute writes | call/lea rows | call/lea in window |")
    b("| --- | --- | --- | --- | ---: | ---: | ---: | ---: |")
    for x in base_info:
        b("| %s | %s | %s | %s | %d | %d | %d | %d |" % (hx(x["va"]), hx(x["bucket"]), hx(x["neighbor"]) if x["neighbor"] is not None else "none", x["section"], x["xrefs"], x["writes"], x["call_lea"], x["call_lea_window"]))
    b("")
    b("## Clusters and writer rows")
    b("")
    b("Cluster count %d; sizes %s." % (len(clusters), ",".join(str(len(c)) for c in clusters)))
    b("")
    for cr in cluster_reports:
        b("Cluster %d bases %s." % (cr["index"], ",".join(hx(v) for v in cr["bases"])))
        if not cr["windows"]:
            b("No absolute writer rows in any enclosing ret-bounded window.")
        for w in cr["windows"]:
            b("Window %08x-%08x writes %d distinct cluster bases: %s." % (w["start"], w["end"], w["distinct"], ",".join(hx(v) for v in w["bases"])))
            for idx, row in w["rows"]:
                addr, bytes_s, mnem, ops = row
                b("- addr %08x, bytes %s, mnemonic %s, operands %s, target %s, normalized %s" % (addr, bytes_s, mnem, ops, hx(bases[idx]), normalize_ops(ops, bases[idx])))
        b("")
    b("## Fake controls")
    b("")
    b("- fake base %s exact operand rows %d, expected 0: %s" % (hx(FAKE_BASE), scan["fake_hits"], controls["fake_base_no_operand_match"]))
    b("- fake cluster threshold %d, max observed cluster %d, unreachable: %s" % (FAKE_CLUSTER_THRESHOLD, max_cluster_size, controls["fake_cluster_unreachable"]))
    b("- fake writer mnemonic %s matches %d rows: %s" % (FAKE_MNEMONIC, fake_writer_matches, controls["fake_writer_zero"]))
    b("")
    b("Static evidence only. No runtime claim, branch-taken claim, object/class name, or inference beyond the emitted rows is made.")
    with open(SUMMARY, "w", newline="\n") as f:
        f.write("\n".join(s) + "\n")
    print("VERDICT", verdict)
    print("RESULT", RESULT, os.path.getsize(RESULT))
    print("SUMMARY", SUMMARY, os.path.getsize(SUMMARY))
    print("CONTROLS", controls)
    print("CLUSTERS", [len(c) for c in clusters], "TOP3", top3_bases, "MAXW", max_distinct, max_window)


if __name__ == "__main__":
    main()
