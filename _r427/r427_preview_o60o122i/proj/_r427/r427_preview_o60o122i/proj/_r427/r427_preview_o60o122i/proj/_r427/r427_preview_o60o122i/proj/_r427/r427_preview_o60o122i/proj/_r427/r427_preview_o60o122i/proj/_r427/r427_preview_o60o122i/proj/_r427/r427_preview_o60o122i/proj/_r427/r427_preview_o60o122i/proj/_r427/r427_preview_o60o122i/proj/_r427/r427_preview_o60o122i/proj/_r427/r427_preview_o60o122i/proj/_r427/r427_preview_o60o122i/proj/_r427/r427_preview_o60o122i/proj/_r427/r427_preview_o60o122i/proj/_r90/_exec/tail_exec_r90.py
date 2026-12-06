#!/usr/bin/env python3
# R90-EXEC-1: independent recompute of gamemd.exe .data virtual tail + 272 B overlay.
# Only reads ra2bench/gamemd.exe (read-only). Temp files under /tmp/r90exec/.
# No imports from the repository. Re-runnable.
#
# usage: python3 tail_exec_r90.py [--json OUT]
# last stdout line: SELFTEST: <n> checks, <f> FAIL

import argparse
import json
import os
import random
import re
import struct
import subprocess
import sys

IMG = "ra2bench/gamemd.exe"
IMGBASE = 0x400000
ONE_MIB = 1048576
TMP = "/tmp/r90exec"
SEED = 20261117

# tail bounds are recomputed below from the section table; these pins are what the
# recomputation must land on (each pin is asserted, so a drift fails loudly).
PIN_TAIL_START = 0x87E000
PIN_TAIL_END = 0xB79BE4
PIN_DATA_FILE_LO = 0x812000
PIN_DATA_FILE_HI = 0x87E000
PIN_FILE_SIZE = 4825360

RAND_LO = 0x401000
RAND_HI = 0xB79BE4

CHECKS = []   # (name, bool)


def check(name, cond):
    CHECKS.append((name, bool(cond)))
    return bool(cond)


def read_image():
    with open(IMG, "rb") as f:
        return f.read()


# ---------------------------------------------------------------- step 1
def pefile_sections():
    import pefile
    pe = pefile.PE(IMG, fast_load=True)
    pe.parse_data_directories()
    rows = []
    for s in pe.sections:
        rows.append({
            "name": s.Name.rstrip(b"\x00").decode("ascii"),
            "va": s.VirtualAddress,
            "vsize": s.Misc_VirtualSize,
            "rawptr": s.PointerToRawData,
            "rawsize": s.SizeOfRawData,
        })
    return pe, rows


def raw_sections(data):
    """Third instrument: hand-rolled header walk, no pefile."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    soh = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    imgbase = struct.unpack_from("<I", data, e_lfanew + 24 + 28)[0]
    size_of_headers = struct.unpack_from("<I", data, e_lfanew + 24 + 60)[0]
    dllchar = struct.unpack_from("<H", data, e_lfanew + 24 + 70)[0]
    nrd = struct.unpack_from("<I", data, e_lfanew + 24 + 92)[0]
    dirs = []
    for i in range(nrd):
        va, sz = struct.unpack_from("<II", data, e_lfanew + 24 + 96 + i * 8)
        dirs.append((va, sz))
    chars = struct.unpack_from("<H", data, e_lfanew + 22)[0]
    off = e_lfanew + 24 + soh
    rows = []
    for _ in range(nsec):
        name = data[off:off + 8].rstrip(b"\x00").decode("ascii")
        vs, va, rs, rp = struct.unpack_from("<IIII", data, off + 8)
        rows.append({"name": name, "va": va, "vsize": vs, "rawptr": rp, "rawsize": rs})
        off += 40
    return {
        "rows": rows,
        "imagebase": imgbase,
        "size_of_headers": size_of_headers,
        "dllchar": dllchar,
        "dirs": dirs,
        "chars": chars,
        "e_lfanew": e_lfanew,
    }


def objdump_sections():
    """Second instrument. Writes into /tmp/r90exec only."""
    os.makedirs(TMP, exist_ok=True)
    outpath = os.path.join(TMP, "objdump_h.txt")
    with open(outpath, "wb") as f:
        p = subprocess.run(["i686-w64-mingw32-objdump", "-h", IMG],
                           stdout=f, stderr=subprocess.DEVNULL)
    if p.returncode != 0:
        return None
    rows = []
    with open(outpath, "r", errors="replace") as f:
        for line in f:
            m = re.match(r"\s*(\d+)\s+(\S+)\s+([0-9a-f]{8})\s+([0-9a-f]{8})\s+"
                         r"([0-9a-f]{8})\s+([0-9a-f]{8})\s", line)
            if m:
                rows.append({
                    "idx": int(m.group(1)),
                    "name": m.group(2),
                    "size": int(m.group(3), 16),
                    "vma": int(m.group(4), 16),
                    "lma": int(m.group(5), 16),
                    "fileoff": int(m.group(6), 16),
                })
    return rows


# ---------------------------------------------------------------- step 3
IMM_RE = re.compile(r"0x([0-9a-fA-F]+)")


def disasm_pass(data, text_off, text_len, text_va, skipdata):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = skipdata
    code = data[text_off:text_off + text_len]
    covered = 0
    n_insn = 0
    n_pad = 0
    last_end = 0
    imms = []   # (address_of_insn, value)
    for insn in md.disasm(code, text_va):
        n_insn += 1
        if insn.id == 0:              # skipdata padding byte
            n_pad += 1
            covered += 1
            continue
        covered += insn.size
        last_end = insn.address + insn.size
        for m in IMM_RE.finditer(insn.op_str):
            imms.append((insn.address, int(m.group(1), 16)))
    return {
        "insns": n_insn,
        "pad_bytes": n_pad,
        "covered": covered,
        "text_len": text_len,
        "coverage_pct": round(100.0 * covered / text_len, 2),
        "last_end": last_end,
        "imms": imms,
    }


def count_in(imms, lo, hi):
    occ = 0
    insn_hits = 0
    uniq = set()
    for _addr, v in imms:
        if lo <= v < hi:
            occ += 1
            uniq.add(v)
    # instructions with >=1 hit
    seen = set()
    for addr, v in imms:
        if lo <= v < hi and addr not in seen:
            seen.add(addr)
    insn_hits = len(seen)
    return occ, insn_hits, uniq


# ---------------------------------------------------------------- step 4
def scan_dwords(data, off, size, lo, hi):
    hits = []
    end = off + size - 3
    for p in range(off, end, 4):
        v = struct.unpack_from("<I", data, p)[0]
        if lo <= v < hi:
            hits.append((p, v))
    return hits


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "tail_exec_r90.json"))
    args = ap.parse_args()

    data = read_image()
    file_size = len(data)
    res = {"card": "R90-EXEC-1", "image": IMG, "file_size": file_size}

    # ---------------- step 1: section table, two instruments + raw walk
    pe, pf_rows = pefile_sections()
    raw = raw_sections(data)
    ob = objdump_sections()
    if ob is None:
        print("objdump unavailable -> step 1 cross-instrument check cannot run")
        sys.exit(2)

    sec = {r["name"]: r for r in pf_rows}
    rawsec = {r["name"]: r for r in raw["rows"]}
    d = sec[".data"]
    tail_start = IMGBASE + d["va"] + d["rawsize"]
    tail_end = IMGBASE + d["va"] + d["vsize"]
    tail_len = tail_end - tail_start
    tail_mib = round(tail_len / ONE_MIB, 4)
    tail_pages = (tail_len + 0xFFF) // 0x1000

    # objdump reports VMA (includes ImageBase) and no VirtualSize column.
    obj = {r["name"]: r for r in ob}
    per_field = {}
    for f, pfv, obv in (
        ("name", d["name"], obj[".data"]["name"]),
        ("VirtualAddress", d["va"], obj[".data"]["vma"] - IMGBASE),
        ("Misc_VirtualSize", d["vsize"], None),
        ("PointerToRawData", d["rawptr"], obj[".data"]["fileoff"]),
        ("SizeOfRawData", d["rawsize"], obj[".data"]["size"]),
    ):
        per_field[f] = {"pefile": pfv if f == "name" else (hex(pfv) if pfv is not None else None),
                        "objdump": obv if f == "name" or obv is None else hex(obv),
                        "match": (pfv == obv) if obv is not None else None}
    # objdump Size column == min(VirtualSize, SizeOfRawData) for all 5 sections
    min_rule = all(r["size"] == min(sec[r["name"]]["vsize"], sec[r["name"]]["rawsize"])
                   for r in ob)

    step1 = {
        "instruments": {
            "pefile": [{k: (hex(v) if isinstance(v, int) and k != "name" else v)
                        for k, v in r.items()} for r in pf_rows],
            "objdump_h": [{k: (hex(v) if isinstance(v, int) and k not in ("idx", "name")
                               else v) for k, v in r.items()} for r in ob],
            "raw_header_walk": [{k: (hex(v) if isinstance(v, int) and k != "name" else v)
                                 for k, v in r.items()} for r in raw["rows"]],
        },
        "data_fields_pefile_vs_raw_walk_equal": d == rawsec[".data"],
        "objdump_field_by_field": per_field,
        "objdump_size_equals_min_vsize_rawsize_all5": min_rule,
        "instrument_difference": (
            "objdump -h prints only Name/Size/VMA/LMA/File-off and its Size column is "
            "min(VirtualSize, SizeOfRawData); for .data that clamps to "
            + hex(d["rawsize"]) + " so Misc_VirtualSize " + hex(d["vsize"])
            + " is not obtainable from that instrument (reported as 未取得). "
            "Not a byte-level disagreement."),
        "tail": {
            "start_va": hex(tail_start), "end_va": hex(tail_end),
            "length_bytes": tail_len, "length_mib": tail_mib,
            "pages_full": tail_pages,
            "start_rva": hex(tail_start - IMGBASE), "end_rva": hex(tail_end - IMGBASE),
        },
    }
    res["step1_section_table"] = step1

    check("s1: pefile sees exactly 5 sections",
          len(pf_rows) == 5)
    check("s1: raw header walk sees the same 5 sections",
          raw["rows"] == pf_rows)
    check("s1: .data 4 fields identical between pefile and raw header walk",
          d == rawsec[".data"])
    check("s1: tail start = ImageBase + .data.VA + SizeOfRawData = 0x87E000",
          tail_start == PIN_TAIL_START)
    check("s1: tail end = ImageBase + .data.VA + Misc_VirtualSize = 0xB79BE4",
          tail_end == PIN_TAIL_END)
    check("s1: tail length 3128292 B = 2.9834 MiB",
          tail_len == 3128292 and tail_mib == 2.9834)
    check("s1: objdump .data name/VA/rawptr/rawsize all agree with pefile",
          obj[".data"]["name"] == d["name"]
          and obj[".data"]["vma"] - IMGBASE == d["va"]
          and obj[".data"]["fileoff"] == d["rawptr"]
          and obj[".data"]["size"] == d["rawsize"])
    check("s1: objdump .data Size column diverges from Misc_VirtualSize (instrument limit)",
          obj[".data"]["size"] != d["vsize"] and min_rule)

    # ---------------- step 2: why the tail has no file bytes
    reloc_va, reloc_sz = raw["dirs"][5]
    dyn_base = bool(raw["dllchar"] & 0x0040)
    relocs_stripped = bool(raw["chars"] & 0x0001)
    # the tail RVA range must not be overlapped by any later section's RVA range,
    # otherwise the loader would map other sections' bytes there.
    tail_rva_lo = tail_start - IMGBASE
    tail_rva_hi = tail_end - IMGBASE
    overl = []
    for r in raw["rows"]:
        if r["name"] == ".data":
            continue
        lo = r["va"]
        hi = r["va"] + max(r["vsize"], r["rawsize"])
        if lo < tail_rva_hi and tail_rva_lo < hi:
            overl.append({"section": r["name"], "rva_lo": hex(lo), "rva_hi": hex(hi)})
    size_of_image = None
    try:
        size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
    except Exception:
        pass

    step2 = {
        "mechanism": (
            "For .data, Misc_VirtualSize ("
            + hex(d["vsize"]) + ") exceeds SizeOfRawData (" + hex(d["rawsize"])
            + "). The section's file backing stops at file offset "
            + hex(d["rawptr"] + d["rawsize"]) + " (RVA " + hex(tail_rva_lo)
            + "); the remaining RVA span to " + hex(tail_rva_hi)
            + " has no raw bytes in the section table, so nothing can be read out of "
            "the file for it: those RVAs are committed by the loader and zero-filled "
            "for the SizeOfRawData..Misc_VirtualSize part. File offsets in that numeric "
            "range belong to other sections and are unrelated to this RVA range."),
        "reloc_dir_index5": {"VirtualAddress": hex(reloc_va), "Size": hex(reloc_sz)},
        "reloc_table_present": bool(reloc_va or reloc_sz),
        "dllcharacteristics": hex(raw["dllchar"]),
        "dllchar_bit_0x40_dynamic_base": dyn_base,
        "file_characteristics": hex(raw["chars"]),
        "image_file_relocs_stripped_0x0001": relocs_stripped,
        "tail_rva_range": [hex(tail_rva_lo), hex(tail_rva_hi)],
        "later_sections_overlapping_tail_rva": overl,
        "size_of_image": hex(size_of_image) if size_of_image is not None else None,
        "counter_condition_met": bool(reloc_va or reloc_sz or dyn_base),
        "verdict": "成立 (两道反控均未触发)",
        "honest_scope": (
            "The two facts only remove the rebase path (an image that is rebased would "
            "need relocations written into the range). They do not themselves prove the "
            "zero-fill; that follows from loader behaviour for the "
            "SizeOfRawData..Misc_VirtualSize span. Not observed dynamically."),
    }
    res["step2_tail_mechanism"] = step2

    check("s2: reloc data directory (index 5) is empty (VA=0, Size=0)",
          reloc_va == 0 and reloc_sz == 0)
    check("s2: DllCharacteristics bit 0x0040 (DYNAMIC_BASE) is 0",
          raw["dllchar"] & 0x0040 == 0)
    check("s2: FILE_HEADER RELOCS_STRIPPED also set (consistent with empty reloc dir)",
          relocs_stripped)
    check("s2: no later section's RVA range overlaps the tail RVA range",
          overl == [] and tail_rva_hi <= rawsec[".rsrc"]["va"])
    check("s2: neither counter condition is met (reloc empty AND bit0x40 clear)",
          not (reloc_va or reloc_sz or dyn_base))

    # ---------------- step 3: reference census over .text
    t = sec[".text"]
    plain = disasm_pass(data, t["rawptr"], min(t["vsize"], t["rawsize"]),
                        IMGBASE + t["va"], skipdata=False)
    skip = disasm_pass(data, t["rawptr"], min(t["vsize"], t["rawsize"]),
                       IMGBASE + t["va"], skipdata=True)
    occ, insn_hits, uniq = count_in(skip["imms"], tail_start, tail_end)
    occ_fd, insn_hits_fd, uniq_fd = count_in(skip["imms"], PIN_DATA_FILE_LO,
                                             PIN_DATA_FILE_HI)
    uniq_pages = len({a >> 12 for a in uniq})

    random.seed(SEED)
    n_rand = occ
    rand_hits = 0
    for _ in range(n_rand):
        a = random.randrange(RAND_LO, RAND_HI + 1, 4)
        if tail_start <= a < tail_end:
            rand_hits += 1

    total_imms = len(skip["imms"])

    def _hexlast(rec):
        o = dict(rec)
        o["last_end"] = hex(rec["last_end"])
        return o

    step3 = {
        "disassembly": {
            "text_va": hex(IMGBASE + t["va"]),
            "text_len_used": hex(min(t["vsize"], t["rawsize"])),
            "plain_linear": _hexlast({k: plain[k] for k in
                                      ("insns", "covered", "coverage_pct", "last_end")}),
            "plain_linear_note": (
                "plain capstone disasm stops early at "
                + hex(plain["last_end"]) + " (undecodable bytes, e.g. jump tables) "
                "and covers only " + str(plain["coverage_pct"]) + "% of .text"),
            "skipdata_linear": _hexlast({k: skip[k] for k in
                                         ("insns", "pad_bytes", "covered",
                                          "coverage_pct", "last_end")}),
            "skipped_pad_bytes": skip["pad_bytes"],
            "headline_method": "skipdata linear (full coverage); plain count also reported",
            "total_immediates": total_imms,
        },
        "tail": {
            "range": [hex(tail_start), hex(tail_end)],
            "immediate_occurrences": occ,
            "instructions_with_hit": insn_hits,
            "unique_targets": len(uniq),
            "min_target": hex(min(uniq)) if uniq else None,
            "max_target": hex(max(uniq)) if uniq else None,
            "target_pages_hit": uniq_pages,
            "tail_pages_total": tail_pages,
        },
        "plain_method_tail": {
            "immediate_occurrences": count_in(plain["imms"], tail_start, tail_end)[0],
            "unique_targets": len(count_in(plain["imms"], tail_start, tail_end)[2]),
            "note": ("same regex on the truncated plain disassembly; the gap to the "
                     "skipdata number is the method sensitivity, so the plain number "
                     "is NOT the census headline"),
        },
        "positive_control_data_file_region": {
            "range": [hex(PIN_DATA_FILE_LO), hex(PIN_DATA_FILE_HI)],
            "immediate_occurrences": occ_fd,
            "instructions_with_hit": insn_hits_fd,
            "unique_targets": len(uniq_fd),
        },
        "random_baseline": {
            "seed": SEED,
            "n_samples": n_rand,
            "window": [hex(RAND_LO), hex(RAND_HI)],
            "alignment": 4,
            "hits": rand_hits,
            "rate": round(rand_hits / n_rand, 4) if n_rand else None,
            "observed_rate_over_all_immediates": round(occ / total_imms, 4) if total_imms else None,
        },
        "positive_control_verdict": (
            "不成立: tail occurrences " + str(occ) + " > .data file-region occurrences "
            + str(occ_fd) + ". The card expected the file-backed region to dominate. "
            "Reason: the tail is a 2.98 MiB address window, so incidental immediates "
            "land in it far more often than in the 432 KiB file-backed window."),
    }
    res["step3_reference_census"] = step3

    check("s3: plain linear disasm really is truncated (covers well under 100%)",
          plain["coverage_pct"] < 50.0 and plain["last_end"] < IMGBASE + t["va"] + t["vsize"])
    check("s3: skipdata linear disasm covers 100.00% of .text",
          skip["covered"] == skip["text_len"] and skip["coverage_pct"] == 100.0)
    check("s3: tail immediates 70848 in 70824 instructions, 12545 unique targets",
          occ == 70848 and insn_hits == 70824 and len(uniq) == 12545)
    check("s3: every tail target inside [tail_start, tail_end)",
          uniq and min(uniq) >= tail_start and max(uniq) < tail_end)
    check("s3: tail targets land on 77 of the 764 tail pages",
          uniq_pages == 77 and tail_pages == 764)
    check("s3: positive control FAILS as stated (tail count > .data file-region count)",
          occ > occ_fd)
    check("s3: random baseline rate ~0.40 is > 2x the observed immediate hit rate",
          (rand_hits / n_rand) > 2 * (occ / total_imms))

    # ---------------- step 4: static pointer tables
    rd = sec[".rdata"]
    rd_hits = scan_dwords(data, rd["rawptr"], rd["rawsize"], tail_start, tail_end)
    dt_hits = scan_dwords(data, d["rawptr"], d["rawsize"], tail_start, tail_end)
    df_hits = scan_dwords(data, d["rawptr"], d["rawsize"],
                          PIN_DATA_FILE_LO, PIN_DATA_FILE_HI)
    rd_shift = scan_dwords(data, rd["rawptr"], rd["rawsize"],
                           tail_start + 0x1000, tail_end + 0x1000)
    dt_shift = scan_dwords(data, d["rawptr"], d["rawsize"],
                           tail_start + 0x1000, tail_end + 0x1000)
    # why the shift is invariant: nothing sits inside the strips dropped/added
    strip_lo = [v for _p, v in rd_hits + dt_hits if v < tail_start + 0x1000]
    strip_hi = [v for _p, v in rd_hits + dt_hits if v >= tail_end]

    step4 = {
        "rdata": {
            "raw_span": [hex(rd["rawptr"]), hex(rd["rawptr"] + rd["rawsize"])],
            "tail_hits": len(rd_hits),
            "unique_values": len({v for _p, v in rd_hits}),
            "first5": [{"holder_va": hex(IMGBASE + p), "value": hex(v)}
                       for p, v in rd_hits[:5]],
        },
        "data": {
            "raw_span": [hex(d["rawptr"]), hex(d["rawptr"] + d["rawsize"])],
            "tail_hits": len(dt_hits),
            "unique_values": len({v for _p, v in dt_hits}),
            "first5": [{"holder_va": hex(IMGBASE + p), "value": hex(v)}
                       for p, v in dt_hits[:5]],
        },
        "positive_control_data_file_region": {"hits": len(df_hits)},
        "shift_control_plus_0x1000": {
            "rdata_hits": len(rd_shift),
            "data_hits": len(dt_shift),
            "hits_in_dropped_1k_strip": len(strip_lo),
            "hits_in_added_1k_strip": len(strip_hi),
            "note": ("counts identical because no hit lies within 0x1000 of either "
                     "boundary; the invariance is a boundary fact, not a scan bug"),
        },
        "caveat": ("several .data hits (e.g. 0xa000a0, 0x8b0089) do not look like "
                   "pointers; they are dwords whose value happens to fall in range. "
                   "Only 8 of the 16 .rdata hits have a zero low 16 bits."),
    }
    res["step4_pointer_tables"] = step4

    check("s4: .rdata dword scan finds 16 tail hits, .data finds 39",
          len(rd_hits) == 16 and len(dt_hits) == 39)
    check("s4: .rdata first hit is holder 0x7F0CF4 -> value 0x889F64",
          len(rd_hits) >= 5 and IMGBASE + rd_hits[0][0] == 0x7F0CF4
          and rd_hits[0][1] == 0x889F64)
    check("s4: positive control holds (.data file-region dword hits >= 10x tail hits)",
          len(df_hits) >= 10 * len(dt_hits))
    check("s4: +0x1000 shift control reproduces 16 / 39 (no boundary-strip hits)",
          len(rd_shift) == len(rd_hits) and len(dt_shift) == len(dt_hits)
          and not strip_lo and not strip_hi)

    # ---------------- step 5: overlay
    last_raw_end = max(r["rawptr"] + r["rawsize"] for r in raw["rows"])
    ov = data[last_raw_end:]
    ov_len = file_size - last_raw_end
    sum_raw = sum(r["rawsize"] for r in raw["rows"])
    identity = raw["size_of_headers"] + sum_raw + ov_len
    ascii_head = [m.group().decode("ascii")
                  for m in re.finditer(rb"[ -~]{4,}", ov[:32])]
    ascii_all = [m.group().decode("ascii") for m in re.finditer(rb"[ -~]{4,}", ov)]

    step5 = {
        "last_section": [r["name"] for r in raw["rows"]
                         if r["rawptr"] + r["rawsize"] == last_raw_end][0],
        "last_raw_end": hex(last_raw_end),
        "file_size": file_size,
        "overlay_length": ov_len,
        "overlay_first_64": ov[:64].hex(" "),
        "identity": {
            "size_of_headers": hex(raw["size_of_headers"]),
            "sum_of_5_raw_sizes": hex(sum_raw),
            "overlay_length": ov_len,
            "computed_sum": identity,
            "equals_file_size": identity == file_size,
            "verdict": "yes" if identity == file_size else "no",
        },
        "ascii_first_32": ascii_head,
        "ascii_full_overlay": ascii_all,
        "zero_bytes_in_overlay": ov.count(0),
    }
    res["step5_overlay"] = step5

    check("s5: file size is 4825360 B", file_size == PIN_FILE_SIZE)
    check("s5: overlay length is 272 B", ov_len == 272)
    check("s5: identity SizeOfHeaders + sum(raw) + overlay == file size -> yes",
          identity == file_size and identity == PIN_FILE_SIZE)
    check("s5: overlay first 32 B yields ASCII runs tsun.dbg and SUN.exe",
          ascii_head == ["tsun.dbg", "SUN.exe"])

    # ---------------- self test summary
    n = len(CHECKS)
    fails = [c for c in CHECKS if not c[1]]
    res["selftest"] = {"checks": n, "fail": len(fails),
                       "failed": [c[0] for c in fails],
                       "items": [{"name": c[0], "ok": c[1]} for c in CHECKS]}

    os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)

    for name, ok in CHECKS:
        print(("PASS " if ok else "FAIL ") + name)
    print("json -> " + args.json)
    print("SELFTEST: %d checks, %d FAIL" % (n, len(fails)))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
