#!/usr/bin/env python3
# S323 R5B2 Card A - one-pass streaming evidence collector.
# Streams insn.tsv exactly once, performs bounded PE reads, emits result.txt once.

import hashlib
import os
import re
import struct
from collections import deque

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
OUTDIR = BASE + "/_r323_ab/cardA"
OUT = OUTDIR + "/result.txt"

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706

TARGETS = (0x66FE06, 0x66FE0C, 0x66FE26)
FAKES = (0x66FE07, 0x66FE0D, 0x66FE27)
PARENT = (0x665647, 0x667A26)
PARENT_WRITES = (0x66714A, 0x667157)
WLO, WHI = 0x66D000, 0x672000
ANCHORS = (0x66FE06, 0x66FE0C, 0x66FE26, 0x66714A, 0x667157)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pe_anchor_rows():
    with open(PE, "rb") as f:
        hdr = f.read(0x400)
        e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
        coff = e_lfanew + 4
        machine, nsec, _td, _ts, _sp, szopt, _chars = struct.unpack_from("<HHIIIHH", hdr, coff)
        opt = coff + 20
        magic = struct.unpack_from("<H", hdr, opt)[0]
        if magic == 0x10B:
            imagebase = struct.unpack_from("<I", hdr, opt + 28)[0]
        elif magic == 0x20B:
            imagebase = struct.unpack_from("<Q", hdr, opt + 24)[0]
        else:
            raise ValueError("unsupported optional header magic")
        secs = []
        so = opt + szopt
        for i in range(nsec):
            o = so + i * 40
            name = hdr[o:o + 8].rstrip(b"\x00").decode("latin1")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", hdr, o + 8)
            secs.append((name, vaddr, vsize, rawptr, rawsize))
        out = [("PE_META", "machine=" + hex(machine), "sections=" + str(nsec),
                "magic=" + hex(magic), "imagebase=" + hex(imagebase))]
        for a in ANCHORS:
            rva = a - imagebase
            off = None
            sec = None
            for name, vaddr, vsize, rawptr, rawsize in secs:
                if vaddr <= rva < vaddr + max(vsize, rawsize):
                    off = rawptr + (rva - vaddr)
                    sec = name
                    break
            if off is None:
                out.append(("PE_ANCHOR", hex(a), "NO_SECTION", "", ""))
                continue
            f.seek(off)
            raw = f.read(32)
            d0 = struct.unpack_from("<I", raw, 0)[0]
            out.append(("PE_ANCHOR", hex(a), "rva=" + hex(rva), "off=" + hex(off),
                        "sec=" + sec + " raw32=" + raw.hex() + " dword0=" + hex(d0)))
        return out


def rowstr(r):
    return hex(r[0]) + " | " + r[1] + " | " + r[2] + " | " + r[3]


def disp32_from_bytes(b):
    return b[-8:] if len(b) >= 8 else "(short)"


def disp_from_operand(op):
    m = re.search(r"0x(13e8|13ec)", op, re.I)
    return m.group(1).lower() if m else "-"


def mem_class(r):
    op = r[3]
    first = op.split(",")[0]
    if re.search(r"\[esi\s*\+\s*0x(13e8|13ec)\]", first, re.I):
        if r[2].lower() in ("cmp", "test"):
            return "other"
        return "write"
    if re.search(r"\[esi\s*\+\s*0x(13e8|13ec)\]", op, re.I):
        return "read"
    return "other"


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    anchors = pe_anchor_rows()

    phys = 0
    pf = 0
    prev = deque(maxlen=7)
    pre_ctx = {}
    post_ctx = {t: [] for t in TARGETS}
    target_rows = {}
    target_counts = {t: 0 for t in TARGETS}
    ret_before = {}
    ret_after = {}
    all_ret_n = 0
    fake_rows = []
    window = []
    census = []
    census_other = []

    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            phys += 1
            s = line.rstrip("\n")
            p = s.split("\t")
            if len(p) != 4:
                pf += 1
                continue
            try:
                a = int(p[0], 16)
            except ValueError:
                pf += 1
                continue
            r = (a, p[1], p[2], p[3])

            for t in TARGETS:
                if a == t:
                    target_counts[t] += 1
                    if t not in target_rows:
                        target_rows[t] = r
                        pre_ctx[t] = list(prev)
                elif a > t and t in target_rows and len(post_ctx[t]) < 6:
                    post_ctx[t].append(r)

            if r[2].startswith("ret"):
                all_ret_n += 1
                for t in TARGETS:
                    if a <= t:
                        ret_before[t] = r
                    elif a > t and t not in ret_after:
                        ret_after[t] = r

            if a in FAKES:
                fake_rows.append(r)
            if WLO <= a <= WHI:
                window.append(r)
            opl = p[3].lower()
            if "esi" in opl and ("0x13e8" in opl or "0x13ec" in opl):
                if re.search(r"\[esi\s*\+\s*0x(13e8|13ec)\]", p[3], re.I):
                    census.append(r)
                else:
                    census_other.append(r)
            prev.append(r)

    lo = ret_before[TARGETS[0]][0] if TARGETS[0] in ret_before else None
    hi = ret_after[TARGETS[0]][0] if TARGETS[0] in ret_after else None
    bounds_same = (
        all(t in ret_before and ret_before[t][0] == lo for t in TARGETS)
        and all(t in ret_after and ret_after[t][0] == hi for t in TARGETS)
    )
    body = [r for r in window if lo is not None and hi is not None and lo <= r[0] <= hi]
    body_rets = [r for r in body if r[2].startswith("ret")]
    calljmp = [r for r in body if r[2] in ("call", "jmp")]
    internal = []
    outside = {}
    indirect = []
    for r in calljmp:
        m = re.match(r"^0x([0-9a-fA-F]+)$", r[3].strip())
        if m:
            t = int(m.group(1), 16)
            if lo <= t <= hi:
                internal.append((r, t))
            else:
                outside[t] = outside.get(t, 0) + 1
        else:
            indirect.append(r)

    esi_defs = []
    for r in body:
        dst = r[3].split(",")[0].strip().lower()
        if dst == "esi" and r[2] not in ("push", "cmp", "test"):
            esi_defs.append(r)
    esi_est = None
    for r in esi_defs:
        m = re.match(r"^mov\s+esi,\s*([a-z0-9]+)$", r[2] + " " + r[3], re.I)
        if m and m.group(1).lower() in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"):
            esi_est = r
            break
    est_addr = esi_est[0] if esi_est else None
    between = [r for r in esi_defs if est_addr is not None and est_addr <= r[0] <= 0x66FE26]
    esi_uses_pre = [r for r in body if r[0] < 0x66FE06 and re.search(r"\besi\b", r[3], re.I)]

    L = []
    a = L.append
    a("[S1] CORPUS AND HASHES")
    a("tsv_path=" + TSV)
    a("tsv_sha256=" + tsv_sha + " expected=" + EXPECT_TSV + " match=" + str(tsv_sha == EXPECT_TSV))
    a("pe_path=" + PE)
    a("pe_sha256=" + pe_sha + " expected=" + EXPECT_PE + " match=" + str(pe_sha == EXPECT_PE))
    a("physical_lines=" + str(phys) + " expected=" + str(EXPECT_ROWS) + " match=" + str(phys == EXPECT_ROWS))
    a("parse_failures=" + str(pf))
    a("rows_with_ret_mnemonic=" + str(all_ret_n))
    a("")

    a("[S2] EXACT TARGET ROWS WITH SIX NEIGHBOURS EACH SIDE")
    for t in TARGETS:
        a("--- target " + hex(t) + " unique_count=" + str(target_counts[t]) + " ---")
        for r in pre_ctx.get(t, []):
            a("PRE " + rowstr(r))
        if t in target_rows:
            a("AT  " + rowstr(target_rows[t]))
        for r in post_ctx[t]:
            a("POST " + rowstr(r))
        a("")

    a("[S3] RET BOUNDS AND BODY BRANCH STRUCTURE")
    for t in TARGETS:
        a("target=" + hex(t)
          + " prev_ret=" + (rowstr(ret_before[t]) if t in ret_before else "NONE")
          + " next_ret=" + (rowstr(ret_after[t]) if t in ret_after else "NONE"))
    a("bounds_identical_across_targets=" + str(bounds_same))
    a("body_lo=" + (hex(lo) if lo is not None else "NONE")
      + " body_hi=" + (hex(hi) if hi is not None else "NONE")
      + " body_rows=" + str(len(body)))
    a("all_rets_in_body_count=" + str(len(body_rets)))
    for r in body_rets:
        a("RET " + rowstr(r))
    a("call_or_jmp_rows_in_body=" + str(len(calljmp)))
    a("internal_direct_targets_count=" + str(len(internal)))
    for r, t in internal:
        a("INT " + rowstr(r) + " -> " + hex(t))
    a("outside_body_unique_targets=" + str(len(outside)))
    for t in sorted(outside):
        a("OUT " + hex(t) + " count=" + str(outside[t]))
    a("indirect_call_or_jmp_count=" + str(len(indirect)))
    for r in indirect:
        a("IND " + rowstr(r))
    a("")

    a("[S4] ESI PROVENANCE IN COMMON BODY")
    a("esi_register_writes_count=" + str(len(esi_defs)))
    for r in esi_defs:
        a("ESIDEF " + rowstr(r))
    a("earliest_esi_from_register="
      + (rowstr(esi_est) if esi_est else "NONE"))
    a("writes_between_establishment_and_0x66fe26_count=" + str(len(between)))
    for r in between:
        a("BETWEEN " + rowstr(r))
    a("esi_uses_before_0x66fe06_count=" + str(len(esi_uses_pre)))
    for r in esi_uses_pre:
        a("ESIUSE " + rowstr(r))
    a("")

    a("[S5] WHOLE-CORPUS TAIL FIELD CENSUS")
    a("exact_esi_disp_13e8_or_13ec_count=" + str(len(census)))
    for r in census:
        inpar = PARENT[0] <= r[0] <= PARENT[1]
        incon = lo is not None and hi is not None and lo <= r[0] <= hi
        a("CENSUS " + rowstr(r)
          + " disp32=" + disp32_from_bytes(r[1])
          + " disp=" + disp_from_operand(r[3])
          + " class=" + mem_class(r)
          + " parent=" + str(inpar) + " consumer=" + str(incon))
    a("other_esi_mentions_of_disp_hex_count=" + str(len(census_other)))
    for r in census_other:
        a("OTHER " + rowstr(r))
    a("parent_tail_write_rows=" + str(len([r for r in census if r[0] in PARENT_WRITES])))
    a("consumer_target_rows_in_census=" + str(len([r for r in census if r[0] in TARGETS])))
    a("")

    a("[S6] PE ANCHORS")
    for x in anchors:
        a(" | ".join(x))
    a("fake_addresses_seen=" + str(len(fake_rows)))
    for r in fake_rows:
        a("FAKE " + rowstr(r))
    a("")

    a("[S7] CONTROLS")
    a("POS hashes_match=" + str(tsv_sha == EXPECT_TSV and pe_sha == EXPECT_PE))
    a("POS row_count_match=" + str(phys == EXPECT_ROWS))
    a("POS parse_failures_zero=" + str(pf == 0))
    a("POS each_target_unique=" + str(all(target_counts[t] == 1 for t in TARGETS)))
    a("POS each_parent_write_unique="
      + str(all(len([r for r in census if r[0] == w]) == 1 for w in PARENT_WRITES)))
    a("POS fake_addresses_absent=" + str(len(fake_rows) == 0))
    a("POS interval_bounds_identical=" + str(bounds_same))
    a("POS parent_and_consumer_body_rets_each_two="
      + str(len(body_rets) == 2))
    a("POS consumer_census_rows_three="
      + str(len([r for r in census if lo is not None and hi is not None and lo <= r[0] <= hi and r[0] in TARGETS]) == 3))
    a("NEG no_esi_write_between_establishment_and_last_target="
      + str(all(r[0] < 0x66FE06 or r[0] > 0x66FE26 for r in esi_defs if r[0] >= est_addr)) if est_addr else "NEG no_esi_write=N/A")
    a("NEG no_extra_census_rows=" + str(len(census) == 5))
    a("NEG no_fake_rows=" + str(len(fake_rows) == 0))

    text = "\n".join(L) + "\n"
    cr_n = text.count("\r")
    bt_n = text.count(chr(96))
    text += ("LF_ONLY=" + str(cr_n == 0)
             + " CR_COUNT=" + str(cr_n)
             + " BACKTICK_COUNT=" + str(bt_n) + "\n")
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("wrote", OUT, "bytes", len(text.encode("utf-8")), "lines", text.count("\n"))


if __name__ == "__main__":
    main()
