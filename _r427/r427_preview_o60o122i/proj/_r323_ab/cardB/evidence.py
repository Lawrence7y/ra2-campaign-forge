#!/usr/bin/env python3
# S323 R5B2 Card B - one-pass streaming evidence collector.
# Streams insn.tsv exactly once, performs bounded PE reads, emits result.txt once.

import hashlib
import json
import os
import re
import struct
from collections import defaultdict

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
SYM = BASE + "/out/reverse/symbols.json"
OUTDIR = BASE + "/_r323_ab/cardB"
OUT = OUTDIR + "/result.txt"

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706

VTABLES = (0x7E4E78, 0x7E4DB8)
ANCHORS = (0x477BF8, 0x477DF3, 0x477DF9, 0x477E00)
FAKES = (0x477DF4, 0x477DFA, 0x477E01)
CONSUMER = (0x66FE06, 0x66FE0C, 0x66FE26)
CONSUMER_LO, CONSUMER_HI = 0x66D000, 0x672000
CTOR_BODIES = ((0x477DA8, 0x477E0A), (0x477BD9, 0x477C0E))
SLOT_CAP = 64


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_pe_header():
    with open(PE, "rb") as f:
        hdr = f.read(0x400)
    e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
    machine, nsec, _td, _ts, _sp, szopt, _chars = struct.unpack_from(
        "<HHIIIHH", hdr, e_lfanew + 4)
    opt = e_lfanew + 24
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
    return machine, nsec, magic, imagebase, secs


def section_for(secs, rva):
    for name, vaddr, vsize, rawptr, rawsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            return name, vaddr, vsize, rawptr, rawsize
    return None


def read_slots(imagebase, secs, va):
    out = []
    with open(PE, "rb") as f:
        for i in range(SLOT_CAP):
            cur = va + 4 * i
            rva = cur - imagebase
            sec = section_for(secs, rva)
            if sec is None:
                out.append((i, cur, rva, None, "NO_SECTION", None))
                break
            name, vaddr, vsize, rawptr, rawsize = sec
            off = rawptr + (rva - vaddr)
            if off + 4 > rawptr + rawsize:
                out.append((i, cur, rva, off, name + "_RAW_EOF", None))
                break
            f.seek(off)
            dword = struct.unpack("<I", f.read(4))[0]
            out.append((i, cur, rva, off, name, dword))
            if dword == 0:
                break
    return out


def rowstr(r):
    return hex(r[0]) + " | " + r[1] + " | " + r[2] + " | " + r[3]


def hex8(v):
    return format(v, "08X")


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    sym_sha = sha256_file(SYM)
    machine, nsec, magic, imagebase, secs = parse_pe_header()
    slots = {v: read_slots(imagebase, secs, v) for v in VTABLES}
    sym = json.load(open(SYM, "r", encoding="utf-8"))
    symrecs = {}
    for name, rec in sym.get("classes", {}).items():
        try:
            va = int(rec.get("vtable_va", ""), 16)
        except (ValueError, TypeError):
            continue
        if va in VTABLES:
            symrecs[va] = (name, rec)

    phys = 0
    pf = 0
    anchor_rows = defaultdict(list)
    fake_rows = []
    ctor_rows = {k: [] for k in CTOR_BODIES}
    consumer_window = []
    slot_targets = set()
    for va in VTABLES:
        for _i, _cur, _rva, _off, _sec, dword in slots[va]:
            if dword not in (None, 0):
                slot_targets.add(dword)
    callx = defaultdict(list)
    call_fake = defaultdict(list)
    consumer_rets = []
    ret_before = {}
    ret_after = {}
    all_rets = 0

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

            if a in ANCHORS:
                anchor_rows[a].append(r)
            if a in FAKES:
                fake_rows.append(r)
            for lo, hi in CTOR_BODIES:
                if lo <= a <= hi:
                    ctor_rows[(lo, hi)].append(r)
            if CONSUMER_LO <= a <= CONSUMER_HI:
                consumer_window.append(r)
            if r[2].startswith("ret"):
                all_rets += 1
                for t in CONSUMER:
                    if a <= t:
                        ret_before[t] = r
                    elif a > t and t not in ret_after:
                        ret_after[t] = r
                for t in ANCHORS:
                    if a <= t:
                        ret_before[t] = r
                    elif a > t and t not in ret_after:
                        ret_after[t] = r

            if r[2].lower().startswith("call"):
                m = re.match(r"^0x([0-9a-fA-F]+)$", r[3].strip())
                if m:
                    t = int(m.group(1), 16)
                    if t in slot_targets:
                        callx[t].append(r)
                    for fa in FAKES:
                        if t == fa:
                            call_fake[fa].append(r)

    consumer_lo = ret_before[CONSUMER[0]][0] if CONSUMER[0] in ret_before else None
    consumer_hi = ret_after[CONSUMER[0]][0] if CONSUMER[0] in ret_after else None
    consumer_body = [r for r in consumer_window
                     if consumer_lo is not None and consumer_hi is not None
                     and consumer_lo <= r[0] <= consumer_hi]
    consumer_rets = [r for r in consumer_body if r[2].startswith("ret")]
    same_bounds = all(t in ret_before and ret_before[t][0] == consumer_lo
                      and t in ret_after and ret_after[t][0] == consumer_hi
                      for t in CONSUMER)

    needle_re = re.compile(
        r"(7e4db8|7e4e78|\[[^]]*\b0x10\b[^]]*\]|\[[^]]*\b0x14\b[^]]*)",
        re.I)
    ctor_filtered = {}
    for key, rows in ctor_rows.items():
        ctor_filtered[key] = [r for r in rows if needle_re.search(r[3])]

    # Symbols equality for 0x7e4e78: exact ordered list of PE dwords vs vfuncs.
    pe_list_4e78 = [d for _i, _cur, _rva, _off, _sec, d in slots[0x7E4E78]
                    if d not in (None, 0)]
    sym_list_4e78 = []
    sym_count_4e78 = None
    if 0x7E4E78 in symrecs:
        rec = symrecs[0x7E4E78][1]
        sym_count_4e78 = rec.get("vfunc_count")
        sym_list_4e78 = [int(x, 16) for x in rec.get("vfuncs", [])]
    sym_eq = (len(pe_list_4e78) == 7 and sym_count_4e78 == 7
              and pe_list_4e78 == sym_list_4e78)

    # Slot / anchor overlap with consumer body.
    overlap = []
    for va in VTABLES:
        for _i, cur, _rva, _off, _sec, dword in slots[va]:
            if dword in (None, 0):
                continue
            if consumer_lo is not None and consumer_hi is not None \
                    and consumer_lo <= dword <= consumer_hi:
                overlap.append(("slot_target", hex(cur), hex(dword)))
    for a in ANCHORS:
        if consumer_lo is not None and consumer_hi is not None \
                and consumer_lo <= a <= consumer_hi:
            overlap.append(("anchor", hex(a), ""))

    L = []
    a = L.append
    a("[S1] CORPUS AND HASHES")
    a("tsv_path=" + TSV)
    a("tsv_sha256=" + tsv_sha + " expected=" + EXPECT_TSV
      + " match=" + str(tsv_sha == EXPECT_TSV))
    a("pe_path=" + PE)
    a("pe_sha256=" + pe_sha + " expected=" + EXPECT_PE
      + " match=" + str(pe_sha == EXPECT_PE))
    a("symbols_path=" + SYM)
    a("symbols_sha256=" + sym_sha)
    a("physical_lines=" + str(phys) + " expected=" + str(EXPECT_ROWS)
      + " match=" + str(phys == EXPECT_ROWS))
    a("parse_failures=" + str(pf))
    a("pe_machine=" + hex(machine) + " optional_magic=" + hex(magic)
      + " sections=" + str(nsec) + " image_base=" + hex(imagebase))
    a("symbol_classes=" + str(len(sym.get("classes", {}))))
    a("")

    a("[S2] RAW PE SLOT ENUMERATION")
    for va in VTABLES:
        a("--- vtable " + hex(va) + " ---")
        for i, cur, rva, off, sec, dword in slots[va]:
            a("slot_index=" + str(i) + " va=" + hex(cur) + " rva=" + hex(rva)
              + " file_off=" + (hex(off) if off is not None else "NONE")
              + " section=" + sec
              + " dword=" + (hex(dword) if dword is not None else "NONE"))
        a("nonzero_count=" + str(sum(1 for x in slots[va]
                                     if x[5] not in (None, 0))))
    a("")

    a("[S3] SYMBOLS.JSON RECORDS")
    for va in VTABLES:
        a("--- vtable_va " + hex(va) + " ---")
        if va not in symrecs:
            a("NO_RECORD")
            continue
        name, rec = symrecs[va]
        a("class=" + name)
        a("record=" + json.dumps(rec, sort_keys=True, ensure_ascii=False))
        a("vfunc_count=" + str(rec.get("vfunc_count")))
        a("vfuncs=" + json.dumps(rec.get("vfuncs"), ensure_ascii=False))
    a("symbols_4e78_pe_list=" + json.dumps([hex(x) for x in pe_list_4e78]))
    a("symbols_4e78_sym_list=" + json.dumps([hex(x) for x in sym_list_4e78]))
    a("symbols_4e78_exact_list_equality=" + str(sym_eq))
    a("")

    a("[S4] EXACT ANCHOR ROWS, FAKES AND CONSTRUCTOR BODY FILTER")
    for t in ANCHORS:
        a("--- anchor " + hex(t) + " count=" + str(len(anchor_rows[t])) + " ---")
        for r in anchor_rows[t]:
            a("AT " + rowstr(r))
    for fa in FAKES:
        a("fake " + hex(fa) + " count=" + str(len(fake_rows)
                                              + sum(1 for r in call_fake[fa])))
        for r in fake_rows:
            if r[0] == fa:
                a("FAKEROW " + rowstr(r))
        for r in call_fake[fa]:
            a("FAKECALL " + rowstr(r))
    for key, rows in ctor_filtered.items():
        a("--- ctor body " + hex(key[0]) + ".." + hex(key[1])
          + " filtered_rows=" + str(len(rows)) + " ---")
        for r in rows:
            a("CTOR " + rowstr(r))
    a("")

    a("[S5] WHOLE-CORPUS DIRECT CALL CROSS REFERENCES")
    for va in VTABLES:
        a("--- calls for vtable " + hex(va) + " ---")
        for _i, cur, _rva, _off, _sec, dword in slots[va]:
            if dword in (None, 0):
                continue
            rs = callx.get(dword, [])
            a("target=" + hex(dword) + " slot_va=" + hex(cur)
              + " call_count=" + str(len(rs))
              + (" ZERO_CALL" if not rs else ""))
            for r in rs:
                a("CALL " + rowstr(r))
    a("fake_call_targets_total="
      + str(sum(len(v) for v in call_fake.values())))
    a("")

    a("[S6] CONSUMER BODY SEPARATION")
    for t in CONSUMER:
        a("consumer_anchor=" + hex(t)
          + " prev_ret=" + (rowstr(ret_before[t]) if t in ret_before else "NONE")
          + " next_ret=" + (rowstr(ret_after[t]) if t in ret_after else "NONE"))
    a("consumer_bounds_identical=" + str(same_bounds))
    a("consumer_lo=" + (hex(consumer_lo) if consumer_lo is not None else "NONE")
      + " consumer_hi=" + (hex(consumer_hi) if consumer_hi is not None else "NONE")
      + " consumer_body_rows=" + str(len(consumer_body)))
    a("consumer_rets_count=" + str(len(consumer_rets)))
    for r in consumer_rets:
        a("CONSRET " + rowstr(r))
    a("overlap_count=" + str(len(overlap)))
    for x in overlap:
        a("OVERLAP " + " | ".join(x))
    a("")

    a("[S7] CONTROLS")
    a("POS tsv_hash_match=" + str(tsv_sha == EXPECT_TSV))
    a("POS pe_hash_match=" + str(pe_sha == EXPECT_PE))
    a("POS row_count_match=" + str(phys == EXPECT_ROWS))
    a("POS parse_failures_zero=" + str(pf == 0))
    a("POS each_anchor_unique=" + str(all(len(anchor_rows[t]) == 1
                                          for t in ANCHORS)))
    a("POS seven_nonzero_slots_4e78=" + str(len(pe_list_4e78) == 7))
    a("POS symbols_exact_equality=" + str(sym_eq))
    a("POS consumer_bounds_identical=" + str(same_bounds))
    a("NEG fake_address_rows_absent=" + str(len(fake_rows) == 0))
    a("NEG fake_call_targets_absent="
      + str(sum(len(v) for v in call_fake.values()) == 0))
    a("NEG no_slot_or_anchor_in_consumer_body=" + str(len(overlap) == 0))
    a("NEG no_zero_call_target_assumed="
      + str(any(not callx.get(d) for d in slot_targets)))

    text = "\n".join(L) + "\n"
    cr = text.count("\r")
    bt = text.count(chr(96))
    text += ("LF_ONLY=" + str(cr == 0) + " CR_COUNT=" + str(cr)
             + " BACKTICK_COUNT=" + str(bt) + "\n")
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("wrote", OUT, "bytes", len(text.encode("utf-8")), "lines",
          text.count("\n"), "tsv_sha", tsv_sha, "rows", phys, "pf", pf,
          "sym_eq", sym_eq, "overlap", len(overlap))


if __name__ == "__main__":
    main()
