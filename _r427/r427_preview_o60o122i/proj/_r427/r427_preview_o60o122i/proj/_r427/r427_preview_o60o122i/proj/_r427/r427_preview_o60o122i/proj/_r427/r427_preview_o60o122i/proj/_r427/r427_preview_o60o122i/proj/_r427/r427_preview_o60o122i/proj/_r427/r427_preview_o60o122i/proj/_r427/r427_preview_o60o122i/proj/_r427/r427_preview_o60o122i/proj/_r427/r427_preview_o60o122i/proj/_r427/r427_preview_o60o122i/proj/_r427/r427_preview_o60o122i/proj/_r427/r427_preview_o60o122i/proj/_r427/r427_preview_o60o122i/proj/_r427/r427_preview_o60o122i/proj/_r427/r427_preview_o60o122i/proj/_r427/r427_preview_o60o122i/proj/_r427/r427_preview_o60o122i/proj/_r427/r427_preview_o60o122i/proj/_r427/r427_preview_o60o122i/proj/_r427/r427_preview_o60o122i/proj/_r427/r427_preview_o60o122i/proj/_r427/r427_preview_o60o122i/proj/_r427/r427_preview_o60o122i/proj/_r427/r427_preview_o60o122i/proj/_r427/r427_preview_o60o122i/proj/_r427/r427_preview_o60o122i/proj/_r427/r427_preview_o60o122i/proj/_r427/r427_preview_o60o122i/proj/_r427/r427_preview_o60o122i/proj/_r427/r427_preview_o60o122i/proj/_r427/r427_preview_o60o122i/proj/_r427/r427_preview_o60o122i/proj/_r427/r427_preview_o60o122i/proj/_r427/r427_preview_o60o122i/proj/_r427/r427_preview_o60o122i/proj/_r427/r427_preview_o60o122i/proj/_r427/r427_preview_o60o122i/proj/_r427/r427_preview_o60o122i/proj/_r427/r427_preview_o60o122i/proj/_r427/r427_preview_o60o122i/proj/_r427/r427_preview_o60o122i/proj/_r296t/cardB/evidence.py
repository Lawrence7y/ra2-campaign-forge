#!/usr/bin/env python3
# S296T Card B - exhaustive operand-reference census for 0x7e2198.
# One streaming pass over insn.tsv plus bounded PE seeks; emits result.txt.
# No runtime inference, no whole-.text detail disassembly.

import hashlib
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r296t", "cardB")
OUT = os.path.join(OUTDIR, "result.txt")

TARGET = "0x7e2198"
EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
EXPECT_BASE = 0x400000

# Seed addresses from the prior operand census. This pass verifies the seed set
# against the discovered hit set; a mismatch is reported and forces H2.
SEED_ADDRS = [
    "4115a9", "4115d9", "41165f", "4aec70", "4ba709",
    "4c1b2b", "5ff593", "5ff715", "753a3a", "753aba",
]
CLASSES = ("store-immediate", "load", "register-transfer", "call-or-jmp", "other")


def hx(n):
    return "0x%x" % n


def classify(mnemonic, ops):
    m = mnemonic.lower()
    if m.startswith("call") or m.startswith("jmp") or m.startswith("loop"):
        return "call-or-jmp"
    parts = [p.strip() for p in ops.split(",")]
    first = parts[0] if parts else ""
    last = parts[-1] if parts else ""
    last_is_imm = bool(re.fullmatch(r"0x[0-9a-fA-F]+", last)) and TARGET in last
    dst_is_mem = "[" in first
    if last_is_imm and dst_is_mem:
        return "store-immediate"
    if last_is_imm and not dst_is_mem:
        return "register-transfer"
    if re.search(r"\[[^\]]*0x7e2198[^\]]*\]", ops):
        return "load"
    return "other"


def pe_load(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] != b"MZ":
        raise SystemExit("PE missing MZ")
    e = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e:e + 4] != b"PE\0\0":
        raise SystemExit("PE missing PE signature")
    coff = e + 4
    _machine, nsec, _ts, _psym, _nsym, optsz, _chars = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        base = struct.unpack_from("<I", data, opt + 28)[0]
    elif magic == 0x20B:
        base = struct.unpack_from("<Q", data, opt + 24)[0]
    else:
        raise SystemExit("unknown optional-header magic 0x%x" % magic)
    secs = []
    for i in range(nsec):
        o = opt + optsz + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rsize, praw = struct.unpack_from("<IIII", data, o + 8)
        secs.append({"name": name, "vaddr": vaddr, "vsize": vsize,
                     "praw": praw, "rsize": rsize})
    return data, base, secs


def off_for(va, base, secs):
    rva = va - base
    for s in secs:
        if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rsize"]):
            return s["praw"] + (rva - s["vaddr"]), s, rva
    return None, None, rva


def read_at(path, va, base, secs, n):
    off, s, rva = off_for(va, base, secs)
    if off is None:
        return None, off, s, rva
    with open(path, "rb") as f:
        f.seek(off)
        return f.read(n), off, s, rva


def main():
    os.makedirs(OUTDIR, exist_ok=True)

    # ---------- the single streaming pass ----------
    tsv_h = hashlib.sha256()
    rows = 0
    hits = []
    last_ret = None
    refs = {a: {"direct_call": 0, "direct_jmp": 0, "other": 0} for a in SEED_ADDRS}
    ref_rx = re.compile(r"(?<![0-9a-fA-F])0x(" + "|".join(SEED_ADDRS) + r")(?![0-9a-fA-F])")

    with open(TSV, "rb") as f:
        for raw in f:
            tsv_h.update(raw)
            rows += 1
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                line = raw.decode("latin-1")
            if line.endswith("\n"):
                line = line[:-1]
            if line.endswith("\r"):
                line = line[:-1]
            cols = line.split("\t")
            if len(cols) < 4:
                continue
            addr, rawbytes, mnem, ops = cols[0], cols[1], cols[2], "\t".join(cols[3:])
            ml = mnem.lower()

            if "0x" in ops:
                matched = set(m.group(1) for m in ref_rx.finditer(ops))
                for a in matched:
                    if ml.startswith("call"):
                        refs[a]["direct_call"] += 1
                    elif ml.startswith("jmp"):
                        refs[a]["direct_jmp"] += 1
                    else:
                        refs[a]["other"] += 1

            if TARGET in ops:
                hits.append({"addr": addr, "bytes": rawbytes, "mnem": mnem,
                             "ops": ops, "prev_ret": last_ret, "next_ret": None,
                             "row": rows, "class": classify(mnem, ops)})

            if ml.startswith("ret"):
                for rec in hits:
                    if rec["next_ret"] is None:
                        rec["next_ret"] = addr
                last_ret = addr

    tsv_sha = tsv_h.hexdigest()
    ph = hashlib.sha256()
    with open(PE, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            ph.update(chunk)
    pe_sha = ph.hexdigest()

    # ---------- bounded PE seeks ----------
    _pdata, base, secs = pe_load(PE)
    va_target = int(TARGET, 16)
    b32, off32, s32, rva32 = read_at(PE, va_target, base, secs, 32)
    b32p, off32p, _sp, _rp = read_at(PE, va_target + 1, base, secs, 32)
    dwords = [struct.unpack_from("<I", b32, i)[0] for i in range(0, 32, 4)]
    near = {}
    for va in (0x4115D0, 0x4115A0, 0x411650):
        b, off, _s, _r = read_at(PE, va, base, secs, 16)
        bp, offp, _s2, _r2 = read_at(PE, va + 1, base, secs, 16)
        near[va] = {"hex": b.hex(), "off": off, "hexp": bp.hex(),
                    "offp": offp, "diff": b != bp}
    lookups = {}
    for va in (va_target, 0x4115D0, 0xB2D928, 0xB2D7F0):
        off, s, rva = off_for(va, base, secs)
        lookups[va] = {"rva": rva, "sec": s, "off": off}

    # ---------- controls ----------
    hit_set = set(r["addr"] for r in hits)
    seed_match = (len(hits) == len(SEED_ADDRS) and hit_set == set(SEED_ADDRS))
    near_ok = sum(1 for r in hits
                  if r["bytes"].lower() == "c70698217e00"
                  and int(r["addr"], 16) in (0x4115A9, 0x4115D9, 0x41165F))
    slot0 = dwords[0]
    first_dw_ok = (slot0 == 0x4115D0)
    plus1_ok = (b32p != b32) and all(v["diff"] for v in near.values())
    o1 = lookups[0xB2D928]["off"]
    o2 = lookups[0xB2D7F0]["off"]
    globals_ok = (0xB2D928 != 0xB2D7F0) and (o1 != o2)
    base_ok = (base == EXPECT_BASE)
    body_hits = []
    for r in hits:
        pr = int(r["prev_ret"], 16) if r["prev_ret"] else None
        nr = int(r["next_ret"], 16) if r["next_ret"] else None
        if pr is not None and nr is not None and pr < slot0 < nr:
            body_hits.append(r["addr"])
    slot0_in_body = bool(body_hits)

    all_store = all(r["class"] == "store-immediate" for r in hits)
    no_other_class = all(r["class"] == "store-immediate" for r in hits)
    h1 = (seed_match and all_store and no_other_class and near_ok == 3
          and first_dw_ok and plus1_ok and globals_ok and base_ok and slot0_in_body
          and tsv_sha == EXPECT_TSV_SHA and pe_sha == EXPECT_PE_SHA
          and rows == EXPECT_ROWS)
    verdict = "H1" if h1 else "H2"

    # ---------- emit (body = sections 1..6) ----------
    L = []
    A = L.append
    A("S296T_CARD_B_RESULT")
    A("source_tsv=" + TSV)
    A("source_pe=" + PE)
    A("image_base_from_pe=" + hx(base))
    A("operand_target=" + TARGET)
    A("method=single_streaming_pass_over_tsv_plus_bounded_pe_seeks")
    A("")
    A("=== SECTION 1: OPERAND HITS ===")
    A("hit_count=%d" % len(hits))
    for i, r in enumerate(hits, 1):
        A("HIT%02d addr=0x%s bytes=%s mnemonic=%s operands=%s prev_ret=%s next_ret=%s row=%d class=%s" % (
            i, r["addr"], r["bytes"], r["mnem"], r["ops"],
            ("0x" + r["prev_ret"]) if r["prev_ret"] else "NONE",
            ("0x" + r["next_ret"]) if r["next_ret"] else "NONE",
            r["row"], r["class"]))
    A("")
    A("=== SECTION 2: MNEMONIC CLASSIFICATION ===")
    for k in CLASSES:
        A("class %s=%d" % (k, sum(1 for r in hits if r["class"] == k)))
    A("")
    A("=== SECTION 3: REFERENCES TO HIT ADDRESSES ===")
    for a in SEED_ADDRS:
        c = refs[a]
        A("target=0x%s direct_call=%d direct_jmp=%d other=%d total=%d" % (
            a, c["direct_call"], c["direct_jmp"], c["other"], sum(c.values())))
    A("seed_set_matches_hit_set=%s" % seed_match)
    A("")
    A("=== SECTION 4: PE BYTES ===")
    A("va=0x7e2198 rva=%s section=%s raw_offset=%s len=32 hex=%s" % (
        hx(rva32), s32["name"] if s32 else "NONE", hx(off32), b32.hex()))
    for i, d in enumerate(dwords):
        A("dword[%d]=0x%08x" % (i, d))
    A("va=0x7e2199 aligned_plus1 raw_offset=%s len=32 hex=%s differs_from_aligned=%s" % (
        hx(off32p), b32p.hex(), b32p != b32))
    for va in (0x4115D0, 0x4115A0, 0x411650):
        v = near[va]
        A("va=%s raw_offset=%s len=16 hex=%s" % (hx(va), hx(v["off"]), v["hex"]))
        A("va=%s_plus1 raw_offset=%s len=16 hex=%s differs_from_aligned=%s" % (
            hx(va), hx(v["offp"]), v["hexp"], v["diff"]))
    A("")
    A("=== SECTION 5: PE SECTION LOOKUP ===")
    for va in (va_target, 0x4115D0, 0xB2D928, 0xB2D7F0):
        v = lookups[va]
        s = v["sec"]
        A("va=%s rva=%s section=%s virt_addr=%s virt_size=%s raw_ptr=%s raw_size=%s raw_offset=%s" % (
            hx(va), hx(v["rva"]), s["name"] if s else "NONE",
            hx(s["vaddr"]) if s else "NONE", hx(s["vsize"]) if s else "NONE",
            hx(s["praw"]) if s else "NONE", hx(s["rsize"]) if s else "NONE",
            hx(v["off"]) if v["off"] is not None else "NONE"))
    A("")
    A("=== SECTION 6: CONTROLS ===")
    A("control_hit_count expected=10 actual=%d pass=%s" % (len(hits), len(hits) == 10))
    A("control_near_4115_writes expected=3 actual=%d pass=%s" % (near_ok, near_ok == 3))
    A("control_pe_slot0_first_dword expected=0x4115d0 actual=0x%08x pass=%s" % (slot0, first_dw_ok))
    A("control_addr_plus1_differs aligned32=%s near16=%s pass=%s" % (
        b32p != b32, all(v["diff"] for v in near.values()), plus1_ok))
    A("control_globals_distinct addr_a=0xb2d928 addr_b=0xb2d7f0 off_a=%s off_b=%s pass=%s" % (
        hx(o1) if o1 is not None else "NONE", hx(o2) if o2 is not None else "NONE", globals_ok))
    A("control_image_base expected=0x400000 actual=%s pass=%s" % (hx(base), base_ok))
    A("slot0_in_installer_body=%s body_hits=%s" % (slot0_in_body, ",".join(body_hits) if body_hits else "NONE"))
    A("distinguishing_observation=hit_count=%d;classes=store-immediate:%d,load:%d,register-transfer:%d,call-or-jmp:%d,other:%d;slot0=0x%08x;slot0_in_installer_body=%s;plus1_differs=%s" % (
        len(hits),
        sum(1 for r in hits if r["class"] == "store-immediate"),
        sum(1 for r in hits if r["class"] == "load"),
        sum(1 for r in hits if r["class"] == "register-transfer"),
        sum(1 for r in hits if r["class"] == "call-or-jmp"),
        sum(1 for r in hits if r["class"] == "other"),
        slot0, slot0_in_body, plus1_ok))
    A("")

    body = "\n".join(L) + "\n"
    body_sha = hashlib.sha256(body.encode("ascii")).hexdigest()

    A("=== SECTION 7: HASHES ===")
    A("tsv_sha256=%s" % tsv_sha)
    A("tsv_sha256_expected=%s" % EXPECT_TSV_SHA)
    A("tsv_sha256_pass=%s" % (tsv_sha == EXPECT_TSV_SHA))
    A("tsv_rows=%d" % rows)
    A("tsv_rows_expected=%d" % EXPECT_ROWS)
    A("tsv_rows_pass=%s" % (rows == EXPECT_ROWS))
    A("pe_sha256=%s" % pe_sha)
    A("pe_sha256_expected=%s" % EXPECT_PE_SHA)
    A("pe_sha256_pass=%s" % (pe_sha == EXPECT_PE_SHA))
    A("result_body_sha256=%s" % body_sha)
    A("result_body_sha256_scope=all_bytes_before_SECTION_7_marker")
    A("")
    A("=== SECTION 8: VERDICT ===")
    A("verdict=%s" % verdict)
    A("verdict_basis=emitted_counts_and_controls_only")
    A("runtime_claims=none")

    with open(OUT, "wb") as f:
        f.write(("\n".join(L) + "\n").encode("ascii"))

    print("WROTE", OUT)
    print("verdict=%s hits=%d rows=%d tsv_sha=%s pe_sha=%s body_sha=%s" % (
        verdict, len(hits), rows, tsv_sha, pe_sha, body_sha))


if __name__ == "__main__":
    main()
