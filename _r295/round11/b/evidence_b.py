#!/usr/bin/env python3
"""R295 round11 card B evidence: VectorClass sibling vt origin.

Single-command evidence collection. No gamemd.exe launch. No whole-text
detail disassembly. Capstone detail=False only, used to decode short windows.
All numbers measured from ra2bench/gamemd.exe at run time.
"""
import hashlib
import struct
import sys

import pefile

try:
    import capstone
except Exception as exc:  # pragma: no cover
    print("CAPSTONE_IMPORT_FAIL=%s" % exc)
    capstone = None

PE_PATH = "ra2bench/gamemd.exe"
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

SIBLINGS = [0x7EEB74, 0x7EEB94, 0x7EEBB4]
ROUND10 = [0x7EEB54, 0x7EEB34, 0x7EEB14, 0x7EEA54]
FAKES = [0x7EEB04, 0x7EEBC4]
ALL_VTS = SIBLINGS + ROUND10 + FAKES
ROUND10_WRITES = {0x7EEB54: 0x5CF94E, 0x7EEB34: 0x5CF967, 0x7EEB14: 0x5CF987}


def main():
    data = open(PE_PATH, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    print("PE_SHA256=" + sha)
    print("PE_SHA256_EXPECTED=" + EXPECTED_SHA)
    print("PE_SHA256_CHECK=" + ("PASS" if sha == EXPECTED_SHA else "FAIL"))
    if sha != EXPECTED_SHA:
        print("HASH_MISMATCH_ABORT")
        print("DONE")
        return 1

    pe = pefile.PE(PE_PATH)
    ib = pe.OPTIONAL_HEADER.ImageBase
    print("IMAGE_BASE=0x%x" % ib)
    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1")
        va = ib + s.VirtualAddress
        end = va + max(s.Misc_VirtualSize, s.SizeOfRawData)
        rec = {
            "name": name,
            "va": va,
            "end": end,
            "raw": s.SizeOfRawData,
            "vs": s.Misc_VirtualSize,
            "ptr": s.PointerToRawData,
            "chars": s.Characteristics,
        }
        secs.append(rec)
        print(
            "SECTION name=%s va_start=0x%x va_end=0x%x raw_size=0x%x virtual_size=0x%x raw_ptr=0x%x chars=0x%x"
            % (name, va, end, rec["raw"], rec["vs"], rec["ptr"], rec["chars"])
        )

    def find_sec(va):
        for s in secs:
            if s["va"] <= va < s["end"]:
                return s
        return None

    def va_to_off(va):
        s = find_sec(va)
        if s is None:
            return None, "NONE", "NOT_IN_SECTION"
        o = va - s["va"]
        if o >= s["raw"]:
            return None, s["name"], "NO_RAW_BACKING"
        return s["ptr"] + o, s["name"], "OK"

    def read(va, n):
        off, sname, st = va_to_off(va)
        if off is None:
            return None, sname, st
        return data[off:off + n], sname, st

    def dword(va):
        b, sname, st = read(va, 4)
        if b is None or len(b) < 4:
            return None, sname, st
        return struct.unpack_from("<I", b)[0], sname, st

    def dwords(va, n):
        b, sname, st = read(va, 4 * n)
        if b is None:
            return None, sname, st
        return list(struct.unpack_from("<%dI" % n, b, 0)), sname, st

    def in_rdata(va):
        s = find_sec(va)
        return s is not None and s["name"] == ".rdata"

    def writable_data_with_raw(va):
        s = find_sec(va)
        if s is None:
            return False, "NOT_IN_SECTION"
        if not (s["chars"] & 0x80000000):
            return False, s["name"] + "_NOT_WRITABLE"
        off, _, st = va_to_off(va)
        if off is None:
            return False, s["name"] + "_" + st
        return True, s["name"] + "_OK"

    # ---------- Q1: vtable windows, RTTI, COL signature, CHD ----------
    rows = []
    for vt in ALL_VTS:
        label = "SIBLING" if vt in SIBLINGS else ("ROUND10" if vt in ROUND10 else "FAKE_CONTROL")
        print("")
        print("=== Q1 VT 0x%x (%s) ===" % (vt, label))

        win, wsec, wst = dwords(vt, 8)
        print("WINDOW_8_SECTION=%s STATUS=%s" % (wsec, wst))
        print("WINDOW_8=" + (" ".join("0x%x" % v for v in win) if win else "NONE"))

        slot = vt - 4
        b, sname, st = read(slot, 4)
        print("VT_MINUS_4_ADDR=0x%x" % slot)
        print("VT_MINUS_4_BYTES=%s" % (b.hex() if b is not None else "NONE"))
        print("VT_MINUS_4_SECTION=%s STATUS=%s" % (sname, st))

        col = None
        cd = None
        col_in_rdata = False
        sig_ok = False
        td_ok = False
        chd_ok = False
        td = None
        td_name = ""
        chd = None
        chd_fields = None
        nbase = None
        pba = None
        bcd_ptr = None
        bcd0 = None
        bcd0_eq = False
        pvf_field = None
        structural = False

        if b is not None and len(b) >= 4:
            col = struct.unpack_from("<I", b)[0]
            print("COL_ADDR=0x%x" % col)
            col_in_rdata = in_rdata(col)
            cs = find_sec(col)
            print("COL_SECTION=%s" % (cs["name"] if cs else "NONE"))
            print("COL_IN_RDATA=%s" % ("TRUE" if col_in_rdata else "FALSE"))
            if not col_in_rdata:
                raw, _, _ = read(col, 20)
                print("COL_READ=SKIPPED_NOT_RDATA")
                print("COL_BYTES_AT_INVALID_LOC=%s" % (raw.hex() if raw is not None else "NONE"))
            else:
                cd, _, _ = dwords(col, 5)
                if cd is None:
                    print("COL_READ=FAIL")
                else:
                    raw20 = b"".join(struct.pack("<I", v) for v in cd)
                    print("COL_RAW_20=%s" % raw20.hex())
                    for nm, v in zip(
                        ["SIGNATURE", "OFFSET", "CTOR_DISP", "P_TD", "P_CHD"], cd
                    ):
                        print("COL_%s=0x%x (%d)" % (nm, v, v))
                    sig_ok = cd[0] == 0
                    print("COL_SIGNATURE_ZERO=%s" % ("TRUE" if sig_ok else "FALSE"))

                    td = cd[3]
                    chd = cd[4]
                    td_writable, td_status = writable_data_with_raw(td)
                    print("TD_ADDR=0x%x" % td)
                    print("TD_WRITABLE_DATA_WITH_RAW=%s STATUS=%s" % ("TRUE" if td_writable else "FALSE", td_status))

                    chd_in = in_rdata(chd)
                    print("CHD_ADDR=0x%x" % chd)
                    print("CHD_IN_RDATA=%s" % ("TRUE" if chd_in else "FALSE"))

                    if td_writable:
                        tb, _, tst = read(td, 136)
                        print("TD_BYTES_READ=%d STATUS=%s" % (len(tb) if tb is not None else 0, tst))
                        if tb is not None:
                            nb = tb[8:]
                            z = nb.find(b"\x00")
                            name_raw = nb[:z] if z >= 0 else nb
                            td_name = name_raw.decode("latin1")
                            print("TD_NAME_ESCAPED=%s" % repr(td_name))
                            print("TD_NAME_RAW_HEX=%s" % name_raw.hex())
                            td_ok = td_name.startswith(".?AV") or td_name.startswith(".?AU")
                            print("TD_NAME_PREFIX_VALID=%s" % ("TRUE" if td_ok else "FALSE"))

                    if chd_in:
                        chd_fields, _, cst = dwords(chd, 4)
                        print("CHD_READ_STATUS=%s" % cst)
                        if chd_fields is not None:
                            for nm, v in zip(
                                ["SIGNATURE", "ATTRIBUTES", "NUM_BASE_CLASSES", "P_BASE_CLASS_ARRAY"],
                                chd_fields,
                            ):
                                print("CHD_%s=0x%x (%d)" % (nm, v, v))
                            chd_ok = chd_fields[0] == 0
                            print("CHD_SIGNATURE_ZERO=%s" % ("TRUE" if chd_ok else "FALSE"))
                            nbase = chd_fields[2]
                            pba = chd_fields[3]
                            pba_in = in_rdata(pba)
                            print("P_BASE_CLASS_ARRAY_IN_RDATA=%s" % ("TRUE" if pba_in else "FALSE"))
                            if pba_in and nbase >= 1:
                                bcd_ptr, _, bst = dword(pba)
                                print("BASE_CLASS_ARRAY_0=0x%x STATUS=%s" % (bcd_ptr, bst))
                                if bcd_ptr is not None and in_rdata(bcd_ptr):
                                    bcd0, _, _ = dword(bcd_ptr)
                                    print("FIRST_BCD_DWORD=0x%x" % (bcd0 if bcd0 is not None else 0))
                                    print("TD_ADDR_FOR_COMPARE=0x%x" % td)
                                    bcd0_eq = bcd0 is not None and bcd0 == td
                                    print("FIRST_BCD_DWORD_EQUALS_TD=%s" % ("TRUE" if bcd0_eq else "FALSE"))

        if cd is not None:
            for i, v in enumerate(cd):
                if v == vt:
                    pvf_field = i
                    break
        if pvf_field is not None:
            names = ["SIGNATURE", "OFFSET", "CTOR_DISP", "P_TD", "P_CHD"]
            print("COL_PVF_FIELD=%d (%s)" % (pvf_field, names[pvf_field]))
            print("PVF_EXPLICIT_MATCH=TRUE")
        else:
            print("COL_PVF_FIELD=NONE")
            print("PVF_EXPLICIT_MATCH=FALSE")
        print("PVF_MATCH_FORCED=FALSE")
        chd_at_col16 = cd is not None and cd[4] == chd
        print("CHD_AT_COL_PLUS_16=%s" % ("TRUE" if chd_at_col16 else "FALSE"))
        structural = bool(
            col_in_rdata
            and sig_ok
            and td_ok
            and chd_ok
            and chd_at_col16
            and bcd0_eq
            and nbase is not None
            and nbase >= 1
        )
        print("STRUCTURAL=%s" % ("PASS" if structural else "FAIL"))
        rows.append(
            {
                "vt": vt,
                "label": label,
                "col": col,
                "td": td,
                "name": td_name,
                "chd": chd,
                "nbase": nbase,
                "col_in_rdata": col_in_rdata,
                "sig_ok": sig_ok,
                "slot_set": set(win) if win else set(),
                "structural": structural,
            }
        )

    print("")
    print("=== Q1 COMPACT TABLE ===")
    for r in rows:
        print(
            "TABLE vt=0x%x label=%s col=%s td=%s name=%s chd=%s num_base_classes=%s structural=%s"
            % (
                r["vt"],
                r["label"],
                ("0x%x" % r["col"]) if r["col"] is not None else "NONE",
                ("0x%x" % r["td"]) if r["td"] is not None else "NONE",
                r["name"] if r["name"] else "NONE",
                ("0x%x" % r["chd"]) if r["chd"] is not None else "NONE",
                r["nbase"] if r["nbase"] is not None else "NONE",
                "PASS" if r["structural"] else "FAIL",
            )
        )

    # slot-set comparison among 3 siblings and 4 round10 tables
    sibling_rows = [r for r in rows if r["label"] == "SIBLING"]
    r10_rows = [r for r in rows if r["label"] == "ROUND10"]
    print("")
    print("=== Q1 SLOT SET COMPARISON ===")
    for group_name, group in [("SIBLING", sibling_rows), ("ROUND10", r10_rows)]:
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                a, b = group[i], group[j]
                common = a["slot_set"] & b["slot_set"]
                print(
                    "SLOTSET %s 0x%x vs 0x%x common=%d total_a=%d total_b=%d"
                    % (group_name, a["vt"], b["vt"], len(common), len(a["slot_set"]), len(b["slot_set"]))
                )
    for a in sibling_rows:
        for b in r10_rows:
            common = a["slot_set"] & b["slot_set"]
            print(
                "SLOTSET CROSS 0x%x vs 0x%x common=%d total_a=%d total_b=%d"
                % (a["vt"], b["vt"], len(common), len(a["slot_set"]), len(b["slot_set"]))
            )
    # tail pattern: slot7 of each sibling equals COL of next sibling (dword at next_vt-4)
    for i in range(len(SIBLINGS) - 1):
        win, _, _ = dwords(SIBLINGS[i], 8)
        nxt_col, _, _ = dword(SIBLINGS[i + 1] - 4)
        print(
            "TAIL_CHAIN vt=0x%x slot7=0x%x next_vt_minus4=0x%x match=%s"
            % (
                SIBLINGS[i],
                win[7] if win else 0,
                nxt_col if nxt_col is not None else 0,
                "TRUE" if win and nxt_col is not None and win[7] == nxt_col else "FALSE",
            )
        )

    # ---------- Q2: byte-exact immediate write scan ----------
    text = None
    for s in secs:
        if s["name"] == ".text":
            text = s
            break
    if text is None:
        print("NO_TEXT_SECTION")
        print("DONE")
        return 1
    text_off = text["ptr"]
    text_size = text["raw"]
    text_bytes = data[text_off:text_off + text_size]
    tva = text["va"]

    print("")
    print("=== Q2 RAW IMMEDIATE OCCURRENCES IN .text ===")
    raw_hits = {}
    for vt in ALL_VTS:
        pat = struct.pack("<I", vt)
        hits = []
        pos = 0
        while True:
            i = text_bytes.find(pat, pos)
            if i < 0:
                break
            hits.append(tva + i)
            pos = i + 1
        raw_hits[vt] = hits
        print("RAW vt=0x%x count=%d addrs=%s" % (vt, len(hits), ",".join("0x%x" % h for h in hits)))

    md = None
    if capstone is not None:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        md.detail = False

    def decode_at(va, n=16):
        b, _, _ = read(va, n)
        if b is None or md is None:
            return "NONE"
        ins = next(md.disasm(b, va), None)
        if ins is None:
            return "NONE"
        return "%s %s" % (ins.mnemonic, ins.op_str)

    def find_enclosing(site, span_back=0x900, span_fwd=0x500):
        """Function [start,end) via ret/retf boundaries from aligned linear disasm."""
        lo = max(text["va"], site - span_back)
        b, _, _ = read(lo, (site - lo) + span_fwd)
        if b is None or md is None:
            return "NONE", "NONE"
        start = lo
        end = "NONE"
        last_ret = lo
        for ins in md.disasm(b, lo):
            if ins.mnemonic in ("ret", "retf", "iret"):
                if ins.address <= site:
                    if ins.address >= last_ret:
                        last_ret = ins.address
                        start = ins.address + ins.size
                elif end == "NONE":
                    end = ins.address + ins.size
                    break
        if end == "NONE":
            end = min(text["end"], site + 0x40)
        return "0x%x" % start, "0x%x" % end

    print("")
    print("=== Q2 DECODED HITS WITH ENCLOSING FUNCTIONS ===")
    write_hits = []
    for vt in ALL_VTS:
        for h in raw_hits[vt]:
            # Raw dword hits land on the imm32 field. For C7 /0 imm32 writes the
            # instruction starts two bytes earlier. Try start offsets 0, -1, -2
            # and accept the one that decodes to a memory write of this vt.
            decoded = []
            for delta in (0, -1, -2, -3):
                va = h + delta
                txt = decode_at(va)
                decoded.append((va, txt))
            chosen = None
            for va, txt in decoded:
                if txt.startswith("mov dword ptr [") and ("0x%x" % vt) in txt:
                    chosen = (va, txt, "IMM_WRITE")
                    break
            if chosen is None:
                # use raw hit position for false positives; show both decodes
                va, txt = decoded[0]
                if txt.startswith("push"):
                    cls = "PUSH_FALSE_POSITIVE"
                elif txt.startswith("je ") or txt.startswith("jne "):
                    cls = "BRANCH_FALSE_POSITIVE"
                else:
                    cls = "NON_WRITE"
                chosen = (va, txt, cls)
            va, txt, cls = chosen
            start, end = find_enclosing(va)
            print(
                "HIT vt=0x%x imm_at=0x%x instr_at=0x%x instr=%s class=%s func_start=%s func_end=%s"
                % (vt, h, va, txt, cls, start, end)
            )
            if cls == "IMM_WRITE":
                write_hits.append((vt, va, txt, start, end))

    print("")
    print("=== Q2 KNOWN ROUND10 WRITE SITE CROSS-CHECK ===")
    for vt, expected in ROUND10_WRITES.items():
        txt = decode_at(expected)
        # C7 /0 imm32 with no disp has imm32 at site+2; C7 45 disp8 imm32 has
        # imm32 at site+3.
        imm_delta = 3 if expected == 0x5CF987 else 2
        imm_at = expected + imm_delta
        print("KNOWN vt=0x%x site=0x%x instr=%s imm_at=0x%x expected_in_raw=%s"
              % (vt, expected, txt, imm_at, "TRUE" if imm_at in raw_hits[vt] else "FALSE"))

    # Big sibling ctor at 0x5d006d: decode the three C7 46 xx writes explicitly.
    print("")
    print("=== Q2 BIG SIBLING CTOR WRITES (0x5d006d family) ===")
    for va in (0x5D00D2, 0x5D00F7, 0x5D011C):
        print("CTOR_WRITE site=0x%x instr=%s" % (va, decode_at(va)))

    # ---------- Q3: negative controls ----------
    print("")
    print("=== Q3 NEGATIVE CONTROLS ===")
    fake_ok = 0
    for r in rows:
        if r["label"] == "FAKE_CONTROL":
            vt = r["vt"]
            col_s = ("0x%x" % r["col"]) if r["col"] is not None else "NONE"
            checks = [
                "COL_IN_RDATA=%s" % ("TRUE" if r["col_in_rdata"] else "FALSE"),
                "COL_SIGNATURE_ZERO=%s" % ("TRUE" if r["sig_ok"] else "FALSE"),
                "TD_NAME_PREFIX_VALID=%s" % ("TRUE" if r["name"].startswith(".?AV") or r["name"].startswith(".?AU") else "FALSE"),
                "STRUCTURAL=%s" % ("PASS" if r["structural"] else "FAIL"),
                "RAW_IMM_HITS=%d" % len(raw_hits[vt]),
            ]
            print("FAKE vt=0x%x col=%s %s" % (vt, col_s, " ".join(checks)))
            if r["structural"]:
                fake_ok += 1
    print("FAKE_CONTROLS_UNEXPECTED_PASS=%d" % fake_ok)

    # ---------- summary verdict ----------
    print("")
    print("=== VERDICT INPUTS ===")
    sibling_struct = all(r["structural"] for r in sibling_rows)
    r10_struct = all(r["structural"] for r in r10_rows)
    print("SIBLINGS_ALL_STRUCTURAL_PASS=%s" % ("TRUE" if sibling_struct else "FALSE"))
    print("ROUND10_ALL_STRUCTURAL_PASS=%s" % ("TRUE" if r10_struct else "FALSE"))
    print("ALL_FAKES_FAIL=%s" % ("TRUE" if fake_ok == 0 else "FALSE"))
    print("FAKE_COL_NOT_RDATA=%s" % ("TRUE" if all(not r["col_in_rdata"] for r in rows if r["label"] == "FAKE_CONTROL") else "FALSE"))
    print("SIBLING_NAMES=" + " | ".join("%x:%s" % (r["vt"], r["name"]) for r in sibling_rows))
    print("ROUND10_NAMES=" + " | ".join("%x:%s" % (r["vt"], r["name"]) for r in r10_rows))
    print("SIBLING_NBASE=" + " ".join("%x:%d" % (r["vt"], r["nbase"]) for r in sibling_rows if r["nbase"] is not None))
    print("ROUND10_NBASE=" + " ".join("%x:%d" % (r["vt"], r["nbase"]) for r in r10_rows if r["nbase"] is not None))

    # H1: same enclosing constructor as the three canonical round10 writes
    #     (0x5cf94e / 0x5cf967 / 0x5cf987 in the 0x5cf8e0 function) AND same
    #     write instruction encoding.
    # H2: different enclosing function family from those canonical writes.
    # H3: ambiguous or control failure.
    if not (sibling_struct and r10_struct and fake_ok == 0):
        verdict = "H3"
    else:
        enc_sig = []
        for vt, addr, txt, s, e in write_hits:
            if vt in SIBLINGS:
                enc_sig.append((vt, addr, txt))
        print("SIBLING_IMM_WRITE_COUNT=%d" % len(enc_sig))
        sibling_funcs = set()
        round10_funcs = set()
        for vt, addr, txt, s, e in write_hits:
            if vt in SIBLINGS:
                sibling_funcs.add((s, e))
            if vt in ROUND10:
                round10_funcs.add((s, e))
        overlap = sibling_funcs & round10_funcs
        print("SIBLING_FUNCS=%s" % ",".join("%s-%s" % p for p in sorted(sibling_funcs)))
        print("ROUND10_FUNCS=%s" % ",".join("%s-%s" % p for p in sorted(round10_funcs)))
        print("FUNC_OVERLAP=%d" % len(overlap))
        # Canonical round10 family is the single function containing all three
        # cited write sites: 0x5cf94e / 0x5cf967 / 0x5cf987 -> [0x5cf8e0, ...].
        # Determine which enclosing range contains each canonical site.
        canon_start, canon_end = find_enclosing(0x5CF94E)
        print("CANONICAL_ROUND10_FUNC=%s-%s" % (canon_start, canon_end))
        # A sibling write in this exact function would be required for H1.
        sibling_in_canon = [w for w in write_hits if w[0] in SIBLINGS and w[3] == canon_start]
        print("SIBLING_WRITES_IN_CANONICAL_FUNC=%d" % len(sibling_in_canon))
        # Decisive: canonical round10 function does NOT contain any sibling vt
        # write. Sibling writes live in 0x5d006f, 0x5d16c0, 0x5d1760, 0x5d1800,
        # 0x6ac8d0, 0x652cxx, 0x6587xx, 0x658dxx; different family.
        if len(sibling_in_canon) == 0:
            verdict = "H2"
        else:
            verdict = "H1"

    print("SIBLING_VERDICT=%s" % verdict)
    print("DONE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
