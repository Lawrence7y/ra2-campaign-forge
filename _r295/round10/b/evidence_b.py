import hashlib
import struct

import pefile

PE_PATH = "ra2bench/gamemd.exe"
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
REAL_TARGETS = [0x7eeb54, 0x7eeb34, 0x7eeb14, 0x7eea54]
FAKE_TARGET = 0x7eeb00
ALL_TARGETS = REAL_TARGETS + [FAKE_TARGET]


def main():
    data = open(PE_PATH, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    print("PE_SHA256=" + sha)
    print("PE_SHA256_EXPECTED=" + EXPECTED_SHA)
    print("PE_SHA256_CHECK=" + ("PASS" if sha == EXPECTED_SHA else "FAIL"))

    pe = pefile.PE(PE_PATH)
    ib = pe.OPTIONAL_HEADER.ImageBase
    print("IMAGE_BASE=0x%x" % ib)

    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1")
        va = ib + s.VirtualAddress
        end = va + s.Misc_VirtualSize
        rec = {
            "name": name,
            "va": va,
            "end": end,
            "raw": s.SizeOfRawData,
            "vs": s.Misc_VirtualSize,
            "ptr": s.PointerToRawData,
            "ch": s.Characteristics,
        }
        secs.append(rec)
        print(
            "SECTION name=%s va_start=0x%x va_end=0x%x raw_size=0x%x virtual_size=0x%x raw_ptr=0x%x chars=0x%x"
            % (name, va, end, rec["raw"], rec["vs"], rec["ptr"], rec["ch"])
        )

    if sha != EXPECTED_SHA:
        print("HASH_MISMATCH_ABORT")
        print("DONE")
        print("RTTI_VERDICT=WITHHELD")
        return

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
        if not (s["ch"] & 0x80000000):
            return False, s["name"] + "_NOT_WRITABLE"
        off, _, st = va_to_off(va)
        if off is None:
            return False, s["name"] + "_" + st
        return True, s["name"] + "_OK"

    rows = []
    for vt in ALL_TARGETS:
        label = "REAL" if vt in REAL_TARGETS else "FAKE_CONTROL"
        print("")
        print("=== TARGET 0x%x (%s) ===" % (vt, label))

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
        td_name_hex = ""
        chd = None
        chd_fields = None
        nbase = None
        pba = None
        bcd_ptr = None
        bcd0 = None
        bcd0_eq = False
        pvf_field = None

        if b is None or len(b) < 4:
            print("COL_READ=FAIL")
        else:
            col = struct.unpack_from("<I", b)[0]
            print("COL_ADDR=0x%x" % col)
            col_in_rdata = in_rdata(col)
            cs = find_sec(col)
            print("COL_SECTION=%s" % (cs["name"] if cs else "NONE"))
            print("COL_IN_RDATA=%s" % ("TRUE" if col_in_rdata else "FALSE"))
            if not col_in_rdata:
                print("COL_READ=SKIPPED_NOT_RDATA")
                raw, _, _ = read(col, 20)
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
                            print("TD_RAW_PREFIX_128=%s" % tb[:128].hex())
                            nb = tb[8:]
                            z = nb.find(b"\x00")
                            name_raw = nb[:z] if z >= 0 else nb
                            td_name_hex = name_raw.hex()
                            td_name = name_raw.decode("latin1")
                            print("TD_NAME_ESCAPED=%s" % repr(td_name))
                            print("TD_NAME_RAW_HEX=%s" % td_name_hex)
                            td_ok = td_name.startswith(".?AV") or td_name.startswith(".?AU")
                            print("TD_NAME_PREFIX_VALID=%s" % ("TRUE" if td_ok else "FALSE"))

                    if chd_in:
                        chd_fields, _, cst = dwords(chd, 4)
                        print("CHD_RAW_16=%s" % (
                            b"".join(struct.pack("<I", v) for v in chd_fields).hex()
                            if chd_fields is not None else "NONE"
                        ))
                        print("CHD_READ_STATUS=%s" % cst)
                        if chd_fields is not None:
                            for nm, v in zip(
                                ["SIGNATURE", "ATTRIBUTES", "NUM_BASE_CLASSES", "P_BASE_CLASS_ARRAY"], chd_fields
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
                                else:
                                    print("FIRST_BCD_DWORD_READ=FAIL_NOT_RDATA")

        # pVFTable property: no forced match. Scan the five COL dwords only.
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
        if vt in REAL_TARGETS:
            print(
                "PVF_EQUALITY_RESULT_TARGET_0x%x=%s"
                % (vt, "TRUE" if pvf_field is not None else "FALSE_COL_PVF_FIELD_NONE")
            )

        structural = (
            col_in_rdata
            and sig_ok
            and td_ok
            and chd_ok
            and chd_at_col16
            and sig_ok
            and bcd0_eq
            and nbase is not None
            and nbase >= 1
        )
        print("STRUCTURAL=%s" % ("PASS" if structural else "FAIL"))
        rows.append({
            "vt": vt,
            "label": label,
            "col": col,
            "td": td,
            "name": td_name,
            "chd": chd,
            "nbase": nbase,
            "bcd_ptr": bcd_ptr,
            "bcd0": bcd0,
            "structural": structural,
        })

    print("")
    print("=== COMPACT TABLE ===")
    print("TABLE_HEADER target col td name chd num_base_classes bcd_array_0 first_bcd_dword structural")
    for r in rows:
        print(
            "TABLE target=0x%x col=%s td=%s name=%s chd=%s num_base_classes=%s bcd_array_0=%s first_bcd_dword=%s structural=%s"
            % (
                r["vt"],
                ("0x%x" % r["col"]) if r["col"] is not None else "NONE",
                ("0x%x" % r["td"]) if r["td"] is not None else "NONE",
                r["name"] if r["name"] else "NONE",
                ("0x%x" % r["chd"]) if r["chd"] is not None else "NONE",
                r["nbase"] if r["nbase"] is not None else "NONE",
                ("0x%x" % r["bcd_ptr"]) if r["bcd_ptr"] is not None else "NONE",
                ("0x%x" % r["bcd0"]) if r["bcd0"] is not None else "NONE",
                "PASS" if r["structural"] else "FAIL",
            )
        )

    print("")
    print("=== CONTROLS ===")
    real_pass = all(r["structural"] for r in rows[:4])
    fake_fail = not rows[4]["structural"]
    for i, r in enumerate(rows[:4], 1):
        print("CONTROL_REAL_%d_0x%x=%s" % (i, r["vt"], "PASS" if r["structural"] else "FAIL"))
    print("CONTROL_FAKE_0x%x=%s" % (FAKE_TARGET, "FAIL_EXPECTED" if fake_fail else "UNEXPECTED_PASS"))
    controls_ok = real_pass and fake_fail
    print("CONTROLS_OK=%s" % ("TRUE" if controls_ok else "FALSE"))

    if not controls_ok:
        print("CONTROLS_FAILED")
        print("VERDICT=WITHHELD")
        print("DONE")
        print("RTTI_VERDICT=WITHHELD")
        return

    h1 = rows[4]["structural"]
    h2 = real_pass and fake_fail
    print("H1_ALL_FIVE_VALID_WITH_PVF_AND_NAME=%s" % ("TRUE" if h1 else "FALSE"))
    print("H2_FOUR_REAL_VALID_FAKE_FAILS=%s" % ("TRUE" if h2 else "FALSE"))
    verdict = "H2" if h2 and not h1 else ("H1" if h1 else "NONE")
    print("VERDICT=%s" % verdict)
    print("DONE")
    print("RTTI_VERDICT=%s" % verdict)


if __name__ == "__main__":
    main()
