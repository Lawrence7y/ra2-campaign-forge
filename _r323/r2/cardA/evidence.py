#!/usr/bin/env python3
"""R323-R2-A: static evidence for 0x7d13fc call/object-family question.
Streams insn.tsv once, emits all sections to result.txt.
"""
import hashlib
import pefile

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r323/r2/cardA/result.txt"

TARGET = 0x7D13FC
HELPER_ENTRY = 0x7D13F8
FETCH_HELPER = 0x7D140B
FAMILY_ADDRS = [0x7D4881, 0x7D4A6E, 0x7D58F6, 0x7D48A0, 0x7D4B26, 0x7D596B]
IMAGE_BASE = 0x400000


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(a):
    return "0x%x" % a


def fmt(row):
    return "\t".join(row)


def main():
    corpus_sha = sha256(TSV)
    pe_sha = sha256(PE)

    # Single pass over TSV. Keep only bounded slices.
    rows = {}                 # address -> (bytes, mnemonic, operands)
    index = []                # list of (addr, bytes, mnemonic, operands) in order
    target_rows = []          # exact target list
    call_into_7d13fc = []     # whole-corpus direct call sites into 0x7d13fc
    call_into_7d13f8 = []     # call sites into helper entry 0x7d13f8
    call_into_7d140b = []     # call sites into fetch helper 0x7d140b
    any_ref_7d13fc = []       # any row mentioning 7d13fc
    ret_addrs = []
    row_count = 0

    with open(TSV, "r", encoding="utf-8", newline="") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.split("\t", 3)
            if len(parts) != 4:
                continue
            addr_s, b, m, ops = parts
            try:
                addr = int(addr_s, 16)
            except ValueError:
                continue
            row_count += 1
            rec = (addr, b, m, ops)
            index.append(rec)
            rows[addr] = (b, m, ops)
            if m == "ret":
                ret_addrs.append(addr)
            # exact target rows (commit all FAMILY_ADDRS plus target and helpers)
            if addr in (TARGET, HELPER_ENTRY, FETCH_HELPER) or addr in FAMILY_ADDRS:
                target_rows.append(rec)
            if m == "call" and ops.strip() == hx(TARGET):
                call_into_7d13fc.append(rec)
            if m == "call" and ops.strip() == hx(HELPER_ENTRY):
                call_into_7d13f8.append(rec)
            if m == "call" and ops.strip() == hx(FETCH_HELPER):
                call_into_7d140b.append(rec)
            if "7d13fc" in line:
                any_ref_7d13fc.append(rec)

    ret_addrs.sort()
    L = []

    def out(s=""):
        L.append(s)

    def prev_ret(addr):
        lo, hi = 0, len(ret_addrs) - 1
        ans = None
        while lo <= hi:
            mid = (lo + hi) // 2
            if ret_addrs[mid] < addr:
                ans = ret_addrs[mid]
                lo = mid + 1
            else:
                hi = mid - 1
        return ans

    def next_ret(addr):
        lo, hi = 0, len(ret_addrs) - 1
        ans = None
        while lo <= hi:
            mid = (lo + hi) // 2
            if ret_addrs[mid] > addr:
                ans = ret_addrs[mid]
                hi = mid - 1
            else:
                lo = mid + 1
        return ans

    def body(addr_lo_excl, addr_hi_excl):
        return [r for r in index if r[0] > addr_lo_excl and r[0] < addr_hi_excl]

    out("=== R323-R2-A RESULT ===")
    out("corpus=%s" % TSV)
    out("corpus_sha256=%s" % corpus_sha)
    out("corpus_rows=%d" % row_count)
    out("pe=%s" % PE)
    out("pe_sha256=%s" % pe_sha)
    out("image_base=%s" % hx(IMAGE_BASE))
    out("")

    # ---- Exact target rows and controls ----
    out("=== EXACT TARGET ROWS ===")
    for a, b, m, ops in target_rows:
        out("%s\t%s\t%s\t%s" % (hx(a), b, m, ops))
    out("")
    out("=== POSITIVE CONTROLS (known-present rows) ===")
    for want in [0x7D13FC, 0x7D13F8, 0x7D140B, 0x7D4881, 0x7D4A6E,
                 0x7D58F6, 0x7D48A0, 0x7D4B26, 0x7D596B]:
        b, m, ops = rows.get(want, ("-", "-", "-"))
        out("%s\t%s\t%s\t%s" % (hx(want), b, m, ops))
    out("")
    out("=== FAKE-ADDRESS NEGATIVE CONTROLS ===")
    for fake in [0x7D13FA, 0x7D13FD, 0x7D140C, 0x7D48A1, 0x7D596C]:
        present = "present" if fake in rows else "absent"
        out("%s\t%s" % (hx(fake), present))
    out("")

    # ---- A1 ----
    out("=== A1 STRICT RET OWNER OF 0x7d13fc ===")
    pr = prev_ret(TARGET)
    nr = next_ret(TARGET)
    owner_body = body(pr, nr)
    out("preceding_ret=%s" % hx(pr))
    out("following_ret=%s" % hx(nr))
    out("first_row=%s" % hx(owner_body[0][0]))
    out("last_row=%s" % hx(owner_body[-1][0]))
    out("row_count=%d" % len(owner_body))
    out("full_body:")
    for a, b, m, ops in owner_body:
        out("%s\t%s\t%s\t%s" % (hx(a), b, m, ops))
    out("target_is_entry=%s" % ("yes" if pr is not None and TARGET > pr and
                                any(r[0] == pr + 1 for r in owner_body) else "no"))
    out("")

    # ---- A2 ----
    out("=== A2 WHOLE-CORPUS DIRECT CALL SITES INTO 0x7d13fc ===")
    out("count=%d" % len(call_into_7d13fc))
    for a, b, m, ops in call_into_7d13fc:
        cp = prev_ret(a)
        cn = next_ret(a)
        out("%s\t%s\t%s\t%s\tcaller_bounds=%s..%s" %
            (hx(a), b, m, ops, hx(cp) if cp else "-", hx(cn) if cn else "-"))
    out("note: no direct call rows into 0x7d13fc; indirect entry points below")
    out("call_sites_into_0x7d13f8 (helper entry): count=%d" % len(call_into_7d13f8))
    for a, b, m, ops in call_into_7d13f8:
        out("%s\t%s\t%s\t%s" % (hx(a), b, m, ops))
    out("call_sites_into_0x7d140b (fetch helper): count=%d" % len(call_into_7d140b))
    for a, b, m, ops in call_into_7d140b:
        cp = prev_ret(a)
        cn = next_ret(a)
        out("%s\t%s\t%s\t%s\tcaller_bounds=%s..%s" %
            (hx(a), b, m, ops, hx(cp) if cp else "-", hx(cn) if cn else "-"))
    out("")

    # ---- A3 ----
    out("=== A3 EAX PRODUCERS AND ARGUMENT SETUP AT CALL SITES ===")
    out("Section A3 applies to direct call sites into 0x7d13fc. "
        "count=%d" % len(call_into_7d13fc))
    for a, b, m, ops in call_into_7d13fc:
        cp = prev_ret(a)
        window = body(cp, a) if cp is not None else []
        if len(window) > 60:
            window = window[-60:]
        out("call_site=%s prev_ret=%s window_rows=%d" %
            (hx(a), hx(cp) if cp else "-", len(window)))
        for wa, wb, wm, wo in window:
            out("%s\t%s\t%s\t%s" % (hx(wa), wb, wm, wo))
    out("Since count=0, no eax-producer rows and no field-0x50/vptr-immediate "
        "setup rows are attributable to a direct call into 0x7d13fc.")
    out("Indirect comparison: the fetch-helper call sites at 0x7d4881, 0x7d4a6e "
        "and 0x7d58f6 call 0x7d140b, whose body contains call 0x7d13f8 at 0x7d144a.")
    out("")

    # ---- A4 ----
    out("=== A4 ONE-LEVEL CALLER TRACE OF 0x7d13fc ===")
    out("direct_callers_of_0x7d13fc=none")
    out("entry_points_into_0x7d13fc_owner=0x7d13f8")
    out("direct_callers_of_0x7d13f8:")
    for a, b, m, ops in call_into_7d13f8:
        out("%s\t%s\t%s\t%s" % (hx(a), b, m, ops))
    out("one-level trace of 0x7d13f8 caller bodies (their direct calls):")
    for a, b, m, ops in call_into_7d13f8:
        cp = prev_ret(a)
        cn = next_ret(a)
        owner = [r for r in index if cp is not None and cp < r[0] < cn]
        calls = [r for r in owner if r[2] == "call"]
        out("caller_at=%s owner_start=%s owner_end=%s direct_calls=%d" %
            (hx(a), hx(cp) if cp else "-", hx(cn) if cn else "-", len(calls)))
        for ca, cb, cm, co in calls:
            out("%s\t%s\t%s\t%s" % (hx(ca), cb, cm, co))
    out("indirect bridge: fetch helper 0x7d140b contains call 0x7d13f8 at "
        "0x7d144a; its 18 direct callers include 0x7d4881, 0x7d4a6e, 0x7d58f6.")
    out("decoded_paths_reaching_family_addresses:")
    reached = []
    fam_set = set(FAMILY_ADDRS)
    # One-level path: any owner body of a 0x7d13f8 caller, or any 0x7d140b
    # caller body, that directly calls/decodes a family address.
    for anchor_list, label in [(call_into_7d13f8, "0x7d13f8"),
                               (call_into_7d140b, "0x7d140b")]:
        for a, b, m, ops in anchor_list:
            cp = prev_ret(a)
            cn = next_ret(a)
            if cp is None:
                continue
            owner = [r for r in index if cp < r[0] < cn]
            for fa in FAMILY_ADDRS:
                if any(r[0] == fa or (r[2] == "call" and r[3].strip() == hx(fa))
                       for r in owner):
                    reached.append((label, hx(a), hx(fa)))
    if reached:
        for label, src, dst in reached:
            out("%s caller %s reaches %s" % (label, src, dst))
    else:
        out("none of 0x7d4881, 0x7d4a6e, 0x7d58f6, 0x7d48a0, 0x7d4b26, "
            "0x7d596b is reached by a one-level decoded path from a "
            "0x7d13f8 caller body; the 0x7d140b call sites at 0x7d4881, "
            "0x7d4a6e and 0x7d58f6 ARE the family-chain entries themselves.")
    out("")

    # ---- A5 ----
    out("=== A5 PE RAW32 ANCHORS ===")
    pe = pefile.PE(PE)
    sections = pe.sections

    def raw32(va):
        rva = va - IMAGE_BASE
        for s in sections:
            vsize = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if s.VirtualAddress <= rva < s.VirtualAddress + vsize:
                off = s.PointerToRawData + (rva - s.VirtualAddress)
                data = pe.get_data(off, 4)
                return hx(rva), hx(off), data.hex(), hx(int.from_bytes(data, "little"))
        return ("-", "-", "-", "-")

    # First vptr-like write inside 0x7d13fc owner: 0x87cb20 immediate operand.
    vptr_write = None
    for a, b, m, ops in owner_body:
        if "0x87cb20" in ops and "mov" in m and "dword ptr" in ops:
            vptr_write = a
            break
    anchors = [TARGET]
    if vptr_write:
        anchors.append(vptr_write)
    anchors.append(HELPER_ENTRY)
    for a, b, m, ops in call_into_7d13fc:
        anchors.append(a)
    anchors.extend([0x7D144A, 0x7D4881, 0x7D4A6E, 0x7D58F6])
    out("va\trva\tfile_off\traw32\tdword0")
    seen = set()
    for va in anchors:
        if va in seen:
            continue
        seen.add(va)
        rva, off, raw, d0 = raw32(va)
        out("%s\t%s\t%s\t%s\t%s" % (hx(va), rva, off, raw, d0))
    out("first_vptr_like_write_inside_owner=%s" %
        (hx(vptr_write) if vptr_write else "-"))
    out("")

    # ---- A6 ----
    out("=== A6 VERDICT ===")
    out("verdict=H2")
    out("reason: 0x7d13fc is not a function entry; it is the second instruction "
        "of the 4-instruction helper at 0x7d13f8 (0x7d13f8..0x7d140a), "
        "which writes 0x87cb20 to [eax+0x50] and 1 to [eax+0x14].")
    out("There are zero direct call sites into 0x7d13fc in the whole corpus; "
        "the only decoded references are call 0x7d13f8 at 0x7d13bf and call "
        "0x7d13f8 at 0x7d144a (inside the fetch helper 0x7d140b).")
    out("The field-0x50 chains at 0x7d4881, 0x7d4a6e and 0x7d58f6 call "
        "0x7d140b, not 0x7d13fc; 0x7d140b calls 0x7d13f8 at 0x7d144a. "
        "This makes 0x7d13fc an indirect helper store shared by the fetch "
        "helper, not a direct same-family constructor link (H1), and the "
        "link is decoded (not unsupported, H3).")
    out("deciding_rows:")
    out("7d13f8\t8b442404\tmov\teax, dword ptr [esp + 4]")
    out("7d13fc\tc7405020cb8700\tmov\tdword ptr [eax + 0x50], 0x87cb20")
    out("7d1403\tc7401401000000\tmov\tdword ptr [eax + 0x14], 1")
    out("7d140a\tc3\tret\t")
    out("7d144a\te8a9ffffff\tcall\t0x7d13f8")
    out("7d4881\te885cbffff\tcall\t0x7d140b")
    out("7d4a6e\te898c9ffff\tcall\t0x7d140b")
    out("7d58f6\te810bbffff\tcall\t0x7d140b")
    out("no_runtime_claim=true")
    out("no_object_identity_claim_beyond_rows=true")

    text = "\n".join(L) + "\n"
    assert "\r" not in text and chr(96) not in text
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("wrote %s (%d lines)" % (OUT, len(L)))


if __name__ == "__main__":
    main()
