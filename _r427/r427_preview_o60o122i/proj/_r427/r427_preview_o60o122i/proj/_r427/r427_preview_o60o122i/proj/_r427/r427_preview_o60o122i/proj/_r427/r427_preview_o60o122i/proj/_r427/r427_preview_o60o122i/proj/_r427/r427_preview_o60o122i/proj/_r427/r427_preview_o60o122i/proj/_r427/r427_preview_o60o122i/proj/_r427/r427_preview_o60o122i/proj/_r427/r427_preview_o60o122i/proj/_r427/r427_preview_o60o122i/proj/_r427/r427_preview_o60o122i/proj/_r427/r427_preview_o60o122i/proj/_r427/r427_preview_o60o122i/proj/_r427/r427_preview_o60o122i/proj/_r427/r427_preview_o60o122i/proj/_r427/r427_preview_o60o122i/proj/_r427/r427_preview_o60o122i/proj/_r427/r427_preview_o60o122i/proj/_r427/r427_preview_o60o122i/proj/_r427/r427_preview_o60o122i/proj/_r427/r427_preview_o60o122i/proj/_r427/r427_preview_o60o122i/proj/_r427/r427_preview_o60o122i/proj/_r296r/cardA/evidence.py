#!/usr/bin/env python3
import hashlib
import re
import struct
from collections import deque, defaultdict

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
OUTDIR = BASE + "/_r296r/cardA"
RESULT = OUTDIR + "/result.txt"

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_TSV_ROWS = 1392706
IMAGE_BASE_EXPECTED = 0x400000

ENTRIES = ["0x499cc0", "0x499da0"]
VTABLES = ["0x7e5b88", "0x7e5ba0"]

WIN_LO, WIN_HI = 0x498000, 0x49b000
LIST_CAP = 1000


def tok_re(s):
    return re.compile(r"(?<![0-9a-fA-F])" + re.escape(s) + r"(?![0-9a-fA-F])", re.I)


class PEImage:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            dos = f.read(0x40)
            if dos[:2] != b"MZ":
                raise ValueError("not MZ")
            self.lfanew = struct.unpack_from("<I", dos, 0x3c)[0]
            f.seek(self.lfanew)
            head = f.read(24)
            if head[:4] != b"PE\0\0":
                raise ValueError("not PE")
            nsec = struct.unpack_from("<H", head, 6)[0]
            size_opt = struct.unpack_from("<H", head, 20)[0]
            opt = f.read(size_opt)
            magic = struct.unpack_from("<H", opt, 0)[0]
            if magic == 0x10b:
                self.image_base = struct.unpack_from("<I", opt, 28)[0]
            elif magic == 0x20b:
                self.image_base = struct.unpack_from("<Q", opt, 24)[0]
            else:
                raise ValueError("bad optional magic")
            f.seek(self.lfanew + 24 + size_opt)
            self.sections = []
            for _ in range(nsec):
                sh = f.read(40)
                name = sh[:8].rstrip(b"\0").decode("latin1")
                vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", sh, 8)
                self.sections.append((name, vaddr, vsize, rawsize, rawptr))

    def va_to_off(self, va):
        rva = va - self.image_base
        for name, vaddr, vsize, rawsize, rawptr in self.sections:
            span = max(vsize, rawsize)
            if vaddr <= rva < vaddr + span:
                off = rawptr + (rva - vaddr)
                if off < rawptr + rawsize:
                    return off, name
        raise ValueError("unmapped VA %x" % va)

    def read(self, va, n):
        off, sec = self.va_to_off(va)
        with open(self.path, "rb") as f:
            f.seek(off)
            data = f.read(n)
        if len(data) != n:
            raise ValueError("short read at VA %x" % va)
        return data, off, sec


def rowstr(r):
    addr, b, mnem, operand, blen = r
    return "%08x\t%s\t%s\t%s\tlen=%d" % (addr, b, mnem, operand, blen)


def main():
    lines = []
    def add(s=""):
        lines.append(s)

    entry_hits = {t: [] for t in ENTRIES}
    vtable_hits = {v: [] for v in VTABLES}
    by_mnem = {t: defaultdict(list) for t in ENTRIES}
    vtable_by_mnem = {v: defaultdict(list) for v in VTABLES}
    windows = []
    rolling = deque(maxlen=8)
    prev_by_entry = {}
    last_ret = None
    snap_before = {}
    first_ret_after = {}
    row_count = 0
    tsv_sha = hashlib.sha256()

    entry_set = {int(t, 16): t for t in ENTRIES}
    entry_pat = {t: tok_re(t) for t in ENTRIES}
    vtable_pat = {v: tok_re(v) for v in VTABLES}
    def is_direct_operand(operand, t):
        s = operand.strip().lower()
        s = re.sub(r"^(?:short|near|far)\s+", "", s)
        s = re.sub(r"^(?:ptr)\s+", "", s)
        return s == t.lower()

    with open(TSV, "rb") as f:
        for raw in f:
            tsv_sha.update(raw)
            row_count += 1
            text = raw.decode("utf-8", "replace").rstrip("\n").rstrip("\r")
            parts = text.split("\t", 3)
            if len(parts) != 4:
                continue
            a_s, b_s, mnem, operand = parts
            try:
                addr = int(a_s, 16)
            except ValueError:
                continue
            blen = len(b_s) // 2
            row = (addr, b_s, mnem, operand, blen)

            if WIN_LO <= addr <= WIN_HI:
                windows.append(row)

            prev = rolling[-1] if rolling else None
            for t in ENTRIES:
                ea = int(t, 16)
                if t not in snap_before and addr >= ea:
                    snap_before[t] = last_ret
                if addr == ea and t not in prev_by_entry:
                    prev_by_entry[t] = prev
                if t not in first_ret_after and addr > ea and mnem.lower().startswith("ret"):
                    first_ret_after[t] = row

            if mnem.lower().startswith("ret"):
                last_ret = row

            low = operand.lower()
            for t in ENTRIES:
                if t in low:
                    is_tok = entry_pat[t].search(operand) is not None
                    is_direct = is_tok and mnem.lower() in ("call", "jmp") and is_direct_operand(operand, t)
                    entry_hits[t].append((row, is_tok, is_direct))
                    by_mnem[t][mnem].append(row)
            for v in VTABLES:
                if v in low:
                    is_tok = vtable_pat[v].search(operand) is not None
                    vtable_hits[v].append((row, is_tok))
                    vtable_by_mnem[v][mnem].append(row)

            rolling.append(row)

    pe = PEImage(PE)
    pe_sha = hashlib.sha256()
    with open(PE, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            pe_sha.update(chunk)

    anchor_vas = [0x499cc0, 0x499da0, 0x499cc1, 0x499da1]
    anchors = {}
    for va in anchor_vas:
        data, off, sec = pe.read(va, 12)
        anchors[va] = (data, off, sec)

    vtdata = {}
    for v in VTABLES:
        va = int(v, 16)
        data, off, sec = pe.read(va, 16)
        dwords = [struct.unpack_from("<I", data, i)[0] for i in (0, 4, 8, 12)]
        vtdata[v] = (data, off, sec, dwords)

    add("CARD S296R-R25-A EVIDENCE REPORT")
    add("NOTE result_body_sha256 is sha256 of every byte of result.txt preceding that final line.")
    add("NOTE no backticks and no CR characters appear in any product file.")
    add()
    add("SECTION 0 PROVENANCE")
    add("TSV_PATH " + TSV)
    add("TSV_SHA256 " + tsv_sha.hexdigest())
    add("TSV_SHA256_EXPECTED " + EXP_TSV_SHA)
    add("TSV_SHA256_MATCH " + ("yes" if tsv_sha.hexdigest() == EXP_TSV_SHA else "no"))
    add("TSV_ROW_COUNT %d" % row_count)
    add("TSV_ROW_COUNT_EXPECTED %d" % EXP_TSV_ROWS)
    add("TSV_ROW_COUNT_MATCH " + ("yes" if row_count == EXP_TSV_ROWS else "no"))
    add("PE_PATH " + PE)
    add("PE_SHA256 " + pe_sha.hexdigest())
    add("PE_SHA256_EXPECTED " + EXP_PE_SHA)
    add("PE_SHA256_MATCH " + ("yes" if pe_sha.hexdigest() == EXP_PE_SHA else "no"))
    add("PE_IMAGE_BASE_ACTUAL 0x%x" % pe.image_base)
    add("PE_IMAGE_BASE_EXPECTED 0x%x" % IMAGE_BASE_EXPECTED)
    add("PE_SECTION_COUNT %d" % len(pe.sections))
    for name, vaddr, vsize, rawsize, rawptr in pe.sections:
        add("PE_SECTION %s rva=0x%x vsize=0x%x rawsize=0x%x rawptr=0x%x" % (name, vaddr, vsize, rawsize, rawptr))

    add()
    add("SECTION 1 OPERAND REFERENCES TO ENTRY ADDRESSES")
    for t in ENTRIES:
        hits = entry_hits[t]
        direct = [h for h in hits if h[2]]
        toks = [h for h in hits if h[1]]
        add("ENTRY " + t)
        add("SUBSTRING_ROW_COUNT %d" % len(hits))
        add("TOKEN_EXACT_ROW_COUNT %d" % len(toks))
        add("DIRECT_CALL_JMP_ROW_COUNT %d" % len(direct))
        add("GROUP_BY_MNEMONIC")
        for mnem in sorted(by_mnem[t]):
            add("MNEMONIC %s COUNT %d" % (mnem, len(by_mnem[t][mnem])))
        add("DIRECT_CALL_JMP_ROWS")
        for h in direct[:LIST_CAP]:
            add(rowstr(h[0]))
        add("DIRECT_CALL_JMP_ROWS_TRUNCATED " + ("yes" if len(direct) > LIST_CAP else "no"))
        add("ALL_OPERAND_HIT_ROWS")
        for h in hits[:LIST_CAP]:
            add(rowstr(h[0]) + "\ttoken_exact=%s\tdirect_call_jmp=%s" % (h[1], h[2]))
        add("ALL_OPERAND_HIT_ROWS_TRUNCATED " + ("yes" if len(hits) > LIST_CAP else "no"))

    add()
    add("SECTION 2 CONTIGUOUS FUNCTION BODIES")
    bodies = {}
    for t in ENTRIES:
        start = snap_before.get(t)
        end = first_ret_after.get(t)
        saddr = start[0] if start else None
        eaddr = end[0] if end else None
        body = [r for r in windows if (saddr is None or r[0] >= saddr) and (eaddr is None or r[0] <= eaddr)]
        bodies[t] = body
        add("ENTRY " + t)
        add("NEAREST_PRECEDING_RET " + (rowstr(start) if start else "NONE"))
        add("FOLLOWING_RET " + (rowstr(end) if end else "NONE"))
        add("BODY_ADDRESS_LO " + ("0x%x" % saddr if saddr is not None else "NONE"))
        add("BODY_ADDRESS_HI " + ("0x%x" % eaddr if eaddr is not None else "NONE"))
        add("BODY_ROW_COUNT %d" % len(body))
        add("BODY_ROWS")
        for r in body:
            add(rowstr(r))
        add("BODY_LAST_ROW " + (rowstr(body[-1]) if body else "NONE"))
        if body:
            lr = body[-1]
            add("BODY_ENDS_RET4 " + ("yes" if lr[2].lower() == "ret" and lr[3].strip() == "4" and lr[1].lower() == "c20400" else "no"))
        else:
            add("BODY_ENDS_RET4 no")
        add("PRECEDING_RET_IN_WINDOW " + ("yes" if (start is not None and WIN_LO <= start[0] <= WIN_HI) else "no"))
        add("FOLLOWING_RET_IN_WINDOW " + ("yes" if (end is not None and WIN_LO <= end[0] <= WIN_HI) else "no"))

    add()
    add("SECTION 3 FALL_THROUGH_PREDECESSORS")
    ft_summary = {}
    for t in ENTRIES:
        ea = int(t, 16)
        prev = prev_by_entry.get(t)
        add("ENTRY " + t)
        add("PRECEDING_TSV_ROW " + (rowstr(prev) if prev else "NONE"))
        if prev:
            calc = prev[0] + prev[4]
            add("PRECEDING_ROW_ADDR_PLUS_LEN 0x%x" % calc)
            add("FALL_THROUGH_NUMERIC " + ("yes" if calc == ea else "no"))
            in_body = any(r[0] == prev[0] for r in bodies.get(t, []) if r[0] < ea)
            add("PRECEDING_ROW_INSIDE_OWN_BODY " + ("yes" if in_body else "no"))
            add("PRECEDING_ROW_IS_RET " + ("yes" if prev[2].lower().startswith("ret") else "no"))
            ft_inside = (calc == ea and in_body and not prev[2].lower().startswith("ret"))
        else:
            add("PRECEDING_ROW_ADDR_PLUS_LEN NONE")
            add("FALL_THROUGH_NUMERIC no")
            add("PRECEDING_ROW_INSIDE_OWN_BODY no")
            add("PRECEDING_ROW_IS_RET no")
            ft_inside = False
        ft_summary[t] = ft_inside
        add("FALL_THROUGH_INSIDE_OWN_FUNCTION " + ("yes" if ft_inside else "no"))

    add()
    add("SECTION 4 VTABLE OPERAND REFERENCES")
    writer_rows = {}
    for v in VTABLES:
        hits = vtable_hits[v]
        toks = [h for h in hits if h[1]]
        add("VTABLE " + v)
        add("SUBSTRING_ROW_COUNT %d" % len(hits))
        add("TOKEN_EXACT_ROW_COUNT %d" % len(toks))
        add("GROUP_BY_MNEMONIC")
        for mnem in sorted(vtable_by_mnem[v]):
            add("MNEMONIC %s COUNT %d" % (mnem, len(vtable_by_mnem[v][mnem])))
        add("ALL_VTABLE_HIT_ROWS")
        for h in hits[:LIST_CAP]:
            add(rowstr(h[0]) + "\ttoken_exact=%s" % h[1])
        add("ALL_VTABLE_HIT_ROWS_TRUNCATED " + ("yes" if len(hits) > LIST_CAP else "no"))
        ws = [h[0] for h in hits if h[0][2].lower() == "mov" and h[0][3].strip().endswith("0x" + v[2:])]
        writer_rows[v] = ws
        add("WRITER_ROW_CANDIDATES %d" % len(ws))
        for r in ws:
            add("WRITER_ROW " + rowstr(r))

    add()
    add("SECTION 5 PE BYTE ANCHORS")
    for va in anchor_vas:
        data, off, sec = anchors[va]
        add("VA 0x%x FILEOFF 0x%x SECTION %s BYTES %s" % (va, off, sec, data.hex()))
    for v in VTABLES:
        data, off, sec, dwords = vtdata[v]
        add("VTABLE_VA %s FILEOFF 0x%x SECTION %s BYTES16 %s" % (v, off, sec, data.hex()))
        add("VTABLE_DWORDS " + " ".join("0x%08x" % d for d in dwords))

    add()
    add("SECTION 6 CONTROLS")
    w0 = "c706885b7e00"
    w1 = "c706a05b7e00"
    add("POSITIVE_WRITER_499cc0_BYTES " + w0)
    add("POSITIVE_WRITER_BYTE_MATCHES")
    for t in ENTRIES:
        exp = w0 if t == "0x499cc0" else w1
        exact = [h[0] for h in entry_hits[t] if h[0][1].lower() == exp]
        add("ENTRY %s EXPECTED %s MATCH_ROW_COUNT %d" % (t, exp, len(exact)))
        for r in exact:
            add("MATCH_ROW " + rowstr(r))
    add("POSITIVE_WRITER_499da0_BYTES " + w1)
    add("POSITIVE_WRITER_ROWS")
    for v in VTABLES:
        for r in writer_rows[v]:
            add(rowstr(r))
    for t in ENTRIES:
        rows = [h[0] for h in entry_hits[t] if h[0][2].lower() == "mov"]
        for r in rows:
            add("MOV_ROW " + rowstr(r))
    d0 = struct.unpack_from("<I", vtdata["0x7e5b88"][0], 0)[0]
    d1 = struct.unpack_from("<I", vtdata["0x7e5ba0"][0], 0)[0]
    add("VTABLE_FIRST_SLOT_7e5b88 0x%08x" % d0)
    add("VTABLE_FIRST_SLOT_7e5ba0 0x%08x" % d1)
    add("NEGATIVE_VTABLE_FIRST_SLOTS_DIFFER " + ("yes" if d0 != d1 else "no"))
    for va in (0x499cc0, 0x499da0):
        a = anchors[va][0].hex()
        b = anchors[va + 1][0].hex()
        add("NEGATIVE_ADDR1_VA 0x%x ALIGNED %s PLUS1 %s DIFFER %s" % (va, a, b, "yes" if a != b else "no"))
    add("POSITIVE_BOTH_BODIES_END_RET4 " + ("yes" if all(
        bodies[t] and bodies[t][-1][2].lower() == "ret" and bodies[t][-1][3].strip() == "4" and bodies[t][-1][1].lower() == "c20400"
        for t in ENTRIES) else "no"))

    add()
    add("SECTION 7 VERDICT")
    any_direct = any(h[2] for t in ENTRIES for h in entry_hits[t])
    any_ft = any(ft_summary.values())
    if any_direct or any_ft:
        add("VERDICT H2")
        add("DISTINGUISHING_OBSERVATION at least one direct call/jmp operand reference or a fall-through predecessor inside the contiguous function exists")
    else:
        add("VERDICT H1")
        add("DISTINGUISHING_OBSERVATION zero direct call/jmp operand references to both entries and zero fall-through predecessors inside either contiguous function")
    add("DIRECT_CALL_JMP_TOTAL %d" % sum(1 for t in ENTRIES for h in entry_hits[t] if h[2]))
    add("FALL_THROUGH_INSIDE_TOTAL %d" % sum(1 for v in ft_summary.values() if v))
    add("ENTRY_499cc0_SUBSTRING_ROW_COUNT %d" % len(entry_hits["0x499cc0"]))
    add("ENTRY_499da0_SUBSTRING_ROW_COUNT %d" % len(entry_hits["0x499da0"]))
    add("VTABLE_7e5b88_SUBSTRING_ROW_COUNT %d" % len(vtable_hits["0x7e5b88"]))
    add("VTABLE_7e5ba0_SUBSTRING_ROW_COUNT %d" % len(vtable_hits["0x7e5ba0"]))
    add("SCOPE_NOTE no runtime call landing points, object identity or allocation results are inferred")

    body = "\n".join(lines) + "\n"
    if "\r" in body or chr(96) in body:
        raise ValueError("forbidden CR or backtick in result body")
    body_sha = hashlib.sha256(body.encode("ascii")).hexdigest()
    final = body + "result_body_sha256 " + body_sha + "\n"
    with open(RESULT, "wb") as f:
        f.write(final.encode("ascii"))
    print("RESULT_FILE", RESULT)
    print("RESULT_BODY_SHA256", body_sha)
    print("RESULT_FULL_FILE_SHA256", hashlib.sha256(final.encode("ascii")).hexdigest())
    print("RESULT_BYTES", len(final.encode("ascii")))
    print("RESULT_LINES", final.count("\n"))
    print("TSV_ROWS", row_count, "TSV_SHA", tsv_sha.hexdigest())
    print("PE_SHA", pe_sha.hexdigest())
    print("VERDICT", "H2" if (any_direct or any_ft) else "H1")
    print("DIRECT_TOTAL", sum(1 for t in ENTRIES for h in entry_hits[t] if h[2]))
    print("FT_TOTAL", sum(1 for v in ft_summary.values() if v))


if __name__ == "__main__":
    main()
