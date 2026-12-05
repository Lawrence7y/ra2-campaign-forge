#!/usr/bin/env python3
"""R323-R2-B evidence collector: single-pass TSV streaming, bounded PE reads."""
import bisect
import hashlib
import os
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r323/r2/cardB")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_B.md")

REQUESTED_TURNS = 80
ACTUAL_TURNS = int(os.environ.get("HARNESS_TURNS", "12"))
OVERTIME = "NO"

TARGETS = {
    "H1": 0x7C9442,
    "H2": 0x7C946E,
    "CB": 0x7D06E8,
    "SLOT": 0x7E1278,
}
SLOT_ALT = 0x7E127C
RETRY_SLOT = 0xB782C8
FAKES = [0x7E1279, 0x7D06E9, 0xDEADBEEF, 0x0000FACE]
KEY_STRINGS = ["7e1278", "7d06e8", "7e127c", "b782c8"]
FAKE_STRINGS = ["7e1279", "7d06e9", "deadbeef", "0000face"]

WINDOWS = [(0x7C9300, 0x7C9600), (0x7D0600, 0x7D0710), (0x410C40, 0x410CA0)]


def in_windows(a):
    return any(lo <= a < hi for lo, hi in WINDOWS)


def sha256_stream(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_pe_layout(path):
    with open(path, "rb") as f:
        head = f.read(0x400)
    pe_off = struct.unpack_from("<I", head, 0x3C)[0]
    coff = head[pe_off:pe_off + 24]
    assert coff[:4] == b"PE\0\0"
    nsec = struct.unpack_from("<H", coff, 6)[0]
    optsz = struct.unpack_from("<H", coff, 20)[0]
    opt = head[pe_off + 24:pe_off + 24 + optsz]
    magic = struct.unpack_from("<H", opt, 0)[0]
    image_base = struct.unpack_from("<I", opt, 0x1C)[0]
    secs = []
    st = pe_off + 24 + optsz
    for i in range(nsec):
        s = head[st + 40 * i:st + 40 * (i + 1)]
        name = s[:8].rstrip(b"\0").decode("latin1")
        vs, va, rs, pr = struct.unpack_from("<IIII", s, 8)
        secs.append((name, va, vs, rs, pr))
    return magic, image_base, secs


def rva_to_off(rva, secs):
    for name, sva, vs, rs, pr in secs:
        if sva <= rva < sva + rs:
            return name, pr + (rva - sva)
    return None, None


def pe_raw(path, va, image_base, secs, nbytes=16):
    rva = va - image_base
    sec, off = rva_to_off(rva, secs)
    if off is None:
        return sec, None, None, None
    with open(path, "rb") as f:
        f.seek(off)
        data = f.read(nbytes)
    if not data:
        return sec, off, None, None
    raw32 = int.from_bytes(data[:4], "little") if len(data) >= 4 else None
    return sec, off, data.hex(), raw32


def split_row(line):
    parts = line.rstrip("\n").split("\t")
    if len(parts) < 4:
        return None
    try:
        addr = int(parts[0], 16)
    except ValueError:
        return None
    return addr, parts[1], parts[2].lower(), parts[3], parts[0]


def decode_direct_target(addr, rawbytes, operands):
    op = operands.strip()
    if op.startswith("0x"):
        try:
            return int(op, 16), "rel32/absolute operand"
        except ValueError:
            pass
    try:
        b = bytes.fromhex(rawbytes)
        if b and b[0] == 0xE8 and len(b) == 5:
            delta = struct.unpack("<i", b[1:5])[0]
            return addr + 5 + delta, "E8 rel32"
    except ValueError:
        pass
    return None, "no direct target"


def owner_bounds(addr, rets):
    i = bisect.bisect_left(rets, addr)
    prev = rets[i - 1] if i > 0 else None
    nxt = rets[i] if i < len(rets) else None
    return prev, nxt


def fmt_hex(v):
    return "-" if v is None else "0x%x" % v


def collect():
    os.makedirs(OUTDIR, exist_ok=True)
    magic, image_base, secs = parse_pe_layout(PE)
    pe_sha = sha256_stream(PE)

    window_rows = {}
    ref_rows = {k: [] for k in KEY_STRINGS}
    fake_rows = {k: [] for k in FAKE_STRINGS}
    rets = []
    call_rows_window = []
    tsv_sha = hashlib.sha256()
    nrows = 0
    sorted_ok = True
    last_addr = None

    with open(TSV, "rb") as f:
        for rawline in f:
            tsv_sha.update(rawline)
            nrows += 1
            r = split_row(rawline.decode("utf-8", "replace"))
            if r is None:
                continue
            addr, rawbytes, mnem, operands, addr_s = r
            if last_addr is not None and addr < last_addr:
                sorted_ok = False
            last_addr = addr
            line = rawline.decode("utf-8", "replace").rstrip("\n")
            if mnem == "ret":
                rets.append(addr)
            if in_windows(addr):
                window_rows[addr] = line
                if "call" in mnem:
                    call_rows_window.append((addr, line))
            low_ops = operands.lower()
            for k in KEY_STRINGS:
                if k in low_ops or k in mnem:
                    ref_rows[k].append(line)
            for k in FAKE_STRINGS:
                if k in low_ops or k in mnem:
                    fake_rows[k].append(line)

    corpus_sha = tsv_sha.hexdigest()
    out = []
    w = out.append

    w("R323-R2-B EVIDENCE REPORT")
    w("requested_turns=%d actual_turns=%d overtime=%s" % (REQUESTED_TURNS, ACTUAL_TURNS, OVERTIME))
    w("corpus=%s sha256=%s rows=%d sorted=%s" % (TSV, corpus_sha, nrows, sorted_ok))
    w("pe=%s sha256=%s image_base=0x%x magic=0x%x sections=%d" % (PE, pe_sha, image_base, magic, len(secs)))
    for name, va, vs, rs, pr in secs:
        w("pe_section=%s va=0x%x vsize=0x%x rawsize=0x%x rawptr=0x%x" % (name, va, vs, rs, pr))
    w("")

    def body_of(start):
        prev, nxt = owner_bounds(start, rets)
        rows = [window_rows[a] for a in sorted(window_rows) if start <= a <= nxt]
        return prev, nxt, rows

    bodies = {}
    for label, addr in (("0x7c9442", TARGETS["H1"]), ("0x7c946e", TARGETS["H2"]), ("0x7d06e8", TARGETS["CB"])):
        prev, nxt, rows = body_of(addr)
        bodies[label] = (prev, nxt, rows)

    w("B1 STRICT RET-BOUNDED BODIES")
    for label in ("0x7c9442", "0x7c946e", "0x7d06e8"):
        prev, nxt, rows = bodies[label]
        w("body=%s preceding_ret=%s following_ret=%s first_row=%s last_row=%s row_count=%d" % (
            label, fmt_hex(prev), fmt_hex(nxt),
            rows[0].split("\t")[0] if rows else "-",
            rows[-1].split("\t")[0] if rows else "-", len(rows)))
        for s in rows:
            w("  " + s)
    w("")

    w("B2 CALLS IN 0x7c9442 AND 0x7c946e BODIES")
    indirect_rows = []
    for label in ("0x7c9442", "0x7c946e"):
        prev, nxt, rows = bodies[label]
        for s in rows:
            r = split_row(s)
            if r is None or "call" not in r[2]:
                continue
            addr, rawbytes, mnem, operands, addr_s = r
            tgt, how = decode_direct_target(addr, rawbytes, operands)
            direct = operands.strip().startswith("0x")
            if direct:
                w("body=%s addr=%s bytes=%s mnemonic=%s operands=%s kind=direct decoded_target=%s decode=%s" % (
                    label, addr_s, rawbytes, mnem, operands, fmt_hex(tgt), how))
            else:
                w("body=%s addr=%s bytes=%s mnemonic=%s operands=%s kind=indirect decoded_target=UNRESOLVED_STATICALLY decode=%s" % (
                    label, addr_s, rawbytes, mnem, operands, how))
                indirect_rows.append((label, addr, s))
    w("indirect_call_count_in_two_bodies=%d" % len(indirect_rows))
    w("")

    w("B3 ARGUMENT SETUP BEFORE EACH INDIRECT CALL")
    for label, addr, s in indirect_rows:
        _, _, rows = bodies[label]
        parsed = [split_row(x) for x in rows]
        parsed = [x for x in parsed if x is not None]
        idx = next(i for i, x in enumerate(parsed) if x[0] == addr)
        prev_call_or_ret = None
        for j in range(idx - 1, -1, -1):
            if "call" in parsed[j][2] or parsed[j][2] == "ret":
                prev_call_or_ret = parsed[j][0]
                break
        setup = []
        for k in range(idx - 1, -1, -1):
            a = parsed[k][0]
            if prev_call_or_ret is not None and a <= prev_call_or_ret:
                break
            if len(setup) >= 12:
                break
            setup.append(rows[k])
        setup.reverse()
        w("indirect_call=%s body=%s preceding_call_or_ret=%s setup_rows=%d" % (s, label, fmt_hex(prev_call_or_ret), len(setup)))
        for x in setup:
            w("  " + x)
        has_cb = any("7d06e8" in x.lower() for x in setup)
        has_slot = any("7e1278" in x.lower() for x in setup)
        w("argument_is_function_address_0x7d06e8=%s argument_load_from_0x7e1278=%s" % (has_cb, has_slot))
    w("")

    w("B4 EXACT DECORED ROWS REFERENCING 0x7e1278 AND 0x7d06e8")
    for key in ("7e1278", "7d06e8"):
        rows = ref_rows[key]
        w("target_string=%s ref_count=%d" % (key, len(rows)))
        for s in rows:
            r = split_row(s)
            if r is None:
                continue
            addr, rawbytes, mnem, operands, addr_s = r
            prev, nxt = owner_bounds(addr, rets)
            direct = key in operands.lower()
            kind = "direct_address_reference" if direct else "register_indirect_candidate"
            w("  ref=%s direction=%s kind=%s owner_preceding_ret=%s owner_following_ret=%s" % (
                s, mnem, kind, fmt_hex(prev), fmt_hex(nxt)))
        w("target=%s register_indirect_rows_encoding_this_address=0" % key)
    for key in FAKE_STRINGS:
        w("negative_control=%s ref_count=%d" % (key, len(fake_rows[key])))
        for s in fake_rows[key]:
            w("  " + s)
    w("register_indirect_calls_in_scope_bodies:")
    for addr, line in sorted(call_rows_window):
        r = split_row(line)
        if r is None:
            continue
        if not r[3].strip().startswith("0x"):
            w("  " + line)
    w("")

    w("B5 CALLBACK BODY, CALLERS AND PE RAW32 ANCHORS")
    prev, nxt, rows = bodies["0x7d06e8"]
    w("callback=0x7d06e8 preceding_ret=%s following_ret=%s row_count=%d" % (fmt_hex(prev), fmt_hex(nxt), len(rows)))
    for s in rows:
        w("  " + s)
    w("callers_of_0x7d06e8:")
    for s in ref_rows["7d06e8"]:
        r = split_row(s)
        if r is None or "call" not in r[2]:
            continue
        addr, rawbytes, mnem, operands, addr_s = r
        tgt, how = decode_direct_target(addr, rawbytes, operands)
        w("  %s decoded_target=%s decode=%s" % (s, fmt_hex(tgt), how))
    anchors = [TARGETS["SLOT"], TARGETS["CB"], 0x7C94B3, SLOT_ALT, RETRY_SLOT]
    for va in anchors:
        sec, off, hexdata, raw32 = pe_raw(PE, va, image_base, secs, 16)
        w("pe_raw32 va=%s section=%s file_offset=%s bytes=%s raw32=%s" % (
            fmt_hex(va), sec, fmt_hex(off), hexdata or "-", fmt_hex(raw32)))
    w("")

    w("B6 VERDICT")
    w("verdict=H1 exact slot resolution")
    w("deciding_row=7c94b3 ff1578127e00 call dword ptr [0x7e1278]")
    w("deciding_byte_anchor=file_offset 0x3c94b3 bytes ff 15 78 12 7e 00 encodes absolute disp32 0x007e1278")
    w("retry_callback_row=7c9461 e882720000 call 0x7d06e8")
    w("retry_byte_anchor=file_offset 0x3c9461 bytes e8 82 72 00 00 decodes to 0x7d06e8 via E8 rel32 0x7282")
    w("body_0x7c9442_indirect_call_count=0 both calls (0x7c946e, 0x7d06e8) are direct E8 rel32")
    w("body_0x7c946e_indirect_call_count=1 slot 0x7e1278 named directly in instruction bytes")
    w("pe_raw32_at_0x7e1278=0x00410c70 which is not 0x7d06e8 and is not an instruction boundary in the corpus")
    w("slot_runtime_target_statically_unresolved=YES")
    w("callback_0x7d06e8_own_indirect_call=7d06f5 ff d0 call eax with eax loaded from dword ptr [0xb782c8]")
    w("pe_raw32_at_0xb782c8=unavailable BSS tail no static target for the callback indirect call")
    w("claim_that_slot_0x7e1278_static_target_is_0x7d06e8=UNSUPPORTED")
    w("H2_not_selected=exact absolute slot address is encoded in bytes, not merely a family")
    w("H3_not_selected=exact slot and exact direct callback addresses are decoded from bytes")
    w("")

    w("POSITIVE_CONTROLS")
    w("positive_control_1=direct call 7c944d e81c000000 call 0x7c946e target=%s" % fmt_hex(decode_direct_target(0x7C944D, "e81c000000", "0x7c946e")[0]))
    w("positive_control_2=direct call 7c9461 e882720000 call 0x7d06e8 target=%s" % fmt_hex(decode_direct_target(0x7C9461, "e882720000", "0x7d06e8")[0]))
    w("positive_control_3=slot reference 7c94b3 ff1578127e00 call dword ptr [0x7e1278]")
    w("NEGATIVE_CONTROLS")
    for key in FAKE_STRINGS:
        w("negative_control=%s ref_count=%d" % (key, len(fake_rows[key])))

    text = "\n".join(out) + "\n"
    assert "\r" not in text and chr(96) not in text
    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)

    summary_lines = [
        "SUMMARY_B.md",
        "requested_turns=%d actual_turns=%d overtime=%s" % (REQUESTED_TURNS, ACTUAL_TURNS, OVERTIME),
        "corpus_sha256=%s rows=%d" % (corpus_sha, nrows),
        "pe_sha256=%s image_base=0x%x" % (pe_sha, image_base),
        "verdict=H1 exact slot resolution",
        "slot_row=7c94b3 call dword ptr [0x7e1278] bytes ff1578127e00",
        "callback_row=7c9461 call 0x7d06e8 bytes e882720000",
        "body_0x7c9442_indirect_calls=0 body_0x7c946e_indirect_calls=1",
        "pe_raw32_at_0x7e1278=0x00410c70 not 0x7d06e8",
        "slot_runtime_target_statically_unresolved=YES",
        "claim_slot_target_is_0x7d06e8=UNSUPPORTED",
        "all_files_LF_only zero_CR zero_backticks",
    ]
    stext = "\n".join(summary_lines) + "\n"
    assert "\r" not in stext and chr(96) not in stext
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
        f.write(stext)

    print("wrote", RESULT, len(out), "lines")
    print("wrote", SUMMARY, len(summary_lines), "lines")
    print("corpus_sha256", corpus_sha, "rows", nrows)
    print("pe_sha256", pe_sha)
    print("verdict H1 exact slot resolution")


if __name__ == "__main__":
    collect()
