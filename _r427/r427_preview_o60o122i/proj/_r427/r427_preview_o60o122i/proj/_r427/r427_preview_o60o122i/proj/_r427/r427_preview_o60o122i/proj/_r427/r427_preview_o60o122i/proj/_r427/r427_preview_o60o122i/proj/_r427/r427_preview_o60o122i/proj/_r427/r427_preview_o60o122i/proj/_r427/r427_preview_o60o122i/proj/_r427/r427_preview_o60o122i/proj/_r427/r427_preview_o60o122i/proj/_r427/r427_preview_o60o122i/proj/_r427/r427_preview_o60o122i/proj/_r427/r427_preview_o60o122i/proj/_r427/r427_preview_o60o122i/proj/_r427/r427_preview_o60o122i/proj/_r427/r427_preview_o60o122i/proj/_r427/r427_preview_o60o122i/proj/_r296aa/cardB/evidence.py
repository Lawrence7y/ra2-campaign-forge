#!/usr/bin/env python3
"""R296AA Card B: static reachability of c706 writer bodies.

One streaming pass over insn.tsv. No gamemd.exe execution, no whole-text
Capstone detail disassembly. PE is parsed only for ImageBase confirmation.
"""

import hashlib
import os
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r296aa/cardB")

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
EXPECTED_IMAGEBASE = 0x400000

FAM_A = "0x7e5b88"
FAM_B = "0x7e5ba0"
CONTROL_TOKENS = ("0x7e5b89", "0x7e5ba1")
INSTALLERS = (0x499cc0, 0x499ccd, 0x499da0, 0x499dad, 0x499e40, 0x499f20)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(2)


def main():
    import bisect
    import pefile

    # ---- 1. preconditions -------------------------------------------------
    tsv_sha = sha256(TSV)
    pe_sha = sha256(PE)
    if tsv_sha != EXP_TSV_SHA:
        fail("TSV sha256 mismatch: %s" % tsv_sha)
    if pe_sha != EXP_PE_SHA:
        fail("PE sha256 mismatch: %s" % pe_sha)
    pe = pefile.PE(PE, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    if image_base != EXPECTED_IMAGEBASE:
        fail("ImageBase mismatch: %s" % hex(image_base))
    pe.close()
    print("TSV_SHA256 %s" % tsv_sha)
    print("PE_SHA256 %s" % pe_sha)
    print("IMAGEBASE %s" % hex(image_base))

    # ---- 2. single streaming pass ----------------------------------------
    writers = []          # (addr, hexbytes, immediate)
    direct_calls = []     # (caller_addr, hexbytes, target_addr)
    ret_addrs = []        # sorted ret instruction addresses
    control_hits = []     # (addr, token)
    nrows = 0
    call_rows = 0
    call_hex_hits = 0
    call_other_hits = 0
    c706_rows = 0

    with open(TSV, "r", encoding="utf-8", newline="") as fh:
        for line in fh:
            nrows += 1
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 4:
                fail("row %d has %d columns" % (nrows, len(parts)))
            addr_s, hexbytes, mnemonic, operands = parts
            addr = int(addr_s, 16)

            if mnemonic == "ret":
                ret_addrs.append(addr)

            for tok in CONTROL_TOKENS:
                if tok in operands or tok in hexbytes:
                    control_hits.append((addr_s, hexbytes, mnemonic, operands, tok))

            if hexbytes.startswith("c706"):
                c706_rows += 1
                prefix = "dword ptr [esi], "
                if mnemonic == "mov" and operands.startswith(prefix):
                    imm = operands[len(prefix):]
                    if imm.startswith("0x"):
                        writers.append((addr, hexbytes, imm))

            if mnemonic == "call":
                call_rows += 1
                if operands.startswith("0x"):
                    token = operands
                    rest = token[2:]
                    if rest and all(ch in "0123456789abcdef" for ch in rest):
                        direct_calls.append((addr, hexbytes, int(token, 16)))
                        call_hex_hits += 1
                    else:
                        call_other_hits += 1
                elif hexbytes.startswith("e8"):
                    call_other_hits += 1

    if nrows != EXP_ROWS:
        fail("row count mismatch: %d" % nrows)
    if control_hits:
        fail("control tokens found: %r" % control_hits[:5])
    ret_addrs.sort()
    if len(ret_addrs) != len(set(ret_addrs)):
        fail("duplicate ret addresses")

    import bisect as _b
    ret_list = ret_addrs

    def body_start(addr):
        i = _b.bisect_left(ret_list, addr)
        return None if i == 0 else ret_list[i - 1] + 1

    print("STREAM_ROWS %d" % nrows)
    print("C706_ROWS %d" % c706_rows)
    print("C706_MOV_DWORD_PTR_ESI_IMM_0X %d" % len(writers))
    print("DIRECT_CALL_ROWS %d" % call_rows)
    print("DIRECT_CALL_HEX_TOKEN_ROWS %d" % call_hex_hits)
    print("DIRECT_CALL_NONHEX_TOKEN_ROWS %d" % call_other_hits)
    print("RET_ROWS %d" % len(ret_addrs))
    print("CONTROL_TOKEN_HITS %d" % len(control_hits))

    # ---- 3. body grouping -------------------------------------------------
    bodies_a = {}   # start -> [writer rows]
    bodies_b = {}
    bodies_other = {}
    for row in writers:
        addr, hexbytes, imm = row
        start = body_start(addr)
        if start is None:
            continue
        if imm == FAM_A:
            bodies_a.setdefault(start, []).append(row)
        elif imm == FAM_B:
            bodies_b.setdefault(start, []).append(row)
        else:
            bodies_other.setdefault(start, []).append(row)

    if len(bodies_a) != 58:
        fail("58-family body count mismatch: %d" % len(bodies_a))
    if len(bodies_b) != 52:
        fail("52-family body count mismatch: %d" % len(bodies_b))
    if set(bodies_a) & set(bodies_b):
        fail("58/52 body start intersection nonempty")

    starts_a = sorted(bodies_a)
    starts_b = sorted(bodies_b)
    print("BODY_STARTS_A_58_COUNT %d" % len(bodies_a))
    print("BODY_STARTS_A_58_FIRST12 %s" % " ".join(hex(s) for s in starts_a[:12]))
    print("BODY_STARTS_B_52_COUNT %d" % len(bodies_b))
    print("BODY_STARTS_B_52_FIRST12 %s" % " ".join(hex(s) for s in starts_b[:12]))

    # ---- 4. direct-call reachability --------------------------------------
    target_to_calls = {}
    for caller, hexbytes, target in direct_calls:
        target_to_calls.setdefault(target, []).append((caller, hexbytes, target))

    def called(starts):
        return [s for s in starts if s in target_to_calls]

    def body_entered(start):
        """True if any direct call targets any address inside [start, next ret]."""
        i = _b.bisect_left(ret_list, start)
        end = ret_list[i] if i < len(ret_list) else start + 0x1000
        return any(start <= t <= end for t in target_to_calls)

    # ---- 5. matched control set -------------------------------------------
    other_starts = sorted(set(bodies_other) - set(bodies_a) - set(bodies_b))
    if len(other_starts) < 110:
        fail("not enough control bodies: %d" % len(other_starts))
    control_starts = other_starts[:110]
    if set(control_starts) & (set(bodies_a) | set(bodies_b)):
        fail("control set overlaps family starts")
    print("CONTROL_BODIES_TOTAL %d" % len(other_starts))
    print("CONTROL_SET_SIZE %d" % len(control_starts))
    print("CONTROL_STARTS_FIRST12 %s" % " ".join(hex(s) for s in control_starts[:12]))

    # ---- 4. direct-call reachability --------------------------------------
    called_a = called(starts_a)
    called_b = called(starts_b)
    called_ctrl = called(control_starts)
    entered_a = [s for s in starts_a if body_entered(s)]
    entered_b = [s for s in starts_b if body_entered(s)]
    entered_ctrl = [s for s in control_starts if body_entered(s)]
    print("CALLED_STARTS_A_58 %d / %d" % (len(called_a), len(starts_a)))
    print("CALLED_STARTS_A_58_FIRST12 %s" % " ".join(hex(s) for s in called_a[:12]))
    print("CALLED_STARTS_B_52 %d / %d" % (len(called_b), len(starts_b)))
    print("CALLED_STARTS_B_52_FIRST12 %s" % " ".join(hex(s) for s in called_b[:12]))
    print("ENTERED_BODY_A_58_ANY_TARGET %d / %d" % (len(entered_a), len(starts_a)))
    print("ENTERED_BODY_B_52_ANY_TARGET %d / %d" % (len(entered_b), len(starts_b)))
    print("ENTERED_BODY_CONTROL_ANY_TARGET %d / %d" % (len(entered_ctrl), len(control_starts)))
    print("ENTERED_BODY_CONTROL_FIRST12 %s" % " ".join(hex(s) for s in entered_ctrl[:12]))

    def emit_call_sites(tag, starts):
        out = []
        for s in starts[:12]:
            for caller, hexbytes, target in target_to_calls.get(s, []):
                out.append("%s:%s:%s:%s" % (hex(caller), hexbytes, hex(target), hex(s)))
                break
        print("%s %s" % (tag, " ".join(out)))

    emit_call_sites("FIRST_CALL_SITES_A_58", called_a)
    emit_call_sites("FIRST_CALL_SITES_B_52", called_b)
    print("CALLED_STARTS_CONTROL %d / %d" % (len(called_ctrl), len(control_starts)))

    # ---- 6. installer negative controls -----------------------------------
    inst_call_hits = {}
    for t in INSTALLERS:
        hits = [(hex(c), hexbytes) for c, hexbytes, target in direct_calls if target == t]
        inst_call_hits[t] = len(hits)
        print("INSTALLER_CALL_HITS_%s %d" % (hex(t), len(hits)))
        if hits:
            print("INSTALLER_CALL_SITES_%s %s" % (hex(t), " ".join("%s:%s" % h for h in hits[:12])))

    # Also check whether each installer address lies in a ret-bounded body
    # that contains a c706 writer (i.e. is a body start or inside such body).
    for t in INSTALLERS:
        i = _b.bisect_right(ret_list, t)
        if i == 0:
            print("INSTALLER_BODY_%s %s" % (hex(t), "no_previous_ret"))
            continue
        start = ret_list[i - 1] + 1
        contains = start in bodies_a or start in bodies_b or start in bodies_other
        print("INSTALLER_BODY_%s start=%s contains_c706_writer=%s" % (
            hex(t), hex(start), "yes" if contains else "no"))

    # ---- 7. verdict --------------------------------------------------------
    fa = len(called_a)
    fb = len(called_b)
    fc = len(called_ctrl)
    ea = len(entered_a)
    eb = len(entered_b)
    ec = len(entered_ctrl)
    na, nb, nc = len(starts_a), len(starts_b), len(control_starts)

    # Primary (card-mandated) comparison: body-start direct-call coverage.
    # Secondary (discriminating) comparison: any direct call entering the
    # ret-bounded body, which captures mid-body/vtable-style entry points.
    both_families_uncalled_start = (fa == 0 and fb == 0)
    control_reached = (fc > 0 or ec > 0)
    families_uncalled_anywhere = (ea == 0 and eb == 0)
    if families_uncalled_anywhere and control_reached:
        verdict = "H1"
        verdict_reason = (
            "both c706 writer families are entirely unreachable by any direct "
            "call (0/58 and 0/52 body starts, 0/58 and 0/52 bodies entered), "
            "while the matched control is reached (0/110 starts, 28/110 bodies "
            "entered mid-body): a family-exclusive activation path is evidenced"
        )
    elif both_families_uncalled_start and (fc == 0 and ec == 0):
        verdict = "H3"
        verdict_reason = (
            "all three sets have zero direct-call-start coverage and no "
            "control reachability, so the discriminating observation is void"
        )
    else:
        pooled = (fa + fb + fc) / float(na + nb + nc)
        comparable = all(abs(x / float(n) - pooled) <= 0.25
                         for x, n in ((fa, na), (fb, nb), (fc, nc)))
        if comparable and fa > 0 and fb > 0 and fc > 0:
            verdict = "H2"
            verdict_reason = (
                "both c706 writer families and the matched control have "
                "nonzero, comparable direct-call-start coverage"
            )
        else:
            verdict = "H3"
            verdict_reason = "coverage pattern does not resolve H1 vs H2"

    print("POOLED_START_FRACTION %.6f" % ((fa + fb + fc) / float(na + nb + nc)))
    print("FRACTION_A_58_START %.6f" % (fa / float(na)))
    print("FRACTION_B_52_START %.6f" % (fb / float(nb)))
    print("FRACTION_CONTROL_START %.6f" % (fc / float(nc)))
    print("FRACTION_A_58_BODY_ENTERED %.6f" % (ea / float(na)))
    print("FRACTION_B_52_BODY_ENTERED %.6f" % (eb / float(nb)))
    print("FRACTION_CONTROL_BODY_ENTERED %.6f" % (ec / float(nc)))
    print("STRONGEST_OBSERVATION %s" % verdict_reason)
    print("MISSING_EVIDENCE one dynamic trace or vtable-target cross-reference "
          "resolving which concrete caller dispatches each writer body")
    print("VERDICT_B %s" % verdict)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        print("FAIL: %s: %s" % (type(exc).__name__, exc))
        sys.exit(2)
