#!/usr/bin/env python3
# R297AI Card A evidence collector: one streaming TSV pass + bounded PE seeks.
import hashlib
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PEPATH = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r297ai/cardA/result.txt"
BASE = 0x400000
THUNKS = (0x723EA0, 0x723EB0)
FAKES = (0x723EA1, 0x723EB1)
VTABLES = (0x7E195C, 0x7EDFAC, 0x7F108C)
VT_SLOT0 = 0x6D1770
VT_SLOT48 = 0x6D0A20
ANCHORS = (0x723EA0, 0x723EA2, 0x723EA6, 0x723EB0, 0x723EB2, 0x723EB6)

lines = []


def emit(s=""):
    lines.append(str(s))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def hx(v):
    return "0x%x" % v


def main():
    tsv_hash = sha256(TSV)
    pe_hash = sha256(PEPATH)
    pe = pefile.PE(PEPATH)
    sections = []
    for s in pe.sections:
        va = BASE + s.VirtualAddress
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        sections.append((va, size, s.PointerToRawData, s.SizeOfRawData))

    def va_off(va):
        for vbase, vsize, raw, rawsize in sections:
            if vbase <= va < vbase + vsize:
                off = raw + (va - vbase)
                if off + 4 <= raw + rawsize:
                    return off
        raise ValueError("unmapped VA " + hx(va))

    pf = open(PEPATH, "rb")

    def rd(va, n):
        pf.seek(va_off(va))
        b = pf.read(n)
        if len(b) != n:
            raise ValueError("short read at " + hx(va))
        return b

    md = Cs(CS_ARCH_X86, CS_MODE_32)

    def dis(b, va):
        return list(md.disasm(b, va))

    emit("R297AI CARD A STATIC EVIDENCE")
    emit("tsv_path=" + TSV)
    emit("pe_path=" + PEPATH)
    emit("tsv_sha256=" + tsv_hash)
    emit("pe_sha256=" + pe_hash)
    emit("image_base=" + hx(BASE))

    # ---- bounded PE anchors, decoded with capstone ----
    emit("")
    emit("SECTION SNAPSHOT")
    for vbase, vsize, raw, rawsize in sections:
        emit("section va=%s size=%s raw=%s rawsize=%s" % (hx(vbase), hx(vsize), hx(raw), hx(rawsize)))

    emit("")
    emit("THUNK BYTE ANCHORS (6 raw bytes at each VA, first instruction decoded)")
    for va in ANCHORS:
        b = rd(va, 6)
        ins = dis(b, va)
        text = "%s %s" % (ins[0].mnemonic, ins[0].op_str) if ins else "DECODE_FAIL"
        emit("anchor va=%s raw=%s decode=%s match_count=%d" % (hx(va), b.hex(), text.strip(), len(ins)))

    emit("")
    emit("VTABLE BYTE ANCHORS (8 raw bytes at slot +0 and slot +0x48)")
    vt_ok = True
    for va in VTABLES:
        b0 = rd(va, 8)
        b48 = rd(va + 0x48, 8)
        d0 = struct.unpack_from("<I", b0, 0)[0]
        d48 = struct.unpack_from("<I", b48, 0)[0]
        ok = (d0 == VT_SLOT0 and d48 == VT_SLOT48)
        vt_ok = vt_ok and ok
        emit("vtable va=%s slot0_raw=%s slot0_va=%s slot48_raw=%s slot48_va=%s expect=%s/%s ok=%s" % (
            hx(va), b0.hex(), hx(d0), b48.hex(), hx(d48), hx(VT_SLOT0), hx(VT_SLOT48), ok))

    emit("")
    emit("CONTROLS (PE AND DECODE)")
    neg = rd(0x6D024E, 1)[0]
    emit("negative_pe_control va=0x6d024e byte=%s expect=0x8b not_c3=%s" % (hx(neg), neg == 0x8B))
    ctrl = dis(bytes.fromhex("e8f1600000"), 0x40100A)
    ctrl_s = "%s %s" % (ctrl[0].mnemonic, ctrl[0].op_str) if ctrl else "DECODE_FAIL"
    emit("positive_decode_control va=0x40100a bytes=e8f1600000 decode=%s expect=call 0x407100 ok=%s" % (
        ctrl_s.strip(), ctrl_s.strip() == "call 0x407100"))

    # ---- single streaming TSV pass ----
    interest = {}
    for t in THUNKS + FAKES + (VT_SLOT0, VT_SLOT48):
        interest[t] = []
    edges = {t: [] for t in interest}
    operand_rows = []
    window_rows = []
    first_ret_after = {t: None for t in THUNKS}
    tsv_rows = 0
    bad_rows = 0

    with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
        for line in f:
            tsv_rows += 1
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                bad_rows += 1
                continue
            a_s, raw, mn, ops = parts[0], parts[1], parts[2], parts[3]
            try:
                addr = int(a_s, 16)
            except ValueError:
                bad_rows += 1
                continue
            mn_l = mn.lower()
            ops_l = ops.lower()

            if "0x723ea0" in ops_l or "0x723eb0" in ops_l:
                operand_rows.append((a_s, raw, mn, ops))

            if mn_l.startswith("ret"):
                for t in THUNKS:
                    if addr >= t and first_ret_after[t] is None:
                        first_ret_after[t] = (a_s, raw, mn, ops)

            if 0x700000 <= addr <= 0x730000:
                window_rows.append((addr, a_s, raw, mn, ops))

            if mn_l in ("call", "jmp") and len(raw) == 10 and raw[:2] in ("e8", "e9"):
                rel = int.from_bytes(bytes.fromhex(raw[2:]), "little", signed=True)
                target = addr + 5 + rel
                o = ops_l.strip()
                op_int = int(o, 16) if o.startswith("0x") else None
                if op_int == target and target in interest:
                    edges[target].append((a_s, raw, mn, ops))

    emit("")
    emit("TSV STREAM SUMMARY")
    emit("tsv_rows=%d malformed_rows=%d window_rows=%d operand_token_rows=%d" % (
        tsv_rows, bad_rows, len(window_rows), len(operand_rows)))

    window_rows.sort(key=lambda r: r[0])

    def analyze(entry):
        prev = [r for r in window_rows if r[0] < entry and r[3].lower().startswith("ret")]
        if not prev:
            raise ValueError("no previous ret found for " + hx(entry))
        pr = prev[-1]
        emit("")
        emit("THUNK %s" % hx(entry))
        emit("previous_ret addr=%s bytes=%s %s %s" % (pr[1], pr[2], pr[3], pr[4]))
        emit("start_after_previous_ret=%s" % hx(pr[0] + len(pr[2]) // 2))
        fra = first_ret_after[entry]
        emit("first_ret_at_or_after_entry=%s" % (("%s bytes=%s %s %s" % (fra[0], fra[1], fra[2], fra[3])) if fra else "NONE"))
        emit("NOTE first ret lies beyond the tail jmp; literal ret-bounded span is printed, verdict uses the tail-terminated thunk body")

        full = [r for r in window_rows if pr[0] < r[0] <= (int(fra[0], 16) if fra else entry)]
        emit("literal ret-bounded span rows=%d" % len(full))
        for r in full:
            emit("FULL addr=%s bytes=%s %s %s" % (r[1], r[2], r[3], r[4]))

        body = []
        for r in window_rows:
            if r[0] < entry:
                continue
            body.append(r)
            if r[3].lower() in ("ret", "jmp"):
                break
        emit("tail-terminated thunk body rows=%d" % len(body))
        for r in body:
            emit("BODY addr=%s bytes=%s %s %s" % (r[1], r[2], r[3], r[4]))

        def counts(rows):
            w = []
            d = []
            for r in rows:
                ops = r[4].lower().replace(" ", "")
                mn = r[3].lower()
                # Count only real stores: destination operand is a memory ref.
                if mn.startswith("mov") and "[" in ops.split(",")[0]:
                    w.append((r[1], r[4]))
                if mn in ("call", "jmp") and r[2][:2] in ("e8", "e9"):
                    d.append((r[1], r[3], r[2]))
            return w, d

        bw, bd = counts(body)
        fw, fd = counts(full)
        emit("body_memory_writes=%d %s" % (len(bw), bw))
        emit("body_direct_e8_e9=%d %s" % (len(bd), bd))
        emit("full_span_memory_writes=%d full_span_direct_e8_e9=%d" % (len(fw), len(fd)))
        return body, bw, bd

    bodies = {}
    for t in THUNKS:
        bodies[t] = analyze(t)

    emit("")
    emit("H2 CONDITION CHECKS")
    b0, w0, d0 = bodies[0x723EA0]
    b1, w1, d1 = bodies[0x723EB0]
    cond = []
    cond.append(("body_len_le_5_both", len(b0) <= 5 and len(b1) <= 5))
    cond.append(("first_insn_loads_ecx", b0[0][4].lower().strip() == "eax, dword ptr [ecx]" and b1[0][4].lower().strip() == "eax, dword ptr [ecx]"))
    cond.append(("single_write_offset_2d_imm_1", len(w0) == 1 and w0[0][1].lower().strip() == "byte ptr [ecx + 0x2d], 1"))
    cond.append(("single_write_offset_2d_imm_0", len(w1) == 1 and w1[0][1].lower().strip() == "byte ptr [ecx + 0x2d], 0"))
    cond.append(("same_vtable_slot_48", b0[-1][4].lower().strip() == "dword ptr [eax + 0x48]" and b1[-1][4].lower().strip() == "dword ptr [eax + 0x48]" and b0[-1][3].lower() == "jmp" and b1[-1][3].lower() == "jmp"))
    cond.append(("no_direct_e8_e9_both", len(d0) == 0 and len(d1) == 0))
    cond.append(("no_other_memory_writes_both", len(w0) + len(w1) == 2))
    for name, ok in cond:
        emit("condition %s=%s" % (name, ok))
    h2 = all(ok for _, ok in cond)

    # ---- exact decoded E8/E9 in-edge census ----
    emit("")
    emit("EXACT DECODED E8 E9 IN-EDGE CENSUS")
    for t in THUNKS:
        emit("target %s count=%d" % (hx(t), len(edges[t])))
        for e in edges[t]:
            emit("EDGE target=%s caller=%s bytes=%s %s %s" % (hx(t), e[0], e[1], e[2], e[3]))
    for t in FAKES:
        emit("fake_target %s count=%d" % (hx(t), len(edges[t])))
    for t in (VT_SLOT0, VT_SLOT48):
        emit("vtable_target %s count=%d" % (hx(t), len(edges[t])))

    emit("")
    emit("ALL TSV ROWS WITH OPERAND CONTAINING A THUNK TOKEN")
    for r in operand_rows:
        emit("OPROWE addr=%s bytes=%s %s %s" % (r[0], r[1], r[2], r[3]))

    emit("")
    emit("VERDICT")
    emit("choose_H2=%s choose_H1=%s" % (h2, not h2))
    emit("vtable_slot_anchors_all_ok=%s" % vt_ok)

    text = "\n".join(lines) + "\n"
    cr = text.count("\r")
    bt = text.count(chr(96))
    emit("META result_row_count=%d cr_count=%d backtick_count=%d" % (len(lines) + 1, cr, bt))
    final = "\n".join(lines) + "\n"
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(final)
    print("wrote %s rows=%d verdict_H2=%s edges=%s/%s" % (
        OUT, len(lines) + 1, h2, len(edges[0x723EA0]), len(edges[0x723EB0])))


if __name__ == "__main__":
    sys.exit(main())
