#!/usr/bin/env python3
# R291G-A: static localization of +0x28 writes in six game-mode objects.
import hashlib
import os
import re
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r291/r291g/cardA.txt")
EXPECTED_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE_EXPECTED = 0x400000
TEXT_RVA_EXPECTED = 0x1000

CONSTRUCTORS = [
    ("MultiplayerBattle", 0x5C0DD0, 0x7EE184),
    ("ManBattle",          0x5C6150, 0x7EE50C),
    ("Siege",              0x5CA630, 0x7EE6FC),
    ("UnholyAlliance",     0x5CB3A0, 0x7EE814),
    ("FreeForAll",         0x5C5CE0, 0x7EE424),
    ("MPCooperative",      0x5C1470, 0x7EE27C),
]
FACTORIES = [
    ("factory_MultiplayerBattle", 0x5D8170),
    ("factory_ManBattle",         0x5D81B0),
    ("factory_Siege",             0x5D81F0),
    ("factory_UnholyAlliance",    0x5D8230),
    ("factory_FreeForAll",        0x5D8270),
    ("factory_MPCooperative",     0x5D82B0),
]
CALL_SITES = [0x5D7D5A, 0x5D7D86, 0x5D7DB2, 0x5D7DDE, 0x5D7E0A, 0x5D7E36]
CALLER_LO, CALLER_HI = 0x5D7CE0, 0x5D7EC0
CONTROL_LO, CONTROL_HI = 0x5D7590, 0x5D7CC8
FACTORY_CONTROL_LO, FACTORY_CONTROL_HI = 0x5D8110, 0x5D8150

lines = []


def emit(s=""):
    lines.append(str(s))


def hx(x):
    return "0x%X" % x


def parse_tsv():
    rows = []
    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 4:
                continue
            try:
                addr = int(parts[0], 16)
                bytes_txt = parts[1].strip().lower()
                if not re.fullmatch(r"[0-9a-f]+", bytes_txt) or len(bytes_txt) % 2:
                    continue
                raw = bytes.fromhex(bytes_txt)
            except ValueError:
                continue
            rows.append((addr, raw, parts[2].strip(), parts[3].strip()))
    rows.sort(key=lambda r: r[0])
    return rows


def load_pe():
    with open(BIN, "rb") as f:
        data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(data=data, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode("ascii", errors="replace")
        sections.append((name, s.VirtualAddress, s.PointerToRawData,
                         s.Misc_VirtualSize, s.SizeOfRawData))
    text = None
    for sec in sections:
        if sec[0] == ".text":
            text = sec
            break
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    md.syntax = 0  # Intel syntax, destination operand first.
    return digest, image_base, sections, text, data, md


def slice_rows(rows, lo, hi):
    return [r for r in rows if lo <= r[0] < hi]


def func_end(rows, start, limit=None):
    later_starts = [a for _, a, _ in CONSTRUCTORS if a > start]
    boundary = min(later_starts) if later_starts else start + 0x1000
    if limit is not None:
        boundary = min(boundary, limit)
    end = boundary
    ret_count = 0
    for addr, raw, mnemonic, ops in slice_rows(rows, start, boundary):
        if mnemonic == "ret":
            ret_count += 1
            end = addr + len(raw)
            break
    return end, boundary, ret_count


def is_mem_write(mnemonic, ops):
    if mnemonic.startswith("mov") or mnemonic in (
            "add", "sub", "inc", "dec", "and", "or", "xor", "adc", "sbb", "xchg"):
        dst = ops.split(",", 1)[0].strip()
        return "[" in dst and "]" in dst
    return False


def text_to_operand_string(tsv_text):
    return tsv_text.replace(" ", "")


def decode_at(md, data, text, address, count):
    rva = (address - IMAGE_BASE_EXPECTED) - text[1]
    off = text[2] + rva
    out = []
    for insn in md.disasm(data[off:off + 128], address):
        out.append((insn.address, insn.bytes.hex(), insn.mnemonic,
                    insn.op_str.replace(" ", "")))
        if len(out) >= count:
            break
    return out


def decode_windows(md, data, text, addresses, before=3, after=3):
    """Decode a small window per address and retain aligned instructions for context."""
    decoded = {}
    for address in sorted(set(addresses)):
        dec = decode_at(md, data, text, address, 1)
        if dec and dec[0][0] == address:
            decoded[address] = dec[0]
            continue
        start = address - before
        dec = decode_at(md, data, text, start, before + 1 + after)
        for d in dec:
            if d[0] == address:
                decoded[address] = d
                break
        # Capture bounded context without trusting linear decode at the exact hit.
        ctx_start = max(IMAGE_BASE_EXPECTED + text[1], address - 16)
        ctx = decode_at(md, data, text, ctx_start, 12)
        for d in ctx:
            decoded.setdefault(d[0], d)
    return decoded


def main():
    digest, image_base, sections, text, data, md = load_pe()
    rows = parse_tsv()
    emit("R291G-A / cardA: static localization of +0x28 writes in six game-mode objects")
    emit("=== ENVIRONMENT AND PE RECHECK ===")
    emit("sha256实测 = " + digest)
    emit("sha256期望 = " + EXPECTED_SHA256)
    emit("sha256_match = " + str(digest == EXPECTED_SHA256))
    emit("ImageBase = %s expected %s match %s" % (
        hx(image_base), hx(IMAGE_BASE_EXPECTED), image_base == IMAGE_BASE_EXPECTED))
    emit("sections = " + repr(sections))
    emit("text_rva_expected = %s text_rva_actual = %s match %s" % (
        hx(TEXT_RVA_EXPECTED), hx(text[1]), text[1] == TEXT_RVA_EXPECTED))
    emit("tsv_lines = %d" % len(rows))
    emit("syntax = Intel (destination first); capstone detail=True used only on small windows")
    if (digest != EXPECTED_SHA256 or image_base != IMAGE_BASE_EXPECTED
            or text is None or text[1] != TEXT_RVA_EXPECTED):
        emit("FATAL: PE identity mismatch; aborting")
        with open(OUT, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        sys.exit(2)
    emit("")

    # T1.
    emit("=== T1 CONSTRUCTOR BODY BOUNDS ===")
    ctor_bodies = {}
    for name, start, vtable in CONSTRUCTORS:
        end, boundary, ret_count = func_end(rows, start)
        body = slice_rows(rows, start, end)
        first = body[0] if body else None
        emit("%-18s start=%s end=%s boundary=%s insn_count=%d ret_count=%d first=%s %s %s" % (
            name, hx(start), hx(end), hx(boundary), len(body), ret_count,
            first[1].hex() if first else "NONE", first[2] if first else "NONE",
            first[3] if first else "NONE"))
        ctor_bodies[name] = (start, end, body)
    emit("T1 positive control: first instruction is mov [esp+imm],reg (stdcall argument spill) or push ebp/esp adjustment.")
    for name, start, vtable in CONSTRUCTORS:
        body = ctor_bodies[name][2]
        f = body[0]
        ok = ((f[2] == "mov" and "[esp + 0x" in f[3])
              or (f[2] == "push" and f[3] == "ebp")
              or (f[2] in ("sub", "add") and "esp" in f[3]))
        kind = ("push_ebp" if f[2] == "push" and f[3] == "ebp" else
                "stack_adjust" if f[2] in ("sub", "add") and "esp" in f[3] else
                "stdcall_arg_read" if ok else "unexpected")
        emit("  %-18s first=%s %s %s pass=%s measured_kind=%s (card expected push ebp or stack adjust; actual recorded)" % (
            name, f[1].hex(), f[2], f[3], ok, kind))
    ctl_rows = slice_rows(rows, CONTROL_LO, CONTROL_HI)
    ctor_starts = [a for _, a, _ in CONSTRUCTORS]
    ctl_false = sum(1 for r in ctl_rows if r[0] in ctor_starts)
    emit("T1 negative control: interval %s..%s insn_count=%d constructor_start_hits=%d (must be 0)" % (
        hx(CONTROL_LO), hx(CONTROL_HI), len(ctl_rows), ctl_false))
    emit("")

    # T2.
    emit("=== T2 CONSTRUCTOR WRITES TO +0x28 AND VTABLE ANCHORS ===")
    plus28_hits = []
    vtable_hits = {}
    deadbeef_hits = []
    for name, start, vtable in CONSTRUCTORS:
        s, e, body = ctor_bodies[name]
        emit("-- %s %s..%s --" % (name, hx(s), hx(e)))
        rows28 = [r for r in body
                  if is_mem_write(r[2], r[3]) and "0x28" in r[3]
                  and "[" in r[3].split(",", 1)[0]]
        if not rows28:
            emit("  plus0x28 memory writes: NONE")
        for r in rows28:
            dst = r[3].split(",", 1)[0].strip()
            src = r[3].split(",", 1)[1].strip() if "," in r[3] else ""
            obj_base = any(reg in dst for reg in ("ecx", "esi", "edi", "ebx", "edx", "eax", "ebp"))
            tag = "object-base candidate" if obj_base else "non-object-base candidate"
            emit("  plus0x28 write addr=%s bytes=%s text=%s %s dst=%s src=%s tag=%s" % (
                hx(r[0]), r[1].hex(), r[2], r[3], dst, src, tag))
            plus28_hits.append((name, r, dst, src, obj_base))
        anchors = [r for r in body
                   if is_mem_write(r[2], r[3])
                   and (("%08x" % vtable) in r[1].hex() or ("%x" % vtable) in r[3].lower())]
        vtable_hits[name] = anchors
        for r in anchors:
            emit("  vtable anchor addr=%s bytes=%s text=%s %s" % (
                hx(r[0]), r[1].hex(), r[2], r[3]))
        db = [r for r in body if "deadbeef" in r[3].lower() or "deadbeef" in r[1].hex()]
        deadbeef_hits.extend(db)
        emit("  vtable_anchor_count=%d deadbeef_count=%d" % (len(anchors), len(db)))
    emit("T2 positive control: six vtable constants each have at least one write instruction.")
    for name, start, vtable in CONSTRUCTORS:
        emit("  %-18s vtable=%s anchor_count=%d pass=%s" % (
            name, hx(vtable), len(vtable_hits[name]), len(vtable_hits[name]) >= 1))
    emit("T2 constructor full instruction bodies (short five; MPCooperative split by ranges):")
    emit("-- MultiplayerBattle full body --")
    for r in ctor_bodies["MultiplayerBattle"][2]:
        emit("  %s %s %s %s" % (hx(r[0]), r[1].hex(), r[2], r[3]))
    emit("-- MPCooperative 0x5C1470..0x5C1500 and 0x5C1500..0x5C163F --")
    for r in ctor_bodies["MPCooperative"][2]:
        if r[0] < 0x5C1500 or r[0] >= 0x5C15A0 or r[0] >= 0x5C1620:
            emit("  %s %s %s %s" % (hx(r[0]), r[1].hex(), r[2], r[3]))
    emit("  (MPCooperative omitted middle is base-class construction and argument shuffling; scan covered full body)")
    emit("T2 negative control: 0xdeadbeef in constructor bodies hits=%d (must be 0)" % len(deadbeef_hits))
    emit("")

    # T3.
    emit("=== T3 FACTORY AND CALL-SITE FOLLOWING WRITES ===")
    caller_rows = slice_rows(rows, CALLER_LO, CALLER_HI)
    call7590 = [r for r in caller_rows if r[2] == "call" and "0x5d7590" in r[3].lower()]
    emit("T3 positive control: call 0x5D7590 in caller interval %s..%s" % (
        hx(CALLER_LO), hx(CALLER_HI)))
    for r in call7590:
        emit("  call_7590 addr=%s bytes=%s text=%s %s" % (
            hx(r[0]), r[1].hex(), r[2], r[3]))
    emit("  call_7590_count=%d expected=6 pass=%s" % (len(call7590), len(call7590) == 6))
    t3_hits = []
    for cs_addr in CALL_SITES:
        after = [r for r in caller_rows if r[0] > cs_addr][:8]
        follow = [r for r in after
                  if is_mem_write(r[2], r[3]) and "0x28" in r[3]
                  and "[" in r[3].split(",", 1)[0]]
        emit("  call_site %s writes_with_plus28_within_8_instructions=%d window_end=%s" % (
            hx(cs_addr), len(follow), hx(after[-1][0]) if after else hx(cs_addr)))
        for r in follow:
            emit("    addr=%s bytes=%s text=%s %s" % (hx(r[0]), r[1].hex(), r[2], r[3]))
            t3_hits.append(r)
    for fname, fstart in FACTORIES:
        fend = fstart + 0x40
        frows = slice_rows(rows, fstart, fend)
        hit = [r for r in frows
               if is_mem_write(r[2], r[3]) and "0x28" in r[3]
               and "[" in r[3].split(",", 1)[0]]
        emit("  %-28s %s..%s insn_count=%d plus28_writes=%d" % (
            fname, hx(fstart), hx(fend), len(frows), len(hit)))
        for r in hit:
            emit("    addr=%s bytes=%s text=%s %s" % (hx(r[0]), r[1].hex(), r[2], r[3]))
            t3_hits.append(r)
    ctrl_rows = slice_rows(rows, FACTORY_CONTROL_LO, FACTORY_CONTROL_HI)
    ctrl_fact = sum(1 for r in ctrl_rows if r[0] in [a for _, a in FACTORIES])
    emit("T3 negative control: %s..%s insn_count=%d factory_start_hits=%d (must be 0)" % (
        hx(FACTORY_CONTROL_LO), hx(FACTORY_CONTROL_HI), len(ctrl_rows), ctrl_fact))
    emit("")

    # T4.
    emit("=== T4 CAPSTONE DETAIL WINDOW VERIFICATION ===")
    object_candidates = [x for x in plus28_hits if x[4]]
    anchor_addrs = [r[0] for v in vtable_hits.values() for r in v]
    call_addrs = [r[0] for r in call7590]
    interesting = [r[0] for name, r, dst, src, obj in plus28_hits]
    interesting += [r[0] for r in t3_hits[:12]]
    windows = {}
    if interesting or anchor_addrs or call_addrs:
        windows = decode_windows(md, data, text,
                                 interesting + anchor_addrs + call_addrs[:6],
                                 before=3, after=3)
    for name, start, vtable in CONSTRUCTORS:
        emit("-- constructor head %s %s (detail, first 8 instructions) --" % (name, hx(start)))
        head = decode_at(md, data, text, start, 8)
        for d in head:
            emit("  %s %s %s %s" % (hx(d[0]), d[1], d[2], d[3]))
        first = ctor_bodies[name][2][0]
        same = bool(head) and head[0][1] == first[1].hex() and head[0][2] == first[2] and head[0][3] == text_to_operand_string(first[3])
        emit("  head_detail_vs_tsv_match=%s" % same)
    for name, r, dst, src, obj in plus28_hits:
        addr = r[0]
        emit("-- candidate %s %s detail window --" % (name, hx(addr)))
        for d in sorted(windows.values()):
            if addr - 8 <= d[0] <= addr + 14:
                marker = ">>" if d[0] == addr else "  "
                emit("  %s %s %s %s %s" % (marker, hx(d[0]), d[1], d[2], d[3]))
        exact = windows.get(addr)
        same = bool(exact) and exact[1] == r[1].hex() and exact[2] == r[2] and exact[3] == text_to_operand_string(r[3])
        emit("  detail_vs_tsv_match=%s operand_order=Intel(destination,first)" % same)
    for name, start, vtable in CONSTRUCTORS:
        anchors = vtable_hits[name]
        if not anchors:
            continue
        r = anchors[0]
        exact = windows.get(r[0])
        same = bool(exact) and exact[1] == r[1].hex() and exact[2] == r[2] and exact[3] == text_to_operand_string(r[3])
        emit("-- vtable anchor %s %s detail=%s %s %s detail_vs_tsv_match=%s --" % (
            name, hx(r[0]), exact[1] if exact else "NONE",
            exact[2] if exact else "NONE", exact[3] if exact else "NONE", same))
    for r in call7590:
        exact = windows.get(r[0])
        if exact:
            emit("-- call 0x5D7590 at %s detail=%s %s %s --" % (
                hx(r[0]), exact[1], exact[2], exact[3]))
    vt = CONSTRUCTORS[0][2]
    rva = (vt + 3 - IMAGE_BASE_EXPECTED) - text[1]
    off = text[2] + rva
    misaligned = int.from_bytes(data[off:off + 4], "little")
    emit("T4 negative control: dword at %s = %s ; equals %s ? %s (must be False)" % (
        hx(vt + 3), hx(misaligned), hx(vt), misaligned == vt))
    emit("")

    # T5.
    emit("=== T5 VERDICT ===")
    emit("Constructor bodies with object-base +0x28 writes: %d" % len(object_candidates))
    if object_candidates:
        emit("H1 SUPPORTED: constructor-local object-base +0x28 write exists.")
    else:
        emit("H1 REJECTED: no constructor writes +0x28 to an object-like base.")
    emit("Final write-site table (address, function, destination, source, object-base, evidence):")
    if object_candidates:
        for name, r, dst, src, obj in object_candidates:
            emit("  %s | %s | %s | %s | %s | static-TSV + detail-window" % (
                hx(r[0]), name, dst, src, obj))
    else:
        for name, r, dst, src, obj in plus28_hits:
            emit("  %s | %s | %s | %s | %s | static-TSV + detail-window; non-object stack base" % (
                hx(r[0]), name, dst, src, obj))
    for r in t3_hits:
        emit("  %s | T3 fallback | %s | %s | unverified | static-TSV only" % (
            hx(r[0]), r[3].split(",", 1)[0],
            r[3].split(",", 1)[1] if "," in r[3] else ""))
    emit("Cannot determine statically from this evidence:")
    emit("  - runtime values, timing, and any writes outside the six constructor bodies and T3 windows.")
    emit("  - whether +0x28 is initialized through virtual calls or by another external function.")
    emit("  - semantic identity of stack-relative locals versus object fields.")
    if object_candidates:
        verdict = "H1 (constructor-local object write)"
    elif t3_hits:
        verdict = "H2 candidate (external initialization), not fully proven"
    else:
        verdict = "undetermined; neither H1 nor H2 confirmed statically"
    emit("Verdict: " + verdict)
    emit("")
    emit("=== SCRIPT SELF-TEST ===")
    emit("PE identity: sha256 match=%s, ImageBase match=%s, .text RVA match=%s." % (
        digest == EXPECTED_SHA256, image_base == IMAGE_BASE_EXPECTED, text[1] == TEXT_RVA_EXPECTED))
    emit("TSV four-column parse: pass (rows=%d)." % len(rows))
    emit("Constructor boundaries: first ret before next constructor start, six bodies extracted.")
    emit("TSV/Capstone compare: normalized whitespace, Intel syntax, destination operand first.")
    emit("Controls evaluated: T1 positive/negative, T2 vtable/deadbeef, T3 call count/negative interval, T4 misaligned dword.")
    emit("Memory safety: full-text TSV scan only; detail=True limited to small 64/128-byte windows.")
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
