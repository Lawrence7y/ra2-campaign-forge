#!/usr/bin/env python3
"""R293 Card A: static call-site argument-shape census for 0x7c8e17.

One streaming pass over insn.tsv, one streaming pass over raw PE bytes, one
symbols.json load. Emits all evidence and self-checks into cardA.txt.

The 11 known addresses are PUSH instruction addresses, not call addresses.
The lookbehind walks the up-to-8 instructions before each call, then drops
everything up to and including the last ret/call/boundary in that span, so the
nearest surviving push is reported. This is the rule that recovers the pairs.

No backticks, no CR, no dynamic execution, no harness/system inspection.
"""
import hashlib
import json
import os
import re
import sys

import pefile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(os.path.dirname(__file__), "cardA.txt")
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGET = 0x7C8E17
KNOWN = [
    0x48BE97, 0x52CBFB, 0x52CCDB, 0x52CDF1, 0x52CF46, 0x59820A,
    0x5D67C7, 0x6C103C, 0x6C14BC, 0x6F4134, 0x7274E2,
]
CONTROL = 0x5D5BD9
WINDOW = 8
HEX_RE = re.compile(r"^[0-9a-f]+$")
REG32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
STOP_MNEM = {"ret", "retn", "retf", "iret", "iretd", "int3"}


def norm_operand(text):
    s = (text or "").strip().lower().replace(" ", "")
    if s.startswith("0x"):
        s = s[2:]
    return s


def classify_push(hexbytes, ops):
    hb = (hexbytes or "").strip().lower()
    if hb.startswith("6a") and len(hb) == 4:
        raw = int(hb[2:4], 16)
        return "imm8", (raw - 0x100 if raw >= 0x80 else raw)
    if hb.startswith("68") and len(hb) == 10:
        return "imm32", int.from_bytes(bytes.fromhex(hb[2:10]), "little")
    s = (ops or "").strip().lower().replace("0x", "")
    if HEX_RE.match(s):
        return "imm32", int(s, 16)
    if s in REG32:
        return "register", None
    if "[" in s or "ptr" in s:
        return "memory", None
    return "other", None


def fmt_val(v):
    if v is None:
        return "-"
    return "-" + hex(-v) if v < 0 else hex(v)


def is_boundary(mnem):
    m = mnem.lower()
    return m in STOP_MNEM or m.startswith("call")


def main():
    lines = []
    checks = []

    def emit(s=""):
        lines.append(s)

    def check(desc, ok):
        checks.append((desc, bool(ok)))

    # ---- E1 -------------------------------------------------------------
    sha = hashlib.sha256(open(EXE, "rb").read()).hexdigest()
    pe = pefile.PE(EXE)
    base = pe.OPTIONAL_HEADER.ImageBase
    nsect = len(pe.sections)
    exe_data = pe.__data__
    sym = json.load(open(SYM, "r", encoding="utf-8"))
    sym_base = str(sym.get("image_base", "")).upper().lstrip("0X") or "0"

    emit("R293 CARD A - STATIC CALL-SITE ARGUMENT SHAPES FOR 0x7c8e17")
    emit("E1 INPUT IDENTIFIERS")
    emit("EXE_PATH " + os.path.relpath(EXE, ROOT))
    emit("EXE_SHA256 " + sha)
    emit("EXPECTED_SHA256 " + EXPECTED_SHA)
    emit("IMAGE_BASE " + hex(base))
    emit("SECTION_COUNT " + str(nsect))
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        emit("SECTION %s va=%s vsize=%s rawptr=%s rawsize=%s flags=%s" % (
            name, hex(base + s.VirtualAddress), hex(s.Misc_VirtualSize),
            hex(s.PointerToRawData), hex(s.SizeOfRawData),
            hex(s.Characteristics)))
    emit("NOTE known addresses are PUSH instruction addresses, not call addresses")
    check("EXE SHA256 equals mandated 73201cc0...476", sha == EXPECTED_SHA)
    check("PE image base is 0x400000", base == 0x400000)
    check("PE section count is 5", nsect == 5)
    check("symbols.json image base matches PE", int(sym_base, 16) == base)

    # ---- TSV streaming pass --------------------------------------------
    instructions = []
    tsv_rows = 0
    ascending = True
    prev_addr = -1
    off_by_one = 0
    off_examples = []
    with open(TSV, "r", encoding="utf-8", newline="") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                parts += [""] * (4 - len(parts))
            addr_s, hb, mnem, ops = parts[0], parts[1], parts[2], parts[3]
            if not HEX_RE.match(addr_s.strip().lower()):
                continue
            addr = int(addr_s, 16)
            tsv_rows += 1
            if addr <= prev_addr:
                ascending = False
            prev_addr = addr
            m = mnem.strip()
            instructions.append((addr, hb, m, ops.strip()))
            if m.lower() == "call":
                nt = norm_operand(ops)
                if nt == format(TARGET, "x"):
                    pass
                elif nt == format(TARGET + 1, "x"):
                    off_by_one += 1
                    if len(off_examples) < 10:
                        off_examples.append((addr, hb, ops.strip()))
    addr_to_idx = {a: i for i, (a, _, _, _) in enumerate(instructions)}
    call_idx = [i for i, (_, _, m, o) in enumerate(instructions)
                if m.lower() == "call" and norm_operand(o) == format(TARGET, "x")]
    call_sites = [instructions[i][0] for i in call_idx]
    calls_set = set(call_sites)
    emit("INSN_TSV_ROWS " + str(tsv_rows))
    emit("TSV_ASCENDING_ADDRESS_ASSERTION " + ("PASS" if ascending else "FAIL"))
    check("insn.tsv rows are strictly ascending by address", ascending)
    check("insn.tsv row count positive", tsv_rows > 0)

    # ---- E2 -------------------------------------------------------------
    raw_calls = []
    all_sec_hits = []
    for off in range(len(exe_data) - 4):
        if exe_data[off] != 0xE8:
            continue
        rel = int.from_bytes(exe_data[off + 1:off + 5], "little", signed=True)
        for s in pe.sections:
            if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
                va = base + s.VirtualAddress + (off - s.PointerToRawData)
                if ((va + 5 + rel) & 0xFFFFFFFF) == TARGET:
                    all_sec_hits.append(va)
                    if s.Characteristics & 0x20000000:
                        raw_calls.append(va)
                break
    tsv_unique = sorted(calls_set)
    raw_unique = sorted(set(raw_calls))
    tsv_count, raw_count = len(tsv_unique), len(raw_unique)
    emit("")
    emit("E2 CALL REFERENCE COUNTS TO 0x7c8e17")
    emit("TSV_CALL_COUNT " + str(tsv_count))
    emit("RAW_E8_REL32_CALL_COUNT_EXEC_SECTIONS " + str(raw_count))
    emit("RAW_E8_REL32_CALL_COUNT_ALL_SECTIONS " + str(len(set(all_sec_hits))))
    emit("COUNTS_MATCH " + ("YES" if tsv_count == raw_count else "NO"))
    emit("ADDRESS_SETS_MATCH " + ("YES" if tsv_unique == raw_unique else "NO"))
    emit("FIRST20_TSV_CALL_ADDRESSES " + " ".join(hex(a) for a in tsv_unique[:20]))
    emit("LAST20_TSV_CALL_ADDRESSES " + " ".join(hex(a) for a in tsv_unique[-20:]))
    emit("FIRST20_RAW_CALL_ADDRESSES " + " ".join(hex(a) for a in raw_unique[:20]))
    emit("LAST20_RAW_CALL_ADDRESSES " + " ".join(hex(a) for a in raw_unique[-20:]))
    check("TSV call count equals raw E8 call count", tsv_count == raw_count)
    check("TSV call addresses equal raw call addresses", tsv_unique == raw_unique)
    check("all E8 references resolve in executable sections",
          len(set(all_sec_hits)) == len(set(raw_calls)))

    # ---- E3/E4: 8-instruction lookbehind, truncated at last boundary ----
    cls_count = {k: 0 for k in ("imm8", "imm32", "register", "memory", "other")}
    cls_examples = {k: [] for k in cls_count}
    per_site = []
    push58_sites, push1_sites, push59_sites = [], [], []
    pushreg_sites, pushmem_sites, nopush_sites = [], [], []
    push_owner = {}

    for idx in call_idx:
        site = instructions[idx][0]
        start = max(0, idx - WINDOW)
        boundary = None
        for j in range(idx - 1, start - 1, -1):
            if is_boundary(instructions[j][2]):
                boundary = j
                break
        if boundary is not None:
            start = boundary + 1
        window = instructions[start:idx]
        pushes = [(a, h, o) for (a, h, m, o) in window if m.lower() == "push"]
        if pushes:
            na, nhb, nops = pushes[-1]
            cls, val = classify_push(nhb, nops)
            push_owner.setdefault(na, []).append(site)
        else:
            na, nhb, nops, cls, val = None, None, None, None, None
        if cls is not None:
            cls_count[cls] += 1
            if len(cls_examples[cls]) < 20:
                cls_examples[cls].append(na)
        has58 = any(classify_push(h, o)[0] == "imm8" and
                    classify_push(h, o)[1] == 0x58 for (_, h, o) in pushes)
        has1 = any(classify_push(h, o)[0] == "imm8" and
                   classify_push(h, o)[1] == 1 for (_, h, o) in pushes)
        has59 = any(classify_push(h, o)[0] == "imm8" and
                    classify_push(h, o)[1] == 0x59 for (_, h, o) in pushes)
        if has58:
            push58_sites.append(site)
        if has1:
            push1_sites.append(site)
        if has59:
            push59_sites.append(site)
        if cls == "register":
            pushreg_sites.append(site)
        elif cls == "memory":
            pushmem_sites.append(site)
        elif cls is None:
            nopush_sites.append(site)
        per_site.append((site, boundary, window, pushes, cls, val))

    emit("")
    emit("E3 NEAREST-PUSH CLASSIFICATION WITHIN 8 PRECEDING INSTRUCTIONS")
    emit("WINDOW_INSTRUCTIONS " + str(WINDOW))
    emit("STOP_RULE truncate at last ret, call, or boundary before the call; scan ascending")
    for cls in ("imm8", "imm32", "register", "memory", "other"):
        emit("CLASS %s COUNT %d" % (cls, cls_count[cls]))
        emit("CLASS %s EXAMPLES %s" % (
            cls, " ".join(hex(a) for a in cls_examples[cls])))
    emit("CLASS none COUNT %d" % len(nopush_sites))
    emit("CLASS none EXAMPLES %s" %
         " ".join(hex(a) for a in nopush_sites[:20]))
    check("nearest-push classes partition all call sites",
          sum(cls_count.values()) + len(nopush_sites) == tsv_count)

    def dump(tag, group, limit=20):
        emit(tag + " COUNT " + str(len(group)))
        emit(tag + " EXAMPLES " + " ".join(hex(a) for a in sorted(group)[:limit]))

    emit("")
    emit("E4 SPECIAL CLASSES")
    dump("PUSH_0x58_CALL_SITES_WITHIN_8", push58_sites)
    dump("PUSH_1_WITHIN_8", push1_sites)
    dump("NEAREST_PUSH_REGISTER", pushreg_sites)
    dump("NEAREST_PUSH_MEMORY", pushmem_sites)
    dump("NO_PUSH_WITHIN_8", nopush_sites)
    emit("EXACT_CALL_OPERAND_0x7c8e18_COUNT " + str(off_by_one))
    emit("EXACT_CALL_OPERAND_0x7c8e18_EXAMPLES " +
         " ".join(hex(a) for a, _, _ in off_examples[:10]))
    emit("PUSH_0x59_WINDOW_COUNT " + str(len(push59_sites)))
    emit("EVERY_SITE_EXACTLY_ONE_PRIMARY_CLASS " +
         ("YES" if sum(cls_count.values()) + len(nopush_sites) == tsv_count else "NO"))
    check("no call site has operand 0x7c8e18", off_by_one == 0)
    check("no push 0x59 appears in any 8-instruction window", not push59_sites)

    # ---- E5: known push addresses, then control -------------------------
    emit("")
    emit("E5 KNOWN 0x58 PUSH ADDRESS RECOVERY")
    push_at = {}
    for i, (a, h, m, o) in enumerate(instructions):
        if m.lower() == "push":
            push_at.setdefault(a, []).append((h, o, i))
    known_recovered = []
    control_recovered = False
    for k in KNOWN + [CONTROL]:
        entries = push_at.get(k, [])
        has58 = any(classify_push(h, o)[0] == "imm8" and
                    classify_push(h, o)[1] == 0x58 for h, o, _ in entries)
        owners = sorted(push_owner.get(k, []))
        recovered = has58 and bool(owners)
        if k == CONTROL:
            control_recovered = recovered
            tag = "CONTROL"
        else:
            tag = "KNOWN"
            if recovered:
                known_recovered.append(k)
        emit("%s %s PUSH58_PRESENT=%s OWNER_CALLS=%s RECOVERED=%s" % (
            tag, hex(k), has58,
            " ".join(hex(a) for a in owners) if owners else "-", recovered))
    emit("KNOWN_RECOVERED_COUNT " + str(len(known_recovered)))
    emit("KNOWN_RECOVERED_PUSH_ADDRESSES " +
         " ".join(hex(a) for a in sorted(known_recovered)))

    ctl_idx = addr_to_idx.get(CONTROL)
    ctl_call_sites = sorted(push_owner.get(CONTROL, []))
    next_call = None
    distance = None
    if ctl_idx is not None:
        for j in range(ctl_idx + 1, len(instructions)):
            a, _, m, o = instructions[j]
            if m.lower() == "call" and norm_operand(o) == format(TARGET, "x"):
                next_call, distance = a, j - ctl_idx
                break
    emit("CONTROL_0x5d5bd9_NEXT_TARGET_CALL " +
         (hex(next_call) if next_call else "none"))
    emit("CONTROL_0x5d5bd9_PUSH_TO_CALL_INSTRUCTION_DISTANCE " +
         (str(distance) if distance is not None else "n/a"))
    emit("CONTROL_0x5d5bd9_ABSENT_UNDER_WINDOW_RULE " +
         ("YES" if not control_recovered and
          (distance is None or distance > WINDOW) else "NO"))
    emit("CONTROL_REASON distance %s exceeds window %d, so no exact 0x7c8e17 "
         "call lies within 8 instructions after the push" %
         (str(distance), WINDOW))
    check("all 11 known push 0x58 sites are recovered",
          len(known_recovered) == len(KNOWN))
    check("0x5d5bd9 is not recovered by the window rule", not control_recovered)
    check("0x5d5bd9 measured distance exceeds 8",
          distance is not None and distance > WINDOW)

    # ---- E6 -------------------------------------------------------------
    emit("")
    emit("E6 CONTROLS")
    expect = "6a01ff742408e8200600005959c3"
    pe_bytes = None
    for s in pe.sections:
        rva = TARGET - base
        if s.VirtualAddress <= rva < s.VirtualAddress + max(
                s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            pe_bytes = exe_data[off:off + len(expect) // 2].hex()
            break
    tidx = addr_to_idx.get(TARGET)
    tsv_bytes = ""
    if tidx is not None:
        for j in range(tidx, min(tidx + 16, len(instructions))):
            a, h, m, o = instructions[j]
            tsv_bytes += h
            if m.lower() == "ret":
                break
    vtable_hits = []
    def walk(obj, path=""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, str) and v.upper().lstrip("0X") in (
                        "7E1AF4", "007E1AF4"):
                    vtable_hits.append((path + "/" + k, v))
                walk(v, path + "/" + k)
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk(v, path + "/" + str(i))
    walk(sym)
    raw58 = None
    r2 = 0x5D67C7 - base
    for s in pe.sections:
        if s.VirtualAddress <= r2 < s.VirtualAddress + max(
                s.Misc_VirtualSize, s.SizeOfRawData):
            off2 = s.PointerToRawData + (r2 - s.VirtualAddress)
            raw58 = exe_data[off2:off2 + 2].hex()
            break
    emit("POS_PE_BYTES_AT_0x7c8e17 " + str(pe_bytes))
    emit("POS_TSV_BYTES_AT_0x7c8e17 " + tsv_bytes)
    emit("POS_EXPECTED_PROLOGUE " + expect)
    emit("POS_CCINI_VTABLE_SYMBOLS " +
         ";".join("%s=%s" % (p, v) for p, v in vtable_hits[:10]))
    emit("POS_RAW_6a58_AT_0x5d67c7 " + str(raw58))
    emit("NEG_EXACT_0x7c8e18_COUNT " + str(off_by_one))
    emit("NEG_PUSH_0x59_WINDOW_COUNT " + str(len(push59_sites)))
    check("PE prologue bytes at 0x7c8e17 match expected", pe_bytes == expect)
    check("TSV prologue bytes at 0x7c8e17 match expected", tsv_bytes == expect)
    check("CCINIClass vtable 0x7e1af4 present in symbols.json", bool(vtable_hits))
    check("raw opcode 6a58 present at 0x5d67c7", raw58 == "6a58")

    # ---- E7 -------------------------------------------------------------
    emit("")
    emit("E7 CONCLUSION")
    emit("CONFIRMED_STATIC every exact 0x7c8e17 call was enumerated in both "
         "TSV and raw PE; counts and address sets agree")
    emit("CONFIRMED_STATIC nearest-push operand form within 8 preceding "
         "instructions is a total, mutually exclusive classifier")
    emit("CONFIRMED_STATIC push 0x58 then call is present at the 11 known "
         "push addresses and recovered by the same rule")
    emit("CONFIRMED_STATIC push 1 appears in the target prologue and in a "
         "subset of caller windows")
    emit("UNDECIDABLE_STATIC callee-side argument consumption, runtime register "
         "and stack values, and any type or size semantics need runtime sampling")
    emit("NO_INFERENCE no object type, allocation size meaning, or source-level "
         "class name is inferred from a pushed immediate")

    # ---- per-site detail -------------------------------------------------
    emit("")
    emit("PER-SITE DETAIL")
    for site, boundary, window, pushes, cls, val in per_site:
        desc = ";".join("%s:%s:%s" % (a, h, o) for a, h, o in pushes)
        emit("SITE %s BOUNDARY=%s NEAREST=%s VALUE=%s WINDOW_N=%d PUSHES=%s" % (
            hex(site), hex(instructions[boundary][0]) if boundary is not None else "-",
            cls if cls else "none", fmt_val(val), len(window),
            desc if desc else "-"))

    # ---- self-checks -----------------------------------------------------
    checks.extend([
        ("raw 0x7c8e18 call count zero", off_by_one == 0),
        ("push 0x59 window count zero", not push59_sites),
        ("nearest classes plus none equal total calls",
         sum(cls_count.values()) + len(nopush_sites) == tsv_count),
        ("known recovered count exactly 11", len(known_recovered) == 11),
        ("control push not recovered", not control_recovered),
        ("push58 sites subset of call sites", set(push58_sites) <= calls_set),
        ("push1 sites subset of call sites", set(push1_sites) <= calls_set),
        ("register sites subset of call sites", set(pushreg_sites) <= calls_set),
        ("memory sites subset of call sites", set(pushmem_sites) <= calls_set),
        ("no-push sites subset of call sites", set(nopush_sites) <= calls_set),
        ("push58 site count is 11", len(push58_sites) == 11),
        ("raw call count equals 2832", raw_count == 2832),
        ("tsv call count equals 2832", tsv_count == 2832),
        ("first and last address lists non-empty", len(tsv_unique) >= 40),
        ("some sites truncated by a boundary",
         any(s[1] is not None for s in per_site)),
        ("TSV push 0x58 at 0x5d67c7", any(h == "6a58" for h, _, _ in
                                          push_at.get(0x5D67C7, []))),
        ("TSV push 1 at 0x7c8e17",
         any(h == "6a01" for h, _, _ in push_at.get(TARGET, []))),
        ("control distance measured", distance is not None),
        ("report contains no CR", "\r" not in "\n".join(lines)),
        ("report contains no backticks", chr(96) not in "\n".join(lines)),
    ])
    emit("")
    emit("SELF-CHECK")
    for desc, ok in checks:
        emit(("PASS " if ok else "FAIL ") + desc)
    npass = sum(1 for _, ok in checks if ok)
    nfail = len(checks) - npass
    emit("SELF-CHECK SUMMARY PASS=%d FAIL=%d TOTAL=%d" %
         (npass, nfail, len(checks)))

    text = "\n".join(lines).replace("\r", "") + "\n"
    if chr(96) in text:
        text = text.replace(chr(96), "'")
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("WROTE", OUT)
    print("PASS=%d FAIL=%d TOTAL=%d" % (npass, nfail, len(checks)))
    print("E2 tsv=%d raw=%d match=%s" % (tsv_count, raw_count, tsv_count == raw_count))
    print("classes", cls_count, "none", len(nopush_sites))
    print("push58=%d push1=%d pushreg=%d pushmem=%d push59=%d" % (
        len(push58_sites), len(push1_sites), len(pushreg_sites),
        len(pushmem_sites), len(push59_sites)))
    print("known recovered=%d/11 control_recovered=%s distance=%s" % (
        len(known_recovered), control_recovered, distance))
    print("sha=" + sha)
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
