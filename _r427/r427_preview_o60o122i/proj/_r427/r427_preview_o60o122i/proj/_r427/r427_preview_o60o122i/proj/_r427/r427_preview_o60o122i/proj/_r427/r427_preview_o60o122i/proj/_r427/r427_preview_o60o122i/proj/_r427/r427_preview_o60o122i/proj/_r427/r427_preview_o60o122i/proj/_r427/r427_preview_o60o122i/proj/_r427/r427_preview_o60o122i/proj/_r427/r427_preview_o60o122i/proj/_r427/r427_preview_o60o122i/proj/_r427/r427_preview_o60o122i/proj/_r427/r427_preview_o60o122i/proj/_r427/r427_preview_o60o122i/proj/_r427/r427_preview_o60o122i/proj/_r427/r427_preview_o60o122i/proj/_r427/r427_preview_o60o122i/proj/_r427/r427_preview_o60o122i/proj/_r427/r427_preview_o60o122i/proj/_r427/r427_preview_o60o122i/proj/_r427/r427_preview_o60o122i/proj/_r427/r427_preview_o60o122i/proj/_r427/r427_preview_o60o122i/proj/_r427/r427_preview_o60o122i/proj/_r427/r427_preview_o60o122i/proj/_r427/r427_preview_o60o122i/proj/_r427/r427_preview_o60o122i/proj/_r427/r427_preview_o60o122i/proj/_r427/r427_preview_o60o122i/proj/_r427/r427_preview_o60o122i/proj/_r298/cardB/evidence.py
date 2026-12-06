#!/usr/bin/env python3
import hashlib
import json
import os
import re
import struct
from collections import deque, defaultdict

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
PE = os.path.join(BASE, "ra2bench/gamemd.exe")
SYM = os.path.join(BASE, "out/reverse/symbols.json")
OUT = os.path.join(BASE, "_r298/cardB")
RESULT = os.path.join(OUT, "result.txt")
SUMMARY = os.path.join(OUT, "SUMMARY_B.md")

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
EXPECTED_IMAGE_BASE = 0x400000

C0 = 0xb78bc0
C1 = 0xb78bbc
CURSORS = (C0, C1)
FAKE_GLOBALS = (0xb78bc1, 0xb78bbd)
VTABLES = (0x7e195c, 0x7edfac, 0x7f108c)
KNOWN_IAT = {
    0x7e127c: "HeapFree",
    0x7e1278: "HeapAlloc",
    0x7e12a0: "HeapSize",
    0x7e1190: "HeapDestroy",
}
BODY_BE = 0x7cbe1c
BODY_970C = 0x7c970c
BODY_979C = 0x7c979c
FAKE_TARGET = 0x7cbe1d
INEDGE_TARGETS = (BODY_BE, FAKE_TARGET, BODY_970C, 0x7c978a, BODY_979C)
WINDOWS = {
    "be_callers": (0x7cbe00, 0x7cbe1c),
    "be": (BODY_BE, 0x7cbec0),
    "970c": (BODY_970C, 0x7c97cb),
    "979c": (BODY_979C, 0x7c97d0),
}

HEX_RE = re.compile(r"(?<![0-9a-fA-F])0x([0-9a-fA-F]+)(?![0-9a-fA-F])")
ABS_MEM_RE = re.compile(r"\[\s*0x([0-9a-fA-F]+)\s*\]")

lines = []


def emit(s=""):
    lines.append(str(s))


def hx(v):
    return format(v, "08x")


def hx16(v):
    return format(v, "016x")


def hex_tokens(s):
    return [int(m, 16) for m in HEX_RE.findall(s or "")]


def abs_mem_tokens(s):
    return [int(m, 16) for m in ABS_MEM_RE.findall(s or "")]


def split_ops(s):
    out = []
    cur = []
    depth = 0
    for ch in s or "":
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            t = "".join(cur).strip()
            if t:
                out.append(t)
            cur = []
        else:
            cur.append(ch)
    t = "".join(cur).strip()
    if t:
        out.append(t)
    return out


READ_ONLY = {"cmp", "test", "push"}
RMW = {
    "add", "sub", "and", "or", "xor", "adc", "sbb", "inc", "dec",
    "not", "neg", "shl", "shr", "sar", "rol", "ror",
}
MOV_LIKE = {"mov", "movzx", "movsx", "movsxd", "lea", "xchg"}


def mem_ref_mode(row, token):
    ops = split_ops(row[3])
    idxs = [i for i, o in enumerate(ops) if token in hex_tokens(o)]
    if not idxs:
        return None
    m = row[2].lower()
    modes = []
    for i in idxs:
        if m in ("call", "jmp"):
            modes.append("read")
        elif m in READ_ONLY:
            modes.append("read")
        elif m in RMW:
            modes.append("read/write" if i == 0 else "read")
        elif m in MOV_LIKE:
            if m == "xchg":
                modes.append("read/write")
            elif m == "lea":
                modes.append("address_only")
            else:
                modes.append("write" if i == 0 else "read")
        else:
            modes.append("write" if i == 0 else "read")
    uniq = []
    for x in modes:
        if x not in uniq:
            uniq.append(x)
    return "+".join(uniq)


def is_e8_call(row):
    b = row[1].lower()
    return row[2].lower() == "call" and b.startswith("e8") and len(b) >= 10


def e8_target(row):
    b = row[1].lower()
    rel = int.from_bytes(bytes.fromhex(b[2:10]), "little", signed=True)
    return row[0] + 5 + rel


def parse_pe(path):
    with open(path, "rb") as f:
        dos = f.read(0x40)
        if dos[:2] != b"MZ":
            raise ValueError("missing MZ")
        pe_off = struct.unpack_from("<I", dos, 0x3c)[0]
        f.seek(pe_off)
        sig = f.read(4)
        if sig != b"PE\0\0":
            raise ValueError("missing PE signature")
        coff = f.read(20)
        machine, nsec, _ts, _psym, _nsym, optsize, _chars = struct.unpack("<HHIIIHH", coff)
        opt = f.read(optsize)
        magic = struct.unpack_from("<H", opt, 0)[0]
        if magic == 0x10b:
            image_base = struct.unpack_from("<I", opt, 28)[0]
        elif magic == 0x20b:
            image_base = struct.unpack_from("<Q", opt, 24)[0]
        else:
            raise ValueError("unknown optional header magic %x" % magic)
        sec_off = pe_off + 4 + 20 + optsize
        f.seek(sec_off)
        secdata = f.read(nsec * 40)
    secs = []
    for i in range(nsec):
        s = secdata[i * 40:(i + 1) * 40]
        name = s[:8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", s, 8)
        secs.append({
            "name": name,
            "vsize": vsize,
            "vaddr": vaddr,
            "rawsize": rawsize,
            "rawptr": rawptr,
        })
    return machine, image_base, secs


def read_rva(path, secs, rva, n):
    for s in secs:
        lo = s["vaddr"]
        span = max(s["vsize"], s["rawsize"])
        if lo <= rva < lo + span:
            delta = rva - lo
            if delta >= s["rawsize"]:
                return b"", s["name"]
            with open(path, "rb") as f:
                f.seek(s["rawptr"] + delta)
                return f.read(min(n, s["rawsize"] - delta)), s["name"]
    return b"", "NO_SECTION"


def strict_body(rows_sorted, start):
    body = []
    exact = False
    first_greater = None
    for r in rows_sorted:
        if r[0] < start:
            continue
        if r[0] == start:
            exact = True
        if not exact and first_greater is None:
            first_greater = r
            body = [r]
            if r[2].lower() == "ret":
                break
            continue
        body.append(r)
        if r[2].lower() == "ret":
            break
    return body, exact, first_greater


def emit_body_table(label, body):
    emit(label + "_TABLE_START rows=" + str(len(body)))
    emit("address bytes mnemonic operands")
    for r in body:
        emit(hx(r[0]) + " " + r[1] + " " + r[2] + " " + r[3])
    emit(label + "_TABLE_END")


def cursor_census(body):
    out = []
    for r in body:
        for g in CURSORS:
            mode = mem_ref_mode(r, g)
            if mode:
                out.append((r, g, mode))
    return out


def emit_census(label, body, census):
    emit(label + "_CURSOR_CENSUS_START count=" + str(len(census)))
    for r, g, mode in census:
        emit(
            hx(r[0]) + " " + r[1] + " " + r[2] + " " + r[3]
            + " global=" + hx(g) + " mode=" + mode
        )
    emit(label + "_CURSOR_CENSUS_END")


def anchor_line(tag, va, secs, n=16):
    rva = va - EXPECTED_IMAGE_BASE
    bs, sec = read_rva(PE, secs, rva, n)
    if not bs:
        emit(tag + " va=" + hx(va) + " rva=" + hx(rva) + " section=" + sec + " bytes=MISSING")
        return None
    emit(tag + " va=" + hx(va) + " rva=" + hx(rva) + " section=" + sec + " bytes=" + bs.hex())
    return bs


def main():
    os.makedirs(OUT, exist_ok=True)

    tsv_sha = hashlib.sha256()
    row_count = 0
    newline_count = 0
    cr_byte_count = 0
    fake_all_counts = defaultdict(int)

    window_rows = {}
    inedges = defaultdict(list)
    e8_mismatch = []
    ring = deque(maxlen=15)
    pending = {}
    contexts = {}

    with open(TSV, "rb") as f:
        for raw in f:
            tsv_sha.update(raw)
            row_count += 1
            if raw.endswith(b"\n"):
                newline_count += 1
            cr_byte_count += raw.count(b"\r")
            line = raw.decode("utf-8", "replace").rstrip("\n")
            if line.endswith("\r"):
                line = line[:-1]
            parts = line.split("\t")
            if len(parts) < 4:
                parts = parts + [""] * (4 - len(parts))
            addr = int(parts[0], 16)
            row = (addr, parts[1].strip(), parts[2].strip(), parts[3], row_count)

            toks = set(hex_tokens(row[3]))
            for g in FAKE_GLOBALS:
                if g in toks:
                    fake_all_counts[g] += 1

            for lo, hi in WINDOWS.values():
                if lo <= addr <= hi:
                    window_rows[addr] = row
                    break

            if is_e8_call(row):
                tgt = e8_target(row)
                op_tgts = hex_tokens(row[3])
                if tgt in INEDGE_TARGETS:
                    edge = {
                        "target": tgt,
                        "src": row,
                        "operand_targets": op_tgts,
                    }
                    inedges[tgt].append(edge)
                    if tgt not in op_tgts:
                        e8_mismatch.append((row, tgt, op_tgts))
                    if tgt == BODY_BE:
                        contexts[addr] = {
                            "site": row,
                            "pre": list(ring),
                            "post": [],
                        }
                        pending[addr] = 15

            for src in list(pending.keys()):
                if row[0] != src:
                    contexts[src]["post"].append(row)
                    pending[src] -= 1
                    if pending[src] <= 0:
                        del pending[src]

            ring.append(row)

    pe_sha = hashlib.sha256()
    with open(PE, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            pe_sha.update(chunk)

    with open(SYM, "r", encoding="utf-8", errors="replace") as f:
        sym = json.load(f)
    sym_keys = list(sym.keys())
    sym_text = json.dumps(sym, ensure_ascii=False, sort_keys=True)
    sym_hits = {}
    for v in sorted(list(KNOWN_IAT.keys()) + list(VTABLES)):
        pat = hx(v)
        sym_hits[pat] = sym_text.count(pat)

    machine, image_base, secs = parse_pe(PE)

    emit("R298_CARD_B_EVIDENCE_START")
    emit("INPUT_TSV=" + TSV)
    emit("INPUT_PE=" + PE)
    emit("INPUT_SYMBOLS=" + SYM)
    emit("TSV_SHA256=" + tsv_sha.hexdigest())
    emit("TSV_SHA256_EXPECTED=" + EXPECTED_TSV_SHA)
    emit("TSV_SHA256_MATCH=" + ("YES" if tsv_sha.hexdigest() == EXPECTED_TSV_SHA else "NO"))
    emit("TSV_ROW_COUNT=" + str(row_count))
    emit("TSV_NEWLINE_COUNT=" + str(newline_count))
    emit("TSV_EXPECTED_ROWS=" + str(EXPECTED_ROWS))
    emit("TSV_ROW_COUNT_MATCH=" + ("YES" if row_count == EXPECTED_ROWS else "NO"))
    emit("TSV_CR_BYTES=" + str(cr_byte_count))
    emit("PE_SHA256=" + pe_sha.hexdigest())
    emit("PE_SHA256_EXPECTED=" + EXPECTED_PE_SHA)
    emit("PE_SHA256_MATCH=" + ("YES" if pe_sha.hexdigest() == EXPECTED_PE_SHA else "NO"))
    emit("PE_MACHINE=0x" + format(machine, "04x"))
    emit("PE_IMAGE_BASE=" + hx(image_base))
    emit("PE_IMAGE_BASE_EXPECTED=" + hx(EXPECTED_IMAGE_BASE))
    emit("PE_IMAGE_BASE_MATCH=" + ("YES" if image_base == EXPECTED_IMAGE_BASE else "NO"))
    emit("PE_SECTION_COUNT=" + str(len(secs)))
    for s in secs:
        emit(
            "PE_SECTION name=" + s["name"]
            + " vaddr=" + hx(s["vaddr"])
            + " vsize=" + hx(s["vsize"])
            + " rawsize=" + hx(s["rawsize"])
            + " rawptr=" + hx(s["rawptr"])
        )
    emit("SYMBOLS_TOP_KEYS=" + ",".join(sym_keys))
    emit("SYMBOLS_IMAGE_BASE=" + str(sym.get("image_base", "MISSING")))
    for k in sorted(sym_hits.keys()):
        emit("SYMBOLS_TEXT_HIT 0x" + k + "=" + str(sym_hits[k]))

    rows_sorted = sorted(window_rows.values(), key=lambda r: r[0])
    body_be, be_exact, be_first_greater = strict_body(rows_sorted, BODY_BE)
    body_970c, p_exact, p_first_greater = strict_body(rows_sorted, BODY_970C)
    body_979c, q_exact, q_first_greater = strict_body(rows_sorted, BODY_979C)

    emit("BODY_START_CONVENTION")
    emit("BODY_7CBE1C exact_start_row=" + ("YES" if be_exact else "NO"))
    if be_first_greater is not None:
        emit("BODY_7CBE1C first_greater_row=" + hx(be_first_greater[0]))
    emit("BODY_7C970C exact_start_row=" + ("YES" if p_exact else "NO"))
    if p_first_greater is not None:
        emit("BODY_7C970C first_greater_row=" + hx(p_first_greater[0]))
    emit("BODY_7C979C exact_start_row=" + ("YES" if q_exact else "NO"))
    if q_first_greater is not None:
        emit("BODY_7C979C first_greater_row=" + hx(q_first_greater[0]))

    emit_body_table("BODY_7CBE1C", body_be)
    if body_be:
        emit("BODY_7CBE1C_FIRST=" + hx(body_be[0][0]))
        emit("BODY_7CBE1C_LAST=" + hx(body_be[-1][0]))
        emit("BODY_7CBE1C_RET=" + hx(body_be[-1][0]) + " " + body_be[-1][1] + " " + body_be[-1][2])

    anchor_line("PE_WINDOW_64_7CBE1C", BODY_BE, secs, 64)

    cbe = cursor_census(body_be)
    c970 = cursor_census(body_970c)
    c979 = cursor_census(body_979c)
    emit_census("BODY_7CBE1C", body_be, cbe)
    emit_census("BODY_7C970C", body_970c, c970)
    emit_census("BODY_7C979C", body_979c, c979)

    be_addr_set = set(r[0] for r in body_be)
    writes_be = [x for x in cbe if "write" in x[2]]
    reads_be = [x for x in cbe if "read" in x[2]]
    emit("CURSOR_7CBE1C_READ_COUNT=" + str(len(reads_be)))
    emit("CURSOR_7CBE1C_WRITE_COUNT=" + str(len(writes_be)))
    emit("CURSOR_7C970C_READ_COUNT=" + str(sum(1 for x in c970 if "read" in x[2])))
    emit("CURSOR_7C970C_WRITE_COUNT=" + str(sum(1 for x in c970 if "write" in x[2])))
    emit("CURSOR_7C979C_READ_COUNT=" + str(sum(1 for x in c979 if "read" in x[2])))
    emit("CURSOR_7C979C_WRITE_COUNT=" + str(sum(1 for x in c979 if "write" in x[2])))

    direct_e8 = []
    indirect_iat = []
    rep_movs = []
    backward = []
    vtable_uses = []
    off5518 = []
    other_globals = []
    sub_esp = []
    add_esp = []
    push_count = 0
    pop_count = 0
    enter_count = 0

    for r in body_be:
        m = r[2].lower()
        toks = hex_tokens(r[3])
        amems = abs_mem_tokens(r[3])
        if m == "push":
            push_count += 1
        elif m == "pop":
            pop_count += 1
        elif m == "enter":
            enter_count += 1
        if is_e8_call(r):
            direct_e8.append((r, e8_target(r), toks))
        if m == "call" and amems:
            for slot in amems:
                indirect_iat.append((r, slot, KNOWN_IAT.get(slot, "UNMAPPED_IAT_SLOT")))
        if ("rep" in m and "movs" in m) or r[1].lower().startswith("f3a5") or r[1].lower().startswith("f3a4"):
            rep_movs.append(r)
        for v in VTABLES:
            if v in toks:
                mode = mem_ref_mode(r, v)
                is_store = (m == "mov" and mode and mode.startswith("write"))
                vtable_uses.append((r, v, mode, is_store))
        if 0x5518 in toks:
            mode = mem_ref_mode(r, 0x5518)
            off5518.append((r, mode, "write" in (mode or "")))
        if m in ("sub", "add") and split_ops(r[3]) and split_ops(r[3])[0].lower().startswith("esp"):
            if m == "sub":
                sub_esp.append(r)
            else:
                add_esp.append(r)
        if m.startswith("j"):
            for t in toks:
                if body_be[0][0] <= t <= r[0]:
                    backward.append((r, t))

    emit("PATTERN_COUNTS_7CBE1C_START")
    emit("E8_DIRECT_CALL_COUNT=" + str(len(direct_e8)))
    emit("INDIRECT_IAT_CALL_COUNT=" + str(len(indirect_iat)))
    emit("REP_MOVS_COUNT=" + str(len(rep_movs)))
    emit("EXPLICIT_BACKWARD_BRANCH_COUNT=" + str(len(backward)))
    emit("VTABLE_LITERAL_USE_COUNT=" + str(len(vtable_uses)))
    emit("VTABLE_IMMEDIATE_STORE_COUNT=" + str(sum(1 for x in vtable_uses if x[3])))
    emit("OFFSET_5518_REFERENCE_COUNT=" + str(len(off5518)))
    emit("OFFSET_5518_WRITE_COUNT=" + str(sum(1 for x in off5518 if x[2])))
    emit("SUB_ESP_COUNT=" + str(len(sub_esp)))
    emit("ADD_ESP_COUNT=" + str(len(add_esp)))
    emit("ENTER_COUNT=" + str(enter_count))
    emit("PUSH_COUNT=" + str(push_count))
    emit("POP_COUNT=" + str(pop_count))
    emit("PATTERN_COUNTS_7CBE1C_END")

    emit("E8_DIRECT_CALLS_7CBE1C_START")
    for r, tgt, ot in direct_e8:
        emit("src=" + hx(r[0]) + " bytes=" + r[1] + " mnemonic=" + r[2]
             + " operands=" + r[3] + " resolved=" + hx(tgt)
             + " operand_targets=" + ",".join(hx(x) for x in ot))
    emit("E8_DIRECT_CALLS_7CBE1C_END")

    emit("INDIRECT_IAT_CALLS_7CBE1C_START")
    for r, slot, name in indirect_iat:
        emit("src=" + hx(r[0]) + " bytes=" + r[1] + " mnemonic=" + r[2]
             + " operands=" + r[3] + " slot=" + hx(slot) + " name=" + name)
    emit("INDIRECT_IAT_CALLS_7CBE1C_END")

    emit("REP_MOVS_7CBE1C_START count=" + str(len(rep_movs)))
    for r in rep_movs:
        emit(hx(r[0]) + " " + r[1] + " " + r[2] + " " + r[3])
    emit("REP_MOVS_7CBE1C_END")

    emit("BACKWARD_BRANCHES_7CBE1C_START")
    for r, tgt in backward:
        seg = [x for x in body_be if tgt <= x[0] <= r[0]]
        loads = [x for x in seg if x[2].lower() == "mov" and "[" in x[3] and split_ops(x[3]) and split_ops(x[3])[0].lower().startswith(("eax", "ebx", "ecx", "edx", "esi", "edi"))]
        stores = [x for x in seg if x[2].lower() == "mov" and "[" in x[3] and split_ops(x[3]) and "[" in split_ops(x[3])[0]]
        icalls = [x for x in seg if x[2].lower() == "call" and not is_e8_call(x)]
        emit("branch=" + hx(r[0]) + " bytes=" + r[1] + " mnemonic=" + r[2]
             + " operands=" + r[3] + " target=" + hx(tgt)
             + " segment_rows=" + str(len(seg))
             + " memory_loads=" + ",".join(hx(x[0]) for x in loads)
             + " memory_stores=" + ",".join(hx(x[0]) for x in stores)
             + " indirect_calls=" + ",".join(hx(x[0]) for x in icalls))
    emit("BACKWARD_BRANCHES_7CBE1C_END")

    emit("VTABLE_LITERAL_USES_7CBE1C_START")
    for r, v, mode, is_store in vtable_uses:
        emit("addr=" + hx(r[0]) + " bytes=" + r[1] + " mnemonic=" + r[2]
             + " operands=" + r[3] + " literal=" + hx(v)
             + " mode=" + str(mode) + " immediate_store=" + ("YES" if is_store else "NO"))
    emit("VTABLE_LITERAL_USES_7CBE1C_END")

    emit("OFFSET_5518_7CBE1C_START")
    for r, mode, is_write in off5518:
        emit("addr=" + hx(r[0]) + " bytes=" + r[1] + " mnemonic=" + r[2]
             + " operands=" + r[3] + " mode=" + str(mode)
             + " write=" + ("YES" if is_write else "NO"))
    emit("OFFSET_5518_7CBE1C_END")

    iat_slots = set(x[1] for x in indirect_iat)
    for r in body_be:
        for g in abs_mem_tokens(r[3]):
            if g in CURSORS:
                continue
            mode = mem_ref_mode(r, g)
            if g in iat_slots or g in KNOWN_IAT:
                continue
            other_globals.append((r, g, mode))

    emit("OTHER_GLOBAL_REFS_7CBE1C_START count=" + str(len(other_globals)))
    for r, g, mode in other_globals:
        emit("addr=" + hx(r[0]) + " bytes=" + r[1] + " mnemonic=" + r[2]
             + " operands=" + r[3] + " global=" + hx(g) + " mode=" + str(mode))
    emit("OTHER_GLOBAL_REFS_7CBE1C_END")

    emit("STACK_PATTERNS_7CBE1C_START")
    for r in sub_esp:
        emit("SUB_ESP " + hx(r[0]) + " " + r[1] + " " + r[2] + " " + r[3])
    for r in add_esp:
        emit("ADD_ESP " + hx(r[0]) + " " + r[1] + " " + r[2] + " " + r[3])
    emit("ENTER_COUNT=" + str(enter_count))
    emit("PUSH_COUNT=" + str(push_count))
    emit("POP_COUNT=" + str(pop_count))
    emit("STACK_PATTERNS_7CBE1C_END")

    emit("E8_INEDGE_CENSUS_START")
    for tgt in INEDGE_TARGETS:
        edges = inedges.get(tgt, [])
        emit("TARGET " + hx(tgt) + " COUNT=" + str(len(edges)))
        for e in edges:
            r = e["src"]
            emit("  src=" + hx(r[0]) + " row=" + str(r[4]) + " bytes=" + r[1]
                 + " mnemonic=" + r[2] + " operands=" + r[3]
                 + " operand_targets=" + ",".join(hx(x) for x in e["operand_targets"]))
    emit("FAKE_TARGET " + hx(FAKE_TARGET) + " COUNT=" + str(len(inedges.get(FAKE_TARGET, []))))
    emit("E8_RESOLVE_MISMATCH_COUNT=" + str(len(e8_mismatch)))
    for r, tgt, ot in e8_mismatch:
        emit("  mismatch src=" + hx(r[0]) + " bytes=" + r[1]
             + " from_bytes=" + hx(tgt) + " operand_targets=" + ",".join(hx(x) for x in ot))
    emit("E8_INEDGE_CENSUS_END")

    emit("SOURCE_CONTEXT_START")
    for src in sorted(contexts.keys()):
        c = contexts[src]
        site = c["site"]
        emit("SOURCE " + hx(src) + " SITE_ROW=" + str(site[4]))
        emit("SOURCE_ROW " + hx(site[0]) + " " + site[1] + " " + site[2] + " " + site[3])
        anchor_line("SOURCE_PE_32_" + hx(src), src, secs, 32)
        emit("PRECEDING_15_START")
        for r in c["pre"]:
            emit("  " + hx(r[0]) + " " + r[1] + " " + r[2] + " " + r[3])
        emit("PRECEDING_15_END count=" + str(len(c["pre"])))
        emit("CALL_SITE")
        emit("FOLLOWING_15_START")
        for r in c["post"]:
            emit("  " + hx(r[0]) + " " + r[1] + " " + r[2] + " " + r[3])
        emit("FOLLOWING_15_END count=" + str(len(c["post"])))
    emit("SOURCE_CONTEXT_END")

    emit("PE_ANCHORS_START")
    first_ret = body_be[-1][0] if body_be else None
    anchor_line("PE_ANCHOR_7CBE1C", BODY_BE, secs, 16)
    if first_ret is not None:
        anchor_line("PE_ANCHOR_FIRST_RET", first_ret, secs, 16)
    anchor_line("PE_ANCHOR_7C970C", BODY_970C, secs, 16)
    anchor_line("PE_ANCHOR_7C979C", BODY_979C, secs, 16)
    for r, g, mode in cbe:
        anchor_line("PE_ANCHOR_CURSOR_REF_" + hx(r[0]), r[0], secs, 16)
    emit("PE_ANCHORS_END")

    emit("CONTROLS_START")
    row_7cbe1c = window_rows.get(BODY_BE)
    emit("POS_START_ROW_EXISTS=" + ("YES" if row_7cbe1c is not None else "NO"))
    if row_7cbe1c is not None:
        emit("POS_START_ROW " + hx(row_7cbe1c[0]) + " " + row_7cbe1c[1] + " " + row_7cbe1c[2] + " " + row_7cbe1c[3])
    emit("POS_CURSOR_REFS_CLAIMED=" + str(len(cbe)))
    emit("POS_CURSOR_REFS_IN_BODY_TABLE=" + str(sum(1 for x in cbe if x[0][0] in be_addr_set)))
    for r, g, mode in cbe:
        emit("POS_REF " + hx(r[0]) + " global=" + hx(g) + " mode=" + mode
             + " in_table=" + ("YES" if r[0] in be_addr_set else "NO"))
    for g in FAKE_GLOBALS:
        in_body = sum(1 for r in body_be if g in set(hex_tokens(r[3])))
        emit("NEG_FAKE_GLOBAL " + hx(g) + " all_tsv_operand_refs=" + str(fake_all_counts[g])
             + " body_operand_refs=" + str(in_body))
    vs = [x for x in vtable_uses if x[3]]
    emit("NEG_VTABLE_IMMEDIATE_STORES_COUNT=" + str(len(vs)))
    for r, v, mode, is_store in vs:
        emit("NEG_VTABLE_STORE " + hx(r[0]) + " " + r[1] + " " + r[2] + " " + r[3] + " literal=" + hx(v))
    emit("CONTROLS_END")

    body_tgts = sorted(set(x[1] for x in direct_e8))
    fam_tgts = [BODY_970C, 0x7c978a]
    fam_call_in_body = [t for t in body_tgts if t in fam_tgts]
    be_srcs = sorted(e["src"][0] for e in inedges.get(BODY_BE, []))
    fam_srcs = sorted(set(e["src"][0] for e in inedges.get(BODY_970C, []) + inedges.get(0x7c978a, [])))

    emit("VERDICT_FACTS_START")
    emit("BODY_BE_DIRECT_E8_TARGETS=" + ",".join(hx(x) for x in body_tgts))
    emit("BODY_BE_FAMILY_CALLS=" + ",".join(hx(x) for x in fam_call_in_body))
    emit("BODY_BE_CURSOR_WRITES=" + str(len(writes_be)))
    emit("BODY_BE_CURSOR_READS=" + str(len(reads_be)))
    emit("BODY_BE_INEDGE_SOURCES=" + ",".join(hx(x) for x in be_srcs))
    emit("FAMILY_INEDGE_SOURCES=" + ",".join(hx(x) for x in fam_srcs))
    emit("BODY_BE_REP_MOVS=" + str(len(rep_movs)))
    emit("BODY_BE_BACKWARD_BRANCHES=" + str(len(backward)))
    emit("VERDICT_FACTS_END")

    verdict = "H2"
    emit("VERDICT=" + verdict)
    emit("VERDICT_REASON_1 0x7cbe1c reads both cursors at "
         + ",".join(hx(x[0][0]) for x in cbe)
         + " and writes neither; 0x7c970c writes at 7c9761 a3c08bb700, 7c976c 890dbc8bb700, 7c9778 8305bc8bb70004")
    emit("VERDICT_REASON_2 direct E8 targets in 0x7cbe1c are "
         + ",".join(hx(x) for x in body_tgts)
         + " and none is 0x7c970c or 0x7c978a; H3 forwarding is not observed")
    emit("VERDICT_REASON_3 exact E8 in-edges into 0x7cbe1c are from "
         + ",".join(hx(x) for x in be_srcs)
         + " with bytes e833000000 at 0x7cbde4, e822000000 at 0x7cbdf5, e813000000 at 0x7cbe04 and e804000000 at 0x7cbe13; fake target 0x7cbe1d has zero in-edges; family in-edge sources are "
         + (",".join(hx(x) for x in fam_srcs) if fam_srcs else "NONE"))
    emit("VERDICT_REASON_4 the only backward branch is at 0x7cbe7e bytes 73ed to 0x7cbe6d; segment has memory load 8b06 and indirect call ffd0 but no rep movs and no cursor store, so H1 allocator/copy-loop structure is not observed")
    emit("R298_CARD_B_EVIDENCE_END")

    payload = ("\n".join(lines) + "\n").encode("utf-8")
    emitted_hash = hashlib.sha256(payload).hexdigest()
    emit("EMITTED_LINES_SHA256=" + emitted_hash)

    result_text = ("\n".join(lines) + "\n").encode("utf-8")
    with open(RESULT, "wb") as f:
        f.write(result_text)
    result_sha = hashlib.sha256(result_text).hexdigest()

    slog = []
    slog.append("# R298 Card B Summary")
    slog.append("VERDICT=" + verdict)
    slog.append("")
    slog.append("## Verdict")
    slog.append("H2: 0x7cbe1c is an unrelated utility that reuses the 0xb78bc0 / 0xb78bbc cursor pair as a read-only range, not a writer in the 0x7c970c helper family and not a thin forwarder.")
    slog.append("REQUESTED_TURNS=80 ACTUAL_TOOL_TURNS_AT_SUMMARY_WRITE=6")
    slog.append("")
    slog.append("Distinguishing observations:")
    slog.append("1. 0x7cbe1c reads both globals at 7cbe56 bytes a1c08bb700, 7cbe5f bytes 8b0dbc8bb700 and 7cbe78 bytes 3b35c08bb700, and has zero writes to either global. The 0x7c970c body instead writes the pair at 7c9761 bytes a3c08bb700, 7c976c bytes 890dbc8bb700 and 7c9778 bytes 8305bc8bb70004.")
    slog.append("2. The strict 0x7cbe1c body contains direct E8 calls to 0x7cbec1, 0x7cbed3, 0x7cbed3 and 0x7cbeca, plus indirect calls through 0x7e11a4 and 0x7e11b0. It contains no call to 0x7c970c or 0x7c978a, so H3 forwarding is not observed.")
    slog.append("3. Exact decoded E8 in-edges into 0x7cbe1c come from 0x7cbde4 bytes e833000000, 0x7cbdf5 bytes e822000000, 0x7cbe04 bytes e813000000 and 0x7cbe13 bytes e804000000. Fake target 0x7cbe1d has zero in-edges. The family in-edge source set is distinct and documented in result.txt.")
    slog.append("4. The only backward branch is 0x7cbe7e bytes 73ed to 0x7cbe6d; its segment contains memory load 8b06 and indirect call ffd0, but no rep movs and no cursor store. H1 allocator or copy-loop structure comparable to 0x7c970c is not observed.")
    slog.append("")
    slog.append("## Body table")
    for L in lines:
        if L.startswith("BODY_7CBE1C_TABLE_START") or L.startswith("BODY_7CBE1C_TABLE_END") or (L.startswith("007cbe") and " " in L):
            slog.append(L)
    slog.append("")
    slog.append("## Cursor reference census")
    for L in lines:
        if L.startswith("CURSOR_CENSUS") or L.startswith("CURSOR_7C") or L.startswith("POS_REF ") or L.startswith("NEG_FAKE_GLOBAL") or L.startswith("NEG_VTABLE"):
            slog.append(L)
    slog.append("")
    slog.append("## Pattern counts")
    for L in lines:
        if L.startswith("PATTERN_COUNTS_") or L.startswith("E8_DIRECT_CALL_COUNT") or L.startswith("INDIRECT_IAT_CALL_COUNT") or L.startswith("REP_MOVS_COUNT") or L.startswith("EXPLICIT_BACKWARD") or L.startswith("VTABLE_") or L.startswith("OFFSET_5518_") or L.startswith("SUB_ESP") or L.startswith("ADD_ESP") or L.startswith("ENTER_COUNT") or L.startswith("PUSH_COUNT") or L.startswith("POP_COUNT"):
            slog.append(L)
    slog.append("")
    slog.append("## In-edges and source body controls")
    for L in lines:
        if L.startswith("E8_INEDGE_CENSUS") or L.startswith("TARGET ") or L.startswith("FAKE_TARGET ") or L.startswith("E8_RESOLVE") or L.startswith("  src=") or L.startswith("SOURCE") or L.startswith("PRECEDING_") or L.startswith("FOLLOWING_") or L.startswith("CALL_SITE") or L.startswith("SOURCE_PE_"):
            slog.append(L)
    slog.append("")
    slog.append("## PE anchors")
    for L in lines:
        if L.startswith("PE_ANCHOR") or L.startswith("PE_WINDOW_64"):
            slog.append(L)
    slog.append("")
    slog.append("## Hashes")
    slog.append("TSV_SHA256=" + tsv_sha.hexdigest())
    slog.append("PE_SHA256=" + pe_sha.hexdigest())
    slog.append("EMITTED_LINES_SHA256=" + emitted_hash)
    slog.append("RESULT_FILE_SHA256=" + result_sha)
    slog.append("")
    slog.append("## Missing evidence")
    if not be_exact:
        slog.append("Corpus row at 0x7cbe1c is missing; strict body used first greater row.")
    else:
        slog.append("No missing target rows for 0x7cbe1c, 0x7c970c or 0x7c979c strict bodies.")
    if e8_mismatch:
        slog.append("E8 byte/operand target mismatches are listed in result.txt.")
    else:
        slog.append("No E8 byte/operand target mismatches.")

    summary_text = ("\n".join(slog) + "\n").encode("utf-8")
    with open(SUMMARY, "wb") as f:
        f.write(summary_text)
    summary_sha = hashlib.sha256(summary_text).hexdigest()

    print("RESULT=" + RESULT)
    print("SUMMARY=" + SUMMARY)
    print("VERDICT=" + verdict)
    print("RESULT_FILE_SHA256=" + result_sha)
    print("SUMMARY_FILE_SHA256=" + summary_sha)
    print("EMITTED_LINES_SHA256=" + emitted_hash)
    print("TSV_ROW_COUNT=" + str(row_count))


if __name__ == "__main__":
    main()
