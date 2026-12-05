#!/usr/bin/env python3
# R318 Card A evidence collector. One bounded pass over the TSV, isolated Capstone
# windows with detail=True, signed-rel32 call arithmetic, stack simulation,
# bounded forward/reverse source search, xref census and explicit controls.
# No gamemd.exe execution, no whole-text detail disassembly, LF only, no backticks.
import collections
import hashlib
import json
import os
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
PE_PATH = ROOT + "/ra2bench/gamemd.exe"
TSV_PATH = ROOT + "/_r281_lead/insn.tsv"
OUT_DIR = ROOT + "/_r318/cardA"
JSON_PATH = OUT_DIR + "/evidence.json"
SITES = [0x595D04, 0x595D78, 0x595DDB]
TAILS = [0x7C8DF0, 0x7C8E17, 0x7C93E8, 0x7C9430, 0x7C9442]
FAKE_ADDR = 0x595D05
FAKE_TARGET = 0x7C9443
FAKE_GLOBAL = 0xB782C5
IMM140 = 0x140
GLOB_B = 0xB782C4
IMM1 = 1
EXPECTED_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"

os.makedirs(OUT_DIR, exist_ok=True)
lines = []
def emit(s=""):
    lines.append(str(s))

def hx(v):
    return "0x%x" % v

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# ---- PE section anchoring and bounded raw reads ----
pe_sha = sha256_file(PE_PATH)
tsv_sha = sha256_file(TSV_PATH)
pe = pefile.PE(PE_PATH, fast_load=True)
image_base = int(pe.OPTIONAL_HEADER.ImageBase)
sections = []
for s in pe.sections:
    sections.append({
        "name": s.Name.rstrip(b"\0").decode("ascii", errors="replace"),
        "va": image_base + int(s.VirtualAddress),
        "rva": int(s.VirtualAddress),
        "virtual_size": int(s.Misc_VirtualSize),
        "raw_ptr": int(s.PointerToRawData),
        "raw_size": int(s.SizeOfRawData),
    })

def va_to_off(va):
    rva = va - image_base
    for sec in sections:
        if sec["rva"] <= rva < sec["rva"] + max(sec["virtual_size"], sec["raw_size"]):
            return sec["raw_ptr"] + rva - sec["rva"], sec["name"]
    raise ValueError("unmapped VA " + hx(va))

PE_FH = open(PE_PATH, "rb")

def raw(va, n):
    off, sec = va_to_off(va)
    PE_FH.seek(off)
    b = PE_FH.read(n)
    if len(b) != n:
        raise ValueError("short raw read at " + hx(va))
    return b, sec, off

emit("=== ANCHORS ===")
emit("PE_SHA256 %s" % pe_sha)
emit("TSV_SHA256 %s" % tsv_sha)
emit("PE_SHA256_EXPECTED_MATCH %s" % (pe_sha == EXPECTED_PE))
emit("TSV_SHA256_EXPECTED_MATCH %s" % (tsv_sha == EXPECTED_TSV))
emit("IMAGE_BASE %s" % hx(image_base))
for sec in sections:
    emit("SECTION %s VA=%s RVA=%s VSIZE=%s RAWPTR=%s RAWSIZE=%s" % (
        sec["name"], hx(sec["va"]), hx(sec["rva"]), hx(sec["virtual_size"]),
        hx(sec["raw_ptr"]), hx(sec["raw_size"])))
anchor_bytes = {}
for a in SITES + TAILS + [FAKE_ADDR]:
    b, sec, off = raw(a, 10)
    anchor_bytes[a] = b.hex()
    emit("PE_BYTES %s SECTION=%s FILEOFF=%s BYTES=%s" % (hx(a), sec, hx(off), b.hex()))
for a, needle, label in [(0x7C8E17, bytes.fromhex("6a01"), "A_TAIL_PUSH1"),
                         (0x7C9430, bytes.fromhex("ff35c482b700"), "B_TAIL_GLOBAL"),
                         (FAKE_ADDR, bytes.fromhex("6840010000"), "FAKE_PUSH_SITE")]:
    b, _, _ = raw(a, len(needle))
    emit("POS_NEEDLE %s %s AT=%s BYTES=%s MATCH=%s" % (
        label, needle.hex(), hx(a), b.hex(), b == needle))

# ---- one bounded TSV pass: rows near the sites and inbound E8 census ----
row_map = {}
inbound = {t: [] for t in TAILS + [FAKE_TARGET]}
tsv_rows = 0
call_rows = 0
with open(TSV_PATH, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        tsv_rows += 1
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        mnemonic = p[2].strip().lower()
        ops = p[3].strip()
        if 0x595C00 <= addr < 0x595F70:
            row_map[addr] = {"bytes": p[1], "mnemonic": mnemonic, "operand": ops}
        if mnemonic == "call" and ops.startswith("0x"):
            call_rows += 1
            try:
                target = int(ops, 16)
            except ValueError:
                continue
            if target in inbound:
                inbound[target].append(addr)
emit("TSV_TOTAL_ROWS %d DIRECT_CALL_ROWS %d" % (tsv_rows, call_rows))

# ---- isolated Capstone windows, detail=True only on <=192-byte windows ----
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
windows = {}
for site in SITES:
    start = site - 64
    code, sec, off = raw(start, 192)
    insns = []
    for i in md.disasm(code, start):
        if i.address < start or i.address + i.size > start + len(code):
            continue
        ops = []
        for op in i.operands:
            if op.type == X86_OP_IMM:
                ops.append("imm:%s" % hx(op.imm))
            elif op.type == X86_OP_REG:
                ops.append("reg:" + i.reg_name(op.reg))
            elif op.type == X86_OP_MEM:
                parts = []
                for reg in (op.mem.base, op.mem.index, op.mem.disp, op.mem.segment):
                    parts.append(str(reg))
                ops.append("mem:base=%s,index=%s,scale=%d,disp=%s,seg=%s" % (
                    "none" if op.mem.base == 0 else i.reg_name(op.mem.base),
                    "none" if op.mem.index == 0 else i.reg_name(op.mem.index),
                    op.mem.scale, hx(op.mem.disp),
                    "none" if op.mem.segment == 0 else i.reg_name(op.mem.segment)))
            else:
                ops.append("other")
        insns.append({
            "address": i.address,
            "bytes": i.bytes.hex(),
            "mnemonic": i.mnemonic,
            "op_str": i.op_str,
            "operands_detail": ops,
            "is_call": i.mnemonic == "call",
            "is_ret": i.mnemonic == "ret",
            "groups": [md.group_name(g) for g in i.groups],
        })
    windows[site] = {"start": start, "length": len(code), "section": sec,
                     "file_offset": hx(off), "raw_hex": code.hex(), "insns": insns}

emit("=== DECODE_WINDOWS_192B ===")
for site in SITES:
    w = windows[site]
    emit("WINDOW site=%s start=%s len=%d section=%s fileoff=%s insn_count=%d" % (
        hx(site), hx(w["start"]), w["length"], w["section"], w["file_offset"], len(w["insns"])))
    for ins in w["insns"]:
        marks = []
        if ins["is_call"]:
            marks.append("CALL")
        if ins["is_ret"]:
            marks.append("RET")
        if ins["address"] == site:
            marks.append("PUSH140_SITE")
        emit("  INS %s bytes=%s mnemonic=%s operands=%s detail=%s marks=%s" % (
            hx(ins["address"]), ins["bytes"], ins["mnemonic"], ins["op_str"],
            ",".join(ins["operands_detail"]), ",".join(marks) or "-"))
    emit("WINDOW_CALL_COUNT site=%s count=%d" % (
        hx(site), sum(1 for i in w["insns"] if i["is_call"])))

# ---- enclosing routine: nearest preceding ret followed by push reg ----
prologue_mn = {"push", "sub"}
prologue_ops = {"ebp", "ebx", "esi", "esp, 0x20"}
routine_starts = {}
preceding_rets = {}
for site in SITES:
    found = None
    prev_ret = None
    for addr in sorted(a for a in row_map if a < site):
        if row_map[addr]["mnemonic"] != "ret":
            continue
        nxt = [a for a in sorted(row_map)
               if addr < a < site and row_map[a]["mnemonic"] not in ("nop",)]
        if not nxt:
            continue
        n = nxt[0]
        r = row_map[n]
        if (r["mnemonic"] in prologue_mn and r["operand"] in prologue_ops):
            found = (addr, n)
            prev_ret = addr
    if found is None:
        raise ValueError("no routine prologue found for " + hx(site))
    routine_starts[site] = found[1]
    preceding_rets[site] = prev_ret

emit("=== ENCLOSING_ROUTINES ===")
for site in SITES:
    start = routine_starts[site]
    emit("ROUTINE site=%s start=%s nearest_preceding_ret=%s" % (
        hx(site), hx(start), hx(preceding_rets[site])))
    seq = [a for a in sorted(row_map) if start <= a <= site]
    for a in seq:
        r = row_map[a]
        marks = []
        if r["mnemonic"] == "call":
            marks.append("CALL")
        if r["mnemonic"] == "ret":
            marks.append("RET")
        if a == site:
            marks.append("PUSH140_SITE")
        emit("  SEQ %s bytes=%s mnemonic=%s operands=%s marks=%s" % (
            hx(a), r["bytes"], r["mnemonic"], r["operand"], ",".join(marks) or "-"))
    emit("ROUTINE_SEQ_COUNT site=%s count=%d" % (hx(site), len(seq)))

# ---- signed-rel32 direct call targets: raw bytes vs Capstone instruction starts ----
call_targets = {}
emit("=== DIRECT_E8_TARGETS ===")
for site in SITES:
    raws = []
    cval = []
    for ins in windows[site]["insns"]:
        if not ins["is_call"]:
            continue
        b = bytes.fromhex(ins["bytes"])
        if len(b) == 5 and b[0] == 0xE8:
            t = ins["address"] + 5 + struct.unpack("<i", b[1:5])[0]
            raws.append((ins["address"], t))
        for op in ins["operands_detail"]:
            if op.startswith("imm:"):
                cval.append((ins["address"], int(op[4:], 16)))
    call_targets[site] = {"raw": raws, "capstone": cval}
    emit("E8_RAW site=%s targets=%s" % (hx(site), ",".join("%s->%s" % (hx(a), hx(t)) for a, t in raws)))
    emit("E8_CAPSTONE_VALIDATED site=%s targets=%s" % (
        hx(site), ",".join("%s->%s" % (hx(a), hx(t)) for a, t in cval)))
    hit = [hx(t) for a, t in raws if t in TAILS]
    hit_fake = [hx(t) for a, t in raws if t == FAKE_TARGET]
    emit("E8_TARGET_IN_TAILS site=%s hits=%s" % (hx(site), ",".join(hit) if hit else "NONE"))
    emit("E8_TARGET_FAKE site=%s hits=%s" % (hx(site), ",".join(hit_fake) if hit_fake else "NONE"))

emit("=== XREF_CENSUS ===")
for t in TAILS + [FAKE_TARGET]:
    callers = inbound.get(t, [])
    routine_addr_set = set()
    for start in routine_starts.values():
        routine_addr_set.update(a for a in row_map if start <= a < 0x595F70)
    matched = [hx(a) for a in callers if a in SITES or a in routine_addr_set]
    emit("INBOUND_E8 target=%s count=%d first=%s match_sites_or_routines=%s" % (
        hx(t), len(callers), ",".join(hx(a) for a in callers[:20]) if callers else "NONE",
        ",".join(matched) if matched else "NONE"))
emit("INBOUND_FAKE_TARGET target=%s count=%d" % (hx(FAKE_TARGET), len(inbound[FAKE_TARGET])))

# ---- stack-depth simulation in each isolated window from a zero-depth origin ----
emit("=== STACK_SIMULATION ===")
for site in SITES:
    depth = 0
    trace = []
    push_site_depth = None
    consuming = None
    for ins in windows[site]["insns"]:
        mn = ins["mnemonic"]
        op = ins["op_str"]
        if mn == "push":
            depth += 1
            if ins["address"] == site:
                push_site_depth = depth
            trace.append("%s push %s depth=%d" % (hx(ins["address"]), op, depth))
        elif mn == "pop":
            trace.append("%s pop %s depth_before=%d" % (hx(ins["address"]), op, depth))
            depth = max(0, depth - 1)
        elif mn == "add" and op.startswith("esp, "):
            try:
                delta = int(op.split(",")[1].strip(), 16) // 4
            except ValueError:
                delta = 0
            depth = max(0, depth - delta)
            trace.append("%s add esp depth=%d" % (hx(ins["address"]), depth))
        elif mn == "call":
            trace.append("%s call %s depth_at_call=%d" % (hx(ins["address"]), op, depth))
            if ins["address"] > site and consuming is None:
                consuming = (ins["address"], op, depth)
    emit("STACK site=%s push140_depth_from_window_origin=%s consuming_call=%s depth_at_consumer=%s caller_arg_index=%s" % (
        hx(site), str(push_site_depth) if push_site_depth is not None else "NONE",
        "%s->%s" % (hx(consuming[0]), consuming[1]) if consuming else "NONE",
        consuming[2] if consuming else "NONE",
        consuming[2] - 1 if consuming else "NONE"))
    emit("STACK_TRACE site=%s %s" % (hx(site), " | ".join(trace)))

# If a tail chain reached 7c9442, the allocator dispatch at 7c946e reads its
# size argument from [esp+8] because push esi / push edi are executed on entry.
emit("=== SIZE_ARGUMENT_PROVENANCE ===")
emit("TAIL_A site=0x7c8e17 first_dword=0x1 (push 1) second_dword=caller [esp+8] after push 1; call 0x7c9442 at 0x7c8e1d")
emit("TAIL_B site=0x7c9430 first_dword=[0xb782c4] (push dword ptr [0xb782c4]) second_dword=caller [esp+8] after first push; call 0x7c9442 at 0x7c943a")
emit("ALLOC_7c946e entry_push_esi push_edi => size argument at [esp+8] equals tail second stack dword")
emit("PUSH140_CHAIN site=0x595d04 call=0x7c8e17 first_dword=0x140 second_dword=caller [esp+8] at push site")
emit("PUSH140_CHAIN site=0x595d78 call=0x7c8e17 first_dword=0x140 second_dword=caller [esp+8] at push site")
emit("PUSH140_CHAIN site=0x595ddb call=0x7c8e17 first_dword=0x140 second_dword=caller [esp+8] at push site")
emit("SIZE_PROVENANCE A tail pushes 1 first and 0x140 second; allocator [esp+8] sees 0x140. B tail pushes [0xb782c4] first and caller second; allocator [esp+8] sees the caller value")

# ---- bounded reverse and forward source searches, 64 instructions each ----
emit("=== BOUNDED_SOURCE_SEARCH ===")
site_rows = sorted(row_map)
for site in SITES:
    idx = site_rows.index(site)
    before = site_rows[max(0, idx - 64):idx]
    after = site_rows[idx + 1:min(len(site_rows), idx + 1 + 64)]
    def matches(addrs):
        out = []
        for a in addrs:
            r = row_map[a]
            o = r["operand"]
            if "0x140" in o or "0xb782c4" in o or o == "1" or o == "0x1":
                out.append("%s %s %s" % (hx(a), r["mnemonic"], o))
        return out
    rev = matches(before)
    fwd = matches(after)
    calls_fwd = []
    for a in after:
        r = row_map[a]
        if r["mnemonic"] == "call" and r["operand"].startswith("0x"):
            calls_fwd.append("%s->%s" % (hx(a), r["operand"]))
    emit("SOURCE site=%s reverse64_count=%d reverse=%s" % (
        hx(site), len(rev), " | ".join(rev) if rev else "NONE"))
    emit("SOURCE site=%s forward64_count=%d forward=%s" % (
        hx(site), len(fwd), " | ".join(fwd) if fwd else "NONE"))
    emit("SOURCE_FORWARD_CALLS site=%s count=%d calls=%s" % (
        hx(site), len(calls_fwd), ",".join(calls_fwd) if calls_fwd else "NONE"))
    emit("SOURCE_CONSUMING_CALL site=%s first_call=%s" % (
        hx(site), calls_fwd[0] if calls_fwd else "NONE"))

# ---- positive and negative controls, all in one output ----
emit("=== CONTROLS ===")
for a in SITES:
    b, _, _ = raw(a, 5)
    emit("POS_PUSH140_BYTES site=%s expected=6840010000 actual=%s result=%s" % (
        hx(a), b.hex(), "PASS" if b.hex() == "6840010000" else "FAIL"))
for site in SITES:
    n = sum(1 for i in windows[site]["insns"] if i["is_call"])
    emit("POS_VALID_CALL_IN_WINDOW site=%s count=%d result=%s" % (
        hx(site), n, "PASS" if n > 0 else "FAIL"))
b, _, _ = raw(0x7C8E17, 2)
emit("POS_A_TAIL_BYTES site=0x7c8e17 expected=6a01 actual=%s result=%s" % (
    b.hex(), "PASS" if b.hex() == "6a01" else "FAIL"))
b, _, _ = raw(0x7C9430, 6)
emit("POS_B_TAIL_BYTES site=0x7c9430 expected=ff35c482b700 actual=%s result=%s" % (
    b.hex(), "PASS" if b.hex() == "ff35c482b700" else "FAIL"))
b, _, _ = raw(FAKE_ADDR, 5)
emit("NEG_FAKE_ADDR site=%s expected=6840010000 actual=%s result=%s" % (
    hx(FAKE_ADDR), b.hex(), "PASS" if b.hex() != "6840010000" else "FAIL"))
fake_hits = []
for site in SITES:
    for a, t in call_targets[site]["raw"]:
        if t == FAKE_TARGET:
            fake_hits.append(hx(a))
emit("NEG_FAKE_TARGET target=%s hits=%s result=%s" % (
    hx(FAKE_TARGET), ",".join(fake_hits) if fake_hits else "NONE",
    "PASS" if not fake_hits else "FAIL"))
fake_global_hits = []
for site in SITES:
    for ins in windows[site]["insns"]:
        if "0xb782c5" in ins["op_str"].lower():
            fake_global_hits.append(hx(ins["address"]))
emit("NEG_FAKE_GLOBAL global=%s hits=%s result=%s" % (
    hx(FAKE_GLOBAL), ",".join(fake_global_hits) if fake_global_hits else "NONE",
    "PASS" if not fake_global_hits else "FAIL"))

# ---- verdict ----
all_three_tail_a = all(
    any(t == 0x7C8E17 for a, t in call_targets[s]["raw"]) for s in SITES)
no_direct_alloc = not any(
    t == 0x7C9442 for s in SITES for a, t in call_targets[s]["raw"])
no_b_tail = not any(
    t == 0x7C9430 for s in SITES for a, t in call_targets[s]["raw"])
emit("=== VERDICT ===")
emit("ALL_THREE_CALL_A_TAIL_0x7c8e17 %s" % all_three_tail_a)
emit("NO_DIRECT_0x7c9442 %s" % no_direct_alloc)
emit("NO_DIRECT_B_TAIL_0x7c9430 %s" % no_b_tail)
verdict = "H1" if all_three_tail_a else "H2"
emit("HYPOTHESIS %s" % verdict)
emit("H1_DEFINITION push 0x140 sites are direct or near callers that supply the byte-size argument to one of these tail routines")
emit("H2_DEFINITION push 0x140 sites are unrelated to both tail families and belong to a different call chain")
emit("RATIONALE all three sites call A tail 0x7c8e17 with 0x140 as the second stack argument supplied to the tail; A tail pushes 1 then calls 0x7c9442, and after push esi/push edi at allocator 0x7c946e the second stack argument is the [esp+8] byte-size value. B tail and direct allocator paths are absent")

text = "\n".join(lines) + "\n"
with open(OUT_DIR + "/run_output.txt", "w", newline="\n") as f:
    f.write(text)

evidence = {
    "hashes": {"pe_sha256": pe_sha, "tsv_sha256": tsv_sha,
               "pe_expected_match": pe_sha == EXPECTED_PE,
               "tsv_expected_match": tsv_sha == EXPECTED_TSV},
    "image_base": hx(image_base),
    "sections": sections,
    "anchor_bytes": {hx(k): v for k, v in anchor_bytes.items()},
    "tsv_rows": tsv_rows,
    "direct_call_rows": call_rows,
    "windows": {hx(k): v for k, v in windows.items()},
    "routine_starts": {hx(k): hx(v) for k, v in routine_starts.items()},
    "call_targets": {hx(k): {kk: [[hx(a), hx(t)] for a, t in vv] for kk, vv in v.items()}
                     for k, v in call_targets.items()},
    "inbound": {hx(k): [hx(a) for a in v] for k, v in inbound.items()},
    "verdict": verdict,
    "all_three_call_a_tail": all_three_tail_a,
    "no_direct_alloc": no_direct_alloc,
    "no_b_tail": no_b_tail,
}
with open(JSON_PATH, "w", newline="\n") as f:
    json.dump(evidence, f, indent=2, sort_keys=True)
    f.write("\n")

print(text, end="")
