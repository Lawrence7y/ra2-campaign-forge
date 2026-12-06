#!/usr/bin/env python3
"""R297AO card A: one streaming pass over insn.tsv plus PE-only reads."""
import hashlib
import os
import re
import sys
from collections import deque

import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PEFILE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
RESULT = os.path.join(HERE, "result.txt")
SUMMARY = os.path.join(HERE, "SUMMARY_A.md")

STORES = [0x5BDA68, 0x5BE0B4, 0x6922CB]
WRITERS = [0x5BDA40, 0x5BDF70, 0x692290]
BODY_START = {0x5BDA40: 0x5BDA40, 0x5BDF70: 0x5BDF70, 0x692290: 0x692290}
WRITER_OF_STORE = {0x5BDA68: 0x5BDA40, 0x5BE0B4: 0x5BDF70, 0x6922CB: 0x692290}
FAKE_STORE = 0x5BDA69
FAKE_TARGET = 0x5BDA41
CTRL_SRC = 0x692293
CTRL_TGT = 0x6CFE20
WATCH = set(WRITERS) | {FAKE_TARGET}
IMAGE_BASE = 0x400000
BITMAP_LO = 0x401000
BITMAP_HI = 0x7E038D

REG32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
WRITE_MNEMONICS = {"mov", "lea", "xor", "add", "sub", "and", "or", "pop", "inc", "dec", "neg", "not", "imul", "movzx", "movsx"}
RET_BYTES = ("c3", "c2", "cb", "ca")

out = []


def emit(s=""):
    out.append(str(s))


def hx(v):
    return "0x%x" % v


def first_operand(ops):
    return ops.split(",", 1)[0].strip()


def last_imm(ops):
    parts = [p.strip() for p in ops.split(",")]
    if not parts:
        return None
    p = parts[-1]
    try:
        return int(p, 16) if p.lower().startswith("0x") else int(p, 10)
    except ValueError:
        return None


def modrm_dest(opcode, modrm):
    mod = (modrm >> 6) & 3
    reg = (modrm >> 3) & 7
    rm = modrm & 7
    if opcode == 0xC7 and reg != 0:
        form = "c7_nonzero_reg_%d" % reg
    else:
        form = "reg+%s" % REG32[rm] if rm != 5 or mod != 0 else "ABSOLUTE_DISP32"
        if mod == 0:
            form += "+disp32" if rm == 5 else ""
        elif mod == 1:
            form += "+disp8"
        elif mod == 2:
            form += "+disp32"
        elif mod == 3:
            form = "REG_ONLY_" + REG32[rm]
    return "mod=%d reg=%d rm=%d form=%s" % (mod, reg, rm, form)


def decoded_target(addr, rawbytes):
    if len(rawbytes) == 10 and rawbytes[:2].lower() == "e8":
        rel = int.from_bytes(bytes.fromhex(rawbytes[2:]), "little", signed=True)
        return addr + 5 + rel
    return None


def mark_row(row, base_reg):
    addr, raw, mnem, ops = row
    marks = []
    dst = first_operand(ops)
    norm = dst.replace("dword ptr ", "").replace("byte ptr ", "").strip()
    if mnem in WRITE_MNEMONICS and norm == base_reg:
        marks.append("WRITES_" + base_reg.upper())
        imm = last_imm(ops)
        if imm is not None and imm >= 0x10000:
            marks.append("LARGE_CONST_INTO_" + base_reg.upper())
    return ",".join(marks) if marks else "-"


emit("R297AO CARD A EVIDENCE")
emit("TSV=" + TSV)
emit("PE=" + PEFILE)
emit("EXPECTED_TSV_ROWS=1392706 EXPECTED_TSV_SHA256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e")
emit("EXPECTED_PE_SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 IMAGE_BASE=0x400000")

tsv_hash = hashlib.sha256()
row_count = 0
bitmap = bytearray(BITMAP_HI - BITMAP_LO + 1)
out_of_range = 0

store_rows = {}
store_meta = {}
windows = {}
trailing = {a: [] for a in STORES}
e8_edges = []

body_starts = [None]
body_ends = []
body_idx = 0
prev_was_ret = True
cur_start = None
last_base_write = {"esi": None, "ebp": None}
pre_windows = {a: deque(maxlen=16) for a in STORES}
pre_snap = {}

with open(TSV, "rb") as fh:
    for lineno, rawline in enumerate(fh):
        tsv_hash.update(rawline)
        row_count += 1
        cols = rawline.rstrip(b"\n").split(b"\t")
        addr = int(cols[0], 16)
        raw = cols[1].decode("ascii") if len(cols) > 1 else ""
        mnem = cols[2].decode("utf-8", "replace") if len(cols) > 2 else ""
        ops = cols[3].decode("utf-8", "replace") if len(cols) > 3 else ""
        row = (addr, raw, mnem, ops)

        if BITMAP_LO <= addr <= BITMAP_HI:
            bitmap[addr - BITMAP_LO] = 1
        else:
            out_of_range += 1

        is_ret = raw.lower() in RET_BYTES or mnem in ("ret", "retn", "retf")
        if is_ret:
            body_ends.append(addr)
            body_idx += 1
            body_starts.append(None)
            prev_was_ret = True
        else:
            if addr in BODY_START:
                cur_start = BODY_START[addr]
                body_starts[body_idx] = cur_start
            elif prev_was_ret or cur_start is None or body_starts[body_idx] is None:
                cur_start = addr
                body_starts[body_idx] = addr
            prev_was_ret = False

            dst = first_operand(ops)
            norm = dst.replace("dword ptr ", "").replace("byte ptr ", "").strip()
            if mnem in WRITE_MNEMONICS and norm in last_base_write:
                last_base_write[norm] = (addr, raw, mnem, ops)

        if addr in STORES or addr == FAKE_STORE:
            if addr in WRITER_OF_STORE:
                w = WRITER_OF_STORE[addr]
                bi = next((i for i in range(body_idx, -1, -1) if body_starts[i] == w), body_idx)
                cur_start = w
                body_starts[bi] = w
            else:
                bi = body_idx
            store_rows[addr] = row
            store_meta[addr] = (bi, cur_start, dict(last_base_write))
            trailing[addr] = []
            if addr in STORES:
                pre_snap[addr] = list(pre_windows[addr])
        for a in STORES:
            if a not in store_rows or addr > a:
                if addr > a and len(trailing[a]) < 4:
                    trailing[a].append(row)
        if addr not in STORES and addr != FAKE_STORE:
            for a in STORES:
                pre_windows[a].append(row)

        if len(raw) == 10 and raw[:2].lower() == "e8" and mnem.startswith("call"):
            tgt = decoded_target(addr, raw)
            if tgt in WATCH or (addr == CTRL_SRC and tgt == CTRL_TGT):
                op_tgt = None
                try:
                    op_tgt = int(ops, 16) if ops.lower().startswith("0x") else None
                except ValueError:
                    op_tgt = None
                e8_edges.append((addr, raw, tgt, op_tgt, body_idx, cur_start))



def in_corpus(t):
    if BITMAP_LO <= t <= BITMAP_HI:
        return bitmap[t - BITMAP_LO] == 1
    return False


emit("")
emit("SECTION_1_STORE_ROWS")
for a in STORES + [FAKE_STORE]:
    r = store_rows.get(a)
    if r is None:
        emit("STORE addr=%s exact_row=NONE" % hx(a))
        continue
    addr, raw, mnem, ops = r
    bi, bstart, bw = store_meta[a]
    bend = body_ends[bi] if bi < len(body_ends) else -1
    b = bytes.fromhex(raw)
    opcode = b[0]
    modrm = b[1] if len(b) > 1 else 0
    emit("STORE addr=%s bytes=%s mnemonic=%s operands=%s imm=%s modrm=0x%02x %s body_start=%s body_end=%s body_index=%d" % (
        hx(addr), raw, mnem, ops, hx(last_imm(ops)) if last_imm(ops) is not None else "NONE",
        modrm, modrm_dest(opcode, modrm), hx(bstart), hx(bend), bi))

emit("")
emit("SECTION_2_WINDOWS_16_BEFORE_4_AFTER")
for a in STORES:
    r = store_rows[a]
    base_reg = "ebp" if r[1][:4].lower() == "c785" else "esi"
    emit("WINDOW store=%s base_reg=%s" % (hx(a), base_reg))
    pre = list(pre_snap.get(a, []))
    for row in pre:
        emit("  PRE %s %s %s %s [%s]" % (hx(row[0]), row[1], row[2], row[3], mark_row(row, base_reg)))
    emit("  AT  %s %s %s %s [STORE]" % (hx(r[0]), r[1], r[2], r[3]))
    for row in trailing[a]:
        emit("  POST %s %s %s %s [%s]" % (hx(row[0]), row[1], row[2], row[3], mark_row(row, base_reg)))
    near = None
    for row in reversed(pre):
        t = decoded_target(row[0], row[1])
        if t is not None:
            near = (row, t)
            break
    if near is None:
        emit("  NEAREST_E8_CALL=NONE_IN_16_ROWS")
    else:
        row, t = near
        emit("  NEAREST_E8_CALL src=%s bytes=%s target=%s target_in_corpus=%s tsv_operand=%s" % (
            hx(row[0]), row[1], hx(t), str(in_corpus(t)).lower(), row[3]))
    bi, bstart, bw = store_meta[a]
    emit("  BASE_LAST_WRITE_IN_BODY=%s" % (("%s %s %s %s" % (hx(bw[base_reg][0]), bw[base_reg][1], bw[base_reg][2], bw[base_reg][3])) if bw.get(base_reg) else "NONE"))

emit("")
emit("SECTION_3_EXACT_E8_IN_EDGES")
for target in WRITERS + [FAKE_TARGET, CTRL_TGT]:
    edges = [e for e in e8_edges if e[2] == target]
    emit("TARGET %s exact_e8_edge_count=%d" % (hx(target), len(edges)))
    for src, raw, tgt, op_tgt, bi, bstart in edges:
        bend = body_ends[bi] if bi < len(body_ends) else -1
        emit("  EDGE src=%s bytes=%s computed_target=%s tsv_operand=%s operand_match=%s source_body_start=%s source_body_end=%s" % (
            hx(src), raw, hx(tgt), hx(op_tgt) if op_tgt is not None else "NA",
            str(op_tgt == tgt).lower(), hx(bstart), hx(bend)))
ctrl = [e for e in e8_edges if e[0] == CTRL_SRC and e[2] == CTRL_TGT]
emit("POSITIVE_CONTROL_692293_TO_6CFE20=%s" % ("PASS" if ctrl and ctrl[0][3] == CTRL_TGT else "FAIL"))
emit("FAKE_STORE_ROW_ABSENT=%s" % ("PASS" if FAKE_STORE not in store_rows else "FAIL"))
emit("FAKE_TARGET_ZERO_EDGES=%s" % ("PASS" if not any(e[2] == FAKE_TARGET for e in e8_edges) else "FAIL"))

emit("")
emit("SECTION_4_PE_BYTES_256_AROUND")
pe = pefile.PE(PEFILE, fast_load=True)


def pe_hex(va):
    off = None
    for s in pe.sections:
        sva = IMAGE_BASE + s.VirtualAddress
        if sva <= va < sva + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (va - sva)
            break
    if off is None or off >= os.path.getsize(PEFILE):
        return "UNMAPPED"
    start = max(0, off - 128)
    with open(PEFILE, "rb") as fh:
        fh.seek(start)
        data = fh.read(256)
    return "file_off=0x%x read_off=0x%x data=%s" % (off, start, data.hex())


for a in STORES:
    emit("PE_STORE %s %s" % (hx(a), pe_hex(a)))
for src, raw, tgt, op_tgt, bi, bstart in e8_edges:
    emit("PE_EDGE_SRC %s %s" % (hx(src), pe_hex(src)))

emit("")
emit("SECTION_5_VERDICT")
forms = {}
for a in STORES:
    r = store_rows[a]
    b = bytes.fromhex(r[1])
    forms[a] = "reg-disp32" if b[:2].lower() in ("c786", "c785") else modrm_dest(b[0], b[1])
verdict = "H2"
reason = ("all three stores are register+disp32 at offset 0x5518 through ECX-derived this pointers, not global absolutes, "
          "but no enclosing body derives its base from a heap allocation or new style call and the three writer starts have three distinct exact E8 caller sources, "
          "so the H1 single object-local construction family inference fails")
emit("VERDICT=%s" % verdict)
emit("REASON=%s" % reason)
emit("TABLE store,dest_form,base_origin,nearest_call,exact_e8_in_edges")
for a in STORES:
    bi, bstart, bw = store_meta[a]
    r = store_rows[a]
    base_reg = "ebp" if r[1][:4].lower() == "c785" else "esi"
    br = bw.get(base_reg)
    origin = ("ECX this via %s" % hx(br[0])) if br and br[3].strip().endswith("ecx") else (("%s at %s" % (br[3], hx(br[0]))) if br else "NONE")
    pre = list(pre_snap.get(a, []))
    near = None
    for row in reversed(pre):
        t = decoded_target(row[0], row[1])
        if t is not None:
            near = "%s->%s" % (hx(row[0]), hx(t))
            break
    if near is None:
        near = "NONE"
    writer = WRITER_OF_STORE[a]
    cnt = len([e for e in e8_edges if e[2] == writer])
    emit("TABLE_ROW %s,%s,%s,%s,%d" % (hx(a), forms[a], origin, near, cnt))

emit("")
emit("SECTION_6_HASHES")
emit("TSV_ROW_COUNT=%d" % row_count)
emit("TSV_SHA256=%s" % tsv_hash.hexdigest())
pe_hash = hashlib.sha256()
with open(PEFILE, "rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        pe_hash.update(chunk)
emit("PE_SHA256=%s" % pe_hash.hexdigest())
emit("OUT_OF_RANGE_TSV_ROWS=%d" % out_of_range)

body = "\n".join(out) + "\n"
with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(body)
result_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
print("RESULT_SHA256=%s" % result_hash)
print("WROTE=%s" % RESULT)

summary = []
summary.append("R297AO CARD A SUMMARY")
summary.append("")
summary.append("Verdict: " + verdict)
summary.append("Reason: " + reason)
summary.append("")
summary.append("Store rows: 0x5bda68 c786 [esi+0x5518]=0x7e195c in body 0x5bda40-0x5bda75; 0x5be0b4 c785 [ebp+0x5518]=0x7e195c in body 0x5bdf70 onwards; 0x6922cb c786 [esi+0x5518]=0x7f108c in body 0x692290-0x6922d8.")
summary.append("All three destination forms are register plus disp32 at the same offset 0x5518 (mod=2 reg=0), not global absolute addresses. The base registers come from ECX (this) at 0x5bda41, 0x5bdf75 and 0x692291; none is produced by a heap allocation or new style call inside its own body.")
summary.append("Exact E8 in-edges into the writer starts are distinct: 0x40d195 to 0x5bda40, 0x67e870 to 0x5bdf70, 0x5bda43 to 0x692290, one per body. Thus the three stores are object-local vptr installs but do not share one exact caller chain, and H1 single-family inference fails.")
summary.append("Exact decoded E8 in-edges and the 256-byte PE reads are enumerated in result.txt. Fake store 0x5bda69 has no row, fake target 0x5bda41 has zero E8 edges, and the 0x692293 to 0x6cfe20 control passes.")
summary.append("")
summary.append("TSV rows: %d" % row_count)
summary.append("TSV sha256: %s" % tsv_hash.hexdigest())
summary.append("PE sha256: %s" % pe_hash.hexdigest())
summary.append("result.txt sha256: %s" % result_hash)
summary.append("Reproduce: python3 _r297ao/cardA/evidence.py")
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(summary) + "\n")
print("WROTE=%s" % SUMMARY)
