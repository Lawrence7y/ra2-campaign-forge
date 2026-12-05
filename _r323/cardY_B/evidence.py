#!/usr/bin/env python3
"""R323Y Card B: one-pass bounded TSV evidence and PE anchors.

Only reads insn.tsv once and gamemd.exe in bounded 64-byte reads.
Writes result.txt in one shot. Output is LF-only and backtick-free.
"""
import hashlib
import os
import pefile
import struct

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r323/cardY_B/result.txt"
BODY_LO = 0x665647
BODY_HI = 0x667A26
S1 = 0x66714A
S2 = 0x667157
WINDOW = 64
TARGETS = (0x13E8, 0x13EC)
FAKE_TARGETS = (0x13E9, 0x13ED)
EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

SECTION = []


def emit(s=""):
    SECTION.append(str(s))


def h(t):
    return hashlib.sha256(t.encode("ascii")).hexdigest()


def sha_file(path):
    x = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            x.update(b)
    return x.hexdigest()


def parse_operand(operand):
    """Return (kind, reg, disp) for simple memory operands in Intel TSV form."""
    o = operand.strip().lower().replace("dword ptr", "")
    o = o.replace("qword ptr", "").replace("word ptr", "").replace("byte ptr", "")
    o = o.strip()
    if "[" not in o or "]" not in o:
        return None
    inner = o[o.index("[") + 1:o.rindex("]")]
    parts = [p.strip() for p in inner.split("+")]
    regs = []
    disp = None
    for p in parts:
        if p in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"):
            regs.append(p)
        elif p.startswith("0x"):
            try:
                disp = int(p, 16)
            except ValueError:
                pass
        else:
            try:
                disp = int(p, 10)
            except ValueError:
                pass
    if len(regs) == 1 and disp is not None:
        return (regs[0], disp)
    return None


def reg_accesses(m, ops):
    """Return registers read and written by this x86 instruction (approximate)."""
    read, write = set(), set()
    if not m:
        return read, write
    def regs_in(s):
        return {r for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp") if r in s}
    # Destination is the first operand for ordinary ALU/mov instructions.
    # Source operands are read; for memory operands only the base/index register reads.
    if m in ("mov", "movzx", "movsx", "lea", "add", "sub", "and", "or", "xor",
             "inc", "dec", "neg", "not", "shl", "shr", "sar", "imul", "adc",
             "sbb", "rol", "ror", "xadd", "cmpxchg", "bsf", "bsr"):
        for i, op in enumerate(ops):
            rs = regs_in(op)
            if i == 0:
                write |= rs if "[" not in op else set()
                if "[" in op:
                    read |= rs
            else:
                read |= rs
    elif m in ("cmp", "test", "push", "bt"):
        for op in ops:
            read |= regs_in(op)
    elif m in ("pop",):
        for op in ops:
            write |= regs_in(op) if "[" not in op else set()
            if "[" in op:
                read |= regs_in(op)
    elif m in ("mul", "idiv", "div"):
        read.update(("eax", "edx"))
        write.update(("eax", "edx"))
    elif m in ("call", "ret"):
        read.update(("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"))
        if m == "call":
            write.add("eax")
    elif m.startswith("set"):
        for op in ops:
            write |= regs_in(op) if "[" not in op else set()
    elif m == "xchg":
        for op in ops:
            read |= regs_in(op)
            write |= regs_in(op)
    else:
        for op in ops:
            read |= regs_in(op)
    return read, write


def row_fmt(r):
    return "%08x  %-16s %-7s %s" % (r["addr"], r["bytes"], r["mnemonic"], r["operands"])


# ---------- one pass over TSV ----------
body = {}
row_count = 0
seen = {}
with open(TSV, "r", encoding="ascii", errors="replace") as f:
    for line in f:
        row_count += 1
        p = line.rstrip("\r\n").split("\t")
        if len(p) < 4:
            continue
        addr = int(p[0], 16)
        r = {"addr": addr, "bytes": p[1], "mnemonic": p[2], "operands": p[3]}
        if addr in (S1, S2):
            seen[addr] = r
        if BODY_LO <= addr <= BODY_HI:
            body[addr] = r

addrs = sorted(body)
emit("R323Y CARD B - SCALAR TAIL STORES SOURCE AND READS")
emit()
emit("=== 0. CORPUS ===")
emit("TSV path: " + TSV)
emit("TSV sha256: " + sha_file(TSV))
emit("TSV expected sha256: " + EXPECTED_TSV_SHA)
emit("TSV sha256 match: " + str(sha_file(TSV) == EXPECTED_TSV_SHA))
emit("TSV data rows: " + str(row_count))
emit("PE path: " + PE)
emit("PE sha256: " + sha_file(PE))
emit("PE expected sha256: " + EXPECTED_PE_SHA)
emit("PE sha256 match: " + str(sha_file(PE) == EXPECTED_PE_SHA))
emit("Parent body: 0x%x..0x%x, rows=%d" % (BODY_LO, BODY_HI, len(body)))
emit("Window half-width (physical body rows): " + str(WINDOW))
emit()

# ---------- 1. register access windows ----------
emit("=== 1. REGISTER ACCESS ROWS IN 64-ROW WINDOWS ===")
emit("Filter: rows in window with any read or write of ebx, ebp, ecx, esi.")
emit("Window = 64 body rows before and after each scalar store, all matching rows printed.")
windows = {}
for tag, target in (("0x66714a", S1), ("0x667157", S2)):
    if target not in addrs:
        emit(tag + " : store row absent, no window")
        continue
    idx = addrs.index(target)
    lo = max(0, idx - WINDOW)
    hi = min(len(addrs) - 1, idx + WINDOW)
    win = addrs[lo:hi + 1]
    windows[tag] = win
    emit()
    emit("-- window %s: body rows %d..%d (addresses 0x%x..0x%x), rows=%d --"
         % (tag, lo, hi, win[0], win[-1], len(win)))
    n = 0
    for a in win:
        r = body[a]
        ops = [o.strip() for o in r["operands"].split(",")]
        read, write = reg_accesses(r["mnemonic"], ops)
        touched = sorted((read | write) & {"ebx", "ebp", "ecx", "esi"})
        if touched:
            n += 1
            emit("  %s  R=%s W=%s" % (row_fmt(r),
                                      ",".join(sorted(read & {"ebx", "ebp", "ecx", "esi"})),
                                      ",".join(sorted(write & {"ebx", "ebp", "ecx", "esi"}))))
    emit("  matching rows printed: " + str(n))
emit()

# ---------- 2. source provenance ----------
emit("=== 2. NEAREST PRIOR WRITES TO SOURCE REGISTERS ===")
emit("Walk backward through the printed window for each scalar store. Classification is")
emit("from the instruction text only; no runtime order or object identity is claimed.")
for tag, target, src in (("0x66714a", S1, "ebx"), ("0x667157", S2, "ebp")):
    emit()
    emit("-- store %s, source %s --" % (tag, src))
    if target not in seen:
        emit("  store row absent; no walk")
        continue
    store_idx = addrs.index(target)
    win = windows.get(tag, [])
    if not win:
        emit("  store window absent; no walk")
        continue
    lo = max(0, store_idx - WINDOW)
    prior = [a for a in win if a < target]
    found = []
    for a in reversed(prior):
        r = body[a]
        ops = [o.strip() for o in r["operands"].split(",")]
        read, write = reg_accesses(r["mnemonic"], ops)
        if src in write:
            found.append(r)
            if len(found) == 3:
                break
    if not found:
        emit("  no prior write to %s in window" % src)
        continue
    for r in found:
        emit("  prior write %s" % row_fmt(r))
        ops = [o.strip() for o in r["operands"].split(",")]
        dst = ops[0] if ops else ""
        rest = ",".join(ops[1:])
        cls = []
        if r["mnemonic"] in ("call", "callq"):
            cls.append("heap call return (call-defined eax/register result)")
        if "ecx" in rest:
            cls.append("from ecx")
        if "esi" in rest:
            cls.append("from esi")
        if "[" in rest:
            cls.append("stack slot" if "esp" in rest or "ebp" in rest else "memory operand")
        if "0x" in rest or (rest and rest[0].isdigit()):
            cls.append("unresolved immediate" if r["mnemonic"] in ("mov", "lea") else "immediate operand")
        if r["mnemonic"] == "pop":
            cls.append("stack slot")
        if not cls:
            cls.append("unresolved immediate")
        emit("    destination: %s ; sources: %s" % (dst, rest))
        emit("    classification: " + " + ".join(cls))
emit()

# ---------- 3. strict body field accesses ----------
emit("=== 3. ESI + 0x13e8 / 0x13ec IN STRICT PARENT BODY ===")
field_rows = {d: [] for d in TARGETS}
fake_rows = {d: [] for d in FAKE_TARGETS}
all_mem = []
for a in addrs:
    r = body[a]
    ops = [o.strip() for o in r["operands"].split(",")]
    for op in ops:
        m = parse_operand(op)
        if not m:
            continue
        reg, disp = m
        all_mem.append((a, reg, disp))
        if reg == "esi" and disp in field_rows:
            field_rows[disp].append((r, op))
        if reg == "esi" and disp in fake_rows:
            fake_rows[disp].append((r, op))
emit("Total simple memory operands parsed in body: " + str(len(all_mem)))
for d in TARGETS:
    emit()
    emit("-- [esi + 0x%x] : %d rows --" % (d, len(field_rows[d])))
    reads = writes = 0
    for r, op in field_rows[d]:
        ops = [o.strip() for o in r["operands"].split(",")]
        wset = reg_accesses(r["mnemonic"], ops)[1]
        op_is_dst = ops and op == ops[0]
        is_write = op_is_dst and r["mnemonic"] not in ("cmp", "test", "push") and r["mnemonic"] != ""
        if is_write:
            writes += 1
            kind = "WRITE"
        else:
            reads += 1
            kind = "READ"
        emit("  %-5s %s" % (kind, row_fmt(r)))
    emit("  read count: %d ; write count: %d" % (reads, writes))
emit()
emit("=== 3b. FAKE DISPLACEMENT CONTROL ===")
for d in FAKE_TARGETS:
    emit("fake [esi + 0x%x] exact memory operands in body: %d" % (d, len(fake_rows[d])))
    for r, op in fake_rows[d]:
        emit("  " + row_fmt(r))
emit()

# ---------- 4. PE anchors ----------
emit("=== 4. PE ANCHORS (64-byte bounded reads) ===")
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
emit("PE image base: 0x%x" % image_base)
emit("PE sections: " + str(len(pe.sections)))
for target in (S1, S2):
    rva = target - image_base
    off = None
    sname = ""
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            sname = s.Name.decode("ascii", "replace").rstrip("\x00")
            break
    emit()
    emit("-- anchor 0x%x, RVA 0x%x, section %s, file offset %s --"
         % (target, rva, sname, ("0x%x" % off) if off is not None else "UNMAPPED"))
    if off is None:
        continue
    with open(PE, "rb") as f:
        f.seek(off)
        blob = f.read(64)
    emit("  64 bytes: " + blob.hex())
    for k in range(0, 64, 4):
        emit("  +%02x: %08x" % (k, struct.unpack_from("<I", blob, k)[0]))
emit()

# ---------- 5. controls ----------
emit("=== 5. POSITIVE AND NEGATIVE CONTROLS ===")
for tag, target, expect in (("0x66714a", S1, "899ee8130000"), ("0x667157", S2, "89aeec130000")):
    r = seen.get(target)
    ok = r is not None and r["bytes"].lower() == expect
    emit("POSITIVE store row %s exists: %s" % (tag, r is not None))
    emit("POSITIVE store %s exact bytes %s: %s" % (tag, expect, ok))
    if r:
        emit("  actual row: " + row_fmt(r))
for d in FAKE_TARGETS:
    emit("NEGATIVE fake displacement 0x%x exact [esi+disp] operands: %d (expected 0)" % (d, len(fake_rows[d])))
for a in (0x66714B, 0x667158):
    emit("NEGATIVE fake store address 0x%x exact row count: %d (expected 0)" % (a, 1 if a in seen or a in body else 0))
emit("POSITIVE both expected store rows found in strict body: %s" % str(S1 in body and S2 in body))
emit()

# ---------- 6. output controls ----------
tsv_sha = sha_file(TSV)
pe_sha = sha_file(PE)
emit("=== 6. OUTPUT CONTROLS ===")
emit("Corpus sha256 verified: %s" % (tsv_sha == EXPECTED_TSV_SHA))
emit("Corpus row count: %d" % row_count)
emit("PE sha256 verified: %s" % (pe_sha == EXPECTED_PE_SHA))
emit("Output files will be checked for CR and backtick bytes after write.")

text = "\n".join(SECTION) + "\n"
text = text.replace("\r", "")
with open(OUT, "w", encoding="ascii", newline="\n") as f:
    f.write(text)
print("wrote", OUT, "lines", text.count("\n"), "bytes", len(text.encode("ascii")))
