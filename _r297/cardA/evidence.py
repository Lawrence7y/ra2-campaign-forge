#!/usr/bin/env python3
# R297 Card A - evidence collector (single streaming pass over insn.tsv)
import hashlib, struct, os

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r297/cardA/result.txt"
SLOT = "0xb782c8"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706

lines = []
def emit(s=""):
    lines.append(str(s))

# ---- hash inputs ----
h_tsv = hashlib.sha256()
h_pe = hashlib.sha256()
with open(TSV, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h_tsv.update(chunk)
with open(PE, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h_pe.update(chunk)
tsv_sha = h_tsv.hexdigest()
pe_sha = h_pe.hexdigest()

# ---- single streaming pass over TSV ----
rows = []
refs = []
rowcount = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        rowcount += 1
        rows.append(line.rstrip("\n"))
        if SLOT.lower() in line.lower():
            refs.append((rowcount, line.rstrip("\n")))

# classify refs
# TSV row format: addr\tbytes\tmnemonic\toperands  (4 fields; no lineno column)
def classify(row):
    parts = row.split("\t")
    if len(parts) < 4:
        return "UNKNOWN", parts
    op = parts[3]
    mnem = parts[2].strip()
    if SLOT in op:
        if mnem.startswith("mov") and op.strip().startswith("dword ptr ["):
            return "WRITE", parts
        if "[" in op and "]" in op:
            return "READ", parts
        return "IMM_OR_DISP", parts
    return "UNKNOWN", parts

classified = [(n, r, classify(r)[0]) for (n, r) in refs]

emit("=== TSV_SHA256 ===")
emit(tsv_sha)
emit("=== TSV_ROWS ===")
emit(str(rowcount))
emit("=== PE_SHA256 ===")
emit(pe_sha)
emit("=== SLOT_REFERENCES ===")
emit("lineno\t" + "line")
for n, r in refs:
    emit(f"{n}\t{r}")
emit("=== SLOT_CLASSIFICATION ===")
for n, r, c in classified:
    emit(f"{n}\t{c}\t{r}")

# windows around writer rows
writer_lines = [n for n, r, c in classified if c == "WRITE"]
emit("=== WRITER_WINDOWS ===")
for wl in writer_lines:
    i = wl - 1
    lo = max(0, i - 12)
    hi = min(len(rows), i + 13)
    emit(f"--- window for writer line {wl} ---")
    for j in range(lo, hi):
        emit(f"{j+1}\t{'W' if j==i else ' '}\t{rows[j]}")

# locate function body starting at 0x7d06e8: stream forward until first ret
body_start = 0x7d06e8
body_rows = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    started = False
    for j, line in enumerate(f, 1):
        r = line.rstrip("\n")
        p = r.split("\t")
        if len(p) < 3:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        if a == body_start:
            started = True
        if started:
            body_rows.append((j, r))
            if p[2].strip().startswith("ret"):
                break
emit("=== FUNC_7d06e8_BODY ===")
for n, r in body_rows:
    emit(f"{n}\t{r}")

# find indirect call eax (call eax) in body and emit 20-row window
call_rows = []
for j, r in enumerate(rows):
    p = r.split("\t")
    if len(p) >= 4:
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        if body_start <= a < body_start + 0x100 and p[2].strip() == "call" and "eax" in p[3].lower():
            call_rows.append(j+1)
emit("=== INDIRECT_CALL_WINDOW ===")
for cl in call_rows:
    i = cl - 1
    lo = max(0, i - 10)
    hi = min(len(rows), i + 11)
    emit(f"--- indirect call at line {cl} ---")
    for j in range(lo, hi):
        emit(f"{j+1}\t{'C' if j==i else ' '}\t{rows[j]}")

# writer sites: resolve value source; enumerate direct call targets; ebx audit of writer function
emit("=== WRITER_VALUE_SOURCE ===")
writer_funcs = []
for wl in writer_lines:
    i = wl - 1
    emit(f"--- writer line {wl} ---")
    for j in range(max(0, i-12), i):
        emit(f"{j+1}\t{rows[j]}")

# find enclosing function for each writer (prev ret -> next ret), list ebx writes/calls, direct call targets
emit("=== WRITER_FUNCTION_EBX_AUDIT ===")
all_direct_targets = []
for wl in writer_lines:
    i = wl - 1
    s = i
    while s > 0 and rows[s-1].split("\t")[2].strip().startswith("ret") == False:
        s -= 1
    e = i
    while e < len(rows)-1 and rows[e].split("\t")[2].strip().startswith("ret") == False:
        e += 1
    emit(f"--- writer line {wl}: func {rows[s].split(chr(9))[0]}..{rows[e].split(chr(9))[0]} ---")
    ebx_events = []
    for j in range(s, e+1):
        p = rows[j].split("\t")
        mnem = p[2].strip()
        ops = p[3] if len(p) > 3 else ""
        if "ebx" in ops.lower():
            ebx_events.append((p[0], mnem, ops))
        if mnem == "call" and ops.lower().startswith("0x"):
            all_direct_targets.append(ops.strip().lower().lstrip("0x"))
    emit("EBX_EVENTS\t" + ("NONE" if not ebx_events else ""))
    for a, m, o in ebx_events:
        emit(f"{a}\t{m}\t{o}")

# For each direct call target in writer functions, emit prologue and all ebx writes up to first ret (<=256 insns)
emit("=== WRITER_CALLEE_EBX_AUDIT ===")
seen = set()
for ta in all_direct_targets:
    if ta in seen:
        continue
    seen.add(ta)
    idxs = [i for i, r in enumerate(rows) if r.split("\t")[0].lower() == ta]
    if not idxs:
        emit(f"--- target 0x{ta}: NOT_FOUND ---")
        continue
    si = idxs[0]
    emit(f"--- target 0x{ta} ---")
    count = 0
    for j in range(si, min(si+256, len(rows))):
        p = rows[j].split("\t")
        emit(f"{j+1}\t{rows[j]}")
        count += 1
        if p[2].strip().startswith("ret"):
            break
    emit(f"INSNS_EMITTED\t{count}")

# PE byte reads at writer addresses + indirect call address, 16 bytes each
emit("=== PE_BYTES ===")
text_rva = 0x1000
text_off = 0x1000
def va_to_off(va):
    return (va - 0x400000) - text_rva + text_off
targets = []
for n, r, c in classified:
    if c == "WRITE":
        p = r.split("\t")
        targets.append((p[0], "writer"))
# indirect call address(es)
for j, r in enumerate(rows):
    p = r.split("\t")
    if len(p) >= 4:
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        if body_start <= a < body_start + 0x100 and p[2].strip() == "call" and "eax" in p[3].lower():
            targets.append((p[0], "indirect_call"))
with open(PE, "rb") as f:
    for va, tag in targets:
        off = va_to_off(int(va, 16))
        f.seek(off)
        b = f.read(16)
        emit(f"{va}\t{tag}\t{b.hex()}")
        # negative control: offset+1
        f.seek(off + 1)
        b1 = f.read(16)
        emit(f"{va}\t{tag}_plus1_NEGCTL\t{b1.hex()}")

# controls summary
emit("=== CONTROLS ===")
emit(f"TSV_SHA_MATCH\t{1 if tsv_sha==EXP_TSV else 0}")
emit(f"TSV_ROWS_MATCH\t{1 if rowcount==EXP_ROWS else 0}")
emit(f"PE_SHA_MATCH\t{1 if pe_sha==EXP_PE else 0}")
load_near = any("7d06e8" in r and "mov" in r and SLOT in r for n, r in refs)
emit(f"LOAD_NEAR_INDIRECT_CALL\t{1 if load_near else 0}")
# positive control: at least one decoded row references slot outside the 0x7d06e8 body
body_addrs = set(int(r.split("\t")[0], 16) for j, r in body_rows if len(r.split("\t")) >= 1)
outside = False
for n, r, c in classified:
    p = r.split("\t")
    try:
        a = int(p[0], 16)
    except ValueError:
        continue
    if a not in body_addrs and not (body_start <= a < body_start + 0x100):
        outside = True
        break
emit(f"REF_OUTSIDE_WRITER_SET\t{1 if outside else 0}")
emit(f"WRITER_COUNT\t{len(writer_lines)}")

result = "\n".join(lines) + "\n"
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(result)
print("result_sha256=" + hashlib.sha256(result.encode()).hexdigest())
print("lines=" + str(len(lines)))
print("writers=" + str(len(writer_lines)))
print("refs=" + str(len(refs)))
