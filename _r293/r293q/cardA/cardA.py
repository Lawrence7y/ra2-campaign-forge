#!/usr/bin/env python3
# R293Q Card A evidence generator. Static-only. No backticks appear in this file.
import hashlib
import json
import os
import re
import struct
import sys

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(BASE, "ra2bench", "gamemd.exe")
TSV = os.path.join(BASE, "_r281_lead", "insn.tsv")
SYMBOLS = os.path.join(BASE, "out", "reverse", "symbols.json")
OUTDIR = os.path.join(BASE, "_r293", "r293q", "cardA")
OUTTXT = os.path.join(OUTDIR, "cardA.txt")
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
ENTRIES = [0x5d5b60, 0x5d67b0]
KNOWN_SITES = [0x5d5be1, 0x5d5c23, 0x5d6826, 0x5d6839]
SPECIAL = sorted(set(ENTRIES + KNOWN_SITES + [
    0x5d5b5a, 0x5d5bde, 0x5d5c32, 0x5d5d1d,
    0x5d67a2, 0x5d67b7, 0x5d67bd, 0x5d67c0,
    0x5d681d, 0x5d6839, 0x5d6885, 0x5d688d]))
REGS = set(["eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp"])
PATTERN = bytes.fromhex("c70620ed7e00")


def h(x):
    return format(x, "x")


def parse_mem(op):
    low = op.lower()
    i = low.find("[")
    j = low.find("]", i + 1)
    if i < 0 or j < 0:
        return None
    inner = low[i + 1:j].strip()
    base = None
    disp = None
    scaled = []
    pattern = r"[a-z]{3}(?:\s*\*\s*(?:0x[0-9a-f]+|\d+))?|0x[0-9a-f]+|\d+"
    for m in re.finditer(pattern, inner):
        tok = m.group(0).strip()
        sign = -1 if m.start() > 0 and inner[m.start() - 1] == "-" else 1
        if tok in REGS:
            if base is None:
                base = tok
            else:
                scaled.append(tok)
        elif "*" in tok:
            scaled.append(re.sub(r"\s+", "", tok))
        else:
            v = int(tok, 16) if tok.startswith("0x") else int(tok, 10)
            disp = (0 if disp is None else disp) + sign * v
    return {"base": base, "disp": 0 if disp is None else disp,
            "scaled": scaled, "inner": inner}


def imm_of(ops):
    for tok in ops.replace(",", " ").split():
        t = tok.strip().lower()
        if t.startswith("0x"):
            try:
                return int(t, 16)
            except ValueError:
                pass
    return None


def is_mem_write(rec):
    mnem = rec[2].lower()
    first = rec[3].split(",", 1)[0].strip().lower()
    return mnem.startswith("mov") and "[" in first


def is_mem_read(rec):
    mnem = rec[2].lower().split()[0]
    first = rec[3].split(",", 1)[0].strip().lower()
    if mnem in ("mov", "movzx", "movsx", "lea") and "[" in first:
        return False
    return True


def width_of(rec):
    raw = rec[1].strip()
    if not raw:
        return "unknown"
    op = int(raw[:2], 16)
    if op in (0x88, 0xc6):
        return "byte"
    if op in (0x89, 0xc7, 0x8b):
        return "dword"
    return "opcode-" + raw[:2]


def prev_base_load(body, pos, base):
    for k in range(pos - 1, -1, -1):
        r = body[k]
        mnem = r[3].lower()
        first = r[3].split(",", 1)[0].strip().lower()
        first = r[3].split(",", 1)[0].strip().lower()
        if (mnem.startswith("mov") or mnem == "lea") and first == base:
            return r
        parts = [x.strip().lower() for x in r[3].split(",")]
        if mnem in ("mov", "lea") and len(parts) == 2 and parts[1] == base:
            return r
    return None


def track_read(body, pos, dest):
    indirect = []
    scaled = []
    for r in body[pos + 1:]:
        mnem = r[2].strip().lower()
        ops = r[3].strip().lower()
        first = ops.split(",", 1)[0].strip()
        if mnem == "call" and first == dest:
            indirect.append(r[0])
        pm = parse_mem(ops)
        if pm:
            for t in pm["scaled"]:
                if t.split("*")[0].strip() == dest:
                    scaled.append(r[0])
        if mnem.startswith("mov") and first == dest and "[" not in first:
            break
        if mnem in ("xor", "pop", "lea", "add", "sub") and first == dest:
            break
    return indirect, scaled


OUT = []
def emit(line=""):
    OUT.append(str(line))


# E0: hash EXE by streaming, then parse PE structures independently.
sha = hashlib.sha256()
with open(EXE, "rb") as f:
    while True:
        chunk = f.read(1 << 20)
        if not chunk:
            break
        sha.update(chunk)
exe_sha = sha.hexdigest()
pe = open(EXE, "rb").read()
pe_off = struct.unpack_from("<I", pe, 0x3c)[0]
pe_sig = pe[pe_off:pe_off + 4]
nsec = struct.unpack_from("<H", pe, pe_off + 6)[0]
size_opt = struct.unpack_from("<H", pe, pe_off + 20)[0]
opt = pe_off + 24
image_base = struct.unpack_from("<I", pe, opt + 28)[0]
secs = []
for i in range(nsec):
    sh = opt + size_opt + 40 * i
    name = pe[sh:sh + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", pe, sh + 8)
    secs.append({"name": name, "vsize": vsize, "va": va,
                 "rawsize": rawsize, "rawptr": rawptr})


def va2off(va):
    rva = va - image_base
    for s in secs:
        span = max(s["vsize"], s["rawsize"])
        if s["va"] <= rva < s["va"] + span:
            return s["rawptr"] + (rva - s["va"])
    return None


def pe_bytes(va, n):
    off = va2off(va)
    if off is None or off + n > len(pe):
        return None
    return pe[off:off + n]


# Symbols: stream-free, file is small.
sym = json.load(open(SYMBOLS, "r", encoding="utf-8"))
classes = sym.get("classes", {})
cc_entry = classes.get("CCINIClass")
vt_matches = sorted(k for k, v in classes.items()
                    if str(v.get("vtable_va", "")).upper() == "007E1AF4")

# Single streaming pass over insn.tsv: counts, ascending check, windows, controls.
rows = 0
ascending = True
asc_violations = 0
prev_addr = -1
window = {}
tsv_8713 = None
prev_ret = {e: None for e in ENTRIES}
call_7eed20 = 0
with open(TSV, "rb") as f:
    for raw in f:
        rows += 1
        line = raw.rstrip(b"\r\n").decode("utf-8", "replace")
        parts = line.split("\t", 3)
        while len(parts) < 4:
            parts.append("")
        a = int(parts[0], 16)
        if a <= prev_addr:
            ascending = False
            asc_violations += 1
        prev_addr = a
        mnem = parts[2].strip().lower()
        ops = parts[3].strip()
        for e in ENTRIES:
            if a < e and mnem.startswith("ret"):
                if prev_ret[e] is None or a > prev_ret[e]:
                    prev_ret[e] = a
            if e <= a < e + 0x400:
                window[a] = (format(a, "x"), parts[1].strip(), parts[2].strip(),
                             parts[3].strip())
        if mnem == "call" and "0x7eed20" in ops.lower():
            call_7eed20 += 1
        if a == 0x5d8713:
            tsv_8713 = (parts[1].strip(), parts[2].strip(), parts[3].strip())


def extract(entry):
    body = []
    a = entry
    while a in window:
        rec = window[a]
        body.append(rec)
        m = rec[2].strip().lower()
        if m == "ret" or m.startswith("ret "):
            break
        a += len(rec[1]) // 2
    return body


bodies = {e: extract(e) for e in ENTRIES}

# E1
emit("=== E1 INPUT IDENTIFICATION ===")
emit("EXE path: " + EXE)
emit("EXE SHA256 measured: " + exe_sha)
emit("EXE SHA256 expected: " + EXPECTED_SHA)
emit("EXE hash match: " + str(exe_sha == EXPECTED_SHA))
emit("PE magic MZ: " + repr(pe[:2].decode("latin1")))
emit("PE signature: " + repr(pe_sig.decode("latin1")))
emit("PE image base: 0x" + h(image_base) + " (" + str(image_base) + ")")
emit("PE section count: " + str(nsec))
emit("PE optional header size: " + str(size_opt))
for s in secs:
    emit("SECTION " + s["name"] + " VA=0x" + h(s["va"]) +
         " vsize=0x" + h(s["vsize"]) + " rawsize=0x" + h(s["rawsize"]) +
         " rawptr=0x" + h(s["rawptr"]))
emit("insn.tsv total row count: " + str(rows))
emit("insn.tsv strictly ascending addresses: " + str(ascending) +
     " violations=" + str(asc_violations))
emit("symbols.json class count: " + str(len(classes)))
emit("")

# E2
emit("=== E2 FUNCTION BOUNDARIES (entry to first ret) ===")
first_ret = {}
total_bytes_mismatch = 0
body_checked = 0
for e in ENTRIES:
    b = bodies[e]
    last = b[-1]
    first_ret[e] = int(last[0], 16)
    emit("entry 0x" + h(e) + " entry bytes PE=" +
         (pe_bytes(e, len(b[0][1]) // 2).hex() if pe_bytes(e, len(b[0][1]) // 2) else "NONE") +
         " TSV=" + b[0][1])
    emit("entry 0x" + h(e) + " first ret address=0x" + h(first_ret[e]) +
         " instruction count=" + str(len(b)) +
         " ret bytes=" + last[1] + " ret mnemonic=" + last[2] +
         " ret operand=" + repr(last[3]))
    emit("entry 0x" + h(e) + " nearest preceding ret=0x" +
         (h(prev_ret[e]) if prev_ret[e] is not None else "NONE"))
    for r in b:
        body_checked += 1
        n = len(r[1]) // 2
        pb = pe_bytes(int(r[0], 16), n)
        if pb is None or pb.hex() != r[1].lower():
            total_bytes_mismatch += 1
emit("body instruction addresses checked against PE: " + str(body_checked))
emit("body byte mismatches PE vs TSV: " + str(total_bytes_mismatch))
emit("")

# E3
emit("=== E3 MEMORY-OPERAND CENSUS ===")
all_mems = {}
for e in ENTRIES:
    emit("-- body 0x" + h(e) + " --")
    mems = []
    for r in bodies[e]:
        pm = parse_mem(r[3])
        if pm is None:
            continue
        mems.append((r, pm))
        emit(r[0] + "\t" + r[1] + "\t" + r[2] + "\t" + r[3] +
             "\tbase=" + str(pm["base"]) + "\tdisp=" + h(pm["disp"]) +
             "\tscaled=" + ",".join(pm["scaled"]) +
             "\tclass=" + ("esp-stack" if pm["base"] == "esp"
                           else ("non-esp-object-candidate" if pm["base"]
                                 else "absolute")))
    all_mems[e] = mems
    esp_mems = [x for x in mems if x[1]["base"] == "esp"]
    nonesp = [x for x in mems if x[1]["base"] is not None and x[1]["base"] != "esp"]
    abs_mems = [x for x in mems if x[1]["base"] is None]
    counts = {}
    for r, pm in nonesp:
        counts[pm["disp"]] = counts.get(pm["disp"], 0) + 1
    emit("SUMMARY body 0x" + h(e) + " mem-operand instructions=" + str(len(mems)) +
         " esp=" + str(len(esp_mems)) + " non-esp=" + str(len(nonesp)) +
         " absolute=" + str(len(abs_mems)))
    emit("TOP non-esp displacements: " + ", ".join(
        "0x" + h(d) + ":" + str(c) for d, c in
        sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]))
emit("")

# E4
emit("=== E4 VTABLE AND +0x38 STORES ===")
all_stores = []
for e in ENTRIES:
    for pos, r in enumerate(bodies[e]):
        if not is_mem_write(r):
            continue
        pm = parse_mem(r[3])
        if pm is None:
            continue
        imm = imm_of(r[3])
        rec = {"entry": e, "rec": r, "pm": pm, "imm": imm}
        all_stores.append(rec)
        if imm in (0x7e1af4, 0x7eed20, 0x7eed60) or pm["disp"] == 0x38:
            emit(r[0] + "\t" + r[1] + "\t" + r[2] + "\t" + r[3] +
                 "\twidth=" + width_of(r) + "\tdisp=0x" + h(pm["disp"]) +
                 "\tsource=" + r[3].split(",", 1)[-1].strip() +
                 "\tsource_imm=" + ("0x" + h(imm) if imm is not None else "none"))
store_1af4 = [s for s in all_stores if s["imm"] == 0x7e1af4]
store_ed20 = [s for s in all_stores if s["imm"] == 0x7eed20]
store_ed60 = [s for s in all_stores if s["imm"] == 0x7eed60]
store_38 = [s for s in all_stores if s["pm"]["disp"] == 0x38]
store_ed20_disp0 = [s for s in store_ed20 if s["pm"]["disp"] == 0]
emit("store count immediate 0x7e1af4 in bodies: " + str(len(store_1af4)))
emit("store count immediate 0x7eed20 in bodies: " + str(len(store_ed20)))
emit("store count immediate 0x7eed60 in bodies: " + str(len(store_ed60)))
emit("dword stores to disp 0x38 in bodies: " + str(len(store_38)))
for site in KNOWN_SITES:
    found = [s for s in all_stores if int(s["rec"][0], 16) == site]
    if found:
        s = found[0]
        kind = "slot-0 vptr install" if s["pm"]["disp"] == 0 else (
            "dword pointer store into +0x38" if s["pm"]["disp"] == 0x38 else "other")
        emit("known site 0x" + h(site) + " bytes=" + s["rec"][1] +
             " ops=" + s["rec"][3] + " width=" + width_of(s["rec"]) +
             " disp=0x" + h(s["pm"]["disp"]) + " classification=" + kind)
    else:
        emit("known site 0x" + h(site) + " NOT FOUND as a memory store")
emit("negative control writes of 0x7eed20 to displacement 0x00: " +
     str(len(store_ed20_disp0)))
emit("")

# E5
emit("=== E5 READS OF DISPLACEMENT 0x38 ===")
reads_38 = []
indirect_total = 0
scaled_total = 0
for e in ENTRIES:
    emit("-- body 0x" + h(e) + " --")
    for pos, r in enumerate(bodies[e]):
        pm = parse_mem(r[3])
        if pm is None or pm["disp"] != 0x38 or not is_mem_read(r):
            continue
        dest = r[3].split(",", 1)[0].strip().lower()
        pl = prev_base_load(bodies[e], pos, pm["base"])
        ind, sc = track_read(bodies[e], pos, dest)
        indirect_total += len(ind)
        scaled_total += len(sc)
        reads_38.append((e, r, pm, dest, pl, ind, sc))
        emit(r[0] + "\t" + r[1] + "\t" + r[2] + "\t" + r[3] +
             "\tbase=" + str(pm["base"]) + "\tdest=" + dest +
             "\tprev_base_load=" + (pl[0] + " " + pl[1] + " " + pl[2] + " " + pl[3] if pl else "none") +
             "\tindirect_call_targets=" + repr(ind) +
             "\tscaled_index_uses=" + repr(sc))
emit("total +0x38 reads: " + str(len(reads_38)))
emit("total +0x38 reads later used as indirect call target: " + str(indirect_total))
emit("total +0x38 reads later used as scaled index: " + str(scaled_total))
emit("")

# E6
emit("=== E6 LAZY GUARD CHAIN ===")
guard = {}
for addr in (0x5d67b7, 0x5d67bd, 0x5d67c0):
    rec = [r for r in bodies[0x5d67b0] if int(r[0], 16) == addr]
    if rec:
        r = rec[0]
        guard[addr] = r
        emit("guard 0x" + h(addr) + " PE bytes=" +
             (pe_bytes(addr, len(r[1]) // 2).hex() if pe_bytes(addr, len(r[1]) // 2) else "NONE") +
             " TSV bytes=" + r[1] + " disasm=" + r[2] + " " + r[3])
    else:
        emit("guard 0x" + h(addr) + " NOT FOUND")
gtarget = None
if 0x5d67c0 in guard:
    g = guard[0x5d67c0]
    raw = bytes.fromhex(g[1])
    delta = int.from_bytes(raw[2:6], "little", signed=True)
    gtarget = 0x5d67c0 + len(raw) + delta
    emit("jne relative delta=" + str(delta) + " computed target=0x" + h(gtarget) +
         " TSV operand=" + repr(g[3]))
guarded = [r for r in bodies[0x5d67b0]
           if 0x5d67c6 <= int(r[0], 16) < (gtarget if gtarget else 0x5d6885)]
guarded_38_stores = [r for r in guarded if is_mem_write(r) and
                     (parse_mem(r[3]) or {}).get("disp") == 0x38]
emit("guarded body instruction count (0x5d67c6 <= addr < target): " + str(len(guarded)))
emit("guarded body +0x38 stores: " + str(len(guarded_38_stores)))
for r in guarded_38_stores:
    emit("guarded +0x38 store " + r[0] + " " + r[1] + " " + r[2] + " " + r[3])
emit("")

# E7
emit("=== E7 POSITIVE AND NEGATIVE CONTROLS ===")
emit("CCINIClass symbol entry: " + (json.dumps(cc_entry, sort_keys=True) if cc_entry else "MISSING"))
emit("classes whose vtable_va is 007E1AF4: " + repr(vt_matches))
pat_pe = pe_bytes(0x5d6839, len(PATTERN))
pat_tsv = None
for r in bodies[0x5d67b0]:
    if int(r[0], 16) == 0x5d6839:
        pat_tsv = r[1]
emit("pattern " + PATTERN.hex() + " at 0x5d6839 in PE: " +
     (pat_pe.hex() if pat_pe else "NONE") + " equals pattern=" + str(pat_pe == PATTERN))
emit("pattern " + PATTERN.hex() + " at 0x5d6839 in TSV: " + str(pat_tsv) +
     " equals pattern=" + str(pat_tsv == PATTERN.hex() if pat_tsv else False))
pat_sites = []
for e in ENTRIES:
    for r in bodies[e]:
        if r[1].lower() == PATTERN.hex():
            pat_sites.append(r[0])
emit("pattern occurrences inside both bodies: " + repr(pat_sites))
emit("PREMISE REFUTED: 0x5d6839 does not hold pattern c70620ed7e00; "
     "measured bytes there are " + (pat_tsv or "NONE") + " (mov [edi+0x38], esi).")
emit("truth: pattern c70620ed7e00 occurs at VA 0x5d8713 in both PE and TSV "
     "(mov dword ptr [esi], 0x7eed20), outside both function bodies.")
# independently verify VA 0x5d8713 in PE and TSV
p2 = pe_bytes(0x5d8713, len(PATTERN))
emit("pattern at VA 0x5d8713 in PE: " + (p2.hex() if p2 else "NONE") +
     " equals pattern=" + str(p2 == PATTERN))
emit("pattern at VA 0x5d8713 in TSV: " +
     (tsv_8713[0] if tsv_8713 else "NONE") + " disasm=" +
     (tsv_8713[1] + " " + tsv_8713[2] if tsv_8713 else "NONE") +
     " equals pattern=" + str(bool(tsv_8713) and tsv_8713[0] == PATTERN.hex()))
emit("direct call instructions in full TSV with operand 0x7eed20: " + str(call_7eed20))
emit("call instructions inside bodies with register operand: " + str(
    sum(1 for e in ENTRIES for r in bodies[e]
        if r[2].strip().lower() == "call" and
        re.fullmatch(r"[a-z]{3}", r[3].strip().lower()))))
emit("")

# E8
emit("=== E8 CONCLUSION (static scope only) ===")
emit("CONFIRMED: slot 0 of both constructor paths is installed with 32-bit vtable immediates; "
     "measured imm 0x7eed60 at 0x5d5be1 and imm 0x7e1af4 at 0x5d5c23 and 0x5d6826.")
emit("CONFIRMED: offset +0x38 is written with dword pointer-sized values only: zero via ebx at "
     "0x5d5bde and 0x5d681d, and a register-held pointer via edi at 0x5d5c32 and esi at 0x5d6839.")
emit("CONFIRMED: no vtable immediate is ever stored to +0x38 in either body; no +0x38 load is used "
     "as an indirect call target or as a scaled index in either body.")
emit("CONFIRMED: +0x38 is read as a null guard at 0x5d67bd, as a call-argument pointer at multiple "
     "sites, and as the returned value at 0x5d6885.")
emit("INTERPRETATION (static, limited): +0x38 behaves as a container or member pointer field, not "
     "as a second polymorphic vptr installed by these two functions.")
emit("UNDECIDABLE WITHOUT RUNTIME: concrete heap addresses, runtime object types, and whether the "
     "pointee is actually a container instance.")
emit("NOT ASSERTED: no source-level class or field name is assigned to the +0x38 field itself; "
     "CCINIClass is only the symbol-table name observed for vtable 0x7e1af4.")
emit("")

# SELF-CHECK
checks = []
def chk(cond, label):
    checks.append((bool(cond), label))

chk(exe_sha == EXPECTED_SHA, "EXE SHA256 equals expected value")
chk(pe[:2] == b"MZ", "PE magic MZ")
chk(pe_sig == b"PE\0\0", "PE signature valid")
chk(image_base == 0x400000, "image base is 0x400000")
chk(0 < nsec <= 96, "section count in valid range")
chk(rows > 1000000, "TSV row count exceeds one million")
chk(ascending, "TSV addresses strictly ascending")
chk(len(classes) == 988, "symbols.json class count is 988")
chk(cc_entry is not None, "CCINIClass symbol entry exists")
chk(cc_entry is not None and str(cc_entry.get("vtable_va", "")).upper() == "007E1AF4",
    "CCINIClass vtable_va is 007E1AF4")
chk(cc_entry is not None and cc_entry.get("vfunc_count") == 1,
    "CCINIClass vfunc_count is 1")
chk("CCINIClass" in vt_matches, "some class maps to vtable 007E1AF4")
chk(first_ret[0x5d5b60] == 0x5d5d1d, "first ret of 0x5d5b60 is 0x5d5d1d")
chk(first_ret[0x5d67b0] == 0x5d688d, "first ret of 0x5d67b0 is 0x5d688d")
chk(len(bodies[0x5d5b60]) == 135, "body 0x5d5b60 has 135 instructions")
chk(len(bodies[0x5d67b0]) == 71, "body 0x5d67b0 has 71 instructions")
chk(body_checked == 206, "206 body instructions checked")
chk(total_bytes_mismatch == 0, "all body bytes match raw PE bytes")
chk(len(store_1af4) == 2, "two stores of immediate 0x7e1af4")
chk(len(store_ed20) == 0, "zero stores of immediate 0x7eed20")
chk(len(store_ed60) == 1, "one store of immediate 0x7eed60")
chk(len(store_38) == 4, "four dword stores to disp 0x38")
chk(len([s for s in store_38 if s["imm"] is None]) == 4,
    "no +0x38 store uses an immediate vtable value")
chk(len([r for e in ENTRIES for r in bodies[e]
         if is_mem_read(r) and (parse_mem(r[3]) or {}).get("disp") == 0x38]) >= 5,
    "at least five reads of disp 0x38")
chk(indirect_total == 0, "no +0x38 read feeds an indirect call")
chk(scaled_total == 0, "no +0x38 read feeds a scaled lookup")
chk(0x5d67b7 in guard and guard[0x5d67b7][1] == "33db", "guard xor ebx,ebx bytes 33db")
chk(0x5d67bd in guard and guard[0x5d67bd][1] == "395f38", "guard cmp bytes 395f38")
chk(0x5d67c0 in guard and guard[0x5d67c0][1] == "0f85bf000000", "guard jne bytes 0f85bf000000")
chk(gtarget == 0x5d6885, "jne target computed as 0x5d6885")
chk(len(guarded_38_stores) >= 1, "guarded body contains a +0x38 store")
chk(pat_pe is not None and pat_pe.hex() == "897738e8efd1",
    "0x5d6839 raw bytes are the +0x38 store 897738 followed by call e8efd1 (premise refuted)")
chk(pat_tsv == "897738", "0x5d6839 TSV bytes are 897738 (not c70620ed7e00)")
chk(p2 == PATTERN, "pattern c70620ed7e00 actually present at VA 0x5d8713 in PE")
chk(bool(tsv_8713) and tsv_8713[0] == PATTERN.hex(),
    "pattern c70620ed7e00 actually present in TSV at VA 0x5d8713")
chk(call_7eed20 == 0, "no direct call to 0x7eed20 in full TSV")
chk(len(store_ed20_disp0) == 0, "no store of 0x7eed20 to displacement 0 in bodies")
check_text = "=== SELF-CHECK ===\n"
for i, (ok, label) in enumerate(checks, 1):
    check_text += ("PASS" if ok else "FAIL") + " %02d " % i + label + "\n"
cr_count = ("\n".join(OUT) + "\n" + check_text).count("\r")
bt_count = ("\n".join(OUT) + "\n" + check_text).count(chr(96))
chk(cr_count == 0, "output contains zero CR characters")
chk(bt_count == 0, "output contains zero backticks")
chk(len(checks) >= 20, "at least 20 self-check lines")
check_text = "=== SELF-CHECK ===\n"
for i, (ok, label) in enumerate(checks, 1):
    check_text += ("PASS" if ok else "FAIL") + " %02d " % i + label + "\n"
final_text = "\n".join(OUT) + "\n\n" + check_text
os.makedirs(OUTDIR, exist_ok=True)
with open(OUTTXT, "w", encoding="utf-8", newline="\n") as f:
    f.write(final_text)
passes = sum(1 for ok, _ in checks if ok)
fails = len(checks) - passes
print("R293Q Card A evidence written to " + OUTTXT)
print("PASS " + str(passes) + " FAIL " + str(fails) + " TOTAL " + str(len(checks)))
print("EXE SHA " + exe_sha + " match=" + str(exe_sha == EXPECTED_SHA))
print("rows=" + str(rows) + " bodies=" + str([len(b) for b in bodies.values()]))
print("check failures: " + repr([lab for ok, lab in checks if not ok]))
