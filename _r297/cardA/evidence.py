#!/usr/bin/env python3
# R297 Card A evidence collector. Single streaming pass over insn.tsv, indexed by address.
# No backticks in this file or in emitted output. LF only.
import hashlib
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r297/cardA/result.txt"

SLOT_BODIES = (0x49ea30, 0x49eb50, 0x49e9a0, 0x49ea00)
STORE_SITES = (0x49eceb, 0x49ee16, 0x49efa6, 0x49eff6)
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
EXP_BASE = 0x400000

FIELD_RE = re.compile(r"(dword|word|byte)\s+ptr\s+\[(ecx|edx)([^\]]*)\]", re.I)
CALL_RE = re.compile(r"^(?:0x)?([0-9a-f]+)$", re.I)

out = []


def emit(s=""):
    out.append(str(s).replace("\r", ""))


def hx(v):
    return "0x%x" % v


def is_ret(mnem):
    return mnem.lower().startswith("ret")


def rowfields(row):
    p = row.split("\t")
    while len(p) < 4:
        p.append("")
    return p[0], p[1], p[2].strip(), p[3].strip()


def rowaddr(row):
    try:
        return int(row.split("\t")[0], 16)
    except (ValueError, IndexError):
        return None


# ---------- input hashes (same command, before the single pass) ----------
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

# ---------- ONE streaming pass: row list, address index, direct calls ----------
rows = []
addr2idx = {}
direct_calls = []
rowcount = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        r = line.rstrip("\n")
        idx = rowcount
        rows.append(r)
        rowcount += 1
        a, b, m, o = rowfields(r)
        try:
            av = int(a, 16)
        except ValueError:
            continue
        if av not in addr2idx:
            addr2idx[av] = idx
        if m.lower() == "call":
            cm = CALL_RE.match(o)
            if cm:
                direct_calls.append((idx, av, int(cm.group(1), 16)))

emit("=== INPUT_IDENTITY ===")
emit("TSV_PATH\t" + TSV)
emit("TSV_SHA256\t" + tsv_sha)
emit("TSV_SHA256_EXPECTED\t" + EXP_TSV)
emit("TSV_ROWS\t%d" % rowcount)
emit("TSV_ROWS_EXPECTED\t%d" % EXP_ROWS)
emit("PE_PATH\t" + PE)
emit("PE_SHA256\t" + pe_sha)
emit("PE_SHA256_EXPECTED\t" + EXP_PE)
emit("TSV_DIRECT_CALL_ROWS\t%d" % len(direct_calls))
emit("TSV_INDEXED_ADDRESSES\t%d" % len(addr2idx))

# ---------- section table / VA mapping (small seeks only) ----------
image_base = None
sections = []
with open(PE, "rb") as f:
    f.seek(0x3c)
    e_lfanew = struct.unpack("<I", f.read(4))[0]
    f.seek(e_lfanew)
    sig = f.read(4)
    coff = f.read(20)
    machine, nsec, tds, psym, nsym, sizeopt, chars = struct.unpack("<HHIIIHH", coff)
    f.seek(e_lfanew + 4 + 20)
    opt = f.read(sizeopt)
    magic = struct.unpack("<H", opt[:2])[0]
    if magic == 0x10b:
        image_base = struct.unpack("<I", opt[28:32])[0]
    elif magic == 0x20b:
        image_base = struct.unpack("<Q", opt[24:32])[0]
    for k in range(nsec):
        f.seek(e_lfanew + 4 + 20 + sizeopt + 40 * k)
        d = f.read(40)
        name = d[:8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack("<IIII", d[8:24])
        sections.append((name, vaddr, vsize, rawsize, rawptr))

emit("=== PE_LAYOUT ===")
emit("DOS_LFANEW\t0x%x" % e_lfanew)
emit("PE_SIG\t" + sig.hex())
emit("MACHINE\t0x%x" % machine)
emit("SECTION_COUNT\t%d" % nsec)
emit("OPTIONAL_MAGIC\t0x%x" % magic)
emit("IMAGE_BASE\t0x%x" % image_base)
emit("IMAGE_BASE_EXPECTED\t0x%x" % EXP_BASE)
for name, vaddr, vsize, rawsize, rawptr in sections:
    emit("SECTION\t%s\tVA=0x%x\tVSIZE=0x%x\tRAWSIZE=0x%x\tRAWPTR=0x%x" % (name, vaddr, vsize, rawsize, rawptr))


def va_to_off(va):
    rva = va - image_base
    for name, vaddr, vsize, rawsize, rawptr in sections:
        span = max(vsize, rawsize)
        if vaddr <= rva < vaddr + span:
            return rawptr + (rva - vaddr), name
    return None, None


# ---------- (1) and (2): slot bodies, field accesses, calls, return ----------
body_info = {}
emit("=== SLOT_BODIES ===")
for va in SLOT_BODIES:
    emit("--- BODY %s ---" % hx(va))
    i = addr2idx.get(va)
    if i is None:
        emit("MISSING\t%s" % hx(va))
        body_info[va] = []
        continue
    body = []
    for j in range(i, min(i + 64, len(rows))):
        p = rows[j].split("\t")
        m = p[2].strip() if len(p) > 2 else ""
        body.append((j, rows[j]))
        if is_ret(m):
            break
    body_info[va] = body
    for j, r in body:
        emit("BODYROW\t%d\t%d\t%s" % (j + 1, rowaddr(r) or 0, r))
    emit("BODY_NROWS\t%d\t%s\t%s" % (len(body), hx(rowaddr(body[0][1])), hx(rowaddr(body[-1][1]))))

emit("=== SLOT_BODY_ANALYSIS ===")
for va in SLOT_BODIES:
    emit("--- ANAL %s ---" % hx(va))
    fields = []
    calls = []
    rets = []
    for j, r in body_info[va]:
        a, b, m, o = rowfields(r)
        for fm in FIELD_RE.finditer(o):
            fields.append((a, fm.group(1).lower(), fm.group(2).lower(), fm.group(3).strip(), o))
        if m.lower() == "call":
            calls.append((a, o))
        if is_ret(m):
            rets.append((a, m, o))
    emit("FIELD_ACCESS_COUNT\t%d\t%s" % (len(fields), hx(va)))
    for a, sz, reg, disp, o in fields:
        emit("FIELD_ACCESS\t%s\t%s\t%s\t%s\t%s" % (a, sz, reg, disp, o))
    emit("CALL_COUNT\t%d\t%s" % (len(calls), hx(va)))
    for a, o in calls:
        emit("CALL\t%s\t%s" % (a, o))
    emit("RET_COUNT\t%d\t%s" % (len(rets), hx(va)))
    for a, m, o in rets:
        emit("RET\t%s\t%s\t%s" % (a, m, o))
    raws = []
    for j, r in body_info[va]:
        a, b, m, o = rowfields(r)
        raws.append(b.lower())
    emit("RAW_BODY\t%s\t%s" % (hx(va), "".join(raws)))
    full = "|".join(raws)
    emit("FIRST_4_BYTES\t%s\t%s" % (hx(va), full[:8]))

# ---------- containing function ranges for each store site ----------
def func_range(i):
    s = i
    while s > 0:
        _a, _b, m, _o = rowfields(rows[s - 1])
        if is_ret(m):
            break
        s -= 1
    e = i
    while e < len(rows) - 1:
        _a, _b, m, _o = rowfields(rows[e])
        if is_ret(m):
            break
        e += 1
    return s, e


store_ranges = {}
for va in STORE_SITES:
    i = addr2idx.get(va)
    if i is None:
        store_ranges[va] = None
        continue
    s, e = func_range(i)
    sa, ea = rowaddr(rows[s]), rowaddr(rows[e])
    store_ranges[va] = (s, e, sa, ea)

emit("=== STORE_FUNCTION_RANGES ===")
for va in STORE_SITES:
    rr = store_ranges[va]
    if rr is None:
        emit("RANGE\t%s\tMISSING" % hx(va))
    else:
        s, e, sa, ea = rr
        emit("RANGE\t%s\tSTART=%s\tEND=%s\tSTARTIDX=%d\tENDIDX=%d\tSTOREIDX=%d" % (hx(va), hx(sa), hx(ea), s + 1, e + 1, addr2idx[va] + 1))

target_set = set(STORE_SITES)
range_set = set()
for va in STORE_SITES:
    rr = store_ranges[va]
    if rr:
        _s, _e, sa, ea = rr
        for n in range(sa, ea + 1):
            range_set.add(n)
call_set = target_set | range_set


def calls_to_stores():
    result = []
    for idx, caller, target in direct_calls:
        if target in call_set:
            result.append((idx, caller, target))
    return result


matching_calls = calls_to_stores()

# ---------- (3): store-site windows and per-store direct call list ----------
def call_set_contains(target, va):
    if target == va:
        return True
    rr = store_ranges[va]
    if not rr:
        return False
    _s, _e, sa, ea = rr
    return sa <= target <= ea

emit("=== STORE_WINDOWS ===")
for va in STORE_SITES:
    emit("--- STORE %s ---" % hx(va))
    i = addr2idx.get(va)
    if i is None:
        emit("MISSING\t%s" % hx(va))
        continue
    lo = max(0, i - 8)
    hi = min(len(rows), i + 9)
    for j in range(lo, hi):
        mark = "S" if j == i else ("B" if j < i else "F")
        emit("%s\t%d\t%d\t%s" % (mark, j + 1, rowaddr(rows[j]) or 0, rows[j]))
    hits = [c for c in matching_calls if call_set_contains(c[2], va)]
    emit("PER_STORE_DIRECT_CALL_COUNT\t%d\t%s" % (len(hits), hx(va)))
    for idx, caller, target in hits:
        emit("PER_STORE_DIRECT_CALL\t%s\t%s\t%s\t%d" % (hx(caller), hx(target), hx(va), idx + 1))


# ---------- (4): global direct-call scan with 6-row following windows ----------
emit("=== DIRECT_CALLERS_GLOBAL ===")
emit("MATCHING_CALL_COUNT\t%d" % len(matching_calls))
for idx, caller, target in matching_calls:
    emit("--- CALL %s -> %s at row %d ---" % (hx(caller), hx(target), idx + 1))
    for j in range(idx, min(len(rows), idx + 7)):
        mark = "C" if j == idx else "F"
        emit("%s\t%d\t%d\t%s" % (mark, j + 1, rowaddr(rows[j]) or 0, rows[j]))

# ---------- (5): PE byte anchors, 24 bytes per target, plus-one negative control ----------
emit("=== PE_ANCHORS ===")
pe_bytes = {}
all_targets = [(va, "slot_body") for va in SLOT_BODIES] + [(va, "store_site") for va in STORE_SITES]
with open(PE, "rb") as f:
    for va, tag in all_targets:
        off, sec = va_to_off(va)
        if off is None:
            emit("ANCHOR\t%s\t%s\tUNMAPPED" % (hx(va), tag))
            pe_bytes[va] = None
            continue
        f.seek(off)
        b = f.read(24)
        pe_bytes[va] = b
        emit("ANCHOR\t%s\t%s\tSEC=%s\tOFF=0x%x\tBYTES24=%s" % (hx(va), tag, sec, off, b.hex()))
        f.seek(off + 1)
        b1 = f.read(24)
        emit("ANCHOR_NEG\t%s\t%s\tSEC=%s\tOFF=0x%x\tBYTES24=%s\tDIFFERS=%d" % (hx(va), tag, sec, off + 1, b1.hex(), 1 if b1 != b else 0))

# ---------- controls ----------
def getrow(va):
    i = addr2idx.get(va)
    return rows[i] if i is not None else ""


r_9ea30 = getrow(0x49ea30)
r_9e9a0 = getrow(0x49e9a0)
r_9ee16 = getrow(0x49ee16)
r_9eff6 = getrow(0x49eff6)
f_9ea30 = rowfields(r_9ea30)
f_9e9a0 = rowfields(r_9e9a0)
f_9ee16 = rowfields(r_9ee16)
f_9eff6 = rowfields(r_9eff6)

ctl_pos_9ea30 = int(f_9ea30[1].lower() == "53" and f_9ea30[2].lower() == "push" and f_9ea30[3].lower() == "ebx")
ctl_pos_9e9a0 = int(f_9e9a0[1].lower() == "8b4104" and f_9e9a0[2].lower() == "mov" and bool(re.match(r"^eax,\s*dword\s+ptr\s+\[\s*ecx\s*\+\s*4\s*\]$", f_9e9a0[3], re.I)))
ctl_pos_9ee16_tsv = int(f_9ee16[1].lower() == "c706245c7e00")
ctl_pos_9eff6_tsv = int(f_9eff6[1].lower() == "c706045c7e00")
ctl_pos_9ee16_pe = int(pe_bytes.get(0x49ee16) is not None and pe_bytes[0x49ee16][:6].hex() == "c706245c7e00")
ctl_pos_9eff6_pe = int(pe_bytes.get(0x49eff6) is not None and pe_bytes[0x49eff6][:6].hex() == "c706045c7e00")

emit("=== CONTROLS ===")
emit("POS_TSV_SHA\t%d" % int(tsv_sha == EXP_TSV))
emit("POS_TSV_ROWS\t%d" % int(rowcount == EXP_ROWS))
emit("POS_PE_SHA\t%d" % int(pe_sha == EXP_PE))
emit("POS_PE_IMAGEBASE\t%d" % int(image_base == EXP_BASE))
emit("POS_ROW_49ea30\t%d\t%s" % (ctl_pos_9ea30, r_9ea30))
emit("POS_ROW_49e9a0\t%d\t%s" % (ctl_pos_9e9a0, r_9e9a0))
emit("POS_STORE_49ee16_TSV\t%d\t%s" % (ctl_pos_9ee16_tsv, r_9ee16))
emit("POS_STORE_49eff6_TSV\t%d\t%s" % (ctl_pos_9eff6_tsv, r_9eff6))
emit("POS_STORE_49ee16_PE\t%d" % ctl_pos_9ee16_pe)
emit("POS_STORE_49eff6_PE\t%d" % ctl_pos_9eff6_pe)
for va, tag in all_targets:
    b = pe_bytes.get(va)
    if b is None:
        emit("NEG_PLUS1\t%s\tUNMAPPED" % hx(va))
    else:
        off, sec = va_to_off(va + 1)
        with open(PE, "rb") as f:
            f.seek(off)
            b1 = f.read(24)
        emit("NEG_PLUS1\t%s\tSAME=%d\tBYTES=%s" % (hx(va), int(b1 == b), b1.hex()))
emit("POS_ALL\t%d" % int(all([tsv_sha == EXP_TSV, rowcount == EXP_ROWS, pe_sha == EXP_PE, image_base == EXP_BASE, ctl_pos_9ea30 == 1, ctl_pos_9e9a0 == 1, ctl_pos_9ee16_tsv == 1, ctl_pos_9eff6_tsv == 1, ctl_pos_9ee16_pe == 1, ctl_pos_9eff6_pe == 1])))

result_text = "\n".join(out) + "\n"
result_sha = hashlib.sha256(result_text.encode("utf-8")).hexdigest()
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(result_text)
    f.write("=== RESULT_SHA256 (over all preceding lines) ===\n")
    f.write(result_sha + "\n")

print("result_path=" + OUT)
print("result_sha256=" + result_sha)
print("result_lines=%d" % (len(out) + 2))
print("tsv_sha=" + tsv_sha)
print("tsv_rows=%d" % rowcount)
print("pe_sha=" + pe_sha)
print("matching_direct_calls=%d" % len(matching_calls))
print("pos_all=%d" % int(all([tsv_sha == EXP_TSV, rowcount == EXP_ROWS, pe_sha == EXP_PE, image_base == EXP_BASE, ctl_pos_9ea30 == 1, ctl_pos_9e9a0 == 1, ctl_pos_9ee16_tsv == 1, ctl_pos_9eff6_tsv == 1, ctl_pos_9ee16_pe == 1, ctl_pos_9eff6_pe == 1])))
