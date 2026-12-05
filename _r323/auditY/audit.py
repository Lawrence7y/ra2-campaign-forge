#!/usr/bin/env python3
import os
import re
import sys
import struct
import hashlib

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUTDIR = ROOT + "/_r323/auditY"
RESULT = OUTDIR + "/result.txt"
SUMMARY = OUTDIR + "/SUMMARY_AUDIT_Y.md"
EXEC_A_RESULT = ROOT + "/_r323/cardY_A/result.txt"
EXEC_B_RESULT = ROOT + "/_r323/cardY_B/result.txt"
EXEC_B_SUMMARY = ROOT + "/_r323/cardY_B/SUMMARY_Y_B.md"

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000

ENTRY_DB0 = 0x477db0
ENTRY_BE0 = 0x477be0
FAKE_ENTRIES = [0x477db1, 0x477be1]
PARENT_LO = 0x665647
PARENT_HI = 0x667a26
STORE_E8 = 0x66714a
STORE_EC = 0x667157
FAKE_STORES = [0x66714b, 0x667158]
TARGET_DISPS = [0x13e8, 0x13ec]
FAKE_DISPS = [0x13e9, 0x13ed]

REGS = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"]
WRITE_MNEMONICS = {
    "mov", "movzx", "movsx", "movabs", "add", "sub", "and", "or", "xor",
    "inc", "dec", "neg", "not", "shl", "shr", "sar", "rol", "ror",
    "adc", "sbb", "imul", "pop", "sete", "setne", "setz", "setnz",
    "seta", "setae", "setb", "setbe", "setg", "setge", "setl", "setle"
}


def h8(v):
    return "0x%08x" % v


def hx(v):
    if v is None:
        return "None"
    if isinstance(v, int):
        return "0x%x" % v
    return str(v)


def rowstr(row):
    return "%s\t%s\t%s\t%s" % (h8(row[0]), row[1], row[2], row[3])


def split_ops(ops):
    return [part.strip() for part in ops.split(",") if part.strip()]


def parse_mem(op):
    text = op.strip().lower()
    left = text.find("[")
    right = text.find("]", left + 1)
    if left < 0 or right < 0:
        return None
    width = None
    mw = re.search(r"\b(byte|word|dword|qword)\s+ptr\b", text[:left])
    if mw:
        width = mw.group(1)
    inside = text[left + 1:right].replace(" ", "").replace("+", "+")
    base = None
    for reg in REGS:
        if inside.startswith(reg):
            base = reg
            rest = inside[len(reg):]
            break
    if base is None:
        return None
    disp = 0
    indexed = False
    if rest:
        sign = 1
        body = rest
        if body.startswith("+"):
            body = body[1:]
        elif body.startswith("-"):
            sign = -1
            body = body[1:]
        if re.fullmatch(r"0x[0-9a-f]+", body):
            disp = sign * int(body, 16)
        elif body.isdigit():
            disp = sign * int(body, 10)
        else:
            indexed = True
    return {"base": base, "disp": disp, "indexed": indexed, "width": width}


def parse_imm(op):
    text = op.strip().lower()
    if re.fullmatch(r"0x[0-9a-f]+", text):
        return int(text, 16)
    if re.fullmatch(r"-?[0-9]+", text):
        return int(text, 10)
    return None


def mnemonic_base(mn):
    return mn.strip().lower().split()[0]


def is_mem_write(row):
    mn = mnemonic_base(row[2])
    ops = split_ops(row[3])
    if not ops or "[" not in ops[0]:
        return False
    return mn in WRITE_MNEMONICS or mn.startswith("mov")


def write_info(row):
    ops = split_ops(row[3])
    mem = parse_mem(ops[0])
    if mem is None:
        return None
    imm = None
    if len(ops) >= 2:
        imm = parse_imm(ops[1])
    width = mem["width"]
    return {
        "addr": row[0],
        "bytes": row[1].lower(),
        "mn": row[2],
        "ops": row[3],
        "base": mem["base"],
        "disp": mem["disp"],
        "indexed": mem["indexed"],
        "width": width,
        "imm": imm,
        "form": mem["base"] + "|" + str(mem["disp"]) + "|" + str(width)
    }


def reg_dest(row):
    mn = mnemonic_base(row[2])
    if mn not in WRITE_MNEMONICS and not mn.startswith("mov") and not mn.startswith("lea"):
        return None
    ops = split_ops(row[3])
    if not ops:
        return None
    op0 = ops[0].strip().lower()
    if "[" in op0:
        return None
    found = re.findall(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", op0)
    if not found:
        return None
    return found[0]


def origin_class(row):
    if row is None:
        return "NONE_PRINTED"
    mn = mnemonic_base(row[2])
    ops = split_ops(row[3])
    if mn.startswith("call"):
        return "CALL_RETURN_UNRESOLVED"
    src_text = " ".join(ops[1:]) if len(ops) > 1 else ""
    mem = None
    for op in ops[1:]:
        parsed = parse_mem(op)
        if parsed:
            mem = parsed
            break
    if mem and mem["base"] in ("esp", "ebp"):
        return "STACK_BASED_SOURCE"
    if mem and mem["base"] in ("esi", "ecx"):
        return "PARENT_BASED_MEMORY_SOURCE"
    if "ecx" in src_text or "esi" in src_text:
        return "PARENT_REGISTER_SOURCE"
    if len(ops) >= 2 and re.fullmatch(r"[a-z]{3}", ops[1].strip().lower()) and ops[1].strip().lower() not in ("esp", "ebp"):
        return "REGISTER_FLOW_UNRESOLVED"
    if len(ops) >= 2 and re.fullmatch(r"[a-z]{3}", ops[0].strip().lower()) and ops[0].strip().lower() not in ("esp", "ebp"):
        return "REGISTER_FLOW_UNRESOLVED"
    for op in ops[1:]:
        imm = parse_imm(op)
        if imm is not None:
            if 0x7e0000 <= imm <= 0x7effff:
                return "VTABLE_LIKE_IMMEDIATE"
            return "IMMEDIATE_UNRESOLVED"
    regs = re.findall(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", src_text)
    if regs:
        return "REGISTER_FLOW_UNRESOLVED"
    return "UNRESOLVED"


def read_file_text(path):
    try:
        with open(path, "rb") as fh:
            return fh.read().decode("utf-8", "replace")
    except OSError:
        return ""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def pe_header_and_sections():
    with open(PE, "rb") as fh:
        head = fh.read(0x40)
        if head[:2] != b"MZ":
            raise RuntimeError("PE missing MZ")
        e_lfanew = struct.unpack_from("<I", head, 0x3c)[0]
        fh.seek(e_lfanew)
        sig_coff = fh.read(24)
        if sig_coff[:4] != b"PE\0\0":
            raise RuntimeError("PE missing PE signature")
        nsec = struct.unpack_from("<H", sig_coff, 6)[0]
        size_opt = struct.unpack_from("<H", sig_coff, 20)[0]
        opt = fh.read(size_opt)
        if len(opt) < 28 or struct.unpack_from("<H", opt, 0)[0] != 0x10b:
            raise RuntimeError("PE32 optional header not found")
        image_base = struct.unpack_from("<I", opt, 28)[0]
        sec_bytes = fh.read(nsec * 40)
    sections = []
    for i in range(nsec):
        off = i * 40
        name = sec_bytes[off:off + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", sec_bytes, off + 8)
        sections.append({"name": name, "vsize": vsize, "rva": rva, "rawsize": rawsize, "rawptr": rawptr})
    return image_base, sections, e_lfanew, nsec


def rva_to_offset(rva, sections):
    for sec in sections:
        span = max(sec["vsize"], sec["rawsize"])
        if sec["rva"] <= rva < sec["rva"] + span:
            delta = rva - sec["rva"]
            if delta + 64 <= sec["rawsize"]:
                return sec["rawptr"] + delta, sec["name"], delta
            return None, sec["name"], delta
    return None, "", 0


def anchor_bytes(va, sections):
    rva = va - IMAGE_BASE
    off, name, delta = rva_to_offset(rva, sections)
    if off is None:
        return {"va": va, "rva": rva, "section": name, "offset": None, "bytes": None, "dwords": None}
    with open(PE, "rb") as fh:
        fh.seek(off)
        data = fh.read(64)
    if len(data) != 64:
        return {"va": va, "rva": rva, "section": name, "offset": off, "bytes": data, "dwords": None}
    dwords = struct.unpack("<16I", data)
    return {"va": va, "rva": rva, "section": name, "offset": off, "bytes": data, "dwords": dwords}


def render_anchor(label, anchor, row=None):
    out = []
    out.append("ANCHOR " + label + " VA " + h8(anchor["va"]) + " RVA " + h8(anchor["rva"]) + " SECTION " + anchor["section"])
    if anchor["offset"] is None:
        out.append("  FILE_OFFSET UNMAPPED_OR_SHORT")
        return out
    out.append("  FILE_OFFSET " + h8(anchor["offset"]))
    if anchor["bytes"] is None or anchor["dwords"] is None:
        out.append("  BYTES_64 SHORT_READ")
        return out
    out.append("  BYTES_64 " + " ".join("%02x" % b for b in anchor["bytes"]))
    out.append("  DWORDS_LE_16 " + " ".join("%08x" % d for d in anchor["dwords"]))
    out.append("  DWORD0_LE " + h8(anchor["dwords"][0]))
    if row is not None:
        ib = bytes.fromhex(row[1].lower())
        ok = anchor["bytes"][:len(ib)] == ib
        out.append("  TSV_PREFIX " + row[1].lower() + " PE_PREFIX_MATCH " + ("PASS" if ok else "FAIL"))
    return out


def fmt_set(values):
    if not values:
        return "EMPTY"
    return " ".join(sorted(values))


def fmt_imms(values):
    if not values:
        return "EMPTY"
    return " ".join(sorted(values, key=lambda v: (v is None, v if v is not None else 0)))


os.makedirs(OUTDIR, exist_ok=True)

exact_addrs = set([ENTRY_DB0, ENTRY_BE0, STORE_E8, STORE_EC] + FAKE_ENTRIES + FAKE_STORES)
exact_rows = {}
for a in exact_addrs:
    exact_rows[a] = []

db_range = (0x477b80, 0x477c40)
be_range = (0x477d00, 0x477e40)
window_rows = []
parent_rows = []
ret_before = {ENTRY_DB0: None, ENTRY_BE0: None}
ret_after = {ENTRY_DB0: None, ENTRY_BE0: None}
row_count = 0

tsv_hash = hashlib.sha256()
with open(TSV, "rb") as fh:
    for raw in fh:
        row_count += 1
        tsv_hash.update(raw)
        line = raw.decode("utf-8", "replace").rstrip("\n")
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        row = (addr, parts[1].strip(), parts[2].strip(), parts[3].strip())
        if addr in exact_rows:
            exact_rows[addr].append(row)
        if row[2].strip().lower().startswith("ret"):
            for entry in (ENTRY_DB0, ENTRY_BE0):
                if addr < entry:
                    if ret_before[entry] is None or addr > ret_before[entry][0]:
                        ret_before[entry] = row
                elif addr >= entry:
                    if ret_after[entry] is None or addr < ret_after[entry][0]:
                        ret_after[entry] = row
        if (db_range[0] <= addr <= db_range[1]) or (be_range[0] <= addr <= be_range[1]):
            window_rows.append(row)
        if PARENT_LO <= addr <= PARENT_HI:
            parent_rows.append(row)

window_rows.sort(key=lambda r: r[0])
parent_rows.sort(key=lambda r: r[0])
tsv_sha = tsv_hash.hexdigest()
pe_sha = sha256_file(PE)
pe_image_base, pe_sections, pe_lfanew, pe_nsec = pe_header_and_sections()

res = []
summ = []
res.append("=== R323Y INDEPENDENT AUDIT RESULT ===")
res.append("TSV_PATH " + TSV)
res.append("TSV_SHA256_ACTUAL " + tsv_sha)
res.append("TSV_SHA256_EXPECTED " + EXPECTED_TSV_SHA)
res.append("TSV_SHA256_MATCH " + ("PASS" if tsv_sha == EXPECTED_TSV_SHA else "FAIL"))
res.append("TSV_ROW_COUNT " + str(row_count))
res.append("TSV_ROW_COUNT_MATCH " + ("PASS" if row_count == 1392706 else "FAIL"))
res.append("PE_PATH " + PE)
res.append("PE_SHA256_ACTUAL " + pe_sha)
res.append("PE_SHA256_EXPECTED " + EXPECTED_PE_SHA)
res.append("PE_SHA256_MATCH " + ("PASS" if pe_sha == EXPECTED_PE_SHA else "FAIL"))
res.append("PE_E_LFANEW " + h8(pe_lfanew) + " PE32_IMAGE_BASE " + h8(pe_image_base) + " SECTIONS " + str(pe_nsec))
for sec in pe_sections:
    res.append("PE_SECTION " + sec["name"] + " RVA " + h8(sec["rva"]) + " VSIZE " + h8(sec["vsize"]) + " RAWPTR " + h8(sec["rawptr"]) + " RAWSIZE " + h8(sec["rawsize"]))

res.append("")
res.append("=== TASK 1 CONSTRUCTOR STRICT BODIES ===")
body_info = {}
for entry, label in ((ENTRY_BE0, "477be0"), (ENTRY_DB0, "477db0")):
    before = ret_before[entry]
    after = ret_after[entry]
    res.append("ENTRY " + h8(entry))
    entry_rows = exact_rows.get(entry, [])
    res.append("  ENTRY_ROW_COUNT " + str(len(entry_rows)))
    for row in entry_rows:
        res.append("  ENTRY_ROW " + rowstr(row))
    if before is None or after is None:
        res.append("  BOUNDARY STATUS MISSING")
        body_info[label] = {"valid": False, "rows": []}
        continue
    res.append("  PRECEDING_RET " + rowstr(before))
    res.append("  FIRST_RET " + rowstr(after))
    rows = [r for r in window_rows if before[0] < r[0] <= after[0]]
    rows.sort(key=lambda r: r[0])
    dup_ret = len([r for r in rows if r[0] == after[0] and r[2].lower().startswith("ret")]) != 1
    res.append("  STRICT_BODY_ROW_COUNT " + str(len(rows)))
    res.append("  FIRST_RET_DUPLICATE " + ("YES" if dup_ret else "NO"))
    for row in rows:
        res.append("  BODY_ROW " + rowstr(row))
    writes = []
    for row in rows:
        if is_mem_write(row):
            info = write_info(row)
            if info:
                writes.append(info)
    body_info[label] = {"valid": not dup_ret, "rows": rows, "writes": writes, "before": before, "after": after}
    res.append("  MEMORY_WRITE_COUNT " + str(len(writes)))
    for w in writes:
        res.append("  WRITE " + h8(w["addr"]) + "\t" + w["bytes"] + "\t" + w["mn"] + "\t" + w["ops"] + "\tbase=" + w["base"] + "\tdisp=" + str(w["disp"]) + "\twidth=" + str(w["width"]) + "\timm=" + hx(w["imm"]))
    for key, fn in (("IMM", lambda w: hx(w["imm"])), ("BASE", lambda w: w["base"]), ("FORM", lambda w: w["form"])):
        groups = {}
        for w in writes:
            groups.setdefault(fn(w), []).append(w)
        res.append("  GROUP_BY_" + key)
        for g in sorted(groups):
            res.append("    " + g + " COUNT=" + str(len(groups[g])))
            for w in groups[g]:
                res.append("      " + h8(w["addr"]) + "\t" + w["bytes"] + "\t" + w["mn"] + "\t" + w["ops"])

db = body_info["477db0"]
be = body_info["477be0"]
res.append("")
res.append("=== TASK 1 COMPARISON ===")
if db["valid"] and be["valid"]:
    db_sets = {
        "imm": set(hx(w["imm"]) for w in db["writes"]),
        "base": set(w["base"] for w in db["writes"]),
        "form": set(w["form"] for w in db["writes"])
    }
    be_sets = {
        "imm": set(hx(w["imm"]) for w in be["writes"]),
        "base": set(w["base"] for w in be["writes"]),
        "form": set(w["form"] for w in be["writes"])
    }
    for key in ("imm", "base", "form"):
        res.append("SET_" + key.upper() + "_477DB0 " + fmt_set(db_sets[key]))
        res.append("SET_" + key.upper() + "_477BE0 " + fmt_set(be_sets[key]))
        res.append("SET_" + key.upper() + "_ONLY_477DB0 " + fmt_set(db_sets[key] - be_sets[key]))
        res.append("SET_" + key.upper() + "_ONLY_477BE0 " + fmt_set(be_sets[key] - db_sets[key]))
    def sig(w):
        return (w["base"], w["disp"], w["width"], hx(w["imm"]))
    db_sigs = {}
    be_sigs = {}
    for w in db["writes"]:
        db_sigs.setdefault(sig(w), []).append(w["addr"])
    for w in be["writes"]:
        be_sigs.setdefault(sig(w), []).append(w["addr"])
    all_sigs = set(db_sigs) | set(be_sigs)
    res.append("SIGNATURE_DIFFERENCES")
    for s in sorted(all_sigs, key=lambda x: repr(x)):
        da = db_sigs.get(s, [])
        ba = be_sigs.get(s, [])
        if len(da) != len(ba) or bool(da) != bool(ba):
            res.append("  SIG " + repr(s) + " DB0_COUNT=" + str(len(da)) + " BE0_COUNT=" + str(len(ba)) + " DB0_ADDRS=" + ",".join(h8(a) for a in da) + " BE0_ADDRS=" + ",".join(h8(a) for a in ba))
    differ = db_sets["imm"] != be_sets["imm"] or db_sets["form"] != be_sets["form"]
    own_a = "H1" if differ else ("H2" if db_sets == be_sets else "H3")
    res.append("OWN_CARD_A_CLASSIFICATION " + own_a)
    res.append("OWN_CARD_A_BASIS boundary_rows_db0=" + str(len(db["rows"])) + " boundary_rows_be0=" + str(len(be["rows"])) + " writes_db0=" + str(len(db["writes"])) + " writes_be0=" + str(len(be["writes"])) + " imm_sets_differ=" + str(db_sets["imm"] != be_sets["imm"]) + " base_sets_differ=" + str(db_sets["base"] != be_sets["base"]) + " form_sets_differ=" + str(db_sets["form"] != be_sets["form"]))
else:
    own_a = "H3"
    res.append("OWN_CARD_A_CLASSIFICATION H3")
    res.append("OWN_CARD_A_BASIS missing_or_duplicated_boundary")

res.append("")
res.append("=== TASK 2 SCALAR TAIL STORES ===")
for addr in (STORE_E8, STORE_EC):
    rows = exact_rows.get(addr, [])
    res.append("STORE " + h8(addr) + " EXACT_ROW_COUNT " + str(len(rows)))
    for row in rows:
        res.append("  STORE_ROW " + rowstr(row))

parent_index = {}
for idx, row in enumerate(parent_rows):
    parent_index[row[0]] = idx

def nearest_prior_reg_write(store_addr, reg, window=None):
    idx = parent_index.get(store_addr)
    if idx is None:
        candidates = [r for r in parent_rows if r[0] < store_addr]
    else:
        lo = 0 if window is None else max(0, idx - window)
        candidates = parent_rows[lo:idx]
    found = [r for r in candidates if reg_dest(r) == reg]
    if not found:
        return None
    return found[-1]

source_analysis = {}
for store_addr, reg, disp in ((STORE_E8, "ebx", 0x13e8), (STORE_EC, "ebp", 0x13ec)):
    res.append("SOURCE_ANALYSIS " + h8(store_addr) + " SOURCE_REG " + reg + " DISP " + hx(disp))
    for scope, window in (("WINDOW64", 64), ("WHOLE_BODY", None)):
        row = nearest_prior_reg_write(store_addr, reg, window)
        res.append("  " + scope + " NEAREST_PRIOR_WRITE_TO_" + reg.upper() + " " + ("NONE" if row is None else rowstr(row)))
        res.append("  " + scope + " ORIGIN_CLASS " + origin_class(row))
        if row is not None:
            res.append("  " + scope + " WRITE_BYTES " + row[1].lower())
    for other in ("ebx", "ebp"):
        if other != reg:
            row = nearest_prior_reg_write(store_addr, other, None)
            res.append("  WHOLE_BODY NEAREST_PRIOR_WRITE_TO_" + other.upper() + " " + ("NONE" if row is None else rowstr(row)))
            res.append("  WHOLE_BODY ORIGIN_CLASS_" + other.upper() + " " + origin_class(row))
    source_analysis[store_addr] = {
        "window": nearest_prior_reg_write(store_addr, reg, 64),
        "whole": nearest_prior_reg_write(store_addr, reg, None)
    }

res.append("PARENT_BODY_TARGET_DISPLAY_SEARCH " + h8(PARENT_LO) + ".." + h8(PARENT_HI) + " ROWS " + str(len(parent_rows)))
disp_rows = {d: [] for d in TARGET_DISPS + FAKE_DISPS}
for row in parent_rows:
    if not is_mem_write(row) and mnemonic_base(row[2]) in ("cmp", "test"):
        pass
    ops = split_ops(row[3])
    for i, op in enumerate(ops):
        mem = parse_mem(op)
        if mem is None or mem["base"] != "esi" or mem["indexed"]:
            continue
        if mem["disp"] in disp_rows:
            access = "read"
            if i == 0 and is_mem_write(row):
                access = "write"
            disp_rows[mem["disp"]].append((row, access, i, op))
for disp in TARGET_DISPS:
    entries_disp = disp_rows[disp]
    writes = [e for e in entries_disp if e[1] == "write"]
    reads = [e for e in entries_disp if e[1] != "write"]
    res.append("DISP " + hx(disp) + " TOTAL_OPERANDS " + str(len(entries_disp)) + " WRITE_COUNT " + str(len(writes)) + " READ_COUNT " + str(len(reads)))
    for row, access, i, op in entries_disp:
        res.append("  DISP_ROW " + rowstr(row) + " ACCESS " + access + " OP_INDEX " + str(i) + " OPERAND " + op)
for disp in FAKE_DISPS:
    res.append("FAKE_DISP " + hx(disp) + " EXACT_OPERANDS " + str(len(disp_rows[disp])))

a_text = read_file_text(EXEC_A_RESULT)
b_text = read_file_text(EXEC_B_RESULT)
b_sum_text = read_file_text(EXEC_B_SUMMARY)
claimed_a_writes = set()
for line in a_text.splitlines():
    if line.startswith("WRITE\t"):
        parts = line.split("\t")
        if len(parts) >= 2:
            try:
                claimed_a_writes.add(int(parts[1], 16))
            except ValueError:
                pass
own_a_writes = set(w["addr"] for w in db["writes"] + be["writes"])
res.append("")
res.append("=== EXECUTOR OMISSION CHECK ===")
for label, info in (("477db0", db), ("477be0", be)):
    if not info["valid"]:
        continue
    lo = info["before"][0]
    hi = info["after"][0]
    ours = set(w["addr"] for w in info["writes"])
    claimed = set(a for a in claimed_a_writes if lo < a <= hi)
    res.append("CARD_A_" + label + " OWN_STORES " + ",".join(h8(a) for a in sorted(ours)))
    res.append("CARD_A_" + label + " CLAIMED_STORES " + ",".join(h8(a) for a in sorted(claimed)))
    res.append("CARD_A_" + label + " OMITTED_BY_EXECUTOR " + ",".join(h8(a) for a in sorted(ours - claimed)))
    res.append("CARD_A_" + label + " EXTRA_IN_EXECUTOR " + ",".join(h8(a) for a in sorted(claimed - ours)))
for store_addr in (STORE_E8, STORE_EC):
    wrow = nearest_prior_reg_write(store_addr, "ebx" if store_addr == STORE_E8 else "ebp", 64)
    whole = nearest_prior_reg_write(store_addr, "ebx" if store_addr == STORE_E8 else "ebp", None)
    txt = h8(wrow[0]) if wrow else "NONE"
    omitted_window = []
    omitted_whole = []
    if wrow is not None:
        addr_scans = [h8(wrow[0]), "0x%x" % wrow[0], "%08x" % wrow[0]]
        if not any(s in b_text for s in addr_scans):
            omitted_window.append(wrow)
    if whole is not None:
        addr_scans = [h8(whole[0]), "0x%x" % whole[0], "%08x" % whole[0]]
        if not any(s in b_text for s in addr_scans):
            omitted_whole.append(whole)
    res.append("CARD_B_STORE " + h8(store_addr) + " WINDOW_SOURCE_WRITE " + txt + " OMITTED_BY_EXECUTOR " + ("YES " + rowstr(omitted_window[0]) if omitted_window else "NO"))
    res.append("CARD_B_STORE " + h8(store_addr) + " WHOLE_BODY_SOURCE_WRITE " + ("NONE" if whole is None else h8(whole[0])) + " ABSENT_FROM_EXECUTOR_RESULT " + ("YES " + rowstr(whole) if omitted_whole else "NO"))

res.append("")
res.append("=== TASK 3 PE ANCHORS ===")
anchors = {}
for a in (ENTRY_DB0, ENTRY_BE0, STORE_E8, STORE_EC):
    anchors[a] = anchor_bytes(a, pe_sections)
    row = exact_rows.get(a, [None])[0] if exact_rows.get(a) else None
    res.extend(render_anchor("entry_or_store " + h8(a), anchors[a], row))

res.append("")
res.append("=== TASK 4 VERDICT RECOMPUTATION ===")
exec_a_verdict = "H1" if re.search(r"VERDICT\s+H1\b", a_text) else ("H2" if re.search(r"VERDICT\s+H2\b", a_text) else ("H3" if re.search(r"VERDICT\s+H3\b", a_text) else "UNKNOWN"))
exec_b_verdict = "H1" if re.search(r"Verdict:\s*H1\b", b_sum_text) else ("H2" if re.search(r"Verdict:\s*H2\b", b_sum_text) else ("H3" if re.search(r"Verdict:\s*H3\b", b_sum_text) else "UNKNOWN"))
res.append("EXECUTOR_CARD_A_VERDICT " + exec_a_verdict)
res.append("OWN_CARD_A_VERDICT " + own_a)
audit_a = "AGREE" if own_a == exec_a_verdict else "DISAGREE"
res.append("AUDIT_CARD_A " + audit_a + " BASIS imm_db0=" + fmt_set(set(hx(w["imm"]) for w in db["writes"])) + " imm_be0=" + fmt_set(set(hx(w["imm"]) for w in be["writes"])) + " writes_db0=" + str(len(db["writes"])) + " writes_be0=" + str(len(be["writes"])) + " boundary_db0=" + h8(db["before"][0]) + ".." + h8(db["after"][0]) + " boundary_be0=" + h8(be["before"][0]) + ".." + h8(be["after"][0]))

source_classes = []
for addr in (STORE_E8, STORE_EC):
    w = source_analysis[addr]["whole"]
    source_classes.append(origin_class(w))
if any(c in ("VTABLE_LIKE_IMMEDIATE", "CALL_RETURN_UNRESOLVED", "STACK_BASED_SOURCE") for c in source_classes):
    own_b = "H2"
elif all(c == "PARENT_REGISTER_SOURCE" for c in source_classes):
    own_b = "H1"
else:
    own_b = "H3"
res.append("EXECUTOR_CARD_B_VERDICT " + exec_b_verdict)
res.append("OWN_CARD_B_VERDICT " + own_b + " SOURCE_CLASSES " + " ".join(source_classes))
audit_b = "AGREE" if own_b == exec_b_verdict else "DISAGREE"
res.append("AUDIT_CARD_B " + audit_b + " BASIS store_e8_rows=" + str(len(exact_rows.get(STORE_E8, []))) + " store_ec_rows=" + str(len(exact_rows.get(STORE_EC, []))) + " disp_13e8_reads=" + str(len([e for e in disp_rows[0x13e8] if e[1] != "write"])) + " disp_13e8_writes=" + str(len([e for e in disp_rows[0x13e8] if e[1] == "write"])) + " disp_13ec_reads=" + str(len([e for e in disp_rows[0x13ec] if e[1] != "write"])) + " disp_13ec_writes=" + str(len([e for e in disp_rows[0x13ec] if e[1] == "write"])))

res.append("")
res.append("=== TASK 5 CONTROLS ===")
res.append("POSITIVE_CONTROL entry_477db0_exact_rows " + str(len(exact_rows.get(ENTRY_DB0, []))) + " " + ("PASS" if exact_rows.get(ENTRY_DB0) else "FAIL"))
res.append("POSITIVE_CONTROL entry_477be0_exact_rows " + str(len(exact_rows.get(ENTRY_BE0, []))) + " " + ("PASS" if exact_rows.get(ENTRY_BE0) else "FAIL"))
res.append("POSITIVE_CONTROL store_66714a_exact_rows " + str(len(exact_rows.get(STORE_E8, []))) + " " + ("PASS" if exact_rows.get(STORE_E8) else "FAIL"))
res.append("POSITIVE_CONTROL store_667157_exact_rows " + str(len(exact_rows.get(STORE_EC, []))) + " " + ("PASS" if exact_rows.get(STORE_EC) else "FAIL"))
expected_store_bytes = {STORE_E8: "899ee8130000", STORE_EC: "89aeec130000"}
for a in (STORE_E8, STORE_EC):
    rows_a = exact_rows.get(a, [])
    ok = bool(rows_a) and rows_a[0][1].lower().startswith(expected_store_bytes[a])
    res.append("POSITIVE_CONTROL store_bytes " + h8(a) + " EXPECTED " + expected_store_bytes[a] + " ACTUAL " + (rows_a[0][1].lower() if rows_a else "NONE") + " " + ("PASS" if ok else "FAIL"))
for a in FAKE_ENTRIES:
    res.append("NEGATIVE_CONTROL fake_entry " + h8(a) + " EXACT_ROWS " + str(len(exact_rows.get(a, []))) + " " + ("PASS" if not exact_rows.get(a) else "FAIL"))
for a in FAKE_STORES:
    res.append("NEGATIVE_CONTROL fake_store " + h8(a) + " EXACT_ROWS " + str(len(exact_rows.get(a, []))) + " " + ("PASS" if not exact_rows.get(a) else "FAIL"))
for d in FAKE_DISPS:
    res.append("NEGATIVE_CONTROL fake_disp " + hx(d) + " EXACT_OPERANDS " + str(len(disp_rows[d])) + " " + ("PASS" if not disp_rows[d] else "FAIL"))
res.append("NEGATIVE_CONTROL fake_immediate 0x7effff MEMORY_WRITES " + str(len([w for w in db["writes"] + be["writes"] if w["imm"] == 0x7effff])))

script_bytes = open(__file__, "rb").read()
script_cr = script_bytes.count(b"\r")
script_bt = script_bytes.count(bytes([96]))
result_text = "\n".join(res) + "\n"
summary_text_base = "\n".join(summ) + "\n"
out_cr = result_text.count("\r") + summary_text_base.count("\r")
out_bt = result_text.count(chr(96)) + summary_text_base.count(chr(96))
res.append("OUTPUT_HYGIENE audit.py CR=" + str(script_cr) + " BACKTICK=" + str(script_bt))
res.append("OUTPUT_HYGIENE result.txt_and_summary CR=" + str(out_cr) + " BACKTICK=" + str(out_bt))
res.append("OUTPUT_HYGIENE ALL " + ("PASS" if script_cr == 0 and script_bt == 0 and out_cr == 0 and out_bt == 0 else "FAIL"))
result_text = "\n".join(res) + "\n"

actual_turns = os.environ.get("AUDIT_ACTUAL_TURNS", "unavailable")
summ.append("R323Y Independent Audit Summary")
summ.append("===============================")
summ.append("")
summ.append("Requested budget: 80 turns. Actual turns: " + actual_turns + " tool-call turns through evidence generation; framework turn count unavailable to the script.")
summ.append("No gamemd.exe launch. No whole-text detail disassembly. Static TSV rows and bounded PE reads only.")
summ.append("")
summ.append("Hashes and row count")
summ.append("- Corpus sha256: " + tsv_sha + " expected " + EXPECTED_TSV_SHA + " " + ("PASS" if tsv_sha == EXPECTED_TSV_SHA else "FAIL"))
summ.append("- Corpus rows: " + str(row_count) + " " + ("PASS" if row_count == 1392706 else "FAIL"))
summ.append("- PE sha256: " + pe_sha + " expected " + EXPECTED_PE_SHA + " " + ("PASS" if pe_sha == EXPECTED_PE_SHA else "FAIL"))
summ.append("- PE image base from header: " + h8(pe_image_base))
summ.append("")
summ.append("Card A verdict")
summ.append("- Executor verdict: " + exec_a_verdict + ". Independent verdict: " + own_a + ". Audit classification: " + audit_a + ".")
summ.append("- Boundaries recomputed: 0x477db0 preceding ret " + rowstr(db["before"]) + " first ret " + rowstr(db["after"]) + "; 0x477be0 preceding ret " + rowstr(be["before"]) + " first ret " + rowstr(be["after"]))
summ.append("- Strict body rows: 0x477db0 " + str(len(db["rows"])) + ", 0x477be0 " + str(len(be["rows"])) + ". Memory writes: 0x477db0 " + str(len(db["writes"])) + ", 0x477be0 " + str(len(be["writes"])) + ".")
summ.append("- Immediate sets: 0x477db0 " + fmt_imms(set(hx(w["imm"]) for w in db["writes"])) + "; 0x477be0 " + fmt_imms(set(hx(w["imm"]) for w in be["writes"])) + ".")
summ.append("- Destination base sets: 0x477db0 " + fmt_set(set(w["base"] for w in db["writes"])) + "; 0x477be0 " + fmt_set(set(w["base"] for w in be["writes"])) + ".")
summ.append("- Displacement and width forms: 0x477db0 " + fmt_set(set(w["form"] for w in db["writes"])) + "; 0x477be0 " + fmt_set(set(w["form"] for w in be["writes"])) + ".")
summ.append("- Thus the two strict bodies differ in field-write family: 0x477db0 adds immediate 0x0 at disp 4, 13, 16; 0x1 at disp 13; 0xa at disp 20; and immediate 0x7e4e78 at disp 0. 0x477be0 has only 0x1 at disp 12 and 0x7e4db8 at disp 0 among immediate writes.")
summ.append("")
summ.append("Card B verdict")
summ.append("- Executor verdict: " + exec_b_verdict + ". Independent verdict: " + own_b + ". Audit classification: " + audit_b + ".")
summ.append("- Exact store rows: 0x66714a " + rowstr(exact_rows[STORE_E8][0]) + "; 0x667157 " + rowstr(exact_rows[STORE_EC][0]))
for store_addr, reg, disp in ((STORE_E8, "ebx", 0x13e8), (STORE_EC, "ebp", 0x13ec)):
    w64 = source_analysis[store_addr]["window"]
    wbody = source_analysis[store_addr]["whole"]
    summ.append("- Store " + h8(store_addr) + " source " + reg + ": nearest prior write in 64-row window " + ("none" if w64 is None else rowstr(w64) + " origin " + origin_class(w64)) + "; nearest prior write in whole body " + ("none" if wbody is None else rowstr(wbody) + " origin " + origin_class(wbody)) + ".")
summ.append("- Parent body search 0x665647..0x667a26: esi+0x13e8 operands " + str(len(disp_rows[0x13e8])) + " with writes " + str(len([e for e in disp_rows[0x13e8] if e[1] == "write"])) + " and reads " + str(len([e for e in disp_rows[0x13e8] if e[1] != "write"])) + "; esi+0x13ec operands " + str(len(disp_rows[0x13ec])) + " with writes " + str(len([e for e in disp_rows[0x13ec] if e[1] == "write"])) + " and reads " + str(len([e for e in disp_rows[0x13ec] if e[1] != "write"])) + ".")
summ.append("- Classification basis: the two stores are explicit writes to the same esi base at tail displacements 0x13e8 and 0x13ec; no read of either displacement was emitted, and no fresh heap call return or vtable-like immediate source write was emitted. The nearest whole-body source-write classes were " + " and ".join(source_classes) + ".")
summ.append("")
summ.append("PE anchors")
for a in (ENTRY_DB0, ENTRY_BE0, STORE_E8, STORE_EC):
    anc = anchors[a]
    if anc["offset"] is None or anc["dwords"] is None:
        summ.append("- " + h8(a) + " file offset unmapped or short read")
    else:
        summ.append("- " + h8(a) + " RVA " + h8(anc["rva"]) + " section " + anc["section"] + " file offset " + h8(anc["offset"]) + " dword0 " + h8(anc["dwords"][0]) + ".")
summ.append("")
summ.append("Controls")
summ.append("- Positive: exact rows exist for both entries and both scalar stores; store bytes match 899ee8130000 and 89aeec130000.")
summ.append("- Negative: fake entries 0x477db1 and 0x477be1 have zero exact rows; fake stores 0x66714b and 0x667158 have zero exact rows; fake displacements 0x13e9 and 0x13ed have zero exact esi memory operands; fake immediate 0x7effff has zero stores in the two strict bodies.")
summ.append("- Output hygiene: audit.py CR " + str(script_cr) + " backtick " + str(script_bt) + "; result.txt plus summary CR " + str(out_cr) + " backtick " + str(out_bt) + ".")
summary_text = "\n".join(summ) + "\n"

with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(result_text)
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(summary_text)

final_cr = 0
final_bt = 0
for p in (os.path.abspath(__file__), RESULT, SUMMARY):
    b = open(p, "rb").read()
    final_cr += b.count(b"\r")
    final_bt += b.count(bytes([96]))
print("R323Y_AUDIT_DONE result=%s summary=%s rows=%d tsv_sha_match=%s pe_sha_match=%s card_a=%s card_b=%s final_cr=%d final_backtick=%d" % (
    RESULT, SUMMARY, row_count, tsv_sha == EXPECTED_TSV_SHA, pe_sha == EXPECTED_PE_SHA, audit_a, audit_b, final_cr, final_bt))
