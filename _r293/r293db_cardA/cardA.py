#!/usr/bin/env python3
# R293 Card A: static-only evidence for base vector initializer 0x5d89f0 hosts.
# Reads insn.tsv as text rows only. Detail disassembly only in <=64-byte windows.
import hashlib
import re

import pefile

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r293/r293db_cardA/cardA.txt"
IMAGE_BASE = 0x400000

lines_out = []
def emit(s=""):
    lines_out.append(str(s))

def hx(a):
    return format(a, "x")

# ---------- Load TSV (text rows only) ----------
rows = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        addr_s, byte_s, mnem, operand = parts
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        rows.append((addr, addr_s, byte_s, mnem, operand))

nrows = len(rows)
idx_by_addr = {}
for i, r in enumerate(rows):
    idx_by_addr[r[0]] = i

def rowctx(i):
    a, a_s, b, m, o = rows[i]
    return "%s\t%s\t%s\t%s" % (a_s, b, m, o)

# ---------- T1: all direct E8 callers to targets ----------
def find_e8_callers(target):
    out = []
    for i, r in enumerate(rows):
        addr, a_s, b, m, o = r
        if m != "call" or not b.startswith("e8") or len(b) != 10:
            continue
        rel = int.from_bytes(bytes.fromhex(b[2:]), "little")
        if rel & 0x80000000:
            rel -= 0x100000000
        dest = addr + 5 + rel
        if dest == target:
            out.append((i, addr, b, o))
    return out

callers_89f0 = find_e8_callers(0x5d89f0)
callers_8a25 = find_e8_callers(0x5d8a25)
callers_86d0 = find_e8_callers(0x5d86d0)

emit("=" * 78)
emit("T1. DIRECT E8 CALLERS OF 0x5d89f0")
emit("=" * 78)
emit("total_direct_e8_callers_5d89f0 = %d" % len(callers_89f0))
for i, addr, b, o in callers_89f0:
    emit("caller@%s  bytes=%s  operand=%s" % (hx(addr), b, o))
    emit("  -- 16 preceding --")
    for j in range(max(0, i - 16), i):
        emit("  " + rowctx(j))
    emit("  > call " + rowctx(i))
    emit("  -- 8 following --")
    for j in range(i + 1, min(nrows, i + 9)):
        emit("  " + rowctx(j))
    emit("")

emit("T1 CONTROL: callers_5d8a25 = %d (expected 0)" % len(callers_8a25))
for i, addr, b, o in callers_8a25:
    emit("  unexpected@%s %s %s" % (hx(addr), b, o))
emit("T1 CONTROL: callers_5d86d0 = %d (expected 1 at 0x5d7d08)" % len(callers_86d0))
for i, addr, b, o in callers_86d0:
    emit("  found@%s %s %s" % (hx(addr), b, o))

caller_addrs = set(a for _, a, _, _ in callers_89f0)
t1_pos_5d5f62 = 0x5d5f62 in caller_addrs
t1_pos_5d79f0 = 0x5d79f0 in caller_addrs
t1_neg_8a25 = (len(callers_8a25) == 0)
t1_neg_86d0 = (len(callers_86d0) == 1 and callers_86d0[0][1] == 0x5d7d08)

# ---------- Global header field watch set ----------
GLOBALS = {
    0xabfda0: "hdr0_vptr",
    0xabfda4: "hdr4",
    0xabfdb0: "hdrB0",
    0xabfdb4: "hdrB4",
}

MEM_RE = re.compile(r"dword ptr \[([^\]]+)\]")

def mem_targets(operand, known):
    """Return list of (global_addr, mode) referenced in operand."""
    out = []
    for m in MEM_RE.finditer(operand):
        inner = m.group(1).strip()
        dm = re.match(r"^0x([0-9a-fA-F]+)$", inner)
        if dm:
            g = int(dm.group(1), 16)
            if g in GLOBALS:
                out.append((g, "absolute"))
            continue
        pm = re.match(r"^(\w+)(?:\s*\+\s*(0x[0-9a-fA-F]+))?$", inner)
        if pm and pm.group(1) in known:
            base = known[pm.group(1)]
            disp = int(pm.group(2), 16) if pm.group(2) else 0
            g = base + disp
            if g in GLOBALS:
                out.append((g, "reg+%s (%s)" % (hx(disp), pm.group(1))))
    return out

def classify_global_refs(body_rows):
    known = {}   # reg -> global base address loaded via mov reg,0xABF...
    found = []
    for k, (addr, a_s, b, m, o) in enumerate(body_rows):
        # Track register loads of a global address (mov reg, 0xABF...).
        mm = re.match(r"^(\w+),\s*0x([0-9a-fA-F]+)$", o)
        if m == "mov" and mm:
            reg, val = mm.group(1), int(mm.group(2), 16)
            if val in GLOBALS:
                known[reg] = val
        if m == "lea":
            continue  # handled separately as ADDRESS_LOAD
        targets = mem_targets(o, known)
        if not targets:
            continue
        # Determine access direction and source.
        cls = "OTHER"
        src_value = None
        if m == "mov" and "," in o:
            dst, src = o.split(",", 1)
            dst_mem = "dword ptr [" in dst
            src_mem = "dword ptr [" in src
            if dst_mem and not src_mem:
                cls = "WRITE_IMM" if re.match(r"^0x[0-9a-fA-F]+$", src.strip()) else "WRITE_REG"
                if src.strip().startswith("0x"):
                    src_value = int(src.strip(), 16)
                else:
                    src_value = src.strip()
            elif src_mem and not dst_mem:
                cls = "READ"
            elif dst_mem and src_mem:
                cls = "MEM_TO_MEM"
        elif m in ("inc", "dec", "add", "sub", "and", "or", "xor", "adc", "sbb"):
            cls = "READ_MODIFY_WRITE"
        elif m in ("cmp", "test", "push"):
            cls = "READ"
        for g, mode in targets:
            found.append({
                "addr": addr, "bytes": b, "mnem": m, "operand": o,
                "global": g, "label": GLOBALS[g], "class": cls,
                "src": src_value, "mode": mode, "index": k,
            })
    return found

def lea_global_loads(body_rows):
    out = []
    for k, (addr, a_s, b, m, o) in enumerate(body_rows):
        if m != "lea":
            continue
        mm = re.match(r"^\w+,\s*\[0x([0-9a-fA-F]+)\]$", o)
        if mm:
            g = int(mm.group(1), 16)
            if g in GLOBALS:
                out.append({"addr": addr, "bytes": b, "mnem": m, "operand": o,
                            "global": g, "label": GLOBALS[g], "class": "ADDRESS_LOAD",
                            "src": None, "mode": "absolute", "index": k})
    return out

# ---------- T2: containing function bodies ----------
def find_body(anchor):
    ai = idx_by_addr.get(anchor)
    if ai is None:
        return None, [], None, False
    ret_i = None
    for j in range(ai, nrows):
        if rows[j][3] in ("ret", "retf"):
            ret_i = j
            break
    body = rows[ai:ret_i + 1] if ret_i is not None else [rows[ai]]
    return anchor, body, (rows[ret_i][0] if ret_i is not None else None), (ret_i is not None)

HOSTS = [
    ("0x5d5f62", 0x5d5f62, 0x5d5f30),
    ("0x5d79f0", 0x5d79f0, 0x5d7590),
]

emit("")
emit("=" * 78)
emit("T2. CONTAINING FUNCTION BODIES (anchor -> first ret)")
emit("=" * 78)

host_results = {}
for name, call_addr, anchor in HOSTS:
    entry, body, ret_addr, found_ret = find_body(anchor)
    emit("")
    emit("HOST %s  call_site=%s  anchor=%s" % (name, hx(call_addr), hx(anchor)))
    emit("  entry=%s  ret=%s  ret_found=%s  body_instruction_count=%d" % (
        hx(entry) if entry else "NA", hx(ret_addr) if ret_addr else "NA",
        found_ret, len(body)))
    refs = classify_global_refs(body) + lea_global_loads(body)
    refs.sort(key=lambda x: x["index"])
    emit("  global header field accesses inside body: %d" % len(refs))
    for rf in refs:
        emit("    @%s bytes=%s mnem=%s operand=%s | global=%s(%s) class=%s src=%s mode=%s" % (
            hx(rf["addr"]), rf["bytes"], rf["mnem"], rf["operand"],
            hx(rf["global"]), rf["label"], rf["class"],
            rf["src"] if rf["src"] is not None else "-", rf["mode"]))
    if not refs:
        emit("    (none)")
    # vptr value loads (0x7eed40 / 0x7eed20) anywhere in body.
    vp_loads = []
    for k, (addr, a_s, b, m, o) in enumerate(body):
        for val in (0x7eed40, 0x7eed20):
            if re.search(r"\b0x%x\b" % val, o, re.I):
                vp_loads.append({"addr": addr, "bytes": b, "mnem": m, "operand": o,
                                 "value": val, "index": k})
    emit("  vptr-value occurrences (0x7eed40 / 0x7eed20): %d" % len(vp_loads))
    for vp in vp_loads:
        emit("    @%s bytes=%s mnem=%s operand=%s value=0x%x" % (
            hx(vp["addr"]), vp["bytes"], vp["mnem"], vp["operand"], vp["value"]))
    host_results[name] = {
        "entry": entry, "ret": ret_addr, "body": body, "refs": refs,
        "vp_loads": vp_loads, "call_addr": call_addr, "anchor": anchor,
    }

# ---------- T3: ecx provenance trace ----------
emit("")
emit("=" * 78)
emit("T3. ECX PROVENANCE (<=12 instructions backward from call)")
emit("=" * 78)

def trace_ecx(call_addr):
    ci = idx_by_addr.get(call_addr)
    if ci is None:
        return []
    events = []
    lo = max(0, ci - 12)
    for j in range(ci - 1, lo - 1, -1):
        addr, a_s, b, m, o = rows[j]
        dst = o.split(",", 1)[0].strip() if "," in o else o.strip()
        if dst == "ecx":
            events.append((addr, b, m, o))
    return events

for name, call_addr, anchor in HOSTS:
    emit("")
    emit("HOST %s call@%s" % (name, hx(call_addr)))
    evs = trace_ecx(call_addr)
    for addr, b, m, o in evs:
        emit("  @%s bytes=%s mnem=%s operand=%s writes_ecx=True" % (
            hx(addr), b, m, o))
    if not evs:
        emit("  (no ecx write found in 12-instruction window)")
    cls = "SYMBOLIC"
    for addr, b, m, o in evs:
        om = re.match(r"^ecx,\s*(0x[0-9a-fA-F]+)$", o.strip(), re.I)
        if om and int(om.group(1), 16) in GLOBALS:
            cls = "GLOBAL_CONTAINER_ADDRESS"
        elif "0xabf" in o.lower():
            cls = "DERIVED_GLOBAL_ADDRESS"
        elif re.match(r"^ecx,\s*\w+$", o.strip(), re.I):
            cls = cls if cls != "SYMBOLIC" else "REGISTER_RELAY"
    emit("  ecx_classification = %s" % cls)

emit("")
emit("CONTROL base vptr site expected @0x5d5b28 bytes=c705a0fdab0040ed7e00")
emit("CONTROL call expected @0x5d5b3f bytes=e8f92f1f00")
for ca, exp in ((0x5d5b28, "c705a0fdab0040ed7e00"), (0x5d5b3f, "e8f92f1f00")):
    i = idx_by_addr.get(ca)
    if i is None:
        emit("  @%s NOT_IN_TSV expected=%s" % (hx(ca), exp))
    else:
        a, a_s, b, m, o = rows[i]
        emit("  @%s bytes=%s mnem=%s operand=%s expected=%s match=%s" % (
            hx(ca), b, m, o, exp, b == exp))

# ---------- T4: PE byte verification ----------
emit("")
emit("=" * 78)
emit("T4. PE BYTE VERIFICATION (32-byte windows)")
emit("=" * 78)

pe = pefile.PE(BIN)
sections = []
for s in pe.sections:
    name = s.Name.decode(errors="replace").strip("\x00")
    va = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
    sections.append((name, va, va + s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData))

def va_to_off(va):
    for name, v0, v1, raw, rsz in sections:
        if v0 <= va < v1:
            off = raw + (va - v0)
            if off < raw + rsz:
                return off, name
    return None, None

WINDOWS = [0x5d5f30, 0x5d5f62, 0x5d7590, 0x5d79f0, 0x5d5b28, 0x5d89f0]
with open(BIN, "rb") as bf:
    bin_data = bf.read()

t4_results = {}
for va in WINDOWS:
    off, sec = va_to_off(va)
    if off is None:
        emit("@%s section=NA offset=NA match=False" % hx(va))
        t4_results[va] = False
        continue
    win = bin_data[off:off + 32]
    pehex = win.hex()
    tsvhex_parts = []
    cur = va
    while cur - va < 32:
        i = idx_by_addr.get(cur)
        if i is None:
            break
        b = rows[i][2]
        if len(b) % 2:
            break
        tsvhex_parts.append(b)
        cur += len(b) // 2
    tsvhex = "".join(tsvhex_parts)
    n = min(len(pehex), len(tsvhex))
    match = (n > 0 and pehex[:n] == tsvhex[:n])
    emit("@%s section=%s fileoff=%s" % (hx(va), sec, hx(off)))
    emit("  PE32  =%s" % pehex)
    emit("  TSV   =%s" % tsvhex)
    emit("  compared_bytes=%d match=%s" % (n // 2, match))
    t4_results[va] = match

# ---------- T5: verdicts ----------
emit("")
emit("=" * 78)
emit("T5. VERDICTS")
emit("=" * 78)

for name, call_addr, anchor in HOSTS:
    hr = host_results[name]
    refs = hr["refs"]
    vp_loads = hr["vp_loads"]
    # Writes to 0xabfda0 (vptr slot). Check class and resolved source value.
    w_vptr = [r for r in refs if r["global"] == 0xabfda0 and r["class"].startswith("WRITE")]
    w_vptr_imm = [r for r in w_vptr if r["class"] == "WRITE_IMM" and
                  r["src"] in (0x7eed40, 0x7eed20)]
    w_vptr_reg = [r for r in w_vptr if r["class"] == "WRITE_REG"]
    # Associate register writes with a preceding vptr-value load.
    vp_regs = set()
    for vp in vp_loads:
        if vp["mnem"] == "mov":
            dm = re.match(r"^(\w+),\s*0x", vp["operand"])
            if dm:
                vp_regs.add((dm.group(1), vp["value"]))
    vptr_write_via_reg = []
    for r in w_vptr_reg:
        src_reg = str(r["src"]).strip()
        for reg, val in vp_regs:
            if src_reg == reg and val in (0x7eed40, 0x7eed20):
                vptr_write_via_reg.append((r, val))
    # Count/capacity writes to the other three fields.
    w_cc = [r for r in refs if r["global"] in (0xabfda4, 0xabfdb0, 0xabfdb4)
            and r["class"].startswith("WRITE")]
    w_zero = [r for r in w_cc if r["src"] == 0]
    any_w = [r for r in refs if r["class"].startswith("WRITE")]

    has_vptr = bool(w_vptr_imm or vptr_write_via_reg)
    if has_vptr and w_cc:
        verdict = "H1 (constructor-like reset)"
    elif w_zero and not has_vptr:
        verdict = "H3 (clear-only: explicit zero write to count/capacity, no vptr write)"
    elif not any_w:
        verdict = "H2 (rebind/reuse: no header writes)"
    else:
        verdict = "H2/H3 ambiguous (header writes present but no vptr write and no explicit zero)"

    emit("")
    emit("%s:" % name)
    emit("  verdict = %s" % verdict)
    emit("  writes to 0xabfda0 (vptr slot): %d" % len(w_vptr))
    for r in w_vptr:
        emit("    @%s bytes=%s mnem=%s operand=%s class=%s src=%s" % (
            hx(r["addr"]), r["bytes"], r["mnem"], r["operand"], r["class"], r["src"]))
    emit("  VPTR immediate-to-memory writes: %d" % len(w_vptr_imm))
    emit("  VPTR writes via register loaded with 0x7eed40/0x7eed20: %d" % len(vptr_write_via_reg))
    for r, val in vptr_write_via_reg:
        emit("    @%s bytes=%s operand=%s src_reg=%s vptr_value=0x%x" % (
            hx(r["addr"]), r["bytes"], r["operand"], r["src"], val))
    emit("  count/capacity writes (0xabfda4/0xabfdb0/0xabfdb4): %d" % len(w_cc))
    for r in w_cc:
        emit("    @%s bytes=%s mnem=%s operand=%s class=%s src=%s" % (
            hx(r["addr"]), r["bytes"], r["mnem"], r["operand"], r["class"], r["src"]))
    emit("  explicit ZERO writes to count/capacity: %d" % len(w_zero))
    emit("  all header writes in body: %d" % len(any_w))
    emit("  repeatable header-write groups in body (abfda0 vptr writes): %d" % len(w_vptr))
    emit("  definite host semantic name supportable from static bytes alone: %s" % (
        "H1 role (constructor-like reset) statically supported; exact symbol name NOT provable" if has_vptr else "NO"))
    emit("  runtime values inferred: NO")

# ---------- Self-check ----------
emit("")
emit("=" * 78)
emit("SELF-CHECK")
emit("=" * 78)

def sha256_prefix(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]

emit("sha256_prefix_insn_tsv=%s" % sha256_prefix(TSV))
emit("sha256_prefix_gamemd_exe=%s" % sha256_prefix(BIN))
emit("insn_tsv_row_count=%d" % nrows)
emit("output_line_count=__LINECOUNT__")
emit("backtick_count_in_output=__BACKTICKS__")
emit("CR_count_in_output=__CRCOUNT__")
emit("")
emit("pass_fail_table:")
emit("  T1_total_callers=%d (expected 6)" % len(callers_89f0))
emit("  T1_positive_5d5f62=%s" % ("PASS" if t1_pos_5d5f62 else "FAIL"))
emit("  T1_positive_5d79f0=%s" % ("PASS" if t1_pos_5d79f0 else "FAIL"))
emit("  T1_negative_8a25_zero=%s" % ("PASS" if t1_neg_8a25 else "FAIL"))
emit("  T1_negative_86d0_one_at_5d7d08=%s" % ("PASS" if t1_neg_86d0 else "FAIL"))
for va in WINDOWS:
    emit("  T4_match_%s=%s" % (hx(va), "PASS" if t4_results.get(va) else "FAIL"))

# ---------- Write output (replace self-check placeholders with final counts) ----------
nl = len(lines_out)
nb = sum(line.count("`") for line in lines_out)
nr = sum(line.count("\r") for line in lines_out)
text = "\n".join(lines_out) + "\n"
text = text.replace("__LINECOUNT__", str(nl))
text = text.replace("__BACKTICKS__", str(nb))
text = text.replace("__CRCOUNT__", str(nr))
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)
print("WROTE %s lines=%d backticks=%d CR=%d" % (OUT, nl, nb, nr))
