#!/usr/bin/env python3
# R297AK Card A evidence generator.
# One streaming pass over insn.tsv + bounded PE seeks; emits result.txt only.
import hashlib
import os
import re
import struct
import sys

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r297ak/cardA/result.txt"
IMAGE_BASE = 0x400000

BASES = ("eax", "ecx", "edi", "edx", "esi")
R8 = set("al cl dl bl ah ch dh bh".split())
MEM_RE = re.compile(r"^byte ptr \[(eax|ecx|edi|edx|esi) \+ 0x2d\]")

lines = []
def emit(s=""):
    lines.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()

def parse_addr(s):
    return int(s, 16)

# PE section table (bounded header read only).
with open(PE, "rb") as f:
    header = f.read(0x400)
    e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
    f.seek(e_lfanew)
    pehdr = f.read(0x200)
    nsects = struct.unpack_from("<H", pehdr, 6)[0]
    optsz = struct.unpack_from("<H", pehdr, 20)[0]
    magic = struct.unpack_from("<H", pehdr, 24)[0]
    if magic != 0x10B:
        raise RuntimeError("unexpected PE magic %x" % magic)
    sections = []
    for i in range(nsects):
        off = e_lfanew + 24 + optsz + 40 * i
        f.seek(off)
        sh = f.read(40)
        name = sh[:8].split(b"\0")[0].decode("latin1")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", sh, 8)
        sections.append((name, vaddr, vsize, rawptr, rawsize))

def va_to_off(va):
    if va < IMAGE_BASE:
        return None
    rva = va - IMAGE_BASE
    for name, vaddr, vsize, rawptr, rawsize in sections:
        if vaddr <= rva < vaddr + vsize:
            off = rawptr + (rva - vaddr)
            if 0 <= off < rawsize:
                return off
    return None

def pe_byte(va):
    off = va_to_off(va)
    if off is None:
        return None
    with open(PE, "rb") as f:
        f.seek(off)
        return f.read(1)[0]

def pe_bytes(va, n):
    off = va_to_off(va)
    if off is None:
        return None
    with open(PE, "rb") as f:
        f.seek(off)
        return f.read(n)

# ---------- streaming pass ----------
tsv_sha = sha256(TSV)
pe_sha = sha256(PE)

rows = []  # (addr, bytes, mnemonic, operands) - only filtered rows retained
rows_2e = []
all_addrs = []
rows_count = 0
ret_addrs = []
e8_rows = []   # (addr, bytes, target)
e9_rows = []   # (addr, bytes, target)
call_index = []  # (source_va, target_va, mnemonic)

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for raw in f:
        parts = raw.rstrip("\r\n").split("\t")
        if len(parts) < 4:
            continue
        addr_s, byte_s, mnem, ops = parts[0], parts[1], parts[2], parts[3]
        rows_count += 1
        try:
            va = parse_addr(addr_s)
        except ValueError:
            continue
        all_addrs.append(va)
        if mnem == "ret":
            ret_addrs.append(va)

        # Exact decoded rel32 calls/jumps from the byte spelling.
        if byte_s.startswith("e8") and len(byte_s) >= 10:
            try:
                rel = struct.unpack("<i", bytes.fromhex(byte_s[2:10]))[0]
                target = (va + 5 + rel) & 0xFFFFFFFF
                tup = (va, byte_s, target)
                e8_rows.append(tup)
                call_index.append((va, target, "e8"))
            except (ValueError, struct.error):
                pass
        elif byte_s.startswith("e9") and len(byte_s) >= 10:
            try:
                rel = struct.unpack("<i", bytes.fromhex(byte_s[2:10]))[0]
                target = (va + 5 + rel) & 0xFFFFFFFF
                tup = (va, byte_s, target)
                e9_rows.append(tup)
                call_index.append((va, target, "e9"))
            except (ValueError, struct.error):
                pass

        if mnem != "mov":
            continue
        mo = MEM_RE.match(ops)
        if mo:
            rest = ops[mo.end():]
            if not rest.startswith(", "):
                continue
            src = rest[2:]
            if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", src) or src in R8:
                rows.append((va, byte_s, mnem, ops, mo.group(1), src))
        # control: fake displacement 0x2e, same bases / sources
        mo2 = re.match(r"^byte ptr \[(eax|ecx|edi|edx|esi) \+ 0x2e\]", ops)
        if mo2:
            rest2 = ops[mo2.end():]
            if rest2.startswith(", "):
                src2 = rest2[2:]
                if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", src2) or src2 in R8:
                    rows_2e.append((va, byte_s, mnem, ops, mo2.group(1), src2))

# Sorted address order and ret-bounded bodies.
all_addrs.sort()
ret_addrs.sort()
import bisect

def nearest_ret_before(va):
    i = bisect.bisect_left(ret_addrs, va)
    return ret_addrs[i - 1] if i > 0 else None

def nearest_ret_after(va):
    i = bisect.bisect_right(ret_addrs, va)
    return ret_addrs[i] if i < len(ret_addrs) else None

# Bodies keyed by ret-bounded start: first address strictly after preceding ret.
body_cache = {}
def body_of(va):
    start_ret = nearest_ret_before(va)
    end_ret = nearest_ret_after(va)
    start = None
    if start_ret is None:
        start = all_addrs[0]
    else:
        i = bisect.bisect_right(all_addrs, start_ret)
        if i < len(all_addrs):
            start = all_addrs[i]
    key = (start, end_ret)
    if key not in body_cache:
        if start is not None and end_ret is not None:
            lo = bisect.bisect_left(all_addrs, start)
            hi = bisect.bisect_left(all_addrs, end_ret)
            nrows = hi - lo
        else:
            nrows = -1
        body_cache[key] = {"start": start, "end": end_ret, "rows": nrows,
                           "stores": [], "vptr": [], "calls": []}
    return key, body_cache[key]

def body_bounds(va):
    start_ret = nearest_ret_before(va)
    end_ret = nearest_ret_after(va)
    if start_ret is None:
        start = all_addrs[0]
    else:
        i = bisect.bisect_right(all_addrs, start_ret)
        start = all_addrs[i] if i < len(all_addrs) else None
    return start, end_ret

for r in rows:
    key, body = body_of(r[0])
    body["stores"].append(r)

# Scan rows again in one resident pass (only filtered rows + call index) for body contents.
for va, byte_s, mnem, ops in []:
    pass

# Build body membership for calls and vptr stores using TSV addresses already indexed.
# For vptr stores we need rows not captured by the 0x2d filter: run a second bounded scan
# only over body address intervals after bodies are known.
body_ranges = []
for key, b in body_cache.items():
    if b["start"] is not None and b["end"] is not None:
        body_ranges.append((b["start"], b["end"], key))

def body_for_addr(va):
    for lo, hi, key in body_ranges:
        if lo <= va <= hi:
            return key
    return None

# Collect direct calls inside bodies.
for src, dst, kind in call_index:
    key = body_for_addr(src)
    if key is not None:
        body_cache[key]["calls"].append((src, dst, kind))

# Exact decoded callers whose target lands in a writer body; classify their own ret-bounded bodies.
caller_edges = []
for src, dst, kind in call_index:
    if body_for_addr(dst) is not None:
        caller_edges.append((src, dst, kind))
caller_body_bounds = {}
for src, dst, kind in caller_edges:
    caller_body_bounds[src] = body_bounds(src)
caller_body_ranges = [(st, en) for st, en in caller_body_bounds.values() if st is not None and en is not None]
caller_body_vptr = {}

# Second bounded TSV scan for dword immediate stores to vptr literals inside known bodies.
VPTRS = {0x7E195C, 0x7EDFAC, 0x7F108C}
vptr_rows = []
with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for raw in f:
        parts = raw.rstrip("\r\n").split("\t")
        if len(parts) < 4 or parts[2] != "mov":
            continue
        ops = parts[3]
        if ", 0x" not in ops and ", 0X" not in ops:
            continue
        try:
            va = parse_addr(parts[0])
        except ValueError:
            continue
        key = body_for_addr(va)
        caller_key = None
        if key is None:
            for st, en in caller_body_ranges:
                if st <= va <= en:
                    caller_key = (st, en)
                    break
        if key is None and caller_key is None:
            continue
        m = re.match(r"^dword ptr \[", ops)
        if not m:
            continue
        m2 = re.search(r",\s*(0x[0-9a-fA-F]+)\s*$", ops)
        if not m2:
            continue
        try:
            lit = int(m2.group(1), 16)
        except ValueError:
            continue
        if lit in VPTRS or 0x7E0000 <= lit <= 0x810000:
            vptr_rows.append((va, parts[1], ops, lit))
            if key is not None:
                body_cache[key]["vptr"].append((va, parts[1], ops, lit))
            if caller_key is not None:
                caller_body_vptr.setdefault(caller_key, []).append((va, parts[1], ops, lit))

# ---------- emit ----------
emit("R297AK Card A evidence")
emit("TSV " + TSV)
emit("TSV sha256 " + tsv_sha)
emit("TSV rows " + str(rows_count))
emit("PE " + PE)
emit("PE sha256 " + pe_sha)
emit("PE image_base 0x%x" % IMAGE_BASE)
emit("PE sections " + "; ".join("%s va=0x%x vsz=0x%x raw=0x%x rsz=0x%x" % s for s in sections))
emit()

emit("SECTION 1 store census")
emit("match mov byte ptr [BASE + 0x2d], SOURCE with BASE in eax/ecx/edi/edx/esi and SOURCE immediate or 8-bit register")
emit("total_rows %d" % len(rows))
by_base = {}
by_srcform = {}
for r in rows:
    by_base.setdefault(r[4], []).append(r)
    form = "imm" if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", r[5]) else "reg8"
    by_srcform.setdefault(form, []).append(r)
for base in BASES:
    emit("BASE %s count %d" % (base, len(by_base.get(base, []))))
for form in ("imm", "reg8"):
    emit("SOURCE_FORM %s count %d" % (form, len(by_srcform.get(form, []))))
for base in BASES:
    for r in sorted(by_base.get(base, [])):
        emit("STORE addr=0x%x bytes=%s mnemonic=%s operands=%s base=%s source=%s" % (r[0], r[1], r[2], r[3], r[4], r[5]))
emit()

emit("SECTION 2 ret-bounded bodies")
emit("distinct_bodies %d" % len(body_cache))
body_list = sorted(body_cache.values(), key=lambda b: (b["start"] if b["start"] is not None else 0))
for b in body_list:
    st = b["start"]
    en = b["end"]
    sb = pe_bytes(st, 1) if st is not None else None
    eb = pe_bytes(en, 1) if en is not None else None
    emit("BODY start=0x%s end=0x%s rows=%d stores=%d start_byte=%s ret_byte=%s" % (
        ("%x" % st) if st is not None else "?",
        ("%x" % en) if en is not None else "?",
        b["rows"], len(b["stores"]),
        sb.hex() if sb is not None else "unmapped",
        eb.hex() if eb is not None else "unmapped"))
    for r in sorted(b["stores"]):
        emit("  STORE addr=0x%x bytes=%s source=%s" % (r[0], r[1], r[5]))
emit()

emit("SECTION 3 vptr stores and calls per body")
for b in body_list:
    st = b["start"]
    emit("BODY 0x%s" % ("%x" % st if st is not None else "?"))
    if b["vptr"]:
        for va, bs, ops, lit in sorted(b["vptr"]):
            emit("  VPTR_STORE addr=0x%x bytes=%s operands=%s literal=0x%x" % (va, bs, ops, lit))
    else:
        emit("  VPTR_STORE none")
    if b["calls"]:
        for src, dst, kind in sorted(b["calls"]):
            emit("  DIRECT_%s site=0x%x target=0x%x" % (kind.upper(), src, dst))
    else:
        emit("  DIRECT_CALL none")
with_vptr = [b for b in body_list if b["vptr"]]
calls_only = [b for b in body_list if not b["vptr"] and b["calls"]]
thin = [b for b in body_list if not b["vptr"] and not b["calls"]]
emit("GROUP vptr_store count %d starts %s" % (len(with_vptr), " ".join("0x%x" % b["start"] for b in with_vptr)))
emit("GROUP direct_calls_only count %d starts %s" % (len(calls_only), " ".join("0x%x" % b["start"] for b in calls_only)))
emit("GROUP thin_wrappers count %d starts %s" % (len(thin), " ".join("0x%x" % b["start"] for b in thin)))
emit()

emit("SECTION 4 exact decoded in-edges")
# Exact decoded E8/E9 edges targeting any body start.
start_to_key = {}
for key, b in body_cache.items():
    if b["start"] is not None:
        start_to_key.setdefault(b["start"], []).append(key)
edges = {key: [] for key in body_cache}
for src, dst, kind in call_index:
    for key in start_to_key.get(dst, []):
        edges[key].append((src, dst, kind))
# exact decoded E8/E9 target census restricted to body address range (not just body start)
targets_in_body = {key: [] for key in body_cache}
for src, dst, kind in call_index:
    key = body_for_addr(dst)
    if key is not None:
        targets_in_body[key].append((src, dst, kind))
for key in sorted(body_cache, key=lambda k: (body_cache[k]["start"] if body_cache[k]["start"] is not None else 0)):
    b = body_cache[key]
    st = b["start"]
    emit("INEDGES body=0x%s exact_start=%d exact_into_range=%d" % ("%x" % st if st is not None else "?", len(edges[key]), len(targets_in_body[key])))
    for src, dst, kind in sorted(edges[key]):
        emit("  CALLER_START src=0x%x target=0x%x kind=%s" % (src, dst, kind))
    for src, dst, kind in sorted(targets_in_body[key])[:40]:
        emit("  CALLER_INRANGE src=0x%x target=0x%x kind=%s" % (src, dst, kind))
emit()
emit("SECTION 4B caller-body vptr classification")
caller_linked = []
for key, b in body_cache.items():
    st = b["start"]
    if not b["vptr"]:
        links = []
        for src, dst, kind in targets_in_body[key]:
            cb = caller_body_bounds.get(src)
            cv = caller_body_vptr.get(cb, []) if cb is not None else []
            links.append((src, dst, kind, cb, len(cv)))
        if any(x[4] > 0 for x in links):
            caller_linked.append(key)
        emit("NO_VPTR_BODY 0x%s decoded_caller_edges=%d caller_body_with_vptr=%d" % ("%x" % st if st is not None else "?", len(links), sum(1 for x in links if x[4] > 0)))
        for src, dst, kind, cb, nv in links:
            emit("  CALLER src=0x%x target=0x%x kind=%s caller_body=0x%s caller_body_vptr_stores=%d" % (src, dst, kind, ("%x" % cb[0]) if cb and cb[0] is not None else "?", nv))
emit("GROUP vptr_store count %d" % sum(1 for b in body_cache.values() if b["vptr"]))
emit("GROUP invoked_from_vptr_body count %d starts %s" % (len(caller_linked), " ".join("0x%x" % body_cache[k]["start"] for k in caller_linked)))
emit("GROUP neither_vptr_nor_vptr_caller count %d" % sum(1 for k, b in body_cache.items() if not b["vptr"] and k not in caller_linked))
combined = sum(1 for k, b in body_cache.items() if b["vptr"] or k in caller_linked)
emit("H1_COMBINED count %d of %d" % (combined, len(body_cache)))
emit("H2_UNIFORM_STANDALONE count %d" % sum(1 for k, b in body_cache.items() if not b["vptr"] and k not in caller_linked))
emit()
emit("FOCUS stores at 0x723ea2 and 0x723eb2")
for addr in (0x723EA2, 0x723EB2):
    key, b = body_of(addr)
    edges.setdefault(key, [])
    emit("FOCUS store=0x%x body=0x%s exact_start_edges=%d exact_inrange_edges=%d" % (addr, "%x" % b["start"] if b["start"] is not None else "?", len(edges[key]), len(targets_in_body[key])))
    for src, dst, kind in sorted(edges[key]):
        emit("  CALLER src=0x%x target=0x%x kind=%s" % (src, dst, kind))
emit()
busiest = sorted(body_cache, key=lambda k: len(targets_in_body[k]), reverse=True)[:3]
emit("BUSIEST 3 bodies by exact in-edge count")
for key in busiest:
    b = body_cache[key]
    emit("BUSIEST body=0x%s exact_start=%d exact_inrange=%d" % ("%x" % b["start"] if b["start"] is not None else "?", len(edges[key]), len(targets_in_body[key])))
    for src, dst, kind in sorted(edges[key]):
        emit("  CALLER src=0x%x target=0x%x kind=%s" % (src, dst, kind))
emit()
emit("DISCREPANCY_NOTE exact_start counts decoded E8/E9 rel32 edges whose target equals the first instruction after the preceding ret; exact_inrange counts decoded edges landing anywhere within the ret-bounded body including alignment nops and entry thunks. Bodies whose ret-bounded start is a NOP can receive calls at a later real entry point, so exact_start undercounts caller linkage.")

emit()
emit("SECTION 5 controls")
emit("CONTROL fake_offset_0x2e_rows %d (must differ from %d)" % (len(rows_2e), len(rows)))
# positive decode control
ctrl_bytes = bytes.fromhex("e8f1600000")
ctrl_target = (0x40100A + 5 + struct.unpack("<i", ctrl_bytes[1:5])[0]) & 0xFFFFFFFF
emit("CONTROL positive_decode bytes=e8f1600000 addr=0x40100a target=0x%x (expect 0x407100)" % ctrl_target)
# negative PE control: byte at 0x6d024e must be 0x8b
neg = pe_byte(0x6D024E)
emit("CONTROL negative_pe addr=0x6d024e byte=%s (expect 8b, not c3)" % (("%02x" % neg) if neg is not None else "unmapped"))

result = "\n".join(lines) + "\n"
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(result)
print("wrote", OUT, "bytes", len(result.encode("utf-8")), "rows", rows_count, "stores", len(rows), "bodies", len(body_cache))
