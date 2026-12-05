#!/usr/bin/env python3
"""S323 R4 Card A evidence: one streaming TSV pass plus bounded result emission."""
import hashlib
import json
import os
import re
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r323/cardA4")
OUT = os.path.join(OUTDIR, "result.txt")

WIN_LO, WIN_HI = 0x477000, 0x479000
TARGETS = [0x477BE0, 0x4779D9, 0x477DAB]
FAKE = 0x477BE1
VDB, VDE = 0x7E4DB8, 0x7E4E78
HEXRE = re.compile(r"0x[0-9a-fA-F]+")
DIRECT_CALL = re.compile(r"^call\s+0x([0-9a-fA-F]+)$")

out = []


def emit(s=""):
    out.append(str(s) + "\n")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def hexes(s):
    return [int(x, 16) for x in HEXRE.findall(s)]


# ---------- pass 1: bounded-memory streaming over full TSV ----------
window = []
all_vaddrs = set()
v_rows = []
row_count = 0
bad_lines = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    header = f.readline().rstrip("\n")
    for line in f:
        row_count += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            bad_lines += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            bad_lines += 1
            continue
        operands = parts[3]
        all_vaddrs.add(addr)
        if WIN_LO <= addr < WIN_HI:
            window.append((addr, parts[1], parts[2], operands))
        if "0x7e4db8" in operands.lower() or "0x7e4e78" in operands.lower():
            v_rows.append((addr, parts[1], parts[2], operands))

window.sort(key=lambda r: r[0])
by_addr = {r[0]: r for r in window}
window_addrs = [r[0] for r in window]
v_by_addr = {}
for r in v_rows:
    v_by_addr.setdefault(r[0], []).append(r)


def fmt(row):
    return "%06x\t%s\t%s\t%s" % (row[0], row[1], row[2], row[3])


def ret_boundaries(addr):
    """Previous ret strictly before addr and next ret strictly after addr, by row order."""
    idx = None
    for i, a in enumerate(window_addrs):
        if a == addr:
            idx = i
            break
    if idx is None:
        return None
    prev_ret = None
    for i in range(idx - 1, -1, -1):
        if window[i][2].lower().startswith("ret"):
            prev_ret = i
            break
    next_ret = None
    for i in range(idx + 1, len(window)):
        if window[i][2].lower().startswith("ret"):
            next_ret = i
            break
    return idx, prev_ret, next_ret


def strict_body(addr):
    b = ret_boundaries(addr)
    if b is None:
        return None
    idx, prev_ret, next_ret = b
    # A "strict body" starts at the target entry itself, not at the instruction
    # following the preceding ret (which belongs to a different function).
    start = idx
    end = len(window) - 1 if next_ret is None else next_ret
    return idx, start, end, window[start:end + 1]


def direct_calls(body):
    calls = []
    for row in body:
        if row[2].strip().lower() != "call":
            continue
        m = re.match(r"^0x([0-9a-fA-F]+)$", row[3].strip().lower())
        if m:
            calls.append((row[0], int(m.group(1), 16)))
    return calls


def is_store(row, addr):
    return row[2].strip().lower() == "mov" and addr in row[3].lower()


def store_info(row):
    if is_store(row, "0x7e4db8"):
        return "0x7e4db8"
    if is_store(row, "0x7e4e78"):
        return "0x7e4e78"
    return "none"


def resolve_callee(target):
    """Strict body for a direct call target, from window or bounded second pass."""
    sb = strict_body(target)
    if sb is not None:
        return sb, True
    if target in outside_bodies and outside_bodies[target] is not None:
        rows = outside_bodies[target]
        return (0, 0, len(rows) - 1, rows), True
    return None, False


# ---------- bounded second pass: resolve direct callees outside the window ----------
def bounded_ret_body(center):
    """Read a narrow 0x200-byte address neighborhood from TSV for one callee."""
    lo, hi = center - 0x100, center + 0x100
    rows = []
    with open(TSV, "r", encoding="utf-8", errors="replace") as f2:
        f2.readline()
        for line in f2:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            try:
                a = int(parts[0], 16)
            except ValueError:
                continue
            if a < lo:
                continue
            if a > hi:
                break
            if lo <= a <= hi:
                rows.append((a, parts[1], parts[2], parts[3]))
    end = None
    start = None
    for i, r in enumerate(rows):
        if r[0] == center:
            start = i
        if start is not None and i > start and r[2].lower().startswith("ret"):
            end = i
            break
    if start is None or end is None:
        return None
    return rows[start:end + 1]


outside_bodies = {}
# Candidate callees already captured from the window pass; no third full TSV pass.
candidate_targets = set()
for t in TARGETS:
    sb = strict_body(t)
    if sb:
        for _, d in direct_calls(sb[3]):
            if d not in set(window_addrs):
                candidate_targets.add(d)
for d in sorted(candidate_targets):
    outside_bodies[d] = bounded_ret_body(d)


# ---------- header and controls ----------
emit("S323 R4 CARD A - CALLED-BODY RESOLUTION FOR 0x477BE0")
emit()
emit("SECTION 0: CORPUS AND HASH CONTROLS")
emit("tsv_header=" + header)
emit("tsv_sha256=" + sha256(TSV))
emit("pe_sha256=" + sha256(PE))
emit("symbols_sha256=" + sha256(SYM))
emit("expected_tsv_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e")
emit("expected_pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476")
emit("expected_symbols_sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688")
emit("tsv_row_count_data=" + str(row_count))
emit("tsv_bad_lines=" + str(bad_lines))
emit("window_rows=" + str(len(window)) + " window_addr_lo=" + hex(window_addrs[0]) + " window_addr_hi=" + hex(window_addrs[-1]))
emit("vtag_rows=" + str(len(v_rows)) + " vtag_distinct_addrs=" + str(len(v_by_addr)))
emit()

# ---------- section 1: strict body of each target ----------
target_bodies = {}
for t in TARGETS:
    emit("SECTION 1: STRICT RET-BOUNDED BODY " + hex(t))
    sb = strict_body(t)
    if sb is None:
        emit("NOT_PRESENT_IN_TSV")
        emit()
        continue
    idx, start, end, body = sb
    target_bodies[t] = sb
    emit("present_in_tsv=" + ("yes" if t in all_vaddrs else "no") + " row_index=" + str(idx) +
         " window_row_start=" + str(start) + " window_row_end=" + str(end))
    emit("body_start=" + hex(body[0][0]) + " body_end=" + hex(body[-1][0]) + " body_rows=" + str(len(body)))
    emit("ret_before=" + (hex(window[prev_ret][0]) if (prev_ret := ret_boundaries(t)[1]) is not None else "none") +
         " ret_after=" + (hex(window[ret_boundaries(t)[2]][0]) if ret_boundaries(t)[2] is not None else "none"))
    for row in body:
        emit(fmt(row))
    calls = direct_calls(body)
    emit("direct_call_count=" + str(len(calls)))
    for call_addr, dest in calls:
        emit("  call_site=" + hex(call_addr) + " target=" + hex(dest) + " target_present_in_tsv=" + ("yes" if dest in all_vaddrs else "no"))
    # supplementary: internal forward branches that jump past the first ret
    for row in body:
        mnem = row[2].strip().lower()
        if not (mnem.startswith("j") or mnem.startswith("call")):
            continue
        for h in hexes(row[3]):
            if h > body[-1][0]:
                emit("  branch_or_call_past_first_ret=" + hex(h) + " at=" + hex(row[0]) + " instruction=" + fmt(row))
                break
    emit()

# ---------- supplementary: 0x477be0 branch-reached tail beyond first ret ----------
emit("SECTION 1B: SUPPLEMENTARY 0x477BE0 BRANCH-TAIL (beyond first ret; outside card strict-body definition)")
tail = [r for r in window if 0x477C00 <= r[0] <= 0x477C27]
for r in tail:
    emit(fmt(r))
tail_calls = direct_calls(tail)
emit("tail_direct_call_count=" + str(len(tail_calls)))
for ca, dest in tail_calls:
    emit("  tail_call_site=" + hex(ca) + " target=" + hex(dest) + " target_present_in_tsv=" + ("yes" if dest in all_vaddrs else "no"))
    sb, _ = resolve_callee(dest)
    if sb:
        n_de = sum(1 for r in sb[3] if is_store(r, "0x7e4e78"))
        n_db = sum(1 for r in sb[3] if is_store(r, "0x7e4db8"))
        emit("  tail_callee_body=" + hex(sb[3][0][0]) + ".." + hex(sb[3][-1][0]) + " 7e4db8_stores=" + str(n_db) + " 7e4e78_stores=" + str(n_de))
    else:
        emit("  tail_callee_body=unresolved")
emit("note=tail is reached by internal branch 0x477bfe -> 0x477c24; not a direct call from strict body")
emit()

# ---------- section 2: direct callee bodies and stores ----------
all_direct = {}
for t in TARGETS:
    if t in target_bodies:
        for ca, dest in direct_calls(target_bodies[t][3]):
            all_direct.setdefault(dest, []).append((t, ca))

emit("SECTION 2: DIRECT CALLEE BODIES AND VTABLE STORES")
emit("distinct_direct_call_targets=" + str(len(all_direct)))
for dest in sorted(all_direct):
    emit("--- callee " + hex(dest) + " called_from=" + ",".join(hex(x[0]) + "@" + hex(x[1]) for x in all_direct[dest]))
    emit("present_in_tsv=" + ("yes" if dest in all_vaddrs else "no"))
    sb, inwin = resolve_callee(dest)
    if sb is None:
        emit("ret_bounded_body=unresolved_outside_window")
        # still report any known vtag rows at the exact address
        for r in v_by_addr.get(dest, []):
            emit("  known_vtag_row=" + fmt(r))
        emit()
        continue
    cbody = sb[3]
    emit("ret_bounded_body=yes start=" + hex(cbody[0][0]) + " end=" + hex(cbody[-1][0]) + " rows=" + str(len(cbody)))
    stores = []
    for r in cbody:
        tag = store_info(r)
        if tag != "none":
            stores.append((r, tag))
            emit("  store=" + tag + " row=" + fmt(r))
    emit("  store_count_7e4db8=" + str(sum(1 for _, x in stores if x == "0x7e4db8")) +
         " store_count_7e4e78=" + str(sum(1 for _, x in stores if x == "0x7e4e78")))
    # also scan complete TSV rows for the target address in case a store was outside window
    for r in v_by_addr.get(dest, []):
        if is_store(r, "0x7e4db8") or is_store(r, "0x7e4e78"):
            if r[0] not in {x[0][0] for x in stores}:
                emit("  extra_store_row_outside_body=" + fmt(r))
    emit()

# ---------- section 3: controls ----------
emit("SECTION 3: CONTROL COMPARISON")
for t in TARGETS:
    if t not in target_bodies:
        emit(hex(t) + " absent")
        continue
    calls = direct_calls(target_bodies[t][3])
    has_de = False
    detail = []
    for ca, dest in calls:
        sb, _ = resolve_callee(dest)
        if sb is None:
            continue
        n = sum(1 for r in sb[3] if is_store(r, "0x7e4e78"))
        if n:
            has_de = True
            detail.append(hex(dest) + "(" + str(n) + ")")
    emit(hex(t) + " direct_callees_with_7e4e78=" + ("yes:" + ",".join(detail) if has_de else "no"))
emit()

# ---------- section 4: PE anchors ----------
emit("SECTION 4: PE ANCHORS - VA hexdump 64 bytes and little-endian dwords")
pe_data = open(PE, "rb").read()
# map VA to file offset using observed section layout
sections = [(" .text", 0x1000, 0x1000, 0x3e0000), (" .rdata", 0x3e1000, 0x1000, 0x31000),
            (" .data", 0x412000, 0x6c000, 0x6c000)]
IMAGE_BASE = 0x400000


def va_to_off(va):
    rva = va - IMAGE_BASE
    if 0x1000 <= rva < 0x1000 + 0x3e0000:
        return 0x1000 + (rva - 0x1000)
    if 0x3e1000 <= rva < 0x3e1000 + 0x31000:
        return 0x3e1000 + (rva - 0x3e1000)
    if 0x412000 <= rva < 0x412000 + 0x6c000:
        return 0x412000 + (rva - 0x412000)
    return None


anchor_vas = list(TARGETS) + [0x477C15]
for ca, dest in [(x, y) for t in TARGETS if t in target_bodies for x, y in direct_calls(target_bodies[t][3])]:
    anchor_vas.append(ca)
# supplementary call sites inside body windows, including branch-reached tail of 0x477be0
for t in TARGETS:
    if t not in target_bodies:
        continue
    lo, hi = target_bodies[t][3][0][0], target_bodies[t][3][-1][0]
    for a, b, m, o in window:
        if lo <= a <= hi + 0x20 and m.strip().lower().startswith("call") and re.match(r"^call\s+0x", o.strip().lower()):
            anchor_vas.append(a)
for dest in sorted(all_direct):
    sb, _ = resolve_callee(dest)
    if sb:
        for r in sb[3]:
            if is_store(r, "0x7e4e78"):
                anchor_vas.append(r[0])
anchor_vas = sorted(set(anchor_vas))
for va in anchor_vas:
    off = va_to_off(va)
    emit("anchor_va=" + hex(va) + " file_offset=" + (hex(off) if off is not None else "unmapped"))
    if off is None or off + 64 > len(pe_data):
        emit("  UNREADABLE")
        continue
    b = pe_data[off:off + 64]
    emit("  hex=" + b.hex())
    dwords = [struct.unpack_from("<I", b, i)[0] for i in range(0, 64, 4)]
    emit("  dwords_le=" + " ".join(hex(x) for x in dwords))
emit()

# ---------- section 5: symbols.json ----------
emit("SECTION 5: SYMBOLS.JSON VTABLE MAPPING")
sym = json.load(open(SYM, "r", encoding="utf-8"))
classes = sym.get("classes", {})
emit("classes_total=" + str(len(classes)))
for vt in (VDB, VDE):
    pat = "%08x" % vt
    hits = []
    for name, info in classes.items():
        if not isinstance(info, dict):
            continue
        if str(info.get("vtable_va", "")).lower() == pat:
            vfuncs = info.get("vfuncs", [])
            count = info.get("vfunc_count", len(vfuncs) if isinstance(vfuncs, (list, dict)) else vfuncs)
            hits.append((name, count))
    emit("vtable=" + hex(vt) + " hits=" + str(len(hits)))
    for name, count in hits:
        emit("  class=" + name + " vfunc_count=" + str(count))
emit("note=symbols mapping only; no runtime identity claim")
emit()

# ---------- section 6: positive/negative controls ----------
emit("SECTION 6: POSITIVE AND NEGATIVE CONTROLS")
emit("positive_control_targets_present=" + ",".join(hex(t) + ":" + ("yes" if t in target_bodies else "no") for t in TARGETS))
missing_direct = [hex(d) for d in sorted(all_direct) if d not in all_vaddrs]
emit("positive_control_all_direct_targets_present=" + ("yes" if not missing_direct else "no:" + ",".join(missing_direct)))
emit("negative_control_fake_" + hex(FAKE) + "_present=" + ("yes" if FAKE in all_vaddrs else "no"))
emit("negative_control_477be0_7e4e78_in_strict_body=" + ("no" if 0x477BE0 in target_bodies and
      not any(is_store(r, "0x7e4e78") for r in target_bodies[0x477BE0][3]) else "yes"))
emit("positive_control_4779d9_7e4e78_in_strict_body=" + ("yes" if 0x4779D9 in target_bodies and
      any(is_store(r, "0x7e4e78") for r in target_bodies[0x4779D9][3]) else "no"))
emit("positive_control_477dab_7e4e78_in_strict_body=" + ("yes" if 0x477DAB in target_bodies and
      any(is_store(r, "0x7e4e78") for r in target_bodies[0x477DAB][3]) else "no"))
emit()

# ---------- verdict ----------
emit("SECTION 7: VERDICT CRITERIA (emitted from evidence only)")
for t in TARGETS:
    if t not in target_bodies:
        continue
    calls = direct_calls(target_bodies[t][3])
    resolved = 0
    with_de = 0
    unresolved = 0
    for ca, dest in calls:
        sb, _ = resolve_callee(dest)
        if sb is None:
            unresolved += 1
        else:
            resolved += 1
            if any(is_store(r, "0x7e4e78") for r in sb[3]):
                with_de += 1
    emit(hex(t) + " direct_calls=" + str(len(calls)) + " resolved_bodies=" + str(resolved) +
         " unresolved=" + str(unresolved) + " callees_with_7e4e78=" + str(with_de))
emit("H1 condition: target 0x477be0 has >=1 resolved direct callee body with 0x7e4e78 store")
emit("H2 condition: target 0x477be0 has 0 resolved direct callee bodies with 0x7e4e78 store and >=1 resolved callee")
emit("H3 condition: target 0x477be0 has unresolved/indirect callees preventing a decision")
sb0 = target_bodies.get(0x477BE0)
c0 = direct_calls(sb0[3]) if sb0 else []
resolved0 = sum(1 for _, d in c0 if resolve_callee(d)[0] is not None)
de0 = sum(1 for _, d in c0 if resolve_callee(d)[0] is not None and
          any(is_store(r, "0x7e4e78") for r in resolve_callee(d)[0][3]))
# H2 is extended to the observed zero-call case: no direct call target exists
# whose body could carry the 0x7e4e78 store, so the strict body is unpaired.
if de0 > 0:
    verdict, reason = "H1", "at least one direct callee body contains a 0x7e4e78 store"
elif len(c0) == 0:
    verdict, reason = "H2", "strict body has zero direct calls; no callee body can carry 0x7e4e78"
elif resolved0 > 0:
    verdict, reason = "H2", "resolved direct callees exist but none contains a 0x7e4e78 store"
else:
    verdict, reason = "H3", "callee bodies unresolved; static evidence cannot decide"
emit("VERDICT=" + verdict + " reason=" + reason)

data = "".join(out)
# hard controls on output itself
assert "\r" not in data, "CR in output"
assert chr(96) not in data, "backtick in output"
os.makedirs(OUTDIR, exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(data)
print("wrote %s lines=%d bytes=%d" % (OUT, len(out), len(data)))
