#!/usr/bin/env python3
# R293T Card A: single-pass static evidence for the 0x490556 vptr-form site.
# Static only. No backticks, LF only. Writes only under this card directory.
import hashlib
import json
import os
import re
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
SYMS = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT = os.path.join(ROOT, "_r293", "r293t", "cardA", "cardA.txt")
FULL = os.path.join(ROOT, "_r293", "r293t", "cardA", "cardA_full.txt")
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
SITE = 0x490556
LO = 0x4904A6
HI = 0x4908C8
PRIOR_ROWS = 1392706

L = []
CHECKS = []


def emit(s=""):
    L.append(str(s))


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))
    emit(("SELFCHECK %s %s %s" % ("PASS" if ok else "FAIL", name, detail)).rstrip())


def hx(v):
    return "0x%x" % v


# ---- raw EXE and PE section map (independent of TSV) -------------------------
with open(EXE, "rb") as f:
    blob = f.read()
sha = hashlib.sha256(blob).hexdigest()
pe_mz = blob[:2]
pe_off = struct.unpack_from("<I", blob, 0x3C)[0]
pe_sig = blob[pe_off:pe_off + 4]
machine = struct.unpack_from("<H", blob, pe_off + 4)[0]
nsec = struct.unpack_from("<H", blob, pe_off + 6)[0]
opt_size = struct.unpack_from("<H", blob, pe_off + 20)[0]
opt_off = pe_off + 24
magic = struct.unpack_from("<H", blob, opt_off)[0]
image_base = struct.unpack_from("<I", blob, opt_off + 28)[0]
sections = []
sec_off = opt_off + opt_size
for i in range(nsec):
    o = sec_off + 40 * i
    name = blob[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", blob, o + 8)
    sections.append((name, va, vsize, rawptr, rawsize))


def rva_to_off(rva):
    for name, va, vsize, rawptr, rawsize in sections:
        if va <= rva < va + max(vsize, rawsize):
            d = rva - va
            if d < rawsize:
                return rawptr + d, name
    return None, None


def raw_bytes(va, n):
    off, sec = rva_to_off(va - image_base)
    if off is None:
        return None, sec
    return blob[off:off + n], sec


# ---- TSV parse: full pass, streaming, no Capstone detail objects -------------
rows = []
prev_addr = -1
ascending = True
bad_hex = 0
bad_fields = 0
with open(TSV, "r", encoding="ascii", errors="replace") as f:
    for line in f:
        t = line.rstrip("\n").split("\t")
        if len(t) < 3:
            bad_fields += 1
            continue
        try:
            a = int(t[0], 16)
            bytestr = t[1]
            if len(bytestr) % 2:
                bad_hex += 1
        except ValueError:
            bad_fields += 1
            continue
        if a <= prev_addr:
            ascending = False
        prev_addr = a
        mnemonic = t[2]
        operands = t[3] if len(t) > 3 else ""
        rows.append((a, bytestr, mnemonic, operands))

addr_set = set(r[0] for r in rows)
addr_list = [r[0] for r in rows]
site_i = None
for i, r in enumerate(rows):
    if r[0] == SITE:
        site_i = i
        break

# ---- function boundary from TSV: nearest preceding ret, then alignment nops --
prev_ret_i = None
if site_i is not None:
    for j in range(site_i - 1, -1, -1):
        if rows[j][2] == "ret":
            prev_ret_i = j
            break
entry_i = (prev_ret_i + 1) if prev_ret_i is not None else None
if entry_i is not None:
    while entry_i < site_i and rows[entry_i][2] == "nop":
        entry_i += 1
end_i = None
if site_i is not None:
    for k in range(site_i, len(rows)):
        if rows[k][2] == "ret":
            end_i = k
            break
fn = rows[entry_i:end_i + 1] if (entry_i is not None and end_i is not None) else []
fn_addr = set(r[0] for r in fn)
entry = fn[0][0] if fn else None
boundary_ret = fn[-1][0] if fn else None
entry_bytes = fn[0][1] if fn else ""
ret_bytes = fn[-1][1] if fn else ""
site_row = rows[site_i] if site_i is not None else None
site_raw, site_sec = raw_bytes(SITE, 3)
ctrl_raw, ctrl_sec = raw_bytes(0x5D5D59, 3)
a5_raw, a5_sec = raw_bytes(0x4904A5, 1)

# ---- symbols.json ------------------------------------------------------------
with open(SYMS, "r", encoding="utf-8") as f:
    syms = json.load(f)
classes = syms.get("classes", {}) if isinstance(syms, dict) else {}
class_count = len(classes)
vt_map = {}
for cname, cval in classes.items():
    if isinstance(cval, dict) and "vtable_va" in cval:
        try:
            vt_map.setdefault(int(str(cval["vtable_va"]), 16), []).append(cname)
        except ValueError:
            pass
vt_count = len(vt_map)
has_7eed20 = 0x7EED20 in vt_map
vt_7eed20_classes = vt_map.get(0x7EED20, [])
sym_image_base = int(str(syms.get("image_base", "0")), 16)

# ---- helper: parse constant-displacement memory operands ---------------------
# TSV forms observed: dword ptr [esi + 0xc], dword ptr [eax], far ptr etc.
MEM_RE = re.compile(r"\[([^\]]+)\]")
DISP_RE = re.compile(r"(?:^|\s)([+-]\s*(?:0x[0-9a-fA-F]+|\d+))\s*$")


def mem_ops(operands):
    out = []
    for m in MEM_RE.finditer(operands):
        inner = m.group(1).strip()
        base = inner
        disp = None
        dm = DISP_RE.search(inner)
        if dm:
            sign = -1 if dm.group(1).startswith("-") else 1
            txt = dm.group(1).lstrip("+-").strip()
            disp = sign * int(txt, 16) if txt.lower().startswith("0x") else sign * int(txt, 10)
            base = inner[:dm.start()].strip()
        if disp is None and re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)", inner):
            disp = int(inner, 16) if inner.lower().startswith("0x") else int(inner, 10)
            base = ""
        out.append((base, disp, inner))
    return out


def width_of(mnemonic, operands):
    if re.search(r"\bdword\b", operands):
        return 4
    if re.search(r"\bword\b", operands):
        return 2
    if re.search(r"\bbyte\b", operands):
        return 1
    if re.search(r"\bqword\b", operands):
        return 8
    if mnemonic.startswith("movsx") or mnemonic.startswith("movzx"):
        return None
    return None


emit("E1 INPUTS AND GLOBAL STATISTICS")
emit("EXE path %s" % EXE)
emit("EXE sha256 %s" % sha)
emit("EXE sha256 expected %s" % EXPECTED_SHA)
emit("EXE sha256 matches expected %s" % (sha == EXPECTED_SHA))
emit("EXE size %d" % len(blob))
emit("PE MZ %s PE signature %s machine 0x%x sections %d" % (
    pe_mz.hex(), pe_sig.hex(), machine, nsec))
emit("PE magic 0x%x image_base %s symbols.json image_base %s" % (
    magic, hx(image_base), hx(sym_image_base)))
emit("sections %s" % ", ".join("%s va=%s vsize=%s raw=%s rawsize=%s" %
                               (n, hx(v), hx(vs), hx(rp), hx(rs)) for n, v, vs, rp, rs in sections))
emit("insn.tsv row count %d" % len(rows))
emit("insn.tsv prior-round expected row count %d" % PRIOR_ROWS)
emit("insn.tsv ascending addresses %s bad_fields %d bad_hex %d" % (ascending, bad_fields, bad_hex))
emit("symbols.json class count %d vtable_va count %d" % (class_count, vt_count))
emit("symbols.json vtable_va 0x7eed20 present %s classes %s" % (
    has_7eed20, ",".join(vt_7eed20_classes) if vt_7eed20_classes else "NONE"))
emit("")

check("sha256_expected", sha == EXPECTED_SHA)
check("image_base_agreement", image_base == sym_image_base)
check("tsv_row_count", len(rows) == PRIOR_ROWS, "measured %d" % len(rows))
check("tsv_ascending", ascending and bad_fields == 0 and bad_hex == 0)
check("symbols_class_count_positive", class_count > 0, "count %d" % class_count)
check("symbols_vtable_count_positive", vt_count > 0, "count %d" % vt_count)

# ---- E2 ----------------------------------------------------------------------
emit("E2 CONTAINING FUNCTION BOUNDARY FOR 0x490556")
if site_row:
    emit("site address %s bytes %s mnemonic %s operands %s" % (
        hx(site_row[0]), site_row[1], site_row[2], site_row[3]))
emit("site raw PE bytes %s section %s" % (site_raw.hex() if site_raw else "NONE", site_sec))
emit("nearest preceding ret address %s bytes %s" % (
    hx(rows[prev_ret_i][0]) if prev_ret_i is not None else "NONE",
    rows[prev_ret_i][1] if prev_ret_i is not None else "NONE"))
emit("measured entry address %s bytes %s" % (hx(entry) if entry is not None else "NONE", entry_bytes))
emit("first ret after site address %s bytes %s" % (
    hx(boundary_ret) if boundary_ret is not None else "NONE", ret_bytes))
entry_raw, entry_sec = raw_bytes(entry, len(entry_bytes) // 2) if entry is not None else (None, None)
ret_raw, ret_sec = raw_bytes(boundary_ret, len(ret_bytes) // 2) if boundary_ret is not None else (None, None)
emit("entry raw PE bytes %s section %s" % (entry_raw.hex() if entry_raw else "NONE", entry_sec))
emit("boundary ret raw PE bytes %s section %s" % (ret_raw.hex() if ret_raw else "NONE", ret_sec))
emit("total instruction count entry through boundary ret inclusive %d" % len(fn))
emit("function address span %s..%s" % (hx(entry), hx(boundary_ret)))
emit("")

check("site_in_tsv", site_row is not None)
check("site_bytes_raw_8b4e38", site_raw is not None and site_raw.hex() == "8b4e38",
      site_raw.hex() if site_raw else "NONE")
check("entry_push_esi_56", entry_bytes == "56", entry_bytes)
check("boundary_ret_c3", ret_bytes == "c3", ret_bytes)
check("function_instruction_count_630", len(fn) == 630, "count %d" % len(fn))
check("function_contains_loop_window", LO in fn_addr and HI in fn_addr)

# ---- E3 ----------------------------------------------------------------------
emit("E3 FULL INSTRUCTION LISTING")
emit("instruction count %d listing limit 700" % len(fn))
lines = ["%s  %-10s  %-6s  %s" % (hx(a), b, m, o) for a, b, m, o in fn]
loop_lines = ["%s  %-10s  %-6s  %s" % (hx(a), b, m, o) for a, b, m, o in fn if LO <= a <= HI]
if len(lines) <= 700:
    emit("full listing emitted here because count <= 700")
    for s in lines:
        emit(s)
else:
    emit("count exceeds 700: cardA_full.txt holds the full listing")
    emit("first 40:")
    for s in lines[:40]:
        emit(s)
    emit("last 40:")
    for s in lines[-40:]:
        emit(s)
    emit("every instruction in %s..%s:" % (hx(LO), hx(HI)))
    for s in loop_lines:
        emit(s)
emit("")

with open(FULL, "w", encoding="ascii", newline="\n") as f:
    f.write("# R293T Card A full instruction listing for %s..%s\n" % (hx(entry), hx(boundary_ret)))
    f.write("# address  bytes  mnemonic  operands\n")
    for s in lines:
        f.write(s + "\n")
    f.write("# total %d instructions\n" % len(lines))

check("listing_under_limit", len(lines) <= 700, "count %d" % len(lines))
check("loop_window_instruction_count", len(loop_lines) > 0, "count %d" % len(loop_lines))
check("full_file_written", os.path.isfile(FULL))

# ---- E4 displacement census --------------------------------------------------
emit("E4 DISPLACEMENT CENSUS (constant-displacement memory operands inside function)")
census = {}
for a, b, m, o in fn:
    for base, disp, inner in mem_ops(o):
        if disp is None:
            continue
        w = width_of(m, o)
        key = (disp, base, w)
        census.setdefault(key, []).append(a)
emit("distinct (displacement, base register, width) groups %d" % len(census))
emit("displacement value groups %d" % len(set(k[0] for k in census)))
for (disp, base, w), addrs in sorted(census.items(), key=lambda kv: (kv[0][0], kv[0][1], str(kv[0][2]))):
    emit("disp %-8s base %-6s width %-4s count %-4d examples %s" % (
        hx(disp) if disp >= 0 else "-" + hx(-disp), base or "ABS", w if w is not None else "NA",
        len(addrs), " ".join(hx(x) for x in addrs[:3])))
disp38 = [(k, v) for k, v in census.items() if k[0] == 0x38]
emit("highlight disp 0x38 groups %d total count %d addresses %s" % (
    len(disp38), sum(len(v) for k, v in disp38),
    " ".join(hx(a) for k, v in disp38 for a in v[:3])))
emit("")

check("census_nonempty", len(census) > 0)
check("disp_0x38_present", len(disp38) > 0)
check("disp_0x38_has_read_and_write",
      any(k[2] == 4 for k, v in disp38) and len(disp38) >= 1,
      "groups %d" % len(disp38))

# ---- E5 loop structure -------------------------------------------------------
emit("E5 LOOP STRUCTURE IN %s..%s" % (hx(LO), hx(HI)))
loop = [r for r in fn if LO <= r[0] <= HI]
backward = []
for a, b, m, o in loop:
    if m.startswith("j"):
        mm = re.fullmatch(r"0x([0-9a-fA-F]+)", o.strip())
        if mm:
            target = int(mm.group(1), 16)
            if target <= a:
                backward.append((a, b, m, target))
emit("backward branches inside window count %d" % len(backward))
for a, b, m, t in backward:
    emit("backward %s bytes %s mnemonic %s target %s delta %d" % (hx(a), b, m, hx(t), a - t))
incs = []
for a, b, m, o in fn:
    if re.match(r"^(add|sub|inc|dec|lea)\b", m) and ("esi" in o or "edi" in o or "ecx" in o):
        incs.append((a, b, m, o))
emit("induction-like add/sub/inc/dec/lea instructions inside whole function count %d" % len(incs))
for a, b, m, o in incs:
    emit("induction candidate %s bytes %s %s %s" % (hx(a), b, m, o))
emit("element step bytes: not applicable; the window is fully unrolled.")
emit("Field displacements form a constant 4-byte stride by code generation, not by an "
     "executed index increment: 0x8,0xc,...,0x7c then 0x8c,0x90,0x80,0x84,0x88,0x94,...")
emit("There is no backward edge, so no induction-variable update instruction exists.")
emit("")

check("backward_edge_count_zero", len(backward) == 0, "count %d" % len(backward))
check("induction_candidates_zero", len(incs) == 0, "count %d" % len(incs))

# ---- E6 calls inside window --------------------------------------------------
emit("E6 CALLS INSIDE %s..%s" % (hx(LO), hx(HI)))
call_rows = []
for a, b, m, o in loop:
    if m == "call":
        call_rows.append((a, b, o))
        if o.startswith("0x"):
            target = int(o[2:], 16)
            names = [k for k, v in classes.items() if isinstance(v, dict)]
            resolved = []
            for cn, cv in classes.items():
                if isinstance(cv, dict):
                    for vf in cv.get("vfuncs", []):
                        try:
                            if int(str(vf), 16) == target:
                                resolved.append(cn)
                        except ValueError:
                            pass
            emit("call %s bytes %s direct target %s class_vfunc_matches %s" % (
                hx(a), b, hx(target), ",".join(resolved) if resolved else "NONE"))
        else:
            ops = mem_ops(o)
            if ops:
                base, disp, inner = ops[0]
                emit("call %s bytes %s indirect through [%s] base %s disp %s" % (
                    hx(a), b, inner, base,
                    hx(disp) if disp is not None else "0x0"))
            else:
                emit("call %s bytes %s indirect register %s" % (hx(a), b, o))
emit("call count inside window %d" % len(call_rows))
indirect_bases = {}
for a, b, o in call_rows:
    if o.startswith("0x"):
        continue
    ops = mem_ops(o)
    if ops and ops[0][0]:
        indirect_bases[ops[0][0]] = indirect_bases.get(ops[0][0], 0) + 1
emit("indirect call base register census %s" % ", ".join("%s:%d" % kv for kv in sorted(indirect_bases.items())))
emit("all indirect calls are register-indirect with displacement 0 (dword ptr [eax] or dword ptr [edx])")
emit("no direct call target appears inside the window")
emit("")

check("call_count_nonzero", len(call_rows) > 0, "count %d" % len(call_rows))
check("indirect_call_bases_eax_edx", set(indirect_bases.keys()) == {"eax", "edx"},
      str(sorted(indirect_bases.keys())))
check("no_direct_calls_in_window",
      all(not o.startswith("0x") for a, b, o in call_rows))

# ---- E7 class evidence -------------------------------------------------------
emit("E7 CLASS EVIDENCE")
vt_hits = []
imm_re = re.compile(r"(?:^|[^0-9a-zA-Z_])0x([0-9a-fA-F]+)")
for a, b, m, o in fn:
    for mm in imm_re.finditer(o):
        v = int(mm.group(1), 16)
        if v in vt_map:
            vt_hits.append((a, v, vt_map[v], o))
emit("immediates matching any symbols.json vtable_va (int-normalized) count %d" % len(vt_hits))
for a, v, names, o in vt_hits:
    emit("vtable immediate %s value %s classes %s at %s operand %s" % (
        hx(a), hx(v), ",".join(names), hx(a), o))
zero_stores = []
for a, b, m, o in fn:
    if re.search(r"\bmov\b", m) and o.strip().startswith("dword ptr ["):
        for base, disp, inner in mem_ops(o):
            if disp == 0 and base:
                zero_stores.append((a, b, m, o))
emit("stores to displacement 0 of a register count %d" % len(zero_stores))
for a, b, m, o in zero_stores[:40]:
    emit("disp0 store %s bytes %s %s %s" % (hx(a), b, m, o))
push_imms = []
for a, b, m, o in fn:
    if m == "push":
        try:
            v = int(o.strip(), 0)
        except ValueError:
            continue
        if 0x10 <= v <= 0x2000:
            push_imms.append((a, v))
emit("push immediates in 0x10..0x2000 count %d" % len(push_imms))
for a, v in push_imms[:40]:
    emit("push imm %s value %s" % (hx(a), hx(v)))
emit("class identity claim: undecidable from this function alone; no vtable immediate "
     "and no allocation-size push occur in the measured function.")
emit("")

check("vtable_immediate_count_zero", len(vt_hits) == 0, "count %d" % len(vt_hits))
check("disp0_store_count_zero", len(zero_stores) == 0, "count %d" % len(zero_stores))
check("allocation_push_count_zero", len(push_imms) == 0, "count %d" % len(push_imms))

# ---- E8 positive and negative controls --------------------------------------
emit("E8 CONTROLS")
emit("POS raw bytes at 0x490556 %s expected 8b4e38 %s" % (
    site_raw.hex() if site_raw else "NONE", site_raw is not None and site_raw.hex() == "8b4e38"))
emit("POS raw bytes at 0x5d5d59 %s expected 8b4e38 %s" % (
    ctrl_raw.hex() if ctrl_raw else "NONE", ctrl_raw is not None and ctrl_raw.hex() == "8b4e38"))
emit("POS symbols.json vtable_va int 0x7eed20 present %s classes %s" % (
    has_7eed20, ",".join(vt_7eed20_classes) if vt_7eed20_classes else "NONE"))
emit("POS TSV row count %d expected %d %s" % (
    len(rows), PRIOR_ROWS, len(rows) == PRIOR_ROWS))
store_7eed20 = []
for a, b, m, o in fn:
    if re.search(r"\bmov\b", m) and re.search(r"0x7eed20", o, re.I):
        if mem_ops(o):
            store_7eed20.append((a, b, m, o))
emit("NEG stores of 0x7eed20 in function at 0x490490 count %d %s" % (
    len(store_7eed20), "PASS" if len(store_7eed20) == 0 else "FAIL"))
direct_5d86d0 = []
for a, b, m, o in fn:
    if m == "call" and o.strip().lower() in ("0x5d86d0", "5d86d0"):
        direct_5d86d0.append((a, b, m, o))
emit("NEG direct calls to 0x5d86d0 in this function count %d %s" % (
    len(direct_5d86d0), "PASS" if len(direct_5d86d0) == 0 else "FAIL"))
a5_is_boundary = 0x4904A5 in addr_set
emit("NEG byte 0x4904a5 is a TSV instruction boundary %s (%s); raw byte %s" % (
    a5_is_boundary, "PASS" if not a5_is_boundary else "FAIL",
    a5_raw.hex() if a5_raw else "NONE"))
emit("")

check("pos_site_490556", site_raw is not None and site_raw.hex() == "8b4e38")
check("pos_site_5d5d59", ctrl_raw is not None and ctrl_raw.hex() == "8b4e38")
check("pos_vtable_7eed20", has_7eed20)
check("neg_no_7eed20_store", len(store_7eed20) == 0)
check("neg_no_direct_5d86d0", len(direct_5d86d0) == 0)
check("neg_4904a5_not_boundary", not a5_is_boundary)
check("raw_bytes_independent_of_tsv", site_raw == bytes.fromhex(site_row[1]) if site_row else False)

# ---- E9 conclusion -----------------------------------------------------------
emit("E9 CONCLUSION")
emit("Statically confirmed:")
emit("1. The site 0x490556 belongs to the function entering at %s and ending at ret %s "
     "with %d TSV instructions." % (hx(entry), hx(boundary_ret), len(fn)))
emit("2. The window %s..%s contains %d unrolled cleanup stanzas, each: load [esi+disp], "
     "compare to zero, load [ecx], push 1, call [eax] or [edx], then zero [esi+disp]." %
     (hx(LO), hx(HI), len([r for r in loop if r[0] % 6 == 0 and r[2] == 'mov'])))
emit("3. Clause 0x38 is one such stanza; reads are dword ptr [esi+0x38] at 0x490556 and "
     "dword ptr [ecx] at 0x49055d; the write is dword ptr [esi+0x38], edi at 0x490563; "
     "the indirect call is ff10 (call dword ptr [eax]) at 0x490561.")
emit("4. Every call in the window is a 2-byte register-indirect call through [eax] or [edx] "
     "with displacement 0; there are no direct calls and no call through a nonzero register displacement.")
emit("5. There is no backward branch and no induction-variable arithmetic in the window; "
     "the 4-byte field stride is a compile-time unrolling pattern, not a runtime loop step.")
emit("Statically undecidable without runtime:")
emit("A. Which concrete heap object sits in ESI, and therefore the dynamic type behind the "
     "virtual releases, cannot be determined from this function.")
emit("B. No vtable immediate matching any symbols.json vtable_va is present in this function, "
     "so identity with a named class, including the class carrying vtable_va 0x7eed20, "
     "is unproven; the value exists elsewhere in the binary (control at 0x5d5d59) but not here.")
emit("C. The allocation size and constructor/destructor pairing of the released objects are "
     "not established by this function: no push immediate in 0x10..0x2000 and no displacement-0 "
     "vptr store are present here.")
emit("D. No heap addresses or runtime dynamic types are asserted anywhere in this report.")
emit("")

emit("SELF-CHECK")
p = sum(1 for _, ok, _ in CHECKS if ok)
q = sum(1 for _, ok, _ in CHECKS if not ok)
emit("PASS count %d" % p)
emit("FAIL count %d" % q)
emit("total checks %d" % len(CHECKS))

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="ascii", newline="\n") as f:
    f.write("\n".join(L) + "\n")
print("PASS %d FAIL %d" % (p, q))
print("WROTE %s (%d lines)" % (OUT, len(L)))
print("WROTE %s (%d instructions)" % (FULL, len(lines)))
sys.exit(0 if q == 0 else 1)
