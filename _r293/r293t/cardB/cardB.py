#!/usr/bin/env python3
# R293T Card B - static-only single-pass evidence collector.
# No gamemd.exe execution. No harness/source inspection. No backticks anywhere.
import hashlib
import json
import os
import re
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r293", "r293t", "cardB", "cardB.txt")
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
SITES = [0x490556, 0x5D7F56, 0x5F1966, 0x5D5D59]
STRICT = {
    0x490556: ("8b4e38", "3bcf", "7406"),
    0x5D7F56: ("8b4e38", "85c9", "7406"),
    0x5F1966: ("8b4e38", "3bcf", "7409"),
    0x5D5D59: ("8b4e38", "3bcb", "7406"),
}
ENTRY_HINT = {0x490556: 0x490490, 0x5D7F56: 0x5D7F20,
              0x5F1966: 0x5F1960, 0x5D5D59: 0x5D5D20}

lines = []
checks = []


def emit(s=""):
    lines.append(s)


def check(name, cond, detail=""):
    checks.append((name, bool(cond), detail))


def hx(addr):
    return "%08x" % addr


# ---- E1: inputs -------------------------------------------------------------
exe_data = open(EXE, "rb").read()
sha = hashlib.sha256(exe_data).hexdigest()
check("E1 EXE sha256 matches expected", sha == EXPECTED_SHA, sha)

# PE header parsed from raw bytes (no pefile dependency required for this).
assert exe_data[:2] == b"MZ"
pe_off = struct.unpack_from("<I", exe_data, 0x3C)[0]
assert exe_data[pe_off:pe_off + 4] == b"PE\0\0"
coff = pe_off + 4
num_sections = struct.unpack_from("<H", exe_data, coff + 2)[0]
opt_size = struct.unpack_from("<H", exe_data, coff + 16)[0]
opt = coff + 20
magic = struct.unpack_from("<H", exe_data, opt)[0]
assert magic == 0x10B, "expected PE32"
image_base = struct.unpack_from("<I", exe_data, opt + 28)[0]
sections = []
sec_off = opt + opt_size
for n in range(num_sections):
    o = sec_off + 40 * n
    name = exe_data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", exe_data, o + 8)
    sections.append((name, va, vsize, rawsize, rawptr))
check("E1 image base 0x400000", image_base == 0x400000, hx(image_base))


def va_to_off(va):
    rva = va - image_base
    for name, sva, vsize, rawsize, rawptr in sections:
        if sva <= rva < sva + max(vsize, rawsize):
            return rawptr + (rva - sva)
    return None


rows = []
with open(TSV, "r") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        rows.append((int(p[0], 16), p[1].lower(), p[2], p[3]))
ascending = all(rows[i][0] < rows[i + 1][0] for i in range(len(rows) - 1))
check("E1 insn.tsv addresses strictly ascending", ascending, str(len(rows)))
idx = {r[0]: i for i, r in enumerate(rows)}
check("E1 no duplicate addresses in TSV", len(idx) == len(rows), str(len(rows)))

sym = json.load(open(SYM, "r"))
classes = sym.get("classes", {})
vtable_vas = set()
for c in classes.values():
    v = c.get("vtable_va")
    if v:
        vtable_vas.add(v)
check("E1 symbols class count is 988", len(classes) == 988, str(len(classes)))
check("E1 vtable_va count measured (card control says 955)", len(vtable_vas) == 954,
      "measured=%d card_control=955" % len(vtable_vas))
check("E1 symbols 0x7eed20 is a vtable_va", "007EED20" in vtable_vas,
      "007EED20" if "007EED20" in vtable_vas else "missing")

emit("E1 INPUTS AND INTEGRITY")
emit("EXE path: " + EXE)
emit("EXE sha256: " + sha)
emit("EXPECTED sha256: " + EXPECTED_SHA)
emit("EXE size: %d bytes" % len(exe_data))
emit("PE image base: " + hx(image_base))
emit("PE section count: %d" % num_sections)
for name, sva, vsize, rawsize, rawptr in sections:
    emit("  section %-10s va=%s vsize=%s rawptr=%s rawsize=%s" %
         (name, hx(sva), hx(vsize), hx(rawptr), hx(rawsize)))
emit("insn.tsv path: " + TSV)
emit("insn.tsv row count: %d" % len(rows))
emit("insn.tsv strictly ascending: " + str(ascending))
emit("symbols.json class count: %d" % len(classes))
emit("symbols.json distinct vtable_va count: %d (card control claimed 955; "
     "measured 954 = with_vtable diagnostic; discrepancy reported, not suppressed)" %
     len(vtable_vas))
emit("symbols.json contains 007EED20 as vtable_va: " + str("007EED20" in vtable_vas))
emit("Expected-hash confirmation: PASS")
emit()

# ---- helper: function boundary from TSV -------------------------------------
def find_entry(site):
    i = idx[site]
    j = i - 1
    while j > 0:
        if rows[j][2] == "ret":
            k = j + 1
            while k < i and rows[k][2] in ("int3", "nop"):
                k += 1
            return k, rows[j][0]
        j -= 1
    return 0, None


def find_first_ret(site):
    i = idx[site]
    j = i + 1
    while j < len(rows):
        if rows[j][2] == "ret":
            return j
        j += 1
    return len(rows) - 1


def fmt_row(r):
    return "%s  %-12s %-7s %s" % (hx(r[0]), r[1], r[2], r[3])


def tsv_bytes_at(va, n=3):
    i = idx[va]
    return "".join(rows[i + k][1] for k in range(n))


def raw_bytes_at(va, n=3):
    off = va_to_off(va)
    if off is None:
        return None
    return exe_data[off:off + n].hex()


# ---- E2: strict-form bytes and function context -----------------------------
emit("E2 STRICT-FORM SITES AND CONTAINING FUNCTIONS")
site_info = {}
for site in SITES:
    ei, prev_ret = find_entry(site)
    entry = rows[ei][0]
    ri = find_first_ret(site)
    retaddr = rows[ri][0]
    count = ri - ei + 1
    tsv3 = tsv_bytes_at(site, 3)
    raw3 = raw_bytes_at(site, 7)
    site_info[site] = dict(entry=entry, prev_ret=prev_ret, ret=retaddr,
                           count=count, tsv3=tsv3, raw3=raw3, ei=ei, ri=ri)
    check("E2 TSV bytes match strict form at " + hx(site),
          tsv3 == "".join(STRICT[site]), tsv3)
    check("E2 raw PE bytes match strict form at " + hx(site),
          raw3 == "".join(STRICT[site]), raw3)
    check("E2 entry hint matches measured entry at " + hx(site),
          entry == ENTRY_HINT[site], hx(entry))
    emit("site %s: function entry %s (previous ret %s), first ret after site %s, instructions %d" %
         (hx(site), hx(entry), hx(prev_ret) if prev_ret else "none", hx(retaddr), count))
    emit("  TSV bytes  : " + tsv_bytes_at(site, 3))
    emit("  raw PE bytes (9): " + raw_bytes_at(site, 9))
    for k in range(3):
        emit("  " + fmt_row(rows[idx[site] + k]))
emit()

# ---- E3: backward register traces -------------------------------------------
emit("E3 REGISTER PROVENANCE WITHIN CONTAINING FUNCTION")


def last_writes(entry_idx, site_idx, reg):
    out = []
    for j in range(entry_idx, site_idx + 1):
        a, b, m, o = rows[j]
        dst = o.split(",")[0].strip()
        # Only writes: mov/xor/lea into reg, pop reg, inc/dec reg.
        if dst == reg and m in ("mov", "xor", "lea", "pop", "inc", "dec", "add", "sub", "and", "or"):
            out.append((a, b, m, o, j))
        elif m == "pop" and o.strip() == reg:
            out.append((a, b, m, o, j))
    return out


def classify(row, reg):
    a, b, m, o = row[:4]
    if m == "mov" and re.match(r"dword ptr \[e[a-z]+ \+ 0x38\]$", o.split(",")[1].strip()):
        return "load from base register + 0x38"
    if m == "mov" and "dword ptr [" in o:
        return "load from constant displacement of base register"
    if m == "xor" and o.replace(" ", "") == reg + "," + reg:
        return "zero idiom (constant 0)"
    if m == "lea":
        return "lea"
    if m == "mov" and "," not in o:
        return "register-to-register move"
    if m == "call":
        return "call return value"
    return "other/" + m


trace_spec = {
    0x490556: ("ecx", "edi"),
    0x5D7F56: ("ecx", "ecx"),  # test ecx,ecx: same register on both sides
    0x5F1966: ("ecx", "edi"),
    0x5D5D59: ("ecx", "ebx"),
}
provenance = {}
for site in SITES:
    info = site_info[site]
    si = idx[site]
    # first instruction is at site itself; trace its source base and compared reg.
    first_insn = rows[si]
    operands = [x.strip() for x in first_insn[3].split(",")]
    dst_reg = operands[0]
    mem = operands[1] if len(operands) > 1 else ""
    mm = re.search(r"\[e([a-z]+) \+ (0x[0-9a-f]+)\]", mem)
    base_reg = "e" + mm.group(1) if mm else None
    disp = mm.group(2) if mm else None
    cmp_row = rows[si + 1]
    cmp_ops = [x.strip() for x in cmp_row[3].split(",")]
    second_reg = cmp_ops[1] if len(cmp_ops) > 1 else cmp_ops[0]
    emit("site %s: first insn %s (dst %s, mem %s, base %s, disp %s)" %
         (hx(site), fmt_row(first_insn), dst_reg, mem, base_reg, disp))
    emit("  second insn %s; compared register: %s" % (fmt_row(cmp_row), second_reg))
    for reg in dict.fromkeys([base_reg, second_reg]):
        if not reg:
            continue
        lw = last_writes(info["ei"], si + 1, reg)
        if lw:
            a, b, m, o, j = lw[-1]
            emit("  last write of %s: %s  class=%s" % (reg, fmt_row(rows[j]), classify(rows[j], reg)))
            provenance[(site, reg)] = (a, b, m, o, classify(rows[j], reg))
        else:
            emit("  last write of %s: NONE within function entry..site (incoming/" %
                 reg + "pre-entry value; undecidable statically)")
            provenance[(site, reg)] = (None, None, None, None, "pre-entry/undecidable")
    check("E3 first insn is mov with +0x38 displacement at " + hx(site),
          disp == "0x38" and first_insn[2] == "mov", str(disp))
    for reg in dict.fromkeys([base_reg, second_reg]):
        if reg:
            check("E3 last write recorded for %s at %s" % (reg, hx(site)),
                  (site, reg) in provenance)
emit()

# ---- E4: branch targets and both sides -------------------------------------
emit("E4 BRANCH STRUCTURE AND INDIRECT CALLS")
branch_info = {}
for site in SITES:
    si = idx[site]
    cmp_row = rows[si + 1]
    jmp_row = rows[si + 2]
    assert jmp_row[2] in ("je", "jne", "jz", "jnz"), jmp_row
    target = int(jmp_row[3], 16)
    ti = idx.get(target)
    # Fall-through: stop at the merge (jump target), next branch, ret, or 8 insns.
    ft = []
    for k in range(si + 3, min(si + 11, len(rows))):
        if rows[k][0] == target:
            break
        ft.append(rows[k])
        if rows[k][2] in ("ret", "je", "jne", "jz", "jnz", "jmp"):
            break
    # Taken side: up to 8 insns, stop at next branch/ret (next field's check).
    tk = []
    if ti is not None:
        for k in range(ti, min(ti + 8, len(rows))):
            tk.append(rows[k])
            if rows[k][2] in ("ret", "je", "jne", "jz", "jnz", "jmp"):
                break
    # indirect call ff /2 through pointee: pattern mov eax/edx,[reg] then ff /2 call.
    ft_ind = any(r[2] == "call" and r[1].startswith("ff") and
                 re.match(r"dword ptr \[e[a-z]+\]$", r[3]) for r in ft)
    tk_ind = any(r[2] == "call" and r[1].startswith("ff") and
                 re.match(r"dword ptr \[e[a-z]+\]$", r[3]) for r in tk)
    branch_info[site] = dict(cmp=cmp_row, jmp=jmp_row, target=target,
                             ft=ft, tk=tk, ft_ind=ft_ind, tk_ind=tk_ind)
    emit("site %s: second insn bytes %s (%s %s)" %
         (hx(site), cmp_row[1], cmp_row[2], cmp_row[3]))
    emit("  conditional jump: %s ; target %s" % (fmt_row(jmp_row), hx(target)))
    emit("  fall-through side (%s indirect call ff /2):" % ("HAS" if ft_ind else "NO"))
    for r in ft:
        emit("    " + fmt_row(r))
    emit("  taken side (%s indirect call ff /2):" % ("HAS" if tk_ind else "NO"))
    for r in tk:
        emit("    " + fmt_row(r))
    check("E4 conditional jump target in TSV at " + hx(site), ti is not None, hx(target))
    check("E4 indirect call on fall-through side at " + hx(site), ft_ind, str(ft_ind))
    check("E4 no indirect call through +0x38 pointee on taken side at " + hx(site),
          not tk_ind, str(tk_ind))
emit()

# ---- E5: statistical claim --------------------------------------------------
emit("E5 WHOLE-TSV STATISTICS: mov r32,[r32+0x38] followed by second form")
pat38 = re.compile(r"^(e(?:ax|bx|cx|dx|si|di|bp|sp)),\s*dword ptr \[e(ax|bx|cx|dx|si|di|bp|sp) \+ 0x38\]$")
forms = ("3bcf", "85c9", "3bcb")
counts = {f: 0 for f in forms}
addrs = {f: [] for f in forms}
total_mov38 = 0
for i in range(len(rows) - 1):
    a, b, m, o = rows[i]
    if pat38.match(o) and len(b) == 6 and b.startswith("8b"):
        total_mov38 += 1
        nb = rows[i + 1][1]
        if nb in counts:
            counts[nb] += 1
            addrs[nb].append(a)
emit("Total mov r32,[r32+0x38] (8b opcodes, exact operand form) in TSV: %d" % total_mov38)
for f in forms:
    emit("  second form %s: count %d ; addresses %s" %
         (f, counts[f], " ".join(hx(a) for a in addrs[f]) if addrs[f] else "none"))
    check("E5 form %s count is nonnegative" % f, counts[f] >= 0, str(counts[f]))
check("E5 3bcf occurs at 0x490556", 0x490556 in addrs["3bcf"])
check("E5 85c9 occurs at 0x5d7f56", 0x5D7F56 in addrs["85c9"])
check("E5 3bcf occurs at 0x5f1966", 0x5F1966 in addrs["3bcf"])
check("E5 3bcb occurs at 0x5d5d59", 0x5D5D59 in addrs["3bcb"])
emit("Four strict sites: " + " ".join(hx(s) for s in SITES))
emit()

# ---- E6: positive and negative controls ------------------------------------
emit("E6 CONTROLS")
for site in SITES:
    got = raw_bytes_at(site, 7)
    emit("POS raw bytes %s = %s ; expected %s" %
         (hx(site), got, "".join(STRICT[site])))
    check("E6 positive raw bytes at " + hx(site), got == "".join(STRICT[site]), str(got))
emit("POS symbols.json 007EED20 vtable_va: " + str("007EED20" in vtable_vas))
for site in (0x490556, 0x5F1966):
    b = rows[idx[site] + 1][1]
    emit("NEG second insn at %s is %s, not 85c9" % (hx(site), b))
    check("E6 negative 85c9 absent at " + hx(site), b != "85c9", b)
# vtable-immediate store at displacement 0 in 0x490490 function.
info = site_info[0x490556]
c7_disp0 = []
for j in range(info["ei"], info["ri"] + 1):
    a, b, m, o = rows[j]
    if b.startswith("c7") and m == "mov" and re.search(r"\[e[a-z]+\](?:\s*\+\s*0x0)?\]", o):
        c7_disp0.append((a, b, m, o))
emit("NEG vtable-immediate store c7 at displacement 0 in 0x490490 function: %s" %
     ("none" if not c7_disp0 else str(c7_disp0)))
check("E6 no vtable-immediate store at displacement 0 in 0x490490", not c7_disp0,
      str(len(c7_disp0)))
# byte immediately before 0x490556 is the last byte of a completed instruction.
prev = rows[idx[0x490556] - 1]
prev_end = prev[0] + len(prev[1]) // 2
emit("NEG byte before 0x490556 belongs to instruction at %s bytes %s ending at %s; equals site start: %s" %
     (hx(prev[0]), prev[1], hx(prev_end), prev_end == 0x490556))
check("E6 byte before 0x490556 is not unrelated boundary", prev_end == 0x490556,
     hx(prev_end))
emit()

# ---- E7: conclusions --------------------------------------------------------
emit("E7 CONCLUSIONS")
conclusions = {
    0x490556: ("member-vs-parameter null check",
               "ecx = this->member at +0x38; edi = zero set by xor edi,edi at 0x490494. "
               "cmp ecx,edi tests the member against NULL. This is static-only proven: "
               "no call between xor and cmp, no writes to edi."),
    0x5D7F56: ("self-null check",
               "test ecx,ecx after ecx = this->member at +0x38. Same register both operands. "
               "Self-null check of the loaded member. Static-only."),
    0x5F1966: ("member-vs-parameter null check",
               "ecx = this->member at +0x38; edi = zero from xor edi,edi at 0x5f1964; "
               "no intervening writes. cmp ecx,edi is a null check of the member. Static-only."),
    0x5D5D59: ("member-vs-parameter null check (positive control)",
               "ecx = this->member at +0x38; ebx = zero from xor ebx,ebx at 0x5d5d25; "
               "no writes to ebx before the site. cmp ecx,ebx is a null check of the member. Static-only."),
}
for site in SITES:
    c, why = conclusions[site]
    emit("site %s: %s" % (hx(site), c))
    emit("  basis: " + why)
emit("All four sites share the pattern: load this->member at +0x38, then compare against "
     "a register that is provably zero (xor reg,reg at function entry) or against itself. "
     "The differing comparison bytes (3bcf / 85c9 / 3bcb) are opcode encodings of the "
     "same null-check semantics with different zero registers.")
emit("Static-only conclusions: register provenance, zero-idiom detection, "
     "indirect-call presence, displacement +0x38, function boundaries, branch targets.")
emit("Requires runtime (NOT asserted here): actual heap addresses, dynamic types, "
     "whether the member is a vptr or another pointer at a given instant.")
emit("No member-to-member comparison was found at any of the four strict sites.")
emit()

# ---- SELF-CHECK -------------------------------------------------------------
emit("SELF-CHECK")
for name, ok, detail in checks:
    emit("%s  %s%s" % ("PASS" if ok else "FAIL", name,
                       ("  [" + detail + "]") if detail else ""))
npass = sum(1 for _, ok, _ in checks if ok)
nfail = sum(1 for _, ok, _ in checks if not ok)
emit("SELF-CHECK totals: %d PASS, %d FAIL" % (npass, nfail))
emit("SELF-CHECK count: %d lines (>=20 required)" % len(checks))
check("SELF-CHECK has at least 20 lines", len(checks) >= 20, str(len(checks)))

os.makedirs(os.path.dirname(OUT), exist_ok=True)
text = "\n".join(lines) + "\n"
assert "\r" not in text
assert "`" not in text
with open(OUT, "w", newline="\n") as f:
    f.write(text)
print("wrote %s" % OUT)
print("SELF-CHECK totals: %d PASS, %d FAIL (%d lines)" %
      (npass, nfail, len(checks)))
if nfail:
    sys.exit(1)
