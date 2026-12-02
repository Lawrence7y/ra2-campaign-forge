#!/usr/bin/env python3
# R293U lead recalculation. Static only, LF only, no backticks.
# Re-measures key claims from raw EXE, insn.tsv and symbols.json.
import hashlib
import json
import re
import struct
from collections import Counter

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = ROOT + "/ra2bench/gamemd.exe"
TSV = ROOT + "/_r281_lead/insn.tsv"
SYM = ROOT + "/out/reverse/symbols.json"
OUT = ROOT + "/_r293/r293u/lead_recalc.txt"
SHA_EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

all_checks = []


def check(name, ok, detail=""):
    ok = bool(ok)
    all_checks.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + " " + str(detail))


blob = open(EXE, "rb").read()
sha = hashlib.sha256(blob).hexdigest()
pe = struct.unpack_from("<I", blob, 0x3C)[0]
opt = pe + 24
image_base = struct.unpack_from("<I", blob, opt + 28)[0]
nsec = struct.unpack_from("<H", blob, pe + 6)[0]
opt_size = struct.unpack_from("<H", blob, pe + 20)[0]
sections = []
for i in range(nsec):
    o = opt + opt_size + 40 * i
    vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", blob, o + 8)
    sections.append((va, vsize, rawptr, rawsize))


def raw_bytes(va, n):
    rva = va - image_base
    for s, vs, ro, rs in sections:
        if s <= rva < s + max(vs, rs) and rva - s < rs:
            return blob[ro + rva - s: ro + rva - s + n]
    return b""


rows = []
for line in open(TSV, "r", encoding="ascii", errors="replace"):
    p = line.rstrip("\n").split("\t")
    if len(p) >= 4:
        rows.append((int(p[0], 16), bytes.fromhex(p[1]), p[2], p[3]))
idx = {r[0]: i for i, r in enumerate(rows)}
addrs = [r[0] for r in rows]

sym = json.load(open(SYM, "r", encoding="utf-8"))
vtas = {}
for name, cv in sym["classes"].items():
    if isinstance(cv, dict) and cv.get("vtable_va") is not None:
        v = cv["vtable_va"]
        v = int(v, 16) if isinstance(v, str) else int(v)
        vtas.setdefault(v, []).append(name)


def func_entry(site):
    i = idx[site]
    j = i
    while j > 0 and rows[j - 1][2] != "ret":
        j -= 1
    k = j
    while k < i and rows[k][2] in ("nop", "nopw", "nopd"):
        k += 1
    return rows[k][0]


def boundary(site):
    i = idx[site]
    j = i
    while j > 0 and rows[j - 1][2] != "ret":
        j -= 1
    k = j
    while k < i and rows[k][2] in ("nop", "nopw", "nopd"):
        k += 1
    e = i
    while e < len(rows) and rows[e][2] != "ret":
        e += 1
    return rows[k][0], rows[e][0], e - k + 1, rows[j - 1][0] if j > 0 else None


def operand_dst(m, o):
    if m in ("mov", "lea", "xor", "add", "sub", "and", "or", "shl", "shr", "imul", "movzx", "movsx", "neg", "inc", "dec", "pop"):
        return o.split(",")[0].strip()
    return None


def is_zero_write(m, o, zr):
    parts = [x.strip() for x in o.split(",")]
    return (m == "xor" and parts == [zr, zr]) or (m == "mov" and parts == [zr, "0"]) or (m == "sub" and parts == [zr, zr])


def last_write(a, zr, lower):
    j = idx[a] - 1
    while j >= 0 and rows[j][0] >= lower:
        if operand_dst(rows[j][2], rows[j][3]) == zr:
            return j
        j -= 1
    return None


check("E1-sha", sha == SHA_EXPECT, sha[:16])
check("E1-base", image_base == 0x400000, hex(image_base))
check("E1-rows", len(rows) == 1392706, len(rows))
check("E1-ascending", all(addrs[i] < addrs[i + 1] for i in range(len(addrs) - 1)), "ok")
check("E1-classes", len(sym["classes"]) == 988, len(sym["classes"]))
check("E1-vtas", len(vtas) == 954, len(vtas))
check("E1-ConvertClass", vtas.get(0x7E5358) == ["ConvertClass"], vtas.get(0x7E5358))

e, r, n, pre = boundary(0x490556)
check("A-preceding-ret", pre == 0x490488, hex(pre))
check("A-entry", e == 0x490490, hex(e))
check("A-first-ret", r == 0x490B8A, hex(r))
check("A-instruction-count", n == 630, n)
e2, r2, n2, pre2 = boundary(0x59E2F2)
check("B-preceding-ret", pre2 == 0x59D506, hex(pre2))
check("B-entry", e2 == 0x59D510, hex(e2))
check("B-first-ret", r2 == 0x59E533, hex(r2))
check("B-instruction-count", n2 == 1008, n2)

anchors = {
    0x490556: "8b4e383bcf7406",
    0x490563: "897e38",
    0x48E93B: "c70658537e00",
    0x59E2EA: "8b4c1138",
    0x59E2F2: "8b4838",
    0x59E2E8: "33ff",
    0x490494: "33ff",
    0x490491: "8bf1",
}
for a, want in anchors.items():
    got = raw_bytes(a, len(want) // 2).hex()
    check("raw-%x" % a, got == want, got)

for a, raw_n, seq_n in ((0x490556, 7, 3), (0x59E2EA, 4, 1), (0x59E2F2, 3, 1)):
    tsv_b = "".join(rows[idx[a] + k][1].hex() for k in range(seq_n))
    raw_b = raw_bytes(a, raw_n).hex()[: len(tsv_b)]
    check("tsv-raw-%x" % a, tsv_b == raw_b, tsv_b + "/" + raw_b)

lo, hi = 0x4904A6, 0x4908C8
calls = [i for i in range(idx[lo], idx[hi] + 1) if rows[i][2] == "call" and rows[i][1] in (b"\xff\x10", b"\xff\x12")]
check("A-56-calls", len(calls) == 56, len(calls))
check("A-ff10-ff12-28-28", Counter(rows[i][1] for i in calls) == Counter({b"\xff\x10": 28, b"\xff\x12": 28}), dict(Counter(rows[i][1].hex() for i in calls)))
check("A-all-disp0", all(rows[i][3] in ("dword ptr [eax]", "dword ptr [edx]") for i in calls), "ok")

disps = []
for i in calls:
    j = i - 1
    while rows[j][2] != "mov" or not re.match(r"^(eax|edx), dword ptr \[ecx\]$", rows[j][3]):
        j -= 1
    k = j - 1
    while rows[k][2] != "cmp" or rows[k][3] != "ecx, edi":
        k -= 1
    p = k - 1
    while rows[p][2] != "mov" or not re.match(r"^ecx, dword ptr \[esi \+ 0x[0-9a-f]+\]$", rows[p][3]):
        p -= 1
    disps.append(int(re.search(r"\+ (0x[0-9a-f]+)\]$", rows[p][3]).group(1), 16))
dset = sorted(set(disps))
check("A-56-distinct-fields", len(dset) == 56, len(dset))
check("A-field-0x38-present", 0x38 in dset, "yes")
check("A-field-0x178-absent", 0x178 not in dset, "yes")
check("A-field-range", (min(dset), max(dset)) == (0xC, 0xE8), (hex(min(dset)), hex(max(dset))))

ctor = [x for x in rows if 0x48E740 <= x[0] <= 0x48E965]
zeros = set()
for a, b, m, o in ctor:
    mm = re.match(r"^dword ptr \[esi \+ (0x[0-9a-f]+)\], ebx$", o)
    if m == "mov" and mm:
        zeros.add(int(mm.group(1), 16))
check("A-constructor-zeroes-56-slots", len(set(dset) & zeros) == 56, len(set(dset) & zeros))
check("A-constructor-vptr-install", any(x[0] == 0x48E93B and x[1] == bytes.fromhex("c70658537e00") for x in rows), "ok")
check("A-constructor-buffer", any(x[0] == 0x48E955 and x[3] == "0x100" for x in rows) and any(x[0] == 0x48E95F and x[3] == "dword ptr [esi + 0x178], eax" for x in rows), "push 0x100 then store +0x178")
check("A-no-vtable-immediate-in-helper", not any(o.endswith(tuple("0x%x" % v for v in vtas)) for a, b, m, o in rows if 0x490490 <= a <= 0x490B8A and m == "mov"), "ok")

check("B-ecx-source", rows[idx[0x59E2E5]][1:4] == (bytes.fromhex("c1e104"), "shl", "ecx, 4"), rows[idx[0x59E2E5]][3])
check("B-edx-source", rows[idx[0x59E2C2]][1:4] == (bytes.fromhex("8b1510edab00"), "mov", "edx, dword ptr [0xabed10]"), rows[idx[0x59E2C2]][3])
check("B-edx-no-write-region", not any(m in ("mov", "add", "sub", "lea", "inc", "dec", "shl", "imul") and re.match(r"^edx\b", o) for a, b, m, o in rows if 0x59E2C2 < a < 0x59E2EA), "ok")
check("B-indexed-compares-esi", rows[idx[0x59E2EE]][1:4] == (bytes.fromhex("3bce"), "cmp", "ecx, esi"), rows[idx[0x59E2EE]][3])
check("B-esi-source", rows[idx[0x59E29E]][3] == "esi, dword ptr [ebx + 0x308]", rows[idx[0x59E29E]][3])
check("B-scalar-compares-zero-edi", rows[idx[0x59E2F5]][1:4] == (bytes.fromhex("3bcf"), "cmp", "ecx, edi") and rows[idx[0x59E2E8]][1] == bytes.fromhex("33ff"), "ok")
check("B-no-indirect-call-window", not any(m == "call" and b[:1] == b"\xff" for a, b, m, o in rows if 0x59E2C0 <= a <= 0x59E330), "ok")
check("B-one-direct-call-window", [hex(a) for a, b, m, o in rows if 0x59E2C0 <= a <= 0x59E330 and m == "call"] == ["0x59e30f"], "ok")

sib_candidates = []
strict_sib = []
for i in range(len(rows) - 2):
    a, b, m, o = rows[i]
    if m != "mov" or b[:1] != b"\x8b" or not re.match(r"^[a-z]{3}, dword ptr \[", o):
        continue
    mt = re.match(r"^[a-z]{3}, dword ptr \[(.+)\]$", o)
    if not mt or not mt.group(1).endswith("0x38"):
        continue
    a2, b2, m2, o2 = rows[i + 1]
    a3, b3, m3, o3 = rows[i + 2]
    if m2 not in ("cmp", "test") or not (m3.startswith("j") and m3 != "jmp"):
        continue
    t = mt.group(1)
    scaled = re.match(r"^([a-z]{3}) \+ ([a-z]{3})\*([1248]) \+ 0x38$", t)
    unscaled = re.match(r"^([a-z]{3}) \+ ([a-z]{3}) \+ 0x38$", t)
    if not (scaled or unscaled):
        continue
    sib_candidates.append(a)
    ok = False
    if m2 == "test" and o2.split(",")[0].strip() == o2.split(",")[1].strip():
        ok = True
    elif m2 == "cmp":
        zr = o2.split(",")[1].strip()
        w = None
        j = i - 1
        lower = func_entry(a)
        while j >= 0 and rows[j][0] >= lower:
            if operand_dst(rows[j][2], rows[j][3]) == zr:
                w = j
                break
            j -= 1
        if w is None:
            w = last_write(a, zr, 0)
        ok = w is not None and is_zero_write(rows[w][2], rows[w][3], zr)
    if ok:
        strict_sib.append(a)

all_8b4e38 = sum(1 for x in rows if x[1] == bytes.fromhex("8b4e38"))
strict_scalar = []
for i in range(len(rows) - 2):
    a, b, m, o = rows[i]
    if b != bytes.fromhex("8b4e38"):
        continue
    a2, b2, m2, o2 = rows[i + 1]
    a3, b3, m3, o3 = rows[i + 2]
    if m2 not in ("cmp", "test") or not (m3.startswith("j") and m3 != "jmp"):
        continue
    ok = False
    if m2 == "test" and o2 == "ecx, ecx":
        ok = True
    elif m2 == "cmp" and re.match(r"^ecx, (e[a-z]{2})$", o2):
        zr = o2.split(",")[1].strip()
        w = last_write(a, zr, 0)
        ok = w is not None and is_zero_write(rows[w][2], rows[w][3], zr)
    if ok:
        strict_scalar.append(a)

check("B-sib-candidates-30", len(sib_candidates) == 30, len(sib_candidates))
check("B-strict-sib-13-card-definition", len(strict_sib) == 13, len(strict_sib))
# Rule D audit correction: Card B's 13 includes four rows whose tested register is not the
# loaded register or whose comparison is against a live value. Same-register strictness gives 9.
strict_sib_same_reg = []
for a in sib_candidates:
    i = idx[a]
    o = rows[i][3]
    loaded = re.match(r"^[a-z]{3}, dword ptr \[", o)
    if not loaded:
        continue
    reg = o.split(",")[0].strip()
    a2, b2, m2, o2 = rows[i + 1]
    if m2 == "test" and [x.strip() for x in o2.split(",")] == [reg, reg]:
        strict_sib_same_reg.append(a)
    elif m2 == "cmp":
        parts = [x.strip() for x in o2.split(",")]
        if parts[0] != reg or not re.match(r"^e[a-z]{2}$", parts[1]):
            continue
        zr = parts[1]
        w = None
        j = i - 1
        lower = func_entry(a)
        while j >= 0 and rows[j][0] >= lower:
            if operand_dst(rows[j][2], rows[j][3]) == zr:
                w = j
                break
            j -= 1
        if w is not None and is_zero_write(rows[w][2], rows[w][3], zr):
            strict_sib_same_reg.append(a)
check("B-audit-corrected-strict-sib-9", len(strict_sib_same_reg) == 9, len(strict_sib_same_reg))
check("B-audit-59e2ea-not-strict", 0x59E2EA not in strict_sib_same_reg, "ok")
check("B-scalar-8b4e38-77", all_8b4e38 == 77, all_8b4e38)
check("B-strict-scalar-16", len(strict_scalar) == 16, len(strict_scalar))
check("B-59e2ea-not-strict-sib", 0x59E2EA not in strict_sib, "ok")
check("B-59e2f2-strict-scalar-form", rows[idx[0x59E2F2]][1] == bytes.fromhex("8b4838") and rows[idx[0x59E2F5]][3] == "ecx, edi" and rows[idx[0x59E2F7]][3].startswith("0x"), "ok")

for path in (
    "_r293/r293u/cardA/cardA.py",
    "_r293/r293u/cardA/cardA.txt",
    "_r293/r293u/cardB/cardB.py",
    "_r293/r293u/cardB/cardB.txt",
):
    data = open(ROOT + "/" + path, "rb").read()
    check("hygiene-" + path.split("/")[-1], data.count(b"\r") == 0 and data.count(b"`") == 0, "CR=%d BT=%d" % (data.count(b"\r"), data.count(b"`")))

p = len([x for x in all_checks if x[1]])
f = len(all_checks) - p
with open(OUT, "w", encoding="utf-8", newline="\n") as out:
    for name, ok, detail in all_checks:
        out.write(("PASS " if ok else "FAIL ") + name + " " + str(detail) + "\n")
    out.write("TOTALS PASS=%d FAIL=%d\n" % (p, f))
print("TOTALS PASS=%d FAIL=%d" % (p, f))
