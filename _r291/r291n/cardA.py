#!/usr/bin/env python3
# R291N Card A: static seven-call-site vtable hypothesis check.
import bisect
import hashlib
import json
import os
import re
import sys

EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
KNOWN_CALLS = [0x5c0fe9, 0x5c5e49, 0x5c61a9, 0x5c9449, 0x5cabd9, 0x5cb549, 0x5c179a]
WRONG_OFFSETS = [0x5c0fea, 0x5c5e4a, 0x5c61aa, 0x5c944a, 0x5cabda, 0x5cb54a, 0x5c1799, 0x5c179b]
ROUNDS_USED = 6
HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.abspath(os.path.join(HERE, "..", ".."))
PE = os.path.join(BASE, "ra2bench", "gamemd.exe")
TSV = os.path.join(BASE, "_r281_lead", "insn.tsv")
SYM = os.path.join(BASE, "out", "reverse", "symbols.json")
OUT = os.path.join(HERE, "cardA.txt")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def h8(x):
    return "NONE" if x is None else "%08x" % x


def parse_tsv_line(line):
    p = line.rstrip("\n").rstrip("\r").split("\t")
    if len(p) < 4:
        return None
    try:
        a = int(p[0], 16)
    except ValueError:
        return None
    return a, p[1], p[2], p[3]


pe_sha = sha256_file(PE)
rows = 0
ascending = True
prev_addr = -1
rets = []
ret_mnemonics = {}
hits = []
with open(TSV, "r", encoding="ascii", errors="strict") as f:
    for line in f:
        rows += 1
        q = parse_tsv_line(line)
        if q is None:
            continue
        a, raw, mn, op = q
        if a < prev_addr:
            ascending = False
        prev_addr = a
        if mn.startswith("ret"):
            rets.append(a)
            ret_mnemonics[mn] = ret_mnemonics.get(mn, 0) + 1
        if mn in ("call", "jmp") and op.strip().lower() == "0x5d5d20":
            hits.append((a, raw, mn, op))

TS = sorted(KNOWN_CALLS)
win = {}
for t in TS:
    i = bisect.bisect_left(rets, t)
    plo = rets[i - 1] if i > 0 else None
    phi = rets[i] if i < len(rets) else None
    win[t] = {"prev": plo, "next": phi, "count": 0, "first": None, "first_any": None, "last": None}

mov_re = re.compile(r"^dword ptr \[esi\], 0x([0-9a-fA-F]+)$")
with open(TSV, "r", encoding="ascii", errors="strict") as f:
    for line in f:
        q = parse_tsv_line(line)
        if q is None:
            continue
        a, raw, mn, op = q
        for t in TS:
            w = win[t]
            plo, phi = w["prev"], w["next"]
            if plo is None or phi is None or not (plo < a < phi):
                continue
            w["count"] += 1
            if w["first_any"] is None:
                w["first_any"] = a
            w["last"] = a
            if mn == "mov" and w["first"] is None:
                m = mov_re.match(op)
                if m:
                    w["first"] = (a, raw, op, int(m.group(1), 16))

with open(SYM, "r", encoding="ascii", errors="strict") as f:
    sym = json.load(f)
classes = sym["classes"]
vfunc_count_sum = sum(int(o.get("vfunc_count", 0)) for o in classes.values())
vfuncs_len_sum = sum(len(o.get("vfuncs", [])) for o in classes.values())
by_vt = {}
for name, o in classes.items():
    vt = o.get("vtable_va")
    if vt:
        by_vt.setdefault(vt.upper().zfill(8), []).append(o)

maps = []
for t in TS:
    fm = win[t]["first"]
    if fm is None:
        maps.append({"vt": "NONE", "objs": [], "install": None})
        continue
    vt = "%08X" % fm[3]
    maps.append({"vt": vt, "objs": by_vt.get(vt, []), "install": fm})

distinct_vts = set(m["vt"] for m in maps if m["vt"] != "NONE")
distinct_classes = set()
for m in maps:
    for o in m["objs"]:
        distinct_classes.add(o["name"])
call_dist = dict((n, 0) for n in distinct_classes)
for m in maps:
    for o in m["objs"]:
        call_dist[o["name"]] += 1
h1 = (
    len(KNOWN_CALLS) == 7
    and len(distinct_vts) == 7
    and len(distinct_classes) == 7
    and all(len(m["objs"]) == 1 for m in maps)
    and all(v == 1 for v in call_dist.values())
    and all(win[t]["first"] is not None for t in TS)
)
verdict = "H1" if h1 else "H0"

hit_addrs = set(h[0] for h in hits)
call_hits = [h for h in hits if h[2] == "call"]
jmp_hits = [h for h in hits if h[2] == "jmp"]
known_set = set(KNOWN_CALLS)
call_set = set(h[0] for h in call_hits)
wrong_counts = [(a, sum(1 for h in hits if h[0] == a)) for a in WRONG_OFFSETS]
sens_objs = by_vt.get("007EE5F4", [])
sens_names = [o["name"] for o in sens_objs]
sens_ok = len(sens_objs) == 1 and sens_names[0] == "Megawealth"

lines = []
push = lines.append
push("R291N CARD A HY4 EXEC REPORT")
push("PE_SHA256 " + pe_sha)
push("INSN_ROWS %d ASCENDING %s RET_MNEMONICS %s" % (
    rows, ascending, ",".join("%s=%d" % (k, v) for k, v in sorted(ret_mnemonics.items()))))
push("SYMBOLS_CLASS_COUNT %d VFUNC_TOTAL %d VFUNC_COUNT_SUM %d VFUNCS_LEN_SUM %d" % (
    len(classes), vfunc_count_sum, vfunc_count_sum, vfuncs_len_sum))
push("IMAGE_BASE 0x400000")
push("")
push("TARGET_OPERAND_TEXT_HITS %d CALL_HITS %d JMP_HITS %d" % (len(hits), len(call_hits), len(jmp_hits)))
for a, raw, mn, op in hits:
    push("HIT addr=%08x raw=%s mnemonic=%s operands=%s" % (a, raw, mn, op))
push("KNOWN_DIRECT_CALL_ADDRESSES %d" % len(KNOWN_CALLS))
for a in KNOWN_CALLS:
    found = [h for h in call_hits if h[0] == a]
    if found:
        push("DIRECT addr=%08x raw=%s mnemonic=%s" % (found[0][0], found[0][1], found[0][2]))
    else:
        push("DIRECT addr=%08x MISSING" % a)
push("JMP_SITES %d" % len(jmp_hits))
for a, raw, mn, op in jmp_hits:
    push("JMP addr=%08x raw=%s mnemonic=%s" % (a, raw, mn))
push("")
push("FUNCTION_WINDOWS count_excludes_both_ret_boundaries FUNC_HI_is_next_ret_exclusive")
for t, m in zip(TS, maps):
    w = win[t]
    push("TARGET %08x PREV_RET %s NEXT_RET %s FUNC_LO %s FUNC_HI %s INSN_COUNT %d FIRST_INSN %s LAST_INSN %s"
         % (t, h8(w["prev"]), h8(w["next"]), h8(w["first_any"]), h8(w["next"]),
            w["count"], h8(w["first_any"]), h8(w["last"])))
    fm = m["install"]
    if fm is None:
        push("  FIRST_VTABLE_INSTALL NONE")
    else:
        push("  FIRST_VTABLE_INSTALL addr=%08x raw=%s mnemonic=mov operands=%s imm=0x%x vt=%s"
             % (fm[0], fm[1], fm[2], fm[3], m["vt"]))
push("")
push("VTABLE_MAP")
for t, m in zip(TS, maps):
    push("TARGET %08x VT %s CLASS_COUNT %d" % (t, m["vt"], len(m["objs"])))
    if not m["objs"]:
        push("  CLASS NONE")
    for o in m["objs"]:
        bases = o.get("bases", [])
        vector_base = any("VectorClass" in str(b) for b in bases)
        push("  CLASS %s COL_VA %s TYPE_DESCRIPTOR_VA %s VECTOR_BASE %s BASES %s"
             % (o["name"], o.get("col_va", "NONE"), o.get("type_descriptor_va", "NONE"),
                vector_base, "|".join(bases)))
push("")
push("DISTINCT_VTABLE_CONSTANTS %d" % len(distinct_vts))
push("DISTINCT_CLASSES %d" % len(distinct_classes))
push("DIST_CALL_PER_CLASS " + ";".join("%s=%d" % (n, call_dist[n]) for n in sorted(call_dist)))
push("DIST_VTABLE_PER_TARGET " + ";".join("%08x:%s" % (t, m["vt"]) for t, m in zip(TS, maps)))
push("VERDICT %s" % verdict)
push("")
push("CONTROLS")
for a, c in wrong_counts:
    push("WRONG_OFFSET %08x CALL_TARGET_HITS %d" % (a, c))
push("SENSITIVITY_VT 007EE5F4 CLASSES %s MATCH %s" % ("|".join(sens_names) if sens_names else "NONE", sens_ok))

tests = []
def add_test(name, ok):
    tests.append((name, bool(ok)))

add_test("PE sha256 matches expected", pe_sha == EXPECTED_SHA)
add_test("insn.tsv row count", rows == 1392706)
add_test("insn.tsv ascending", ascending is True)
add_test("symbols class count", len(classes) == 988)
add_test("vfunc total agreement", vfunc_count_sum == vfuncs_len_sum)
add_test("vfunc total value", vfunc_count_sum == 13204)
add_test("all operand-text target hits", len(hits) == 13)
add_test("direct call hit count", len(call_hits) == 7)
add_test("jmp hit count", len(jmp_hits) == 6)
add_test("known direct call set", known_set == call_set)
add_test("all function boundaries present", all(win[t]["prev"] is not None and win[t]["next"] is not None for t in TS))
add_test("all function instruction counts positive", all(win[t]["count"] > 0 for t in TS))
add_test("all first vtable installs present", all(win[t]["first"] is not None for t in TS))
add_test("all vtables map to symbols", all(len(m["objs"]) == 1 for m in maps))
add_test("distinct vtable constants seven", len(distinct_vts) == 7)
add_test("distinct classes seven", len(distinct_classes) == 7)
add_test("one call per mapped class", all(v == 1 for v in call_dist.values()))
add_test("one class per target", all(len(m["objs"]) == 1 for m in maps))
add_test("wrong offset controls zero", all(c == 0 for a, c in wrong_counts))
add_test("sensitivity 007EE5F4 Megawealth", sens_ok)
add_test("H1 verdict", verdict == "H1")
add_test("output ASCII", all(ord(ch) < 128 for line in lines for ch in line))
add_test("output no backtick", all("\x60" not in line for line in lines))
add_test("output no CR", all("\r" not in line for line in lines))

for i, (name, ok) in enumerate(tests, 1):
    push("TEST %d %s %s" % (i, "PASS" if ok else "FAIL", name))
pass_n = sum(1 for n, ok in tests if ok)
fail_n = len(tests) - pass_n
push("SUMMARY PASS=%d FAIL=%d VERDICT=%s" % (pass_n, fail_n, verdict))
push("TASK R291N-CARD-A-hy4 ROUNDS_USED=%d" % ROUNDS_USED)

text = "\n".join(lines) + "\n"
assert all(ord(ch) < 128 for ch in text)
assert chr(96) not in text
assert "\r" not in text
with open(OUT, "w", encoding="ascii", newline="\n") as f:
    f.write(text)
sys.stdout.write(text)
if fail_n:
    sys.exit(1)
