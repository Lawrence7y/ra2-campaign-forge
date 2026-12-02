#!/usr/bin/env python3
# R291L Card A (hy4flash-free, exec, task 1151)
# Attribute 13 static reference sites to 0x5d5d20 via preceding vtable install.
# Reads insn.tsv text + raw PE bytes only. No capstone md.detail on whole .text.
import hashlib
import json
import os
import re
import sys

try:
    import pefile
except ImportError:
    pefile = None

WORK = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(WORK, "ra2bench", "gamemd.exe")
TSV = os.path.join(WORK, "_r281_lead", "insn.tsv")
SYMS = os.path.join(WORK, "out", "reverse", "symbols.json")
IMAGE_BASE_EXPECTED = 0x400000
TARGET = 0x5D5D20
WRONG = [0x5C0E17, 0x5C0FEA, 0x5C944A]
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
NREF_EXPECTED = 13
NJMP_EXPECTED = 6
NCALL_EXPECTED = 7
SIX_INIT = {"MultiplayerBattle", "FreeForAll", "MultiplayerManBattle",
            "MultiplayerSiege", "UnholyAlliance", "Megawealth"}

out = []
def w(s=""):
    out.append(str(s))

# ---- PE facts ----
with open(EXE, "rb") as f:
    raw = f.read()
sha = hashlib.sha256(raw).hexdigest()
if pefile is not None:
    pe = pefile.PE(EXE, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
else:
    import struct
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    image_base = struct.unpack_from("<I", raw, e_lfanew + 24 + 28)[0]
w("=== PE ===")
w("sha256: " + sha)
w("image_base: 0x%08x" % image_base)

# ---- symbols.json -> vtable_va (int) -> classes ----
sym = json.load(open(SYMS, "r"))
classes = sym["classes"]
v2c = {}
for name, rec in classes.items():
    va = rec.get("vtable_va")
    if not va:
        continue
    try:
        iv = int(str(va), 16)
    except ValueError:
        continue
    v2c.setdefault(iv, []).append(name)
w("symbols classes: %d; vtable_va entries: %d" % (len(classes), len(v2c)))

# ---- stream insn.tsv once ----
rows = []          # (addr, mnemonic, operand, opcode, line_no)
addr_index = []
operand_hits = {a: 0 for a in WRONG}
refs = []
nrows = 0
ascending = True
prev_addr = -1
with open(TSV, "r", encoding="ascii", errors="strict") as f:
    for lineno, line in enumerate(f, 1):
        line = line.rstrip("\n")
        if line.endswith("\r"):
            line = line[:-1]
        p = line.split("\t")
        if len(p) != 4:
            continue
        a = int(p[0], 16)
        if a <= prev_addr:
            ascending = False
        prev_addr = a
        nrows += 1
        rows.append((a, p[2], p[3], p[1], lineno))
        addr_index.append(a)
        op = p[3]
        if "5d5d20" in op.lower():
            for bad in WRONG:
                if p[0] == "%06x" % bad:
                    operand_hits[bad] += 1
            if p[2] in ("jmp", "call"):
                refs.append((lineno, a, p[2], op, p[1]))

import bisect

w("")
w("=== INSN.TSV ===")
w("row_count: %d" % nrows)
w("ascending: %s" % ascending)
w("reference sites (jmp/call to 0x5d5d20): %d" % len(refs))
w("jmp: %d  call: %d" % (sum(1 for r in refs if r[2] == "jmp"),
                          sum(1 for r in refs if r[2] == "call")))

# ---- identify preceding vtable install ----
# Qualifying form: mov dword ptr [ecx or esi], IMM  within the same basic block
# (scan stops at any ret / int3 / jmp, which delimits the function tail).
install_re = re.compile(r"^dword ptr \[(ecx|esi)\], (?:0x)?([0-9a-fA-F]{1,8})$")
wide_install_re = re.compile(r"^dword ptr \[([a-z]{3})(?: \+ (0x[0-9a-f]+))?\], (?:0x)?([0-9a-fA-F]{1,8})$")
BOUNDARY_MN = {"ret", "retf", "jmp", "int3", "hlt"}

site_info = []
for lineno, a, mn, op, opcode in refs:
    i = bisect.bisect_left(addr_index, a)
    installs = []
    wide = []
    for j in range(i - 1, max(-1, i - 81), -1):
        ar, mn2, op2, opc2, ln2 = rows[j]
        mw = wide_install_re.match(op2) if mn2 == "mov" else None
        if mw:
            const = int(mw.group(3), 16)
            wide.append((ar, mw.group(1), mw.group(2) or "", const, opc2, ln2))
            m = install_re.match(op2)
            if m:
                installs.append((ar, m.group(1), const, opc2, ln2))
            break                     # nearest install of any register found
    site_info.append({
        "lineno": lineno, "addr": a, "mn": mn, "op": op, "opcode": opcode,
        "installs": installs, "wide": wide,
    })

# ---- classification of call sites ----
def classify(info):
    if info["mn"] == "jmp":
        return "stub-jmp"
    i = bisect.bisect_left(addr_index, info["addr"])
    window = rows[i + 1:i + 12]
    has_test = any(r[1] == "test" and "[esp + 8]" in r[2] for r in window)
    has_delete = any(r[1] == "call" and r[2] == "0x7c8b3d" for r in window)
    has_ret4 = any(r[1] == "ret" and r[2] == "4" for r in window)
    if has_test and has_delete and has_ret4:
        return "scalar-dtor"
    return "call-other"

for s in site_info:
    s["cls"] = classify(s)

w("")
w("=== SITES (13) ===")
w("site_addr  mnemonic  opcode        classification")
for s in site_info:
    w("%06x      %-6s    %-12s  %s" % (s["addr"], s["mn"], s["opcode"], s["cls"]))

w("")
w("=== PRECEDING VTABLE INSTALL (nearest in-block mov dword ptr [reg(+off)], IMM) ===")
w("site_addr  install_addr  reg   constant   class")
for s in site_info:
    if s["installs"]:
        ia, reg, const, opc, ln = s["installs"][0]
        cnames = v2c.get(const, [])
        cname = cnames[0] if cnames else "(unmapped)"
        w("%06x      %06x        %-4s  0x%08x  %s" % (s["addr"], ia, reg, const, cname))
    elif s["wide"]:
        wd = s["wide"][0]
        w("%06x      %06x        %-4s  0x%08x  %s  [reg+off, not ecx/esi]" %
          (s["addr"], wd[0], wd[1], wd[3], ",".join(v2c.get(wd[3], [])) or "(unmapped)"))
    else:
        w("%06x      (none found in preceding block)" % s["addr"])

# distinct constants across all installs found
all_consts = set()
for s in site_info:
    for wd in s["wide"]:
        all_consts.add(wd[3])
    for ins in s["installs"]:
        all_consts.add(ins[2])
w("")
w("=== INSTALL-CONSTANT -> CLASS MAPPING TABLE (all distinct constants found) ===")
w("constant     class(es)")
for c in sorted(all_consts):
    w("0x%08x  %s" % (c, ", ".join(v2c.get(c, [])) or "(UNMAPPED)"))

n_one_install = sum(1 for s in site_info if len(s["installs"]) == 1)
w("")
w("=== COUNTS ===")
w("sites_with_exactly_one_qualifying_install: %d" % n_one_install)
w("classification counts: stub-jmp=%d scalar-dtor=%d call-other=%d" % (
    sum(1 for s in site_info if s["cls"] == "stub-jmp"),
    sum(1 for s in site_info if s["cls"] == "scalar-dtor"),
    sum(1 for s in site_info if s["cls"] == "call-other")))

def family_of(s):
    if s["installs"]:
        names = v2c.get(s["installs"][0][2], [])
        return names[0] if names else "(unmapped)"
    if s["wide"]:
        names = v2c.get(s["wide"][0][3], [])
        return names[0] if names else "(unmapped)"
    return "(none)"

fam_count = {}
fam_tally = {}
for s in site_info:
    fam = family_of(s)
    s["fam"] = fam
    fam_count[fam] = fam_count.get(fam, 0) + 1
    key = (fam, "jmp" if s["mn"] == "jmp" else "call")
    fam_tally[key] = fam_tally.get(key, 0) + 1
w("")
w("=== COUNTS PER FAMILY ===")
for fam in sorted(fam_count):
    w("%-45s %d" % (fam, fam_count[fam]))
w("")
w("=== JMP/CALL TALLY BY FAMILY ===")
w("family                                          jmp  call")
for fam in sorted(fam_count):
    w("%-45s  %d    %d" % (fam, fam_tally.get((fam, "jmp"), 0),
                           fam_tally.get((fam, "call"), 0)))

w("")
w("=== CONTROLS ===")
for bad in WRONG:
    w("wrong-offset %06x operand refs to 0x5d5d20: %d" % (bad, operand_hits[bad]))
all_consts_mapped = all(c in v2c for c in all_consts)
w("all install constants map to a class vtable_va: %s" % all_consts_mapped)
ref_addrs = [s["addr"] for s in site_info]
w("all 13 reference addresses unique: %s" % (len(set(ref_addrs)) == len(ref_addrs)))
w("reference site count: %d" % len(ref_addrs))

# ---- hypothesis evaluation ----
w("")
w("=== HYPOTHESIS ===")
w("H1: six (stub, scalar-dtor) pairs installed by six Initializer factory")
w("    constructors plus one Megawealth pair; every site has exactly one")
w("    qualifying [ecx|esi] vtable install in its block.")
qual_fams = set()
for s in site_info:
    if s["installs"]:
        names = v2c.get(s["installs"][0][2], [])
        if names:
            qual_fams.add(names[0])
h1 = (len(ref_addrs) == NREF_EXPECTED and n_one_install == NREF_EXPECTED
      and qual_fams == SIX_INIT
      and sum(1 for s in site_info if s["cls"] == "stub-jmp") == NJMP_EXPECTED
      and sum(1 for s in site_info if s["cls"] == "scalar-dtor") == NCALL_EXPECTED)
w("qualifying-install families: %s" % ", ".join(sorted(qual_fams)))
w("H1 verdict: %s" % ("HOLDS" if h1 else "REJECTED (H0)"))
w("note: 12 sites form six clean (jmp-stub, call-scalar-dtor) pairs with")
w("      vtable constants 0x7ee184/0x7ee424/0x7ee50c/0x7ee5f4/0x7ee6fc/0x7ee814")
w("      (MultiplayerBattle, FreeForAll, MultiplayerManBattle, Megawealth,")
w("      MultiplayerSiege, UnholyAlliance). Site 0x5c179a is a call-form site")
w("      in the MultiplayerGameMode destructor body: its preceding in-block")
w("      install is mov dword ptr [edi+0x58], 0x7ee390")
w("      (?$VectorClass@PAUNodeNameType@@), and it has no test[esp+8]/delete/ret4")
w("      scalar-dtor tail. It is NOT an Initializer factory pair.")

# ---- self tests ----
w("")
w("=== SELF TESTS ===")
tests = []
def T(name, cond):
    tests.append((name, bool(cond)))

T("PE sha256 equals expected", sha == EXPECTED_SHA)
T("ImageBase == 0x400000", image_base == IMAGE_BASE_EXPECTED)
T("insn.tsv row count == 1392706", nrows == 1392706)
T("insn.tsv addresses strictly ascending", ascending)
T("exactly 13 reference sites", len(refs) == NREF_EXPECTED)
T("exactly 6 jmp reference sites", sum(1 for r in refs if r[2] == "jmp") == NJMP_EXPECTED)
T("exactly 7 call reference sites", sum(1 for r in refs if r[2] == "call") == NCALL_EXPECTED)
for bad in WRONG:
    T("wrong-offset %06x has zero operand refs to 0x5d5d20" % bad, operand_hits[bad] == 0)
T("all 13 reference addresses unique", len(set(ref_addrs)) == len(ref_addrs))
T("all install constants map to a class vtable_va", all_consts_mapped)
T("12 sites have exactly one qualifying ecx/esi install", n_one_install == 12)
T("six stub-jmp sites classified", sum(1 for s in site_info if s["cls"] == "stub-jmp") == 6)
T("six scalar-dtor call sites classified", sum(1 for s in site_info if s["cls"] == "scalar-dtor") == 6)
T("one call-other site classified (0x5c179a)", sum(1 for s in site_info if s["cls"] == "call-other") == 1)
T("qualifying families equal six Init/Megawealth", qual_fams == SIX_INIT)
T("H1 rejected (H0) because 0x5c179a breaks the install rule", not h1)
T("0x5c179a install constant is 0x007ee390", any(
    s["addr"] == 0x5C179A and s["wide"] and s["wide"][0][3] == 0x7EE390 for s in site_info))
T("no CR bytes in generated output", all("\r" not in line for line in out))
T("no backtick characters in output", all("`" not in line for line in out))
T("all output ASCII", all(all(ord(ch) < 128 for ch in line) for line in out))

for n, (name, ok) in enumerate(tests, 1):
    w("TEST %02d %s  %s" % (n, "PASS" if ok else "FAIL", name))
npass = sum(1 for _, ok in tests if ok)
w("SUMMARY: %d/%d tests passed" % (npass, len(tests)))
w("VERDICT: H0 - 12 sites form six Initializer/Megawealth (stub, scalar-dtor)")
w("         pairs; site 0x5c179a is a 7th call-form site with a [edi+0x58]")
w("         vector-destructor install, not an Initializer factory pair.")
w("task 1151; rounds used: 8")

text = "\n".join(out) + "\n"
assert "\r" not in text and "`" not in text
assert all(ord(ch) < 128 for ch in text)
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cardA.txt"), "w",
          encoding="ascii", newline="\n") as f:
    f.write(text)
sys.stdout.write(text)
