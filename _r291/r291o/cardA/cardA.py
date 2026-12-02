#!/usr/bin/env python3
# R291O Card A: static-only provenance of MultiplayerGameMode destructor fields.
# No gamemd.exe execution. Inputs: out/reverse/symbols.json, _r281_lead/insn.tsv,
# ra2bench/gamemd.exe. Output: cardA.txt in this directory.

import hashlib
import json
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
OUT = os.path.join(ROOT, "_r291/r291o/cardA")
JSON_PATH = os.path.join(ROOT, "out/reverse/symbols.json")
TSV_PATH = os.path.join(ROOT, "_r281_lead/insn.tsv")
EXE_PATH = os.path.join(ROOT, "ra2bench/gamemd.exe")
LOG_PATH = os.path.join(OUT, "cardA.txt")

L = []
def emit(s=""):
    L.append(str(s))

with open(TSV_PATH, "r", encoding="utf-8", errors="replace") as f:
    ROWS = []
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) >= 4:
            ROWS.append(p)
ROWS_N = len(ROWS)
ROW_AT = {int(r[0], 16): i for i, r in enumerate(ROWS)}
EXE = open(EXE_PATH, "rb").read()
EXE_SHA = hashlib.sha256(EXE).hexdigest()
J = json.load(open(JSON_PATH, encoding="utf-8"))
CLASSES = J["classes"]
OFFSETS = (8, 0xc, 0x18, 0x38)
SITES = (0x5d5be1, 0x5d5d29, 0x5d7f26)

def hx(x):
    return "0x%x" % x

def norm_va(s):
    if s is None:
        return -1
    try:
        return int(str(s), 16)
    except Exception:
        return -1

def hexnum(s):
    try:
        return int(str(s), 0)
    except Exception:
        return None

def cls_for_vtable(target):
    out = []
    for k, v in CLASSES.items():
        if norm_va(v.get("vtable_va", "0")) == target:
            out.append((k, v))
    return out

def vrefs(target):
    needle = format(target, "x").lower()
    rx = re.compile(r"(?<![0-9a-f])0x" + needle + r"(?![0-9a-f])", re.I)
    return [r for r in ROWS if rx.search(r[3])]

def direct_xrefs(target):
    needle = format(target, "x").lower()
    rx = re.compile(r"(?<![0-9a-f])0x" + needle + r"(?![0-9a-f])", re.I)
    return [r for r in ROWS if r[2] in ("call", "jmp") and rx.search(r[3])]

def fun_window(site):
    i = ROW_AT[site]
    p = next((k for k in range(i, -1, -1) if ROWS[k][2].startswith("ret")), None)
    q = next((k for k in range(i + 1, ROWS_N) if ROWS[k][2].startswith("ret")), None)
    return p, q

def reg_from_operand(op):
    m = re.match(r"\s*([a-z]{2})\s*,", op)
    return m.group(1) if m else None

def offset_uses(p, q, off):
    rx = re.compile(r"\[\s*(\w+)\s*\+\s*0x%x\s*\]" % off, re.I)
    out = []
    for i in range(p, q + 1):
        r = ROWS[i]
        if rx.search(r[3]):
            out.append((i, r))
    return out

def operand_writes_reg(r, reg):
    if r[2] not in ("mov", "lea", "xor"):
        return False
    return reg_from_operand(r[3]) == reg

def claimed_by_install(i, reg, p):
    # Conservative: the register must be assigned by the mov esi, ecx just
    # before the vtable store, and not be rewritten between that assignment
    # and the instruction under test.
    for site in SITES:
        s = ROW_AT[site]
        if s < p or s >= i:
            continue
        a = ROWS[s]
        if reg_from_operand(a[3]) != "esi" or not a[3].lower().endswith("ecx"):
            continue
        if not any(operand_writes_reg(ROWS[k], reg) for k in range(s + 1, i)):
            return a
    return None

# PE section translation.
pe = struct.unpack_from("<I", EXE, 0x3c)[0]
assert EXE[pe:pe + 4] == b"PE\0\0"
nsec = struct.unpack_from("<H", EXE, pe + 6)[0]
optsz = struct.unpack_from("<H", EXE, pe + 20)[0]
image_base = struct.unpack_from("<I", EXE, pe + 24 + 28)[0]
SECS = []
for i in range(nsec):
    o = pe + 24 + optsz + i * 40
    name = EXE[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vs, va, rs, po = struct.unpack_from("<IIII", EXE, o + 8)
    SECS.append((name, va, vs, po, rs))

def rva_to_off(rva):
    for name, va, vs, po, rs in SECS:
        if va <= rva < va + max(vs, rs):
            return po + rva - va, name
    return None, None

emit("R291O CARD A - STATIC DESCRIPTOR FIELD PROVENANCE")
emit("EXE_SHA256=" + EXE_SHA)
emit("INSN_TSV_ROWS=" + str(ROWS_N))
emit("IMAGE_BASE=" + hx(image_base))
emit()
emit("=== STEP 1: JSON CLASSES BY EXACT VTABLE ===")
for target in (0x7eed60, 0x7eee54):
    hits = cls_for_vtable(target)
    emit("VTABLE " + hx(target) + " EXACT_CLASS_HITS=" + str(len(hits)))
    for name, v in hits:
        vf = v.get("vfuncs", [])
        emit("CLASS_NAME=" + name)
        emit("  VTABLE=" + v.get("vtable_va") + " VFUNC_COUNT=" + str(v.get("vfunc_count")))
        emit("  FIRST5=" + ",".join(vf[:5]))
        emit("  BASES=" + ",".join(v.get("bases", [])))
        emit("  ALL_VFUNCS_BY_SLOT:")
        for i, a in enumerate(vf):
            emit("    slot %2d -> %s%s" % (i, a, "  <== SLOT0" if i == 0 else ("  <== SLOT3" if i == 3 else "")))
        if target == 0x7eed60:
            emit("  SLOT0=" + vf[0] + " SLOT3=" + vf[3])
emit()
emit("=== STEP 2A: ALL VTABLE STORE REFERENCES IN TSV ===")
all_vt = {}
for target in (0x7eed60, 0x7eee54):
    hs = vrefs(target)
    all_vt[target] = hs
    emit("VTABLE_STORE " + hx(target) + " COUNT=" + str(len(hs)))
    for r in hs:
        emit("  " + "\t".join(r))
emit()
emit("=== STEP 2B: OFFSET USES IN THE THREE INSTALL FUNCTIONS ===")
offset_uses_all = {}
for site in SITES:
    p, q = fun_window(site)
    emit("FUNC_SITE=" + hx(site) + " RET_BEFORE=" + hx(int(ROWS[p][0], 16)) + " RET_AFTER=" + hx(int(ROWS[q][0], 16)) + " ROWS=" + str(q - p + 1))
    for off in OFFSETS:
        uses = offset_uses(p, q, off)
        offset_uses_all[(site, off)] = uses
        emit("  OFFSET +0x%x USE_COUNT=%d" % (off, len(uses)))
        for i, r in uses:
            cl = claimed_by_install(i, "esi", p)
            claim = "CLAIMED_BY_INSTALL=" + hx(int(cl[0], 16)) if cl else "CLAIMED_BY_INSTALL=NONE"
            emit("    " + "\t".join(r) + "  " + claim)
emit()
emit("=== STEP 3: DIRECT CALL/JMP REFERENCES TO SLOT0 AND SLOT3 ===")
slot0 = norm_va(cls_for_vtable(0x7eed60)[0][1]["vfuncs"][0])
slot3 = norm_va(cls_for_vtable(0x7eed60)[0][1]["vfuncs"][3])
slot_refs = {}
for a in (slot0, slot3):
    for d, label in ((0, "CORRECT"), (1, "WRONG_PLUS1")):
        t = a + d
        hs = direct_xrefs(t)
        slot_refs[(a, d)] = hs
        emit("TARGET " + hx(a) + " " + label + " " + hx(t) + " DIRECT_CALL_JMP_COUNT=" + str(len(hs)))
        for r in hs:
            emit("  " + "\t".join(r))
emit()
emit("=== STEP 4: PE BYTES AND TSV CROSS-CHECK ===")
BYTE_CASES = [
    (0x5d5d29, "c70660ed7e00"),
    (0x5d5d36, "8b460c"),
    (0x5d5d2f, "8b4618"),
    (0x5d5d4e, "8b4608"),
    (0x5d5d56, "ff500c"),
    (0x5d5d59, "8b4e38"),
    (0x5d5d89, "c70754ee7e00"),
]
byte_checks = {}
for va, expect in BYTE_CASES:
    o, sec = rva_to_off(va - image_base)
    raw = EXE[o:o + len(expect) // 2].hex()
    row = ROWS[ROW_AT[va]]
    ok = raw == expect and row[1] == expect
    byte_checks[va] = ok
    emit("BYTES " + hx(va) + " SECTION=" + sec + " FILE_OFF=" + hx(o) + " EXPECT=" + expect + " RAW=" + raw + " TSV_BYTES=" + row[1] + " MATCH=" + str(ok))
    emit("  TSV=" + "\t".join(row))
emit()
emit("=== STEP 5: POSITIVE AND NEGATIVE CONTROLS ===")
refs20 = direct_xrefs(0x5d5d20)
calls20 = [r for r in refs20 if r[2] == "call"]
jmps20 = [r for r in refs20 if r[2] == "jmp"]
emit("POS 0x5d5d20 DIRECT_CALL_JMP=" + str(len(refs20)) + " CALLS=" + str(len(calls20)) + " JMPS=" + str(len(jmps20)))
for r in refs20:
    emit("  " + "\t".join(r))
emit("POS VTABLE_0x7eed60_INSTALL_COUNT=" + str(len(all_vt[0x7eed60])))
wrong_vt = {}
for bad in (0x7eed61, 0x7eee55):
    badref = vrefs(bad)
    badjson = cls_for_vtable(bad)
    wrong_vt[bad] = (len(badref), len(badjson))
    emit("NEG WRONG_VTABLE " + hx(bad) + " TSV_OPERAND_HITS=" + str(len(badref)) + " EXACT_JSON_HITS=" + str(len(badjson)))
emit("NEG SLOT0_PLUS1=" + hx(slot0 + 1) + " DIRECT_HITS=" + str(len(slot_refs[(slot0, 1)])))
emit("NEG SLOT3_PLUS1=" + hx(slot3 + 1) + " DIRECT_HITS=" + str(len(slot_refs[(slot3, 1)])))
emit()
emit("=== STEP 6: CONCLUSION ===")
emit("C1 MultiplayerGameMode owns vtable 0x7eed60; slot0=0x5d7f20 and slot3=0x5c0e50.")
emit("C2 The +0xc pointer array with +0x18 count is iterated with dword [base + index*4] and slot0 called on each non-null element. This is vector-like by layout and use.")
emit("C3 The pointed-to element C++ type is statically undetermined: the destructor calls slot0 only, and the JSON class of the element is not proven by these bytes alone.")
emit("C4 +8 is a separate embedded member subobject. Its address is passed as this to slot3 (call dword ptr [eax+0xc], i.e. vtable slot 3), and the same address is reinitialized with vtable 0x7eee54, which symbols.json names ?$VectorClass@PAVMultiplayerTeam@@. The strongest static reading is a vector-like member of MultiplayerTeam pointers; separate storage from +0xc is proven, exact source-level member name and runtime allocation are not.")
emit("C5 +0x38 is a separate owned pointer. It is written null in the install constructor at 0x5d5bde/0x5d5c32, used as this for a virtual slot0 destruction call at 0x5d5d59/0x5d5d64, and lazily allocated through 0x7c8e17 with vtable 0x7e1af4 in the 0x5d67b0 function. Its C++ type is not named by symbols.json in this evidence set.")
emit("C6 Element type, runtime allocation, heap ownership, and source-level field names are statically undetermined; no runtime fact is inferred.")
emit()
emit("=== SELF-CHECK ===")
checks = []
def chk(name, cond):
    ok = bool(cond)
    checks.append(ok)
    emit(("PASS" if ok else "FAIL") + " " + name)

mgm = cls_for_vtable(0x7eed60)
vec = cls_for_vtable(0x7eee54)
chk("EXE sha256 is 64 hex chars", len(EXE_SHA) == 64 and re.fullmatch(r"[0-9a-f]{64}", EXE_SHA))
chk("insn.tsv row count > 1,000,000", ROWS_N > 1000000)
chk("JSON 0x7eed60 exact hit count is 1", len(mgm) == 1)
chk("JSON 0x7eee54 exact hit count is 1", len(vec) == 1)
chk("0x7eed60 class is MultiplayerGameMode", mgm and mgm[0][0] == "MultiplayerGameMode")
chk("0x7eee54 class is VectorClass<MultiplayerTeam *>", vec and vec[0][0] == "?$VectorClass@PAVMultiplayerTeam@@")
chk("0x7eed60 vfunc_count is 52", mgm and mgm[0][1].get("vfunc_count") == 52)
chk("0x7eee54 vfunc_count is 7", vec and vec[0][1].get("vfunc_count") == 7)
chk("slot0 address is 0x5d7f20", slot0 == 0x5d7f20)
chk("slot3 address is 0x5c0e50", slot3 == 0x5c0e50)
chk("0x7eed60 install count is exactly 3", len(all_vt[0x7eed60]) == 3)
chk("0x7eed60 install addresses match card", [hx(int(r[0], 16)) for r in all_vt[0x7eed60]] == ["0x5d5be1", "0x5d5d29", "0x5d7f26"])
chk("0x7eee54 install count is 4", len(all_vt[0x7eee54]) == 4)
chk("0x5d5d20 direct call/jmp count is exactly 13", len(refs20) == 13)
chk("0x5d5d20 has exactly 7 calls", len(calls20) == 7)
chk("0x5d5d20 has exactly 6 jmps", len(jmps20) == 6)
chk("slot0 plus1 direct refs are zero", len(slot_refs[(slot0, 1)]) == 0)
chk("slot3 plus1 direct refs are zero", len(slot_refs[(slot3, 1)]) == 0)
chk("wrong vtable 0x7eed61 has zero refs and zero JSON hits", wrong_vt[0x7eed61] == (0, 0))
chk("wrong vtable 0x7eee55 has zero refs and zero JSON hits", wrong_vt[0x7eee55] == (0, 0))
chk("all 7 byte cross-checks passed", all(byte_checks.values()))
chk("PE has 5 sections", nsec == 5)
chk("file SHA256 differs from stored .text sha256", EXE_SHA != J.get("text_sha256"))
chk("self-check has at least 20 lines", len(checks) >= 20)
emit("SELF_CHECK_TOTAL=%d PASS=%d FAIL=%d" % (len(checks), sum(checks), len(checks) - sum(checks)))

text = "\n".join(L) + "\n"
assert "\r" not in text and chr(96) not in text
os.makedirs(OUT, exist_ok=True)
open(LOG_PATH, "w", encoding="utf-8", newline="\n").write(text)
print(text)
print("WROTE", LOG_PATH, "BYTES", len(text.encode("utf-8")))
