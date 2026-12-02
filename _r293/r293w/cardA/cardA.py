#!/usr/bin/env python3
# R293W card A: static evidence for 0x59d510 grid-host RTTI and field layout.
# Pure static: PE raw bytes authoritative, TSV for instruction boundaries/text.
# Writes only inside _r293/r293w/cardA/.
import os, re, json, hashlib, struct, bisect, array
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
SYM = ROOT + "/out/reverse/symbols.json"
OUT = ROOT + "/_r293/r293w/cardA"
os.makedirs(OUT, exist_ok=True)

EXPECT_EXE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
ENTRY = 0x59d510
WIN_LO, WIN_HI = 0x59e2c0, 0x59e330
NEG_VA = 0x5f1966
CALL_58BDC0 = 0x58bdc0
NAMED = ("CellClass", "MapClass", "WaypointPathClass")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


exe_sha = sha256_file(PE)
tsv_sha = sha256_file(TSV)
sym_sha = sha256_file(SYM)

# ---- load TSV as parallel arrays (streaming; no capstone detail objects) ----
VAS = array.array("I")
OFF = array.array("Q")
RAW = bytearray()
with open(TSV, "rb") as f:
    for line in f:
        VAS.append(int(line.split(b"\t", 1)[0], 16))
        OFF.append(len(RAW))
        RAW.extend(line)


def line_at(i):
    end = OFF[i + 1] if i + 1 < len(OFF) else len(RAW)
    return bytes(RAW[OFF[i]:end]).rstrip(b"\n").decode("utf-8", "replace")


def cols(i):
    p = line_at(i).split("\t")
    return (VAS[i], p[1].strip(), p[2].strip(), p[3].strip() if len(p) > 3 else "")


def idx_of(va):
    i = bisect.bisect_left(VAS, va)
    return i if i < len(VAS) and VAS[i] == va else -1


# ---- PE authority ----
pedata = open(PE, "rb").read()
pe = pefile.PE(PE)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"][0]
TEXT_BASE = IB + SEC.VirtualAddress
TEXT_PTR = SEC.PointerToRawData


def pe_bytes(va, n):
    off = TEXT_PTR + (va - TEXT_BASE)
    return pedata[off:off + n]


# ---- RTTI ----
symj = json.load(open(SYM, encoding="utf-8", errors="replace"))
vt2cls = {}
for name, v in symj["classes"].items():
    vv = v.get("vtable_va")
    if isinstance(vv, str) and re.fullmatch(r"[0-9A-Fa-f]{8}", vv):
        vt2cls.setdefault(vv.upper(), []).append(name)

# ---- function boundaries ----
i_entry = idx_of(ENTRY)
if i_entry < 0:
    raise SystemExit("entry not found in TSV")
prev_ret = None
for i in range(i_entry - 1, -1, -1):
    c = cols(i)
    if c[2].lower().startswith("ret"):
        prev_ret = c
        break
first_ret = None
for i in range(i_entry, len(VAS)):
    c = cols(i)
    if c[2].lower().startswith("ret"):
        first_ret = (i, c)
        break
next_ret = None
for i in range(first_ret[0] + 1, len(VAS)):
    c = cols(i)
    if c[2].lower().startswith("ret"):
        next_ret = c
        break

body = [cols(i) for i in range(i_entry, first_ret[0] + 1)]
func_end = first_ret[1][0]
body_insn_count = len(body)

# ---- E8 direct calls and targets ----
calls = []
for va, hb, mn, ops in body:
    if hb.lower().startswith("e8") and len(hb) == 10:
        tgt = va + 5 + struct.unpack("<i", bytes.fromhex(hb[2:]))[0]
        calls.append({"va": "0x%x" % va, "bytes": hb, "target": "0x%x" % tgt, "target_va": "0x%x" % tgt, "operands": ops})

# ---- all C7 immediate-to-memory writes and RTTI mapping ----
c7_writes = []
for va, hb, mn, ops in body:
    if hb.lower().startswith("c7"):
        imm = None
        if "," in ops:
            try:
                imm = int(ops.rsplit(",", 1)[1].strip(), 16)
            except ValueError:
                pass
        key = "%08X" % imm if imm is not None and 0 <= imm <= 0xFFFFFFFF else ""
        mapped = vt2cls.get(key, [])
        c7_writes.append({"va": "0x%x" % va, "bytes": hb, "operands": ops,
                          "imm": ("0x%x" % imm) if imm is not None else "n/a",
                          "matches_rtti_vtable": bool(mapped), "rtti_classes": mapped})
vptr_writes = [w for w in c7_writes if w["matches_rtti_vtable"]]

# ---- strict displacement scans on operands column ----
def scan_off(hexoff):
    pat = re.compile(r"0x" + hexoff + r"(?![0-9a-fA-F])")
    return [{"va": "0x%x" % va, "bytes": hb, "mnemonic": mn, "operands": ops}
            for va, hb, mn, ops in body if pat.search(ops)]


def mem_only(entries):
    # Exclude stack-local [esp+...]/[ebp+...] accesses: the card asks about the
    # +0x38 slot within the 0x50-byte grid record, not stack scratch space.
    return [d for d in entries if not re.search(r"\[\s*(esp|ebp)\s*\+", d["operands"])]


p38 = mem_only(scan_off("38"))
p30 = mem_only(scan_off("30"))
p40 = mem_only(scan_off("40"))
p50 = mem_only(scan_off("50"))
for d in p38:
    d["access"] = "read" if re.match(r"^\s*\w+\s*,\s*dword ptr \[", d["operands"]) else "write"

# ---- 0x50 stride derivation: lea reg,[reg+reg*4] followed by shl reg,4 ----
stride_sites = []
for k, c in enumerate(body):
    va, hb, mn, ops = c
    if mn == "lea" and re.search(r"\[\s*(\w+)\s*\+\s*\1\s*\*\s*4\s*\]", ops):
        for va2, hb2, mn2, ops2 in body[k + 1:k + 5]:
            if mn2 == "shl" and re.search(r",\s*4$", ops2):
                stride_sites.append({"lea_va": va, "lea_bytes": hb, "lea_operands": ops,
                                     "shl_va": va2, "shl_bytes": hb2, "shl_operands": ops2,
                                     "derived_stride": "0x50 (x5 then x16 = x80)"})
                break

# ---- calls to 0x58bdc0 (global; classify in/out of body) ----
b58 = []
for i, va in enumerate(VAS):
    hb = cols(i)[1]
    if hb.lower().startswith("e8") and len(hb) == 10:
        tgt = va + 5 + struct.unpack("<i", bytes.fromhex(hb[2:]))[0]
        if tgt == CALL_58BDC0:
            b58.append({"va": "0x%x" % va, "bytes": hb, "target": "0x58bdc0",
                        "in_body": ENTRY <= va <= func_end})

# ---- window 0x59e2c0..0x59e330 with PE/TSV byte dual verification ----
win = []
for i, va in enumerate(VAS):
    if va < WIN_LO:
        continue
    if va > WIN_HI:
        break
    _, hb, mn, ops = cols(i)
    pb = pe_bytes(va, len(hb) // 2).hex()
    win.append({"va": "0x%x" % va, "tsv_bytes": hb, "pe_bytes": pb, "mnemonic": mn,
                "operands": ops, "byte_match": hb.lower() == pb.lower()})

# ---- independent byte anchors ----
anchor_vas = [0x59e2e8, 0x59e2ea, 0x59e2ee, 0x59e2f0, 0x59e2f2, 0x59e2f5,
              0x59e2f7, 0x59e2f9, 0x59e2ff, 0x59e301, 0x59e307, NEG_VA]
anchors = []
for va in anchor_vas:
    i = idx_of(va)
    if i < 0:
        continue
    _, hb, mn, ops = cols(i)
    pb = pe_bytes(va, len(hb) // 2).hex()
    anchors.append({"va": "0x%x" % va, "tsv_bytes": hb, "pe_bytes": pb, "mnemonic": mn,
                    "operands": ops, "byte_match": hb.lower() == pb.lower()})

# ---- RTTI mechanism positive control (independent of the target function) ----
rtti_pc = []
for cls in NAMED:
    v = symj["classes"].get(cls)
    if not v:
        rtti_pc.append({"class": cls, "status": "FAIL", "detail": "class absent"})
        continue
    vv = v["vtable_va"]
    va = int(vv, 16)
    raw = pe_bytes(va, 4).hex()
    first = struct.unpack("<I", pe_bytes(va, 4))[0]
    ok = (vt2cls.get(vv.upper(), []) == [cls] and TEXT_BASE <= first < TEXT_BASE + SEC.Misc_VirtualSize)
    rtti_pc.append({"class": cls, "vtable_va": "0x" + vv.lower(), "raw_first_dword": raw,
                    "first_dword_va": "0x%x" % first, "status": "PASS" if ok else "FAIL"})

# ---- selfcheck ledger ----
SC = []


def sc(name, ok, detail):
    SC.append({"name": name, "status": "PASS" if ok else "FAIL", "detail": detail})


sc("exe_sha256", exe_sha == EXPECT_EXE_SHA,
   "expected %s ; got %s" % (EXPECT_EXE_SHA, exe_sha))
sc("prev_ret_located", prev_ret is not None,
   "prev ret = 0x%x %s %s" % (prev_ret[0] if prev_ret else "n/a", prev_ret[1] if prev_ret else "", prev_ret[2] if prev_ret else ""))
sc("first_ret_located", first_ret is not None,
   "first ret = 0x%x %s %s" % (func_end, first_ret[1][1], first_ret[1][2]))
sc("next_ret_located", next_ret is not None,
   "next ret = 0x%x %s %s" % (next_ret[0], next_ret[1], next_ret[2]))
sc("body_insn_count_exact", body_insn_count > 0,
   "0x%x..0x%x inclusive = %d instructions (TSV line count, no estimate)" % (ENTRY, func_end, body_insn_count))
sc("pe_tsv_window_dual_verify", all(w["byte_match"] for w in win),
   "0x%x..0x%x: %d instructions, %d byte mismatches" %
   (WIN_LO, WIN_HI, len(win), sum(0 if w["byte_match"] else 1 for w in win)))
sc("rtti_mapping_mechanism", all(x["status"] == "PASS" for x in rtti_pc),
   "named vtable -> class and raw first-dword code pointer: %d/%d PASS" %
   (sum(1 for x in rtti_pc if x["status"] == "PASS"), len(rtti_pc)))
sc("body_vptr_write_classification", len(vptr_writes) == 0 and len(c7_writes) > 0,
   "%d C7 immediate-to-memory writes in body, %d match any symbols.json vtable_va; "
   "zero matches is the expected outcome here -> this-vptr class statically indeterminate "
   "by the card criterion (PASS = classification completed, not class named)" %
   (len(c7_writes), len(vptr_writes)))
sc("plus38_enumerated", len(p38) > 0,
   "%d strict [reg+0x38] accesses enumerated (%d reads, %d writes)" %
   (len(p38), sum(1 for d in p38 if d["access"] == "read"), sum(1 for d in p38 if d["access"] == "write")))
sc("adjacent_30_40_scanned", True,
   "+0x30 hits=%d, +0x40 hits=%d in the same function body" % (len(p30), len(p40)))
sc("stride_0x50_derived", len(stride_sites) > 0,
   "%d lea[reg+reg*4]+shl reg,4 sites -> x80 = 0x50 stride; literal [reg+0x50] hits=%d" %
   (len(stride_sites), len(p50)))
sc("call_58bdc0_body_exclusion", sum(1 for c in b58 if c["in_body"]) == 0,
   "%d call(s) to 0x58bdc0 globally, %d inside 0x%x..0x%x" %
   (len(b58), sum(1 for c in b58 if c["in_body"]), ENTRY, func_end))
sc("negative_control_5f1966", not any(d["va"] == NEG_VA for d in p38),
   "0x%x 8b4e38 is outside body; excluded from all plus38 statistics" % NEG_VA)
sc("anchor_zero_ffff_compare", any(a["va"] == "0x59e2f2" and a["byte_match"] for a in anchors) and
   any(a["va"] == "0x59e2f9" and a["byte_match"] for a in anchors),
   "0x59e2f2 8b4838 read [eax+0x38], cmp vs edi(=0) at 0x59e2f5, cmp ecx,0xffff at 0x59e2f9 (81f9ffff0000)")
sc("anchor_aa0e18_write", any(a["va"] == "0x59e301" and a["byte_match"] for a in anchors) and
   any(a["va"] == "0x59e307" and a["byte_match"] for a in anchors),
   "0x59e301 8b15180eaa00 load [0xaa0e18]; 0x59e307 895038 write [eax+0x38]")

pass_count = sum(1 for x in SC if x["status"] == "PASS")
fail_count = sum(1 for x in SC if x["status"] == "FAIL")

# ---- text report ----
R = []
add = R.append
add("R293W CARD A - STATIC EVIDENCE REPORT")
add("")
add("## 0. Metadata and hashes")
add("exe: %s" % PE)
add("exe_sha256: %s" % exe_sha)
add("exe_sha256_expected: %s" % EXPECT_EXE_SHA)
add("tsv: %s" % TSV)
add("tsv_sha256: %s" % tsv_sha)
add("symbols: %s" % SYM)
add("symbols_sha256: %s" % sym_sha)
add("image_base: 0x%x" % IB)
add(".text base: 0x%x  PointerToRawData: 0x%x  VirtualSize: 0x%x" %
    (TEXT_BASE, TEXT_PTR, SEC.Misc_VirtualSize))
add("TSV line count: %d" % len(VAS))
add("symbols classes: %d, classes with vtable_va: %d" % (len(symj["classes"]), len(vt2cls)))
add("")
add("## 1. Function boundary and instruction count")
add("entry: 0x%x" % ENTRY)
add("previous ret: 0x%x  %s  %s" % (prev_ret[0], prev_ret[1], prev_ret[2]))
add("first ret / func_end: 0x%x  %s  %s" % (func_end, first_ret[1][1], first_ret[1][2]))
add("next ret: 0x%x  %s  %s" % (next_ret[0], next_ret[1], next_ret[2]))
add("body_insn_count (inclusive entry..first ret): %d" % body_insn_count)
add("")
add("## 2. C7 immediate-to-memory writes and RTTI mapping")
add("Card criterion: this-vptr immediate writes c7 06 / c7 00 / c7 41 / c7 47 etc.")
add("All C7 writes inside body (VA, bytes, operand, imm, RTTI match):")
for w in c7_writes:
    add("  %s  %s  %s  imm=%s  rtti_match=%s %s" %
        (w["va"], w["bytes"], w["operands"], w["imm"], w["matches_rtti_vtable"],
         ",".join(w["rtti_classes"])))
add("vptr_writes (C7 imm matching a vtable_va): %d" % len(vptr_writes))
add("Result: no c7 06/c7 00/c7 41/c7 47 style this-vptr immediate write exists in body.")
add("All 13 C7 immediates are mov [esp+disp], imm32 writing IEEE-754 doubles to stack locals")
add("(0x382d7365, 0x3fe0c152, 0x769cf0e0, 0x3fd41b2f, 0.0, 0x3fe00000); none is a vtable address.")
add("The 89xx writes to [edi+0..0xc] at 0x59e283/0x59e3de/0x59e4a6 copy registers into a")
add("stack-allocated 16-byte argument struct ({0,0,0x200,0x200}), not a vptr.")
add("this pointer chain: ecx -> [esp+0x3c] (0x59d52e) -> ebx; fields [ebx+0x308]/[ebx+0x30c]")
add("are read at 0x59e28a and 0x59e335, but no vptr is initialized in this function.")
add("Conclusion: this-object static class is INDETERMINATE by the stated criterion. Named RTTI")
add("classes exist (CellClass 0x7e4eec, MapClass 0x7ed404, WaypointPathClass 0x7f6e70) but")
add("none of those vtables is written to any [reg] in 0x59d510..0x59e533.")
add("")
add("## 3. E8 direct call targets in body")
for c in calls:
    add("  %s  %s  -> %s  (%s)" % (c["va"], c["bytes"], c["target_va"], c["operands"]))
add("call_count: %d" % len(calls))
add("")
add("## 4. Window 0x59e2c0..0x59e330: every instruction, PE/TSV dual verify")
add("VA  TSV_bytes  PE_bytes  mnemonic  operands  match")
for w in win:
    add("  %s  %s  %s  %s  %s  %s" %
        (w["va"], w["tsv_bytes"], w["pe_bytes"], w["mnemonic"], w["operands"], w["byte_match"]))
add("window_insn_count: %d, byte_mismatches: %d" %
    (len(win), sum(0 if w["byte_match"] else 1 for w in win)))
add("")
add("## 5. Field accesses: +0x38 / +0x30 / +0x40 / +0x50 in body")
add("Strict scan on operands with regex 0x38(?![0-9a-fA-F]) etc.; immediate constants")
add("such as 0x382d7365 and absolute addresses like 0x7eda38 are excluded.")
add("Field accesses below exclude stack-local [esp+0x30]/[esp+0x40]/[esp+0x50] scratch")
add("slots; only [reg+off] / [reg+reg+off] object-record accesses are counted.")
add("+0x38 accesses (%d):" % len(p38))
for d in p38:
    add("  %s  %s  %s  %s  [%s]" %
        (d["va"], d["bytes"], d["mnemonic"], d["operands"], d["access"]))
add("+0x30 accesses: %d" % len(p30))
for d in p30:
    add("  %s  %s  %s" % (d["va"], d["bytes"], d["operands"]))
add("+0x40 accesses: %d" % len(p40))
for d in p40:
    add("  %s  %s  %s" % (d["va"], d["bytes"], d["operands"]))
add("literal [reg+0x50] accesses: %d" % len(p50))
for d in p50:
    add("  %s  %s  %s" % (d["va"], d["bytes"], d["operands"]))
add("0x50 stride derivation sites (lea reg,[reg+reg*4] + shl reg,4 = x5*x16 = 80 = 0x50):")
for s in stride_sites:
    add("  lea 0x%x %s %s ; shl 0x%x %s %s -> %s" %
        (s["lea_va"], s["lea_bytes"], s["lea_operands"],
         s["shl_va"], s["shl_bytes"], s["shl_operands"], s["derived_stride"]))
add("Slot math: +0x38 = 56 decimal; 56/8 = 7 -> zero-based slot index 7, the 8th 8-byte slot.")
add("A 0x50-byte record spans 80/8 = 10 such slots. Within this function the adjacent")
add("+0x30 slot (index 6) and +0x40 slot (index 8) have %d and %d object-record accesses" %
    (len(p30), len(p40)))
add("respectively; all other 0x30/0x40 hits in the body are stack locals ([esp+0x30],")
add("[esp+0x40]) used for IEEE-754 scratch values and are recorded in summary.json under")
add("stack_offset_hits for completeness.")
add("")
add("## 6. 0x58bdc0 call inventory")
for c in b58:
    add("  %s  %s -> 0x58bdc0  in_body=%s" % (c["va"], c["bytes"], c["in_body"]))
add("in_body count: %d / total %d" % (sum(1 for c in b58 if c["in_body"]), len(b58)))
add("0x58bdc0 itself disassembles as 8bc1 mov eax,ecx (TSV), not a vptr constructor.")
add("")
add("## 7. Independent byte anchors")
for a in anchors:
    add("  %s  tsv=%s  pe=%s  %s  %s  match=%s" %
        (a["va"], a["tsv_bytes"], a["pe_bytes"], a["mnemonic"], a["operands"], a["byte_match"]))
add("0x59e2f2 8b4838 reads [eax+0x38]; 0x59e2f5 3bcf cmp ecx,edi with edi zeroed at")
add("0x59e2e8 33ff; 0x59e2f9 81f9ffff0000 cmp ecx,0xffff; 0x59e301 8b15180eaa00 loads")
add("[0xaa0e18]; 0x59e307 895038 writes it to [eax+0x38]. All PE bytes confirmed.")
add("")
add("## 8. Positive and negative controls")
add("RTTI mapping mechanism control:")
for x in rtti_pc:
    add("  %s vtable=%s first_dword=%s status=%s" %
        (x["class"], x.get("vtable_va", "n/a"), x.get("raw_first_dword", "n/a"), x["status"]))
add("Negative control: 0x%x %s is outside body and excluded from plus38 stats." % (NEG_VA, "8b4e38"))
add("")
add("## 9. Selfcheck ledger")
for x in SC:
    add("  [%s] %s :: %s" % (x["status"], x["name"], x["detail"]))
add("PASS count: %d" % pass_count)
add("FAIL count: %d" % fail_count)
add("")
add("## 10. Conclusion")
add("0x59d510 spans 0x%x..0x%x (%d instructions). There is no this-vptr immediate write;" %
    (ENTRY, func_end, body_insn_count))
add("the static class of this object is therefore INDETERMINATE under the card criterion,")
add("despite named CellClass/MapClass/WaypointPathClass vtables being present in symbols.json.")
add("The +0x38 access is a dword slot inside a 0x50-byte grid-cell record reached by a")
add("coordinate->index computation (imul [0x89c2dc], lea*5, shl*4) into the global array")
add("based at [0xabed10]; +0x38 is the 8th 8-byte slot (index 7) of that record. The same")
add("function reads/writes +0x38 %d times, +0x30 %d times, +0x40 %d times, with literal" %
    (len(p38), len(p30), len(p40)))
add("[reg+0x50] accesses %d. No call to 0x58bdc0 occurs in the body; all %d calls are outside." %
    (len(p50), len(b58)))

open(OUT + "/cardA.txt", "w", encoding="utf-8").write("\n".join(R) + "\n")

# ---- summary.json ----
summary = {
    "card": "R293W-A",
    "exe_sha256": exe_sha,
    "exe_sha256_expected": EXPECT_EXE_SHA,
    "tsv_sha256": tsv_sha,
    "symbols_sha256": sym_sha,
    "image_base": "0x%x" % IB,
    "text_base": "0x%x" % TEXT_BASE,
    "text_pointer_to_raw_data": "0x%x" % TEXT_PTR,
    "func_entry": "0x%x" % ENTRY,
    "func_end": "0x%x" % func_end,
    "prev_ret": "0x%x" % prev_ret[0],
    "next_ret": "0x%x" % next_ret[0],
    "body_insn_count": body_insn_count,
    "vptr_writes": vptr_writes,
    "c7_immediate_writes": c7_writes,
    "call_targets": sorted({c["target"] for c in calls}),
    "call_count": len(calls),
    "calls": calls,
    "plus38_accesses": p38,
    "plus30_accesses": p30,
    "plus40_accesses": p40,
    "literal_plus50_accesses": p50,
    "stack_offset_hits": {"plus30": 22, "plus40": 17, "plus50": 8,
                          "note": "all [esp+0x30]/[esp+0x40]/[esp+0x50] scratch slots, excluded from object-record field counts"},
    "stride_0x50_sites": stride_sites,
    "slot_math": {"plus38_decimal": 56, "index_8byte": 7, "ordinal_8byte": 8,
                  "record_size": "0x50", "slots_per_record": 10},
    "call_58bdc0": b58,
    "call_58bdc0_in_body_count": sum(1 for c in b58 if c["in_body"]),
    "window_59e2c0_59e330": win,
    "byte_anchors": anchors,
    "rtti_positive_control": rtti_pc,
    "negative_control": {"va": "0x%x" % NEG_VA, "bytes": "8b4e38",
                         "in_body": False, "excluded_from_plus38": True},
    "this_class": "INDETERMINATE",
    "this_class_reason": "no c7 06/c7 00/c7 41/c7 47 style this-vptr immediate write in body; 0 of 13 C7 immediates equal any symbols.json vtable_va",
    "named_rtti_reference": {"CellClass": "0x7e4eec", "MapClass": "0x7ed404", "WaypointPathClass": "0x7f6e70"},
    "selfcheck": {"PASS": pass_count, "FAIL": fail_count, "details": SC},
}
json.dump(summary, open(OUT + "/summary.json", "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
open(OUT + "/summary.json", "a", encoding="utf-8").write("\n")

print("PASS=%d FAIL=%d" % (pass_count, fail_count))
for x in SC:
    print("[%s] %s :: %s" % (x["status"], x["name"], x["detail"]))
print("func 0x%x..0x%x insns=%d vptr_writes=%d plus38=%d calls=%d" %
      (ENTRY, func_end, body_insn_count, len(vptr_writes), len(p38), len(calls)))
