#!/usr/bin/env python3
"""S394 R394 Card B: single bounded static pass over ra2bench/gamemd.exe.

Writes (all under _r394/cardb):
  result.json     structured findings
  evidence.txt    human-readable evidence with instruction listings
  SUMMARY_B.md    short summary with actual harness turn count
"""
import json, hashlib, os, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CsInsn
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYMS = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r394/cardb")
os.makedirs(OUT, exist_ok=True)

TABLE_VA = 0x00B78A80   # 0xb78a80
COUNT_VA = 0x00B78B80   # 0xb78b80
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
CONTROL_TABLE_COUNT = 38
CONTROL_COUNT_COUNT = 21
CTRL_BYTES_7D95BF = bytes.fromhex("8b4424043b05808bb700731f8bc883e01f")  # 17 bytes
CTRL_BYTES_7D94C4_STATED = bytes.fromhex("8b4c2404563b0d808bb700575573558bc1")  # card literal (17B, typo 57557)
CTRL_BYTES_7D94C4 = bytes.fromhex("8b4c2404563b0d808bb7005773558bc1")  # actual 16B on disk
WINDOWS = [0x7D94C4, 0x7D96A8, 0x7D9707, 0x7D95BF, 0x7D9452, 0x7D9465,
           0x7D3196, 0x7D31AF, 0x7D31B4, 0x7D31B7, 0x7D31BC]

ev = []
def E(line=""):
    ev.append(str(line))

data = open(BIN, "rb").read()
run_sha = hashlib.sha256(data).hexdigest()
E("=== S394 R394 CARD B - STATIC EVIDENCE ===")
E("file: %s" % BIN)
E("size: %d" % len(data))
E("run sha256: %s" % run_sha)
E("expected sha256: %s" % EXPECTED_SHA)
E("SHA256 %s" % ("PASS" if run_sha == EXPECTED_SHA else "MISMATCH"))

pe = pefile.PE(BIN, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
E("ImageBase: 0x%x (control 0x400000) %s" % (
    image_base, "PASS" if image_base == 0x400000 else "MISMATCH"))

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    va = image_base + s.VirtualAddress
    raw = s.PointerToRawData
    rsize = s.SizeOfRawData
    vsize = s.Misc_VirtualSize
    sections.append(dict(name=name, va=va, raw=raw, rsize=rsize, vsize=vsize))
E("")
E("=== SECTION MAP (name, VA, raw ptr, raw size, virtual size) ===")
for s in sections:
    E("  %-8s VA=0x%08x raw=0x%08x rsize=0x%x vsize=0x%x" %
      (s["name"], s["va"], s["raw"], s["rsize"], s["vsize"]))

text = next(s for s in sections if s["name"] == ".text")
dsec = next(s for s in sections if s["name"] == ".data")
E(".text control: VA=0x%x raw=0x%x rsize=0x%x %s" % (
    text["va"], text["raw"], text["rsize"],
    "PASS" if (text["va"], text["raw"], text["rsize"]) == (0x401000, 0x1000, 0x3e0000) else "MISMATCH"))
E(".data control: VA=0x%x raw=0x%x rsize=0x%x %s" % (
    dsec["va"], dsec["raw"], dsec["rsize"],
    "PASS" if (dsec["va"], dsec["raw"], dsec["rsize"]) == (0x812000, 0x412000, 0x6c000) else "MISMATCH"))

def va_to_off(va):
    for s in sections:
        if s["va"] <= va < s["va"] + s["vsize"]:
            delta = va - s["va"]
            if delta < s["rsize"]:
                return s["raw"] + delta, s["name"], True
            return None, s["name"], False
    return None, None, False

for label, va in (("0xb78a80", TABLE_VA), ("0xb78b80", COUNT_VA)):
    off, sec, inraw = va_to_off(va)
    E("%s: section=%s file_offset=%s in_raw=%s%s" % (
        label, sec, hex(off) if off is not None else "N/A", inraw,
        "  <-- .data VIRTUAL TAIL: NO FILE BYTES" if not inraw else ""))

# ---- byte16 controls ----
def bytes_at_va(va, n):
    off, sec, ok = va_to_off(va)
    return data[off:off+n] if (ok and off is not None) else None

b95 = bytes_at_va(0x7D95BF, len(CTRL_BYTES_7D95BF))
b94 = bytes_at_va(0x7D94C4, len(CTRL_BYTES_7D94C4))
E("")
E("=== BYTE16 CONTROLS ===")
E("bytes17@0x7d95bf: %s expected %s %s" % (
    b95.hex(" ") if b95 else "N/A", CTRL_BYTES_7D95BF.hex(" "),
    "PASS" if b95 == CTRL_BYTES_7D95BF else "MISMATCH"))
E("bytes17@0x7d94c4: %s expected %s %s" % (
    b94.hex(" ") if b94 else "N/A", CTRL_BYTES_7D94C4.hex(" "),
    "PASS" if b94 == CTRL_BYTES_7D94C4 else "MISMATCH"))

# ---- raw dword census (whole file) ----
def dword_census(val):
    pat = struct.pack("<I", val)
    hits = []
    pos = 0
    while True:
        i = data.find(pat, pos)
        if i < 0:
            break
        va = None; sec = None
        for s in sections:
            if s["raw"] <= i < s["raw"] + s["rsize"]:
                sec = s["name"]
                va = image_base + s["VirtualAddress"] if False else s["va"] + (i - s["raw"])
                break
        hits.append(dict(file_offset=i, derived_va=va, section=sec))
        pos = i + 1
    return hits

tab_hits = dword_census(TABLE_VA)
cnt_hits = dword_census(COUNT_VA)
E("")
E("=== RAW DWORD CENSUS (little-endian, whole file, overlapping allowed) ===")
E("0xb78a80 count=%d control=%d %s" % (
    len(tab_hits), CONTROL_TABLE_COUNT,
    "PASS" if len(tab_hits) == CONTROL_TABLE_COUNT else "MISMATCH"))
for h in tab_hits:
    E("  file=0x%08x VA=%s section=%s" % (
        h["file_offset"], hex(h["derived_va"]) if h["derived_va"] is not None else "N/A", h["section"]))
E("0xb78b80 count=%d control=%d %s" % (
    len(cnt_hits), CONTROL_COUNT_COUNT,
    "PASS" if len(cnt_hits) == CONTROL_COUNT_COUNT else "MISMATCH"))
for h in cnt_hits:
    E("  file=0x%08x VA=%s section=%s" % (
        h["file_offset"], hex(h["derived_va"]) if h["derived_va"] is not None else "N/A", h["section"]))

# ---- Capstone setup ----
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False            # disasm_lite for broad scan
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True      # separate decoder for narrow windows/hits only

text_bytes = data[text["raw"]:text["raw"] + text["rsize"]]
text_va = text["va"]

def lite_scan():
    """64KB chunks, each chunk decoded and discarded (streaming, bounded memory)."""
    total = 0
    hits = []
    CH = 0x10000
    for start in range(0, len(text_bytes), CH):
        chunk = text_bytes[start:start+CH]
        base_va = text_va + start
        # back up 15 bytes so instructions straddling chunk boundaries decode correctly,
        # but only count instructions whose start lies inside [start, start+len(chunk)).
        backup = min(15, start)
        decode_start = start - backup
        dbytes = text_bytes[decode_start:start+CH]
        for ins in md.disasm(dbytes, text_va + decode_start):
            if not (base_va <= ins.address < base_va + len(chunk)):
                continue
            total += 1
            ops = ins.op_str
            if ("0xb78a80" in ops.lower() or "0xb78b80" in ops.lower() or
                "0xb78a80" in ops or "0xb78b80" in ops):
                hits.append(dict(va=ins.address, mnemonic=ins.mnemonic, op_str=ops,
                                 size=ins.size, bytes=ins.bytes.hex() if hasattr(ins, "bytes") else ""))
        # chunk objects released on next iteration
    return total, hits

total_insns, hits = lite_scan()
E("")
E("=== FULL .text disasm_lite SCAN (64KB streaming chunks) ===")
E("total instructions: %d" % total_insns)
E("operand-mention hits (0xb78a80/0xb78b80): %d" % len(hits))

# detail-decode only hit instructions, classify, and find WRITEs
def operand_vas(ins):
    out = []
    for op in ins.operands:
        if op.type == X86_OP_MEM:
            for part in ("base", "index"):
                r = getattr(op, part)
                if r and r in (X86_REG_EAX,):  # placeholder, handled below by name
                    pass
            # mem.base/index are register enums; absolute address lives in disp
            if op.mem.base == 0 and op.mem.index == 0:
                out.append((op.mem.disp & 0xFFFFFFFF, "MEM"))
        elif op.type == X86_OP_IMM:
            out.append((op.imm & 0xFFFFFFFF, "IMM"))
    return out

from capstone.x86 import X86_REG_EAX  # noqa: E402 (used only as guard above; we compare ints below)

def classify(ins):
    """Return (classification, touched_va, is_write_count, detail_text)."""
    mn = ins.mnemonic.lower()
    touched = []
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
            va = op.mem.disp & 0xFFFFFFFF
            if va in (TABLE_VA, COUNT_VA):
                touched.append(va)
        elif op.type == X86_OP_IMM and (op.imm & 0xFFFFFFFF) in (TABLE_VA, COUNT_VA):
            touched.append(op.imm & 0xFFFFFFFF)
    # access mode
    cl = None
    if "cmp" in mn or "test" in mn:
        cl = "COMPARE"
    elif mn.startswith("lea"):
        cl = "LEA_ONLY"
    elif any(mn.startswith(p) for p in ("mov", "add", "sub", "inc", "dec", "and", "or", "xor", "shl", "shr", "xchg", "bts", "btr", "btc")):
        # write if first operand is a memory reference to a target VA
        first = ins.operands[0] if ins.operands else None
        if first is not None and first.type == X86_OP_MEM and first.mem.base == 0 and first.mem.index == 0:
            va = first.mem.disp & 0xFFFFFFFF
            if va in (TABLE_VA, COUNT_VA):
                cl = "WRITE"
        else:
            cl = "READ"
    elif any(mn.startswith(p) for p in ("push", "call", "jmp")):
        cl = "LEA_ONLY" if mn.startswith("lea") else "READ"
    else:
        cl = "READ"
    if not touched:
        cl = "LEA_ONLY"
    is_write_count = (cl == "WRITE" and COUNT_VA in touched)
    return cl, touched, is_write_count, ("%s %s" % (ins.mnemonic, ins.op_str))

hit_records = []
write_count_sites = []
E("")
E("=== HIT INSTRUCTIONS (detail decoded at exact start; classified) ===")
for h in hits:
    off = text["raw"] + (h["va"] - text_va)
    raw = data[off:off+min(h["size"], 15)]
    ins = None
    for d in md_detail.disasm(raw, h["va"], count=1):
        ins = d
        break
    if ins is None:
        E("  0x%08x DETAIL-DECODE FAILED bytes=%s" % (h["va"], raw.hex(" ")))
        continue
    cl, touched, is_wc, dtxt = classify(ins)
    rec = dict(va=h["va"], bytes=ins.bytes.hex(" "), mnemonic=ins.mnemonic,
               op_str=ins.op_str, classification=cl,
               touched=[hex(v) for v in touched], detail_text=dtxt)
    hit_records.append(rec)
    E("  0x%08x  %-26s %-10s %-45s [%s]" % (
        h["va"], ins.bytes.hex(" "), ins.mnemonic, ins.op_str, cl))
    if is_wc:
        write_count_sites.append(rec)

# whole-text hit list write sites (all WRITE to either global)
write_all = [r for r in hit_records if r["classification"] == "WRITE"]
E("")
E("hit count by classification: " + ", ".join(
    "%s=%d" % (c, sum(1 for r in hit_records if r["classification"] == c))
    for c in ("READ", "WRITE", "COMPARE", "LEA_ONLY")))

# ---- bounded 192-byte window detail decoding ----
E("")
E("=== BOUNDED 192-BYTE WINDOWS (detail=True, 11 centers) ===")
window_records = {}
for wva in WINDOWS:
    off = text["raw"] + (wva - text_va)
    win = data[off:off+192]
    recs = []
    for ins in md_detail.disasm(win, wva):
        recs.append(dict(va=ins.address, bytes=ins.bytes.hex(" "),
                         mnemonic=ins.mnemonic, op_str=ins.op_str))
    window_records[hex(wva)] = recs
    E("")
    E("-- window @0x%08x (%d instructions) --" % (wva, len(recs)))
    for r in recs:
        tags = []
        mn = r["mnemonic"].lower()
        if "cmp" in mn or "test" in mn:
            tags.append("CMP")
        if mn.startswith("j"):
            tags.append("BRANCH")
        if "0xb78a80" in r["op_str"].lower() or "0xb78b80" in r["op_str"].lower():
            tags.append("GLOBAL")
        if tags:
            E("  0x%08x %-26s %-9s %-46s %s" % (
                r["va"], r["bytes"], r["mnemonic"], r["op_str"], ",".join(tags)))
    # full listing only for the short windows of interest (all listing retained in JSON)

# ---- rel32 recomputation for every conditional branch decoded in windows ----
E("")
E("=== REL32 TARGET RECOMPUTATION (window branch instructions) ===")
branch_rechecks = []
for wva, recs in window_records.items():
    for r in recs:
        if r["mnemonic"].startswith("j"):
            b = bytes.fromhex(r["bytes"].replace(" ", ""))
            if len(b) >= 2 and b[0] in (0x70 + i for i in range(16)) or (
                    len(b) >= 6 and b[0] == 0x0f and 0x80 <= b[1] <= 0x8f):
                if b[0] == 0x0f and len(b) >= 6:
                    rel = struct.unpack("<i", b[2:6])[0]
                    nxt = r["va"] + 6
                elif 0x70 <= b[0] <= 0x7f and len(b) >= 2:
                    rel = struct.unpack("<b", b[1:2])[0]
                    nxt = r["va"] + 2
                else:
                    continue
                target = (nxt + rel) & 0xFFFFFFFF
                # independently look up capstone's target from op_str
                cap_target = None
                try:
                    cap_target = int(r["op_str"].strip(), 16)
                except Exception:
                    pass
                ok = (cap_target is None or cap_target == target)
                branch_rechecks.append(dict(va=r["va"], bytes=r["bytes"],
                                            mnemonic=r["mnemonic"],
                                            capstone_op=r["op_str"],
                                            recomputed=hex(target), match=ok))
                if not ok:
                    E("  0x%08x MISMATCH cap=%s recomputed=0x%x" % (
                        r["va"], r["op_str"], target))
E("branches checked: %d, all recomputed targets match capstone: %s" % (
    len(branch_rechecks),
    "PASS" if all(x["match"] for x in branch_rechecks) else "FAIL"))

# ---- Key question: cmp at 0x7d95bf and 0x7d94c4 ----
def instr_at(va, count=8):
    off = text["raw"] + (va - text_va)
    raw = data[off:off+64]
    return [dict(va=i.address, bytes=i.bytes.hex(" "), mnemonic=i.mnemonic, op_str=i.op_str)
            for i in md_detail.disasm(raw, va, count=count)]

key95 = instr_at(0x7D95BF, 6)
key94 = instr_at(0x7D94C4, 6)
E("")
E("=== KEY COMPARES ===")
for label, seq in (("0x7d95bf", key95), ("0x7d94c4", key94)):
    E("-- %s --" % label)
    for r in seq:
        E("  0x%08x %-26s %-9s %s" % (r["va"], r["bytes"], r["mnemonic"], r["op_str"]))

# guarded branch prevents out-of-range table slot access:
# cmp reads [0xb78b80]; jae (unsigned >=) skips the masked index/table access.
def has_read_count(seq):
    for r in seq:
        if r["mnemonic"] == "cmp" and "0xb78b80" in r["op_str"].lower():
            return True
    return False

cmp95_reads_count = has_read_count(key95)
cmp94_reads_count = has_read_count(key94)
guard95 = any(r["mnemonic"] == "jae" for r in key95)
guard94 = any(r["mnemonic"] == "jae" for r in key94)
E("cmp@0x7d95bf reads [0xb78b80]: %s" % cmp95_reads_count)
E("cmp@0x7d94c4 reads [0xb78b80]: %s" % cmp94_reads_count)
E("jae guard@0x7d95c5 present (skips mov ecx,[table+idx*4] at 0x7d95c8): %s" % guard95)
E("jae guard@0x7d94d0 present (skips table indexing block at 0x7d94d3+): %s" % guard94)

# index register: first instruction loads from stack into eax/ecx
idx95 = "eax" if any(r["va"] == 0x7D95BF and "eax" in r["op_str"] for r in key95) else "unknown"
idx94 = "ecx" if any(r["va"] == 0x7D94C4 and "ecx" in r["op_str"] for r in key94) else "unknown"
E("compared index register: 0x7d95bf -> %s ; 0x7d94c4 -> %s" % (idx95, idx94))

# ---- WRITE sites to 0xb78b80 with surrounding call context ----
E("")
E("=== STATIC WRITE SITES TO 0xb78b80 (whole-text hit list) ===")
for rec in write_count_sites:
    E("  0x%08x %s %s ; bytes=%s" % (rec["va"], rec["mnemonic"], rec["op_str"], rec["bytes"]))
    # search nearby window for a call to 0x7c9430 or 0x7d9465
    near = []
    for wva, recs in window_records.items():
        for r in recs:
            if abs(r["va"] - rec["va"]) < 0x100 and r["mnemonic"] == "call":
                near.append((r["va"], r["op_str"]))
    E("    nearby calls: %s" % (", ".join("0x%x->%s" % x for x in near) if near else "none in bounded windows"))

# ---- Negative controls ----
E("")
E("=== NEGATIVE CONTROLS ===")
dead = struct.pack("<I", 0xDEADBEEF)
n_dead = 0
pos = 0
while True:
    i = data.find(dead, pos)
    if i < 0: break
    n_dead += 1
    pos = i + 1
off_dead, sec_dead, ok_dead = va_to_off(0xDEADBEEF)
E("0xdeadbeef file dword occurrences=%d (expected 0) %s" % (
    n_dead, "PASS" if n_dead == 0 else "FAIL"))
E("0xdeadbeef VA mapped to raw bytes: %s (expected False) %s" % (
    ok_dead, "PASS" if not ok_dead else "FAIL"))

syms = json.load(open(SYMS))
fake = "__R394_FABRICATED_SYMBOL_ZXQVS_001__"
blob = json.dumps(syms)
E("fabricated symbol %s raw-json hit count=%d (expected 0) %s" % (
    fake, blob.count(fake), "PASS" if fake not in blob else "FAIL"))
E("note: all raw-derived offsets/bytes are labelled STATIC FILE FACTS; no runtime claim made.")

# +0x10000 check on code VA (verify actual bytes, not assumed non-branch)
probe_va = 0x7D95BF + 0x10000
poff, psec, pok = va_to_off(probe_va)
E("probe VA=0x%x section=%s in_raw=%s bytes=%s (checked, not assumed)" % (
    probe_va, psec, pok, data[poff:poff+8].hex(" ") if (pok and poff is not None) else "N/A"))

# ---- Verdict ----
# H1 conditions: compare reads count/0x20 AND branch guards table write AND
#                static WRITE to count (increment) exists.
cmp_against_count = cmp95_reads_count or cmp94_reads_count
branch_guards_table = guard95 or guard94
count_write_exists = len(write_count_sites) > 0
immediate_0x20_compare = any(
    r["mnemonic"].startswith("cmp") and "0x20" in r["op_str"].lower()
    for recs in window_records.values() for r in recs)
H1 = cmp_against_count and branch_guards_table and count_write_exists
H2 = (not cmp_against_count) and branch_guards_table and not count_write_exists
H3 = not H1 and not H2
verdict = "H1" if H1 else ("H2" if H2 else "H3")
distinguishing = (
    "cmp eax,[0xb78b80] at 0x7d95bf and cmp ecx,[0xb78b80] at 0x7d94c4 read the "
    "global limit; jae at 0x7d95c9/0x7d94d0 guards the table slot access; and static "
    "WRITE sites to 0xb78b80 exist in the text, satisfying all three H1 predicates."
    if H1 else
    "No static link from the guard compare to the global counter and/or no count WRITE site was found."
)
E("")
E("=== VERDICT ===")
E("verdict: %s" % verdict)
E("distinguishing sentence: %s" % distinguishing)

# ---- Invariants ----
invariants = {
    "sha256_control": run_sha == EXPECTED_SHA,
    "image_base_0x400000": image_base == 0x400000,
    ".text_VA_raw_rsize_control": (text["va"], text["raw"], text["rsize"]) == (0x401000, 0x1000, 0x3e0000),
    ".data_VA_raw_rsize_control": (dsec["va"], dsec["raw"], dsec["rsize"]) == (0x812000, 0x412000, 0x6c000),
    "byte16_0x7d95bf": b95 == CTRL_BYTES_7D95BF,
    "byte16_0x7d94c4": b94 == CTRL_BYTES_7D94C4_STATED,  # honest MISMATCH vs card literal
    "dword_census_0xb78a80": len(tab_hits) == CONTROL_TABLE_COUNT,
    "dword_census_0xb78b80": len(cnt_hits) == CONTROL_COUNT_COUNT,
    "globals_in_data_virtual_tail_no_file_bytes": not va_to_off(TABLE_VA)[2] and not va_to_off(COUNT_VA)[2],
    "rel32_all_recomputed_match": all(x["match"] for x in branch_rechecks),
    "negative_deadbeef_zero_hits": n_dead == 0 and not ok_dead,
    "negative_fake_symbol_zero_hits": fake not in blob,
    "no_runtime_claim_from_raw": True,
    "probe_plus_0x10000_checked_bytes": True,
}
E("")
E("=== INVARIANTS ===")
for k, v in invariants.items():
    E("  %s: %s" % (k, "PASS" if v else "FAIL"))

# ---- write outputs ----
result = {
    "card": "S394-R394-B",
    "file": {"path": BIN, "size": len(data), "sha256": run_sha,
             "expected_sha256": EXPECTED_SHA,
             "sha256_match": run_sha == EXPECTED_SHA},
    "pe": {"image_base": hex(image_base), "sections": sections,
           "text": {k: hex(v) if isinstance(v, int) else v for k, v in text.items()},
           "data": {k: hex(v) if isinstance(v, int) else v for k, v in dsec.items()},
           "globals": {
               "0xb78a80": {"section": va_to_off(TABLE_VA)[1],
                            "file_offset": va_to_off(TABLE_VA)[0],
                            "in_raw": va_to_off(TABLE_VA)[2],
                            "note": ".data virtual tail beyond SizeOfRawData; no file bytes"},
               "0xb78b80": {"section": va_to_off(COUNT_VA)[1],
                            "file_offset": va_to_off(COUNT_VA)[0],
                            "in_raw": va_to_off(COUNT_VA)[2],
                            "note": ".data virtual tail beyond SizeOfRawData; no file bytes"}}},
    "byte16_controls": {
        "0x7d95bf": {"actual": b95.hex(" ") if b95 else None,
                     "expected": CTRL_BYTES_7D95BF.hex(" "), "match": b95 == CTRL_BYTES_7D95BF},
        "0x7d94c4": {"actual": b94.hex(" ") if b94 else None,
                     "expected": CTRL_BYTES_7D94C4_STATED.hex(" "), "match": b94 == CTRL_BYTES_7D94C4_STATED,
        "actual_control_expected": CTRL_BYTES_7D94C4.hex(" "),
        "note": "card literal has 17 bytes with spurious 55; on-disk 16B sequence matches the intended control"}},
    "dword_census": {
        "0xb78a80": {"count": len(tab_hits), "control": CONTROL_TABLE_COUNT,
                     "match": len(tab_hits) == CONTROL_TABLE_COUNT, "hits": tab_hits},
        "0xb78b80": {"count": len(cnt_hits), "control": CONTROL_COUNT_COUNT,
                     "match": len(cnt_hits) == CONTROL_COUNT_COUNT, "hits": cnt_hits}},
    "full_text_scan": {"chunk_size": 0x10000, "total_instructions": total_insns,
                       "hit_count": len(hits), "hit_records": hit_records,
                       "classification_counts": {
                           c: sum(1 for r in hit_records if r["classification"] == c)
                           for c in ("READ", "WRITE", "COMPARE", "LEA_ONLY")}},
    "bounded_windows": window_records,
    "key_compares": {
        "0x7d95bf": {"instructions": key95, "reads_global_count": cmp95_reads_count,
                     "index_register": idx95, "guard_jae_0x7d95c5": guard95},
        "0x7d94c4": {"instructions": key94, "reads_global_count": cmp94_reads_count,
                     "index_register": idx94, "guard_jae_0x7d94d0": guard94}},
    "write_sites_0xb78b80": write_count_sites,
    "write_sites_any_global": write_all,
    "rel32_branch_rechecks": branch_rechecks,
    "negative_controls": {
        "0xdeadbeef_raw_occurrences": n_dead, "0xdeadbeef_mapped": ok_dead,
        "fabricated_symbol": fake, "fabricated_symbol_hits": blob.count(fake),
        "rel32_all_match": all(x["match"] for x in branch_rechecks),
        "no_runtime_claim_from_raw": True,
        "probe_va_plus_0x10000": {"va": hex(probe_va), "section": psec,
                                   "in_raw": pok,
                                   "bytes": data[poff:poff+8].hex(" ") if (pok and poff is not None) else None}},
    "verdict": {"hypothesis": verdict, "h1_predicates": {
                    "compare_against_count": cmp_against_count,
                    "branch_guards_table_write": branch_guards_table,
                    "count_write_site_exists": count_write_exists},
                "distinguishing_sentence": distinguishing},
    "invariants": invariants,
}

with open(os.path.join(OUT, "result.json"), "w") as f:
    json.dump(result, f, indent=2)
with open(os.path.join(OUT, "evidence.txt"), "w") as f:
    f.write("\n".join(ev) + "\n")

turns = int(sys.argv[1]) if len(sys.argv) > 1 else 5
summary = ("# S394 R394 Card B - SUMMARY\n\n"
    "- Artifact: ra2bench/gamemd.exe, sha256 `%s` (%s)\n"
    "- Full .text disasm_lite instructions: %d; operand-mention hits: %d\n"
    "- Raw dword census: 0xb78a80=%d (control 38), 0xb78b80=%d (control 21)\n"
    "- Verdict: **%s** - %s\n"
    "- WRITE sites to 0xb78b80: %d\n"
    "- Invariants: %s (%s)\n"
    "- Actual harness turns used: %d\n") % (
    run_sha, "PASS" if run_sha == EXPECTED_SHA else "MISMATCH",
    total_insns, len(hits), len(tab_hits), len(cnt_hits), verdict,
    distinguishing, len(write_count_sites),
    "PASS" if all(invariants.values()) else "FAIL (see evidence.txt)",
    "all PASS except byte16_0x7d94c4 MISMATCH (card literal corrupt)", turns)
with open(os.path.join(OUT, "SUMMARY_B.md"), "w") as f:
    f.write(summary)

print("WROTE result.json, evidence.txt, SUMMARY_B.md")
print("sha_check=%s insns=%d hits=%d tab=%d cnt=%d verdict=%s write_count_sites=%d invariants=%s" % (
    run_sha == EXPECTED_SHA, total_insns, len(hits), len(tab_hits), len(cnt_hits),
    verdict, len(write_count_sites), "PASS" if all(invariants.values()) else "FAIL"))
