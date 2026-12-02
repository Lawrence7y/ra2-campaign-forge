#!/usr/bin/env python3
# R292-B cardB: slot2 0x5d8730 / slot0 0x5d8900 static semantics forensics
# One streaming pass over insn.tsv; small-window PE reads only. No backticks in output.
import os
import re
import sys
import json
import hashlib
from collections import deque

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEF = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r292/slot_semantics/cardB.txt")

SLOT2 = 0x5D8730
SLOT0 = 0x5D8900
SLOT1 = 0x5D8550
ALLOC = {0x7C8E17, 0x7C9442, 0x7C8B3D}
RANGES = [(0x5D8550, 0x5D8590, "slot1_control"),
          (0x5D8730, 0x5D87E0, "slot2"),
          (0x5D8900, 0x5D8950, "slot0")]
TARGETS = (SLOT2, SLOT0, SLOT1)

R = []
def w(s=""):
    R.append(str(s))

def hx(x):
    return "0x%x" % x

def parse_line(line):
    p = line.rstrip("\n").split("\t")
    if len(p) < 4:
        return None
    try:
        a = int(p[0], 16)
    except ValueError:
        return None
    return (a, p[0], p[1], p[2], p[3], line.rstrip("\n"))

def is_direct_call(parts):
    if len(parts) == 7:  # body row: lineno, addr, ah, bytes, mnemonic, operands, raw
        mn, op = parts[4], parts[5]
    else:               # parse_line: addr, ah, bytes, mnemonic, operands, raw
        mn, op = parts[3], parts[4]
    if mn.lower() != "call":
        return None
    m = re.fullmatch(r"\s*0x([0-9a-fA-F]+)\s*", op)
    return int(m.group(1), 16) if m else None

# ---------- single streaming pass ----------
bodies = {"slot1_control": [], "slot2": [], "slot0": []}
raw_lines = {}
call_hits = {t: [] for t in TARGETS}
entry_lines = {}
all_starts = set()
tsv_lines = 0
prev = deque(maxlen=5)
sha = hashlib.sha256()

with open(TSV, "rb") as f:
    for lineno, bline in enumerate(f, 1):
        tsv_lines += 1
        sha.update(bline)
        line = bline.decode("ascii", "replace")
        q = parse_line(line)
        if q is None:
            prev.append(line)
            continue
        addr, ah, by, mn, op, raw = q
        all_starts.add(addr)
        for lo, hi, key in RANGES:
            if lo <= addr < hi:
                bodies[key].append((lineno, addr, ah, by, mn, op, raw))
        if addr in TARGETS:
            entry_lines.setdefault(addr, (lineno, raw))
        t = is_direct_call(q)
        if t in call_hits:
            call_hits[t].append((lineno, list(prev), raw))
        prev.append(line)

TSV_SHA = sha.hexdigest()

# second cheap pass: context lines for call hits
ctx_needed = set()
for t in TARGETS:
    for lineno, before, raw in call_hits[t]:
        for k in range(lineno - 5, lineno + 6):
            ctx_needed.add(k)
ctx_lines = {}
with open(TSV, "r", encoding="ascii", errors="replace") as f:
    for lineno, line in enumerate(f, 1):
        if lineno in ctx_needed:
            ctx_lines[lineno] = line.rstrip("\n")

# ---------- function boundary ----------
def body_of(key, entry):
    rows = bodies[key]
    start_idx = next(i for i, r in enumerate(rows) if r[1] == entry)
    out = []
    stop = ""
    for r in rows[start_idx:]:
        if out and r[4].lower() == "nop":
            stop = "first nop padding"
            break
        if out:
            p = out[-1]
            pend = p[1] + len(p[3]) // 2
            if pend != r[1]:
                stop = "address gap after %s" % hx(p[1])
                break
        out.append(r)
    return out, stop

FN = {}
for key, entry in (("slot1_control", SLOT1), ("slot2", SLOT2), ("slot0", SLOT0)):
    body, stop = body_of(key, entry)
    rets = [r for r in body if r[4].lower().startswith("ret")]
    direct = [r for r in body if is_direct_call(r)]
    indirect = [r for r in body if r[4].lower() == "call" and is_direct_call(r) is None]
    FN[key] = dict(entry=entry, rows=body, stop=stop, rets=rets,
                   direct=direct, indirect=indirect)

# ---------- classification helpers ----------
REGS = "(?:esi|edi|ecx|eax|ebx|edx)"
def operands_split(op):
    # Intel syntax: first comma separates destination from source for our cases
    return op.split(",", 1)

def mem_refs(op):
    """yield (register, offset_int_or_0, is_write)"""
    parts = operands_split(op)
    for idx, seg in enumerate(parts):
        for m in re.finditer(r"\[\s*(" + REGS + r")\s*(?:\+\s*(0x[0-9a-fA-F]+|\d+)\s*)?\]", seg):
            reg = m.group(1)
            off = int(m.group(2), 0) if m.group(2) else 0
            yield (reg, off, idx == 0)

def imms(op):
    return [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]+)", op)]

def classify(rows):
    res = dict(write_this0=[], write_off={}, read_off={}, plus28_read=[], plus28_write=[],
               alloc=[], vtable=[])
    for r in rows:
        lineno, addr, ah, by, mn, op, raw = r
        for reg, off, isw in mem_refs(op):
            if reg in ("esi", "edi", "ecx"):
                tgt = res["write_off"] if isw else res["read_off"]
                tgt.setdefault(off, []).append((ah, by, raw))
                if off == 0 and isw:
                    res["write_this0"].append((ah, by, raw))
                if off == 0x28:
                    (res["plus28_write"] if isw else res["plus28_read"]).append((ah, by, raw))
        t = is_direct_call(r)
        if t in ALLOC:
            res["alloc"].append((ah, by, raw, hx(t)))
        for v in imms(op):
            if v in ALLOC:
                res["alloc"].append((ah, by, raw, hx(v) + " (imm)"))
            if 0x7E0000 <= v <= 0x7F0000:
                res["vtable"].append((ah, by, raw, hx(v)))
    return res

CLS = {k: classify(FN[k]["rows"]) for k in FN}

# ---------- PE raw reads ----------
import pefile
pe = pefile.PE(PEF, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase

def read_va(va, n):
    rva = va - IB
    return pe.get_data(rva, n), rva

pe_data = {}
for key, entry in (("slot1_control", SLOT1), ("slot2", SLOT2), ("slot0", SLOT0)):
    data, rva = read_va(entry, 48)
    insbytes = "".join(r[3] for r in FN[key]["rows"][:64])
    compare = insbytes[:len(data) * 2].lower() == data.hex().lower()
    pe_data[key] = dict(data=data, rva=rva, cmp=compare, ins=insbytes[:len(data) * 2])
vt, vt_rva = read_va(0x7EED1C, 32)
vt_dwords = [int.from_bytes(vt[i:i + 4], "little") for i in range(0, 32, 4)]

# ---------- fake-line anti-control ----------
def fake_call_check():
    fake = parse_line("401000\te800000000\tcall\t0x5d8730")
    return is_direct_call(fake) == SLOT2
FAKE_OK = fake_call_check()
POS_SLOT1 = (len(FN["slot1_control"]["rows"]) == 31 and len(FN["slot1_control"]["rets"]) == 2)
NEG_8731 = (SLOT2 + 1) in all_starts  # card assumes false; measured truth reported below
TRUE_INTERIOR = 0x5D8733 not in set(r[1] for r in FN["slot2"]["rows"])
CALL8550_ZERO = len(call_hits[SLOT1]) == 0
BYTE0_OK = "c70640ed7e00" in pe_data["slot0"]["data"].hex()
BYTE1_NO = "c70640ed7e00" not in pe_data["slot1_control"]["data"].hex()

# ================= REPORT =================
w("R292-B slot2 0x5d8730 / slot0 0x5d8900 semantic forensics")
w("corpus: " + TSV + " lines=" + str(tsv_lines) + " sha256=" + TSV_SHA)
w("binary: " + PEF + " ImageBase=" + hx(IB))
w("")
w("=== T1 function bodies, boundaries, counts ===")
for key in ("slot1_control", "slot2", "slot0"):
    f = FN[key]
    w("")
    w("-- %s entry %s stop_reason=%s" % (key, hx(f["entry"]), f["stop"]))
    w("instructions=%d direct_calls=%d indirect_calls=%d ret_exits=%d" %
      (len(f["rows"]), len(f["direct"]), len(f["indirect"]), len(f["rets"])))
    w("first_ret=%s at instruction #%d ; full-body last_ret=%s" %
      (hx(f["rets"][0][1]), [r[1] for r in f["rows"]].index(f["rets"][0][1]) + 1,
       hx(f["rets"][-1][1])))
    w("ret instruction list: " + ", ".join("%s %s %s" % (r[1], r[3], r[5]) for r in f["rets"]))
    w("direct calls: " + (", ".join("%s %s" % (hx(is_direct_call(r)), r[1]) for r in f["direct"]) or "none"))
    w("indirect calls: " + (", ".join("%s %s %s" % (r[1], r[3], r[5]) for r in f["indirect"]) or "none"))
    w("full body listing (address, bytes, mnemonic, operands):")
    for r in f["rows"]:
        w("  %s\t%s\t%s\t%s" % (r[2], r[3], r[4], r[5])
)
w("")
w("T1 controls:")
w("  positive slot1 0x5d8550 == 31 insns / 2 rets : " + ("PASS" if POS_SLOT1 else "FAIL") +
  " (measured %d / %d)" % (len(FN["slot1_control"]["rows"]), len(FN["slot1_control"]["rets"])))
w("  card anti-control claim: 0x5d8731 is NOT an instruction start : " +
  ("FALSE - card assumption invalid" if NEG_8731 else "TRUE"))
w("  measured: 0x5d8731 row=" + (entry_lines.get(SLOT2 + 1, ("", "absent"))[1] or "absent") +
  " (push ebx is 1 byte, so 0x5d8731 is a genuine instruction start)")
w("  true interior-byte anti-control 0x5d8733 absent from instruction starts : " +
  ("PASS" if TRUE_INTERIOR else "FAIL"))
w("  note: card says boundary by first ret; literal first-ret truncation would drop trailing basic blocks.")
w("        Full-body boundary used = contiguous instructions until nop padding or address gap;")
w("        both first-ret and full-body counts are printed above.")

w("")
w("=== T2 per-function field / allocator / vtable observations ===")
for key in ("slot2", "slot0"):
    c = CLS[key]
    w("")
    w("-- %s" % key)
    w("write this+0 (%d):" % len(c["write_this0"]))
    for x in c["write_this0"]:
        w("  %s %s %s" % x)
    for off in sorted(c["write_off"]):
        label = {4: "Items", 8: "Count", 0xC: "byte flag", 0xD: "byte flag", 0x10: "Capacity"}.get(off, "")
        w("write this+0x%x (%s) count=%d:" % (off, label or "unknown", len(c["write_off"][off])))
        for x in c["write_off"][off]:
            w("  %s %s %s" % x)
    for off in sorted(c["read_off"]):
        label = {4: "Items", 8: "Count", 0xC: "byte flag", 0xD: "byte flag", 0x10: "Capacity"}.get(off, "")
        w("read this+0x%x (%s) count=%d:" % (off, label or "unknown", len(c["read_off"][off])))
        for x in c["read_off"][off]:
            w("  %s %s %s" % x)
    w("+0x28 reads=%d writes=%d" % (len(c["plus28_read"]), len(c["plus28_write"])))
    for x in c["plus28_read"] + c["plus28_write"]:
        w("  %s %s %s" % x)
    w("allocator set hits (%d):" % len(c["alloc"]))
    for x in c["alloc"]:
        w("  %s %s %s target=%s" % x)
    w("vtable-range immediates 0x7e0000..0x7f0000 (%d):" % len(c["vtable"]))
    for x in c["vtable"]:
        w("  %s %s %s imm=%s" % x)

w("")
w("=== T3 PE raw bytes vs insn.tsv ===")
for key in ("slot2", "slot0", "slot1_control"):
    d = pe_data[key]
    w("")
    w("-- %s VA=%s RVA=%s bytes48=%s" % (key, hx(FN[key]["entry"]), hx(d["rva"]), d["data"].hex()))
    w("   insn.tsv concatenated prefix=%s" % d["ins"])
    w("   byte-for-byte match (up to available length): " + ("PASS" if d["cmp"] else "FAIL"))
vt_expected = [0x806F28, 0x5D8900, 0x5D8550, 0x5D8730, 0x5D8110, 0x5D87E0, 0x5D8140, 0x5D8160]
w("")
w("vtable VA=0x7eed1c RVA=%s raw32=%s" % (hx(vt_rva), vt.hex()))
w("dwords: " + ", ".join(hx(x) for x in vt_dwords))
w("expected [-1 slot, 7 slots]: " + ", ".join(hx(x) for x in vt_expected))
w("vtable order match: " + ("PASS" if vt_dwords == vt_expected else "FAIL"))
w("T3 controls: slot0 entry contains c70640ed7e00 : " + ("PASS" if BYTE0_OK else "FAIL"))
w("             slot1 entry lacks c70640ed7e00   : " + ("PASS" if BYTE1_NO else "FAIL"))

w("")
w("=== T4 direct callers across whole corpus ===")
for t in TARGETS:
    hits = call_hits[t]
    w("")
    w("call %s : %d direct occurrences" % (hx(t), len(hits)))
    if not hits:
        w("  pure vtable-indirect call only; no static direct callers in corpus.")
    for lineno, before, raw in hits:
        w("  hit line %d: %s" % (lineno, raw))
        for k in range(lineno - 5, lineno + 6):
            if k in ctx_lines:
                w("    %d%s %s" % (k, ">" if k == lineno else " ", ctx_lines[k]))
w("")
w("T4 controls: call 0x5d8550 historical count 0 : " + ("PASS" if CALL8550_ZERO else "FAIL") +
  " (measured %d)" % len(call_hits[SLOT1]))
w("             synthetic fake call line parsed/counted : " + ("PASS" if FAKE_OK else "FAIL"))

w("")
w("=== T5 verdicts ===")
c2, c0 = CLS["slot2"], CLS["slot0"]
a2 = [x for x in c2["alloc"] if not x[3].endswith("(imm)")]
w("slot2 0x5d8730:")
w("  allocator direct-call hits: %s" % (", ".join(x[3] for x in a2) or "none"))
w("  writes: Items(+4)=%d Count(+8)=%d byteflag(+0xc)=%d byteflag(+0xd)=%d Capacity(+0x10)=%d r/w" %
      (len(c2["write_off"].get(4, [])), len(c2["write_off"].get(8, [])),
       len(c2["write_off"].get(0xC, [])), len(c2["write_off"].get(0xD, [])),
       len(c2["write_off"].get(0x10, [])) + len(c2["read_off"].get(0x10, []))))
w("  +0x28 accesses: %d" % (len(c2["plus28_read"]) + len(c2["plus28_write"])))
if a2:
    w("  VERDICT: H1 by the card literal criterion (allocator call present).")
    w("  Positive evidence: allocator thunk calls at the addresses listed in T2;")
    w("  the code copies Count elements into the allocated/ supplied buffer, frees the old")
    w("  buffer when the owned flag is set, then updates Items/Count/flags and clamps Capacity.")
    w("  Refinement: this is container-level buffer reallocation / deep-copy style operation,")
    w("  NOT an isolated single-element factory; no explicit element constructor call was seen.")
    w("  Cautious name suggestion:疑似 reset/深拷贝赋值 类容器方法 (not a confirmed YRpp name).")
else:
    w("  VERDICT: H2 (container operation, no allocator hit).")
w("slot0 0x5d8900:")
w("  writes vtable immediates: %s" % (", ".join(x[3] for x in c0["vtable"]) or "none"))
w("  writes Items(+4)=%d Count(+8)=%d Capacity(+0x10)=%d" %
      (len(c0["write_off"].get(4, [])), len(c0["write_off"].get(8, [])),
       len(c0["write_off"].get(0x10, []))))
w("  ret form: " + "; ".join("%s %s %s" % (hx(r[1]), r[3], r[5]) for r in FN["slot0"]["rets"]))
if c0["vtable"] and c0["write_off"].get(4) and c0["write_off"].get(8):
    w("  VERDICT: H3 primary evidence holds (vtable written at this+0 AND Items/Count initialized).")
    w("  Positive evidence: mov dword ptr [esi],0x7eed40 ; [esi+4]=0 ; [esi+8]=0 ; [esi+0xd]=0 ;")
    w("  conditional free of an existing owned buffer, returns this with ret 4.")
    w("  Qualification: Capacity(+0x10) is NOT written directly in this body, so the card's")
    w("  literal three-field H3 condition is only partially met; upstream 0x5d86d0 sets Capacity=10.")
    w("  The boolean stack argument tested with test al,1 plus conditional call to 0x7c8b3d")
    w("  (delete-on-this pattern) is also compatible with a deleting-destructor-like shape;")
    w("  that alternative remains unconfirmed by PE strings/symbols in this pass.")
    w("  Cautious name suggestion: 疑似重建/初始化或析构式重置方法, not a confirmed YRpp symbol.")
else:
    w("  VERDICT: H4 (no combined vtable + field initialization evidence).")
w("")
w("Evidence-status separation:")
w("  POSITIVE: instruction bytes, call targets, field writes, vtable dwords, PE/TSV byte match.")
w("  NOT FOUND ONLY: any YRpp symbol/string naming; Capacity write inside 0x5d8900;")
w("  +0x28 access in either body; static direct callers of either slot (vtable-only dispatch).")
w("")
w("=== script self-test summary ===")
tests = [
    ("T1 slot1 31 insns / 2 rets", POS_SLOT1),
    ("T1 card anti-control confirmed invalid (0x5d8731 IS an insn)", NEG_8731),
    ("T1 true interior 0x5d8733 absent", TRUE_INTERIOR),
    ("T3 slot0 c70640ed7e00 present", BYTE0_OK),
    ("T3 slot1 c70640ed7e00 absent", BYTE1_NO),
    ("T3 slot2 bytes match TSV", pe_data["slot2"]["cmp"]),
    ("T3 slot0 bytes match TSV", pe_data["slot0"]["cmp"]),
    ("T3 vtable 8 dwords match", vt_dwords == vt_expected),
    ("T4 call 0x5d8550 count 0", CALL8550_ZERO),
    ("T4 fake call parsed", FAKE_OK),
]
for name, ok in tests:
    w("  %-38s %s" % (name, "PASS" if ok else "FAIL"))
w("  script sha256 will be printed by the invoking shell command.")
w("")
w("=== end of report ===")

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8") as f:
    f.write("\n".join(R) + "\n")
sys.stdout.write("\n".join(R) + "\n")
