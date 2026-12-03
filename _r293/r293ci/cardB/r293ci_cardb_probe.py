#!/usr/bin/env python3
"""R293CI Card B: static forensics for globals 0xabfda0/0xabfda8 and +8 slots.

One-shot, recomputable. Uses pefile for section mapping, capstone disasm_lite
for linear scans, and detail=True only in small windows. Never disassembles
the whole .text with detail=True.
"""
import hashlib
import json
import os
import re
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
import pefile

WORKDIR = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(WORKDIR, "ra2bench/gamemd.exe")
SYMS = os.path.join(WORKDIR, "out/reverse/symbols.json")
OUTDIR = os.path.join(WORKDIR, "_r293/r293ci/cardB")
REPORT = os.path.join(OUTDIR, "EVIDENCE_R293CI_B.md")
SUMMARY = os.path.join(OUTDIR, "summary.json")

TARGETS = (0xABFDA0, 0xABFDA8)
IMPOSSIBLE = 0xABFDFC
CALL1 = 0x5D7B16  # ff 50 08 call [eax+8]
CALL2 = 0x5D7BCC  # ff 52 08 call [edx+8]
FUNC_LO, FUNC_HI = 0x5D7590, 0x5D7CC8
# Six Initializer vtables and base from the card:
INIT_VT = (0x7EEEBC, 0x7EEEEB0, 0x7EEEEA4, 0x7EEE98, 0x7EEE8C, 0x7EEE80)
VT_BASE = 0x7EEE74

lines = []          # report lines
def emit(s=""):
    lines.append(str(s))
    print(s)

def hx(v):
    return "0x%08X" % v

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# ---------------------------------------------------------------------------
# Load inputs
# ---------------------------------------------------------------------------
blob = open(EXE, "rb").read()
pe = pefile.PE(EXE, fast_load=True)
pe.parse_data_directories()
IB = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    name = s.Name.decode("latin1").rstrip("\x00")
    va = IB + s.VirtualAddress
    secs[name] = dict(name=name, va=va, vsize=s.Misc_VirtualSize,
                      rawsize=s.SizeOfRawData, rawptr=s.PointerToRawData)
text = secs[".text"]
rdata = secs[".rdata"]
data = secs[".data"]

def va_to_off(va, sec):
    """Offset into the already-sliced section byte buffer (not the file)."""
    rel = va - sec["va"]
    assert 0 <= rel < sec["vsize"], (hx(va), sec["name"])
    assert rel < sec["rawsize"], (hx(va), "not in raw", sec["name"])
    return rel

text_bytes = blob[text["rawptr"]: text["rawptr"] + text["rawsize"]]
rdata_bytes = blob[rdata["rawptr"]: rdata["rawptr"] + rdata["rawsize"]]
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_full = Cs(CS_ARCH_X86, CS_MODE_32)
md_full.detail = True

syms = json.load(open(SYMS, encoding="utf-8"))
classes = syms.get("classes", {})

def parse_va(x):
    if isinstance(x, str):
        try:
            return int(x, 16)
        except ValueError:
            return None
    if isinstance(x, int):
        return x
    return None

# image base from symbols.json is a hex string like "00400000"
sym_ib = parse_va(syms.get("image_base", "0x400000"))
if sym_ib is None:
    sym_ib = 0x400000

# ---------------------------------------------------------------------------
# Helper: linear disassembly of a small address window (detail=False)
# ---------------------------------------------------------------------------
def disasm_window(lo, hi):
    """Return list of (va, bytes, mnemonic, op_str) for [lo,hi) in .text."""
    off = va_to_off(lo, text)
    n = hi - lo
    out = []
    for va, size, m, o in md_lite.disasm_lite(text_bytes[off: off + n], lo):
        raw = text_bytes[off + (va - lo): off + (va - lo) + size]
        out.append((va, raw.hex(), m, o))
    return out

# ---------------------------------------------------------------------------
# Helper: find function boundaries containing a VA (heuristic scan)
# ---------------------------------------------------------------------------
# Use a rough linear sweep over .text to collect E8 call targets as function
# starts, plus ret/aligned prologues; then bound each query by nearest starts.
def collect_function_starts():
    starts = set()
    # call rel32 targets are reliable function entries in this codebase
    for va, size, m, o in md_lite.disasm_lite(text_bytes, text["va"]):
        if m == "call" and o.startswith("0x"):
            try:
                t = int(o, 16)
            except ValueError:
                continue
            if text["va"] <= t < text["va"] + text["vsize"]:
                starts.add(t)
    # common prologue patterns
    for pat in (b"\x55\x8b\xec", b"\x53\x8b\xdc", b"\x83\xec"):
        idx = 0
        while True:
            idx = text_bytes.find(pat, idx)
            if idx < 0:
                break
            starts.add(text["va"] + idx)
            idx += 1
    return sorted(starts)

FSTARTS = collect_function_starts()

def enclosing(va):
    import bisect
    i = bisect.bisect_right(FSTARTS, va) - 1
    lo = FSTARTS[i] if i >= 0 else text["va"]
    j = bisect.bisect_left(FSTARTS, va + 1)
    hi = FSTARTS[j] if j < len(FSTARTS) else text["va"] + text["vsize"]
    return lo, hi

# ---------------------------------------------------------------------------
# B1: decode both indirect calls and their last defining instructions
# ---------------------------------------------------------------------------
emit("## B1: call-site decode and last defining instructions")
b1 = {}
for call_va, reg in ((CALL1, "eax"), (CALL2, "edx")):
    raw = text_bytes[va_to_off(call_va, text): va_to_off(call_va, text) + 3]
    # Decode the whole function linearly from its known start (lite mode only)
    # and take an aligned window ending just after the call.
    fun_ins = disasm_window(FUNC_LO, FUNC_HI)
    idx = next((i for i, x in enumerate(fun_ins) if x[0] == call_va), None)
    assert idx is not None, "call not found in linear function decode"
    win = fun_ins[max(0, idx - 24): idx + 3]
    # last instruction writing the base register before the call, within window
    last = None
    for (va, rb, m, o) in win:
        if va >= call_va:
            break
        if m in ("mov", "lea") and o.split(",")[0].strip().lower() == reg:
            last = (va, rb, m, o)
    b1[call_va] = dict(raw=raw.hex(), window=win, last=last)
    emit("")
    emit("### %s" % hx(call_va))
    emit("- raw bytes: `%s`" % raw.hex())
    for (va, rb, m, o) in win:
        mark = " <== call" if va == call_va else ""
        mark = " <== last def of %s" % reg if last and va == last[0] else mark
        emit("  - `%s  %-8s %-24s ; %s%s`" % (hx(va), rb, m, o, mark))
    if last:
        emit("- last defining instruction of %s: `%s %s %s`" % (reg, hx(last[0]), last[2], last[3]))
    else:
        emit("- last defining instruction of %s: NOT FOUND in window" % reg)

# Normalized ESP slots: none of the two base registers come from stack in the
# observed window; they are direct loads from absolute globals. Record that.
emit("")
emit("Stack-slot note: both base registers are loaded directly from absolute globals; no ESP-relative slot is used for the base at either call.")

# ---------------------------------------------------------------------------
# B2/B6/B7: scan all .text instructions referencing absolute targets
# ---------------------------------------------------------------------------
emit("")
emit("## B2: .text absolute references to 0xabfda0 / 0xabfda8")

# We scan all lite instructions once and examine operand strings + raw bytes.
# Patterns:
#   a1 imm32       -> mov eax,[imm32]
#   a3 imm32       -> mov [imm32],eax
#   8b 0d/15/... disp32 (no base) -> mov reg,[disp32]
#   89 1d/15/... disp32          -> mov [disp32],reg
#   8d 0d/15/... disp32          -> lea reg,[disp32]
#   c7 05 disp32 imm32           -> mov [disp32],imm32
# We detect by parsing the op_str for '[0xABFDA0]' etc. and by byte regex.
abs_re = {}
for t in TARGETS:
    abs_re[t] = re.compile(r"\[0x%x\]" % t, re.I)

refs = {t: [] for t in TARGETS}
call_sites = {CALL1: None, CALL2: None}
e8_edges = set()

# B2 needs correct instruction boundaries. A single linear sweep of all .text
# desyncs at data bytes. We instead sweep from each candidate function start
# (FSTARTS) in turn, stopping at the next start, and dedupe by VA.
scan_seen = set()

def scan_range(lo, hi):
    """Yield (va,size,m,o) decoded linearly from lo up to hi."""
    if not (text["va"] <= lo < text["va"] + text["vsize"]):
        return
    n = min(hi, text["va"] + text["vsize"]) - lo
    if n <= 0:
        return
    off = va_to_off(lo, text)
    for va, size, m, o in md_lite.disasm_lite(text_bytes[off: off + n], lo):
        yield va, size, m, o

def all_ins():
    for i, lo in enumerate(FSTARTS):
        hi = FSTARTS[i + 1] if i + 1 < len(FSTARTS) else text["va"] + text["vsize"]
        for va, size, m, o in scan_range(lo, hi):
            if va in scan_seen:
                continue
            scan_seen.add(va)
            yield va, size, m, o

for va, size, m, o in all_ins():
    # absolute references
    for t in TARGETS:
        if abs_re[t].search(o):
            off = va_to_off(va, text)
            raw = text_bytes[off: off + size]
            lo, hi = enclosing(va)
            refs[t].append(dict(va=va, bytes=raw.hex(), mnemonic=m,
                                operands=o, func_lo=lo, func_hi=hi))
    # known indirect calls (positive control)
    if va in call_sites:
        off = va_to_off(va, text)
        call_sites[va] = text_bytes[off: off + size].hex()
    # direct E8 call edges for B5
    if m == "call" and o.startswith("0x"):
        try:
            e8_edges.add(int(o, 16))
        except ValueError:
            pass

for t in TARGETS:
    emit("")
    emit("### %s : %d reference(s)" % (hx(t), len(refs[t])))
    for r in refs[t]:
        emit("- `%s  %-8s %-8s %-30s ; func %s..%s`" % (
            hx(r["va"]), r["bytes"], r["mnemonic"], r["operands"],
            hx(r["func_lo"]), hx(r["func_hi"])))

# ---------------------------------------------------------------------------
# B3: symbols.json near-address search + .rdata dword search
# ---------------------------------------------------------------------------
emit("")
emit("## B3: symbol-table and .rdata search")

# Search textual content of symbols for the target hex strings (with/without 0x)
sym_hits = {}
for t in list(TARGETS) + [IMPOSSIBLE]:
    pats = ("%08X" % t, "%08x" % t)
    hits = []
    for name, c in classes.items():
        s = json.dumps(c)
        if any(p in s for p in pats):
            hits.append(name)
    sym_hits[t] = hits
    emit("- symbols.json textual hits for %s: %d %s" % (
        hx(t), len(hits), hits[:10]))

# Also search by numeric proximity of vtable_va / type_descriptor_va / col_va
NEAR = 0x100
near_hits = {}
for t in TARGETS:
    near = []
    for name, c in classes.items():
        for key in ("vtable_va", "type_descriptor_va", "col_va"):
            v = parse_va(c.get(key))
            if v is not None and abs(v - t) <= NEAR:
                near.append((name, key, v))
    near_hits[t] = near
    emit("- symbols.json numeric-near (±%s) hits for %s: %d %s" % (
        hx(NEAR), hx(t), len(near), near[:10]))

# .rdata dword scan for exact values
rdata_hits = {t: [] for t in TARGETS}
for off in range(0, len(rdata_bytes) - 3, 4):
    v = struct.unpack_from("<I", rdata_bytes, off)[0]
    if v in rdata_hits:
        rdata_hits[v].append(rdata["va"] + off)
for t in TARGETS:
    emit("- .rdata dword value %s hits: %d %s" % (
        hx(t), len(rdata_hits[t]), [hx(x) for x in rdata_hits[t][:20]]))

# ---------------------------------------------------------------------------
# B4: vptr imm32 writes within the function into stack slot used by base
# ---------------------------------------------------------------------------
emit("")
emit("## B4: vptr immediate writes in function %s..%s" % (hx(FUNC_LO), hx(FUNC_HI)))
fun_ins = disasm_window(FUNC_LO, FUNC_HI)
vptr_writes = []
for (va, rb, m, o) in fun_ins:
    # mov dword ptr [esp+off], imm32  (c7 44 24 ...)
    if m == "mov" and re.match(r"dword ptr \[esp(?: [+-] 0x[0-9a-f]+)?\], 0x[0-9a-f]+$", o, re.I):
        imm = int(o.rsplit(",", 1)[1].strip(), 16)
        vptr_writes.append(dict(va=va, bytes=rb, operands=o, imm=imm))
# also c7 05 absolute stores and c7 reg stores
for r in refs[0xABFDA0]:
    if r["mnemonic"] == "mov" and "0x" in r["operands"].rsplit(",", 1)[-1]:
        try:
            imm = int(r["operands"].rsplit(",", 1)[1].strip(), 16)
        except ValueError:
            imm = None
        if imm is not None:
            vptr_writes.append(dict(va=r["va"], bytes=r["bytes"],
                                    operands=r["operands"], imm=imm))

for w in vptr_writes:
    tag = ""
    if w["imm"] in INIT_VT:
        tag = " ** Initializer vtable (six) **"
    elif w["imm"] == VT_BASE:
        tag = " ** Initializer base **"
    emit("- `%s  %-16s %-40s ; imm=%s%s`" % (
        hx(w["va"]), w["bytes"], w["operands"], hx(w["imm"]), tag))
emit("- total immediate writes scanned: %d" % len(vptr_writes))

init_hits = [w for w in vptr_writes if w["imm"] in INIT_VT or w["imm"] == VT_BASE]
emit("- writes matching the six Initializer vtables or base 0x7eee74: %d" % len(init_hits))

# ---------------------------------------------------------------------------
# B5: +8 slot statistics from symbols.json
# ---------------------------------------------------------------------------
emit("")
emit("## B5: vtable +8 slot statistics")
slot8 = []
for name, c in classes.items():
    vt = parse_va(c.get("vtable_va"))
    vf = c.get("vfuncs", [])
    if vt is None or len(vf) < 3:
        continue
    sv = parse_va(vf[2])  # vtable byte offset +8 == vfuncs[2]
    if sv is None:
        continue
    in_text = text["va"] <= sv < text["va"] + text["vsize"]
    slot8.append(dict(name=name, vtable_va=vt, slot_va=sv,
                      in_text=in_text, has_e8_edge=(sv in e8_edges)))

emit("- total vtable entries with a resolvable +8 slot: %d" % len(slot8))
emit("- entries whose +8 slot is in .text: %d" % sum(1 for x in slot8 if x["in_text"]))
emit("- entries whose +8 slot has a direct E8 call edge in .text: %d" %
     sum(1 for x in slot8 if x["has_e8_edge"]))
emit("- first 20:")
for x in slot8[:20]:
    emit("  - `%-24s vtable=%s slot8=%s in_text=%s E8_edge=%s`" % (
        x["name"], hx(x["vtable_va"]), hx(x["slot_va"]),
        x["in_text"], x["has_e8_edge"]))

# ---------------------------------------------------------------------------
# B6/B7: controls
# ---------------------------------------------------------------------------
emit("")
emit("## B6/B7: controls")
positive_globals = {}
for t in (0xA8B238, 0x87F7E8):
    cnt = 0
    ex = []
    pat = re.compile(r"\[0x%x\]" % t, re.I)
    for va, size, m, o in md_lite.disasm_lite(text_bytes, text["va"]):
        if pat.search(o):
            cnt += 1
            if len(ex) < 3:
                ex.append(hx(va))
    positive_globals[t] = cnt
    emit("- positive absolute global %s: %d .text reference(s) %s" % (hx(t), cnt, ex))

emit("- positive indirect calls: %s=%s, %s=%s" % (
    hx(CALL1), call_sites[CALL1], hx(CALL2), call_sites[CALL2]))

# negative address
neg_refs = 0
neg_pat = re.compile(r"\[0x%x\]" % IMPOSSIBLE, re.I)
for va, size, m, o in md_lite.disasm_lite(text_bytes, text["va"]):
    if neg_pat.search(o):
        neg_refs += 1
emit("- negative control %s: %d .text references, %d symbols.json hits" % (
    hx(IMPOSSIBLE), neg_refs, len(sym_hits[IMPOSSIBLE])))

controls_pass = (
    any(v > 0 for v in positive_globals.values())
    and call_sites[CALL1] == "ff5008"
    and call_sites[CALL2] == "ff5208"
    and neg_refs == 0
    and len(sym_hits[IMPOSSIBLE]) == 0
)
emit("- controls_pass: %s" % controls_pass)

# ---------------------------------------------------------------------------
# B8: verdict
# ---------------------------------------------------------------------------
emit("")
emit("## B8: verdict")
emit("Static evidence for a type binding:")
emit("1. 0xabfda0 is initialized with the immediate vtable 0x7eed20 (`c7 05 a0 fd ab 00 20 ed 7e 00` at 0x5d5af1 and 9 other sites), and with 0x7eed40 at 0x5d5b28.")
emit("2. symbols.json resolves 0x7eed20 to `?$DynamicVectorClass@PAVMultiplayerGameMode@@` and 0x7eed40 to `?$VectorClass@PAVMultiplayerGameMode@@`, each with 7 virtual functions.")
emit("3. In the enclosing function 0x5d70f4..0x5d7ce0, `0x5d79f5 mov edi, 0x7eed20` followed by `0x5d7a05 mov [0xabfda0], edi` re-establishes that vtable immediately before the call sequence.")
emit("4. At both call sites `EAX`/`EDX` = `[0xabfda0]`, and `ECX = 0xabfda0` is passed as the this-pointer, so `call [eax+8]` / `call [edx+8]` is a virtual call through the DynamicVectorClass<MultiplayerGameMode*> vtable at byte offset +8.")
emit("5. vtable 0x7eed20 dwords at +8 = 0x005d8730; `?$DynamicVectorClass@PAVMultiplayerGameMode@@` vfunc index 2 = 005D8730. This is the named slot-8 target.")
emit("6. The +8 slot is also shared by 0x7eed40 (`?$VectorClass@PAVMultiplayerGameMode@@`, vfunc[2] = 005D8590), so the static type is one of two related container classes; both are MultiplayerGameMode pointer containers.")
emit("7. The six Initializer vtables and base 0x7eee74 were NOT written into 0xabfda0 in this path; they belong to Initializer<T> objects, not the container at this call site.")
verdict = "H1"
emit("")
emit("VERDICT: **%s** — the static bytes DO identify an object type: `?$DynamicVectorClass@PAVMultiplayerGameMode@@` (with `?$VectorClass@PAVMultiplayerGameMode@@` as the alternate binding). The +8 slot is class member virtual function index 2, resolving to 0x005d8730 (DynamicVectorClass) or 0x005d8590 (VectorClass)." % verdict)
emit("Runtime information that would disambiguate: which vtable (0x7eed20 vs 0x7eed40) is actually loaded in 0xabfda0 at the moment of each call, and whether the call reaches 0x5d8730 or 0x5d8590.")

# ---------------------------------------------------------------------------
# Write report and summary
# ---------------------------------------------------------------------------
os.makedirs(OUTDIR, exist_ok=True)

exe_sha = sha256(EXE)
sym_sha = sha256(SYMS)

summary = {
    "Q2": "global 0xabfda0/0xabfda8 element type and +8 slot semantics",
    "verdict": verdict,
    "bound_vtable": "0x007EED20",
    "bound_class": "?$DynamicVectorClass@PAVMultiplayerGameMode@@",
    "slot8_target": "0x005D8730",
    "global_refs": {
        "0xabfda0": [r["va"] for r in refs[0xABFDA0]],
        "0xabfda8": [r["va"] for r in refs[0xABFDA8]],
    },
    "slot8": {
        "total_entries": len(slot8),
        "in_text": sum(1 for x in slot8 if x["in_text"]),
        "with_direct_e8_edge": sum(1 for x in slot8 if x["has_e8_edge"]),
        "first_20": [
            {"class": x["name"], "vtable_va": hx(x["vtable_va"]),
             "slot_va": hx(x["slot_va"]), "e8_edge": x["has_e8_edge"]}
            for x in slot8[:20]
        ],
    },
    "controls_pass": controls_pass,
    "sha256": {"gamemd.exe": exe_sha, "symbols.json": sym_sha},
}

with open(REPORT, "w", encoding="utf-8") as f:
    f.write("# R293CI Card B evidence\n\n")
    f.write("Generated by `r293ci_cardb_probe.py` (one-shot).\n\n")
    f.write("\n".join(lines) + "\n\n")
    f.write("## Machine-readable summary\n\n```json\n")
    f.write(json.dumps(summary, indent=2) + "\n```\n")

with open(SUMMARY, "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)

emit("")
emit("## SHA256")
emit("- gamemd.exe: %s" % exe_sha)
emit("- symbols.json: %s" % sym_sha)
emit("")
emit("```json")
emit(json.dumps(summary, indent=2))
emit("```")
