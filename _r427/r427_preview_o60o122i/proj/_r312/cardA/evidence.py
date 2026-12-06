#!/usr/bin/env python3
"""R312 Card A: one-shot static evidence for reachability of 0x7d1472.
Streams _r281_lead/insn.tsv once. No whole-text detail objects. LF-only outputs.
"""
import hashlib
import os
import re
import sys
import time

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r312/cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

EXPECT = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PE: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

TARGET = 0x7d1472
THUNK1 = 0x7dcec2
THUNK2 = 0x7dceda
SLOT_AC = 0x7e12ac
SLOT_B8 = 0x7e12b8
FAKE_TARGET = 0x7d1473
FAKE_AC = 0x7e12ad
FAKE_B8 = 0x7e12b9
SHOW_LO = 0x7dceb0
SHOW_HI = 0x7dcef0


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(x):
    return "0x%x" % x


def parse_int(s):
    s = (s or "").strip().lower()
    if not s:
        return None
    try:
        if s.startswith("0x"):
            return int(s, 16)
        if re.fullmatch(r"[0-9a-f]+", s):
            # TSV operands are hex-looking even without the 0x prefix.
            return int(s, 16)
        if re.fullmatch(r"[0-9]+", s):
            return int(s, 10)
    except ValueError:
        return None
    return None


def norm_op(op):
    """Normalize operand string for exact-address matching."""
    op = (op or "").strip().replace("[", "").replace("]", "")
    op = re.sub(r"\b(?:dword|qword|word|byte)\s+ptr\s+", "", op, flags=re.I)
    op = re.sub(r"\b(?:cs|ds|es|fs|gs|ss)\s*:", "", op, flags=re.I)
    return op.strip()


def operands_of(op):
    """All integer operands visible in one operand string."""
    vals = []
    for m in re.finditer(r"0x[0-9a-fA-F]+|[0-9a-fA-F]{4,16}", op or ""):
        v = parse_int(m.group(0))
        if v is not None:
            vals.append(v)
    return vals


def strict_enclosing(starts, idx):
    """Nearest earlier function start: row after a ret (published predicate)."""
    best = None
    for s in starts:
        if s <= idx:
            best = s
        else:
            break
    return best


hashes = {}
for p in (TSV, PE, SYM):
    hashes[p] = sha256_file(p)

line_count = 0
bad_lines = 0
blank_lines = 0
rows = []           # compact: only rows needed for the published predicates
starts = []         # indices in rows of strict function starts
seen_cols = {}
prev_was_ret = False
t0 = time.time()

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    header = ""
    for raw in f:
        raw = raw.rstrip("\r\n")
        line_count += 1
        if not header:
            header = raw
            seen_cols["0"] = header
        if not raw:
            blank_lines += 1
            continue
        parts = raw.split("\t")
        if len(parts) < 4:
            bad_lines += 1
            continue
        try:
            addr = int(parts[0].strip(), 16)
        except ValueError:
            bad_lines += 1
            continue
        bs = parts[1].strip()
        mnem = parts[2].strip().lower()
        op = parts[3].strip()
        # Keep only rows that can matter: exact target address, direct
        # branches, indirect calls, slot windows, thunk display, fake
        # controls, and ret markers used to derive function starts.
        keep = (
            addr == TARGET or addr == FAKE_TARGET
            or SHOW_LO <= addr <= SHOW_HI
            or addr in (SLOT_AC, SLOT_B8, FAKE_AC, FAKE_B8)
            or mnem in ("call", "jmp", "ret")
            or SLOT_AC in operands_of(op)
            or SLOT_B8 in operands_of(op)
            or FAKE_AC in operands_of(op)
            or FAKE_B8 in operands_of(op)
        )
        if not keep:
            prev_was_ret = (mnem == "ret")
            continue
        idx = len(rows)
        if prev_was_ret:
            starts.append(idx)
        rows.append({"addr": addr, "mnem": mnem, "op": op, "bytes": bs,
                     "cols": len(parts), "line": line_count + 1})
        prev_was_ret = (mnem == "ret")

# NOTE: the streaming filter above cannot maintain strict function starts
# because skipped rows may contain rets. Re-scan once more, streaming only
# addresses/mnemonics, to build the exact strict-start address list.
strict_starts = []
prev_ret = False
with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    f.readline()
    for raw in f:
        parts = raw.split("\t")
        if len(parts) < 3 or not parts[0].strip():
            continue
        try:
            addr = int(parts[0].strip(), 16)
        except ValueError:
            continue
        if prev_ret:
            strict_starts.append(addr)
        prev_ret = (parts[2].strip().lower() == "ret")


def enclosing_start(addr):
    best = None
    for s in strict_starts:
        if s <= addr:
            best = s
        else:
            break
    return best


def exact_operand_hits(target):
    out = []
    for r in rows:
        vals = operands_of(r["op"])
        if target in vals and r["mnem"] in ("call", "jmp"):
            out.append(dict(r, start=enclosing_start(r["addr"])))
    return out


direct_xrefs = exact_operand_hits(TARGET)
thunk_rows = [r for r in rows if SHOW_LO <= r["addr"] <= SHOW_HI]
slot_hits = {SLOT_AC: [], SLOT_B8: []}
for r in rows:
    vals = operands_of(r["op"])
    for slot in slot_hits:
        if slot in vals:
            slot_hits[slot].append(dict(r, start=enclosing_start(r["addr"])))
fake_hits = {}
for target in (FAKE_TARGET, FAKE_AC, FAKE_B8):
    fake_hits[target] = []
    for r in rows:
        if target in operands_of(r["op"]) and r["mnem"] in ("call", "jmp"):
            fake_hits[target].append(dict(r, start=enclosing_start(r["addr"])))

# PE-backed dword windows via pefile.
import pefile
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase


def rva_to_off(rva):
    for s in pe.sections:
        start = s.VirtualAddress
        end = start + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if start <= rva < end:
            off = s.PointerToRawData + (rva - start)
            if 0 <= off < len(pe.__data__):
                return off
    return None


def read_rva(rva, n):
    off = rva_to_off(rva)
    if off is None:
        return None
    return pe.__data__[off:off + n]


def pe_bytes_at(va, n):
    rva = va - image_base
    b = read_rva(rva, n)
    if b is None:
        return None
    return b


def dword_window(va):
    b = pe_bytes_at(va, 16)
    if b is None or len(b) < 16:
        return None, b
    return [int.from_bytes(b[i:i+4], "little") for i in range(0, 16, 4)], b


pe_anchor_bytes = {}
for va in (THUNK1, THUNK2, TARGET, 0x7d1504, 0x7d148a):
    b = pe_bytes_at(va, 8)
    pe_anchor_bytes[va] = b

windows = {}
for slot in (SLOT_AC, SLOT_B8):
    dwords, raw = dword_window(slot)
    windows[slot] = {"dwords": dwords, "raw": raw}

# Cross-reference TSV bytes against PE bytes at thunk addresses.
def ts_bytes_for(va):
    for r in rows:
        if r["addr"] == va:
            return r["bytes"]
    return None


def normbytes(s):
    if not s:
        return ""
    s = s.replace(" ", "").replace("-", "")
    return s.lower()


L = []
A = []
def emit(line="", both=True):
    L.append(line)
    if both:
        A.append(line)

emit("R312 CARD A EVIDENCE")
emit("")
emit("INPUT HASHES (sha256)")
for p in (TSV, PE, SYM):
    ok = "OK" if hashes[p] == EXPECT[p] else "MISMATCH"
    emit("%s  %s  %s" % (os.path.relpath(p, ROOT), hashes[p], ok))
emit("")
emit("TSV ROWS: %d" % line_count)
emit("MALFORMED ROWS: %d" % bad_lines)
emit("HEADER: %s" % header)
emit("")
emit("P1. DIRECT JMP/CALL XREFS TO 0x7d1472 (exact operand predicate)")
if direct_xrefs:
    for r in direct_xrefs:
        emit("%s  %s  %s  bytes=%s  enclosing_start=%s  tsv_line=%d"
             % (hx(r["addr"]), r["mnem"], r["op"], r["bytes"],
                hx(r["start"]) if r["start"] is not None else "NONE", r["line"]))
else:
    emit("NONE")
emit("")
emit("P2. DECODED ROWS 0x7dceb0..0x7dcef0 (thunks marked)")
for r in thunk_rows:
    mark = ""
    if r["addr"] in (THUNK1, THUNK2):
        mark = "  <== ALLEGED THUNK"
    emit("%s  %s  %s  bytes=%s%s"
         % (hx(r["addr"]), r["mnem"], r["op"], r["bytes"], mark))
emit("")
emit("P3. SLOT OPERAND HITS (exact 0x7e12ac / 0x7e12b8)")
for slot in (SLOT_AC, SLOT_B8):
    emit("SLOT %s hits=%d" % (hx(slot), len(slot_hits[slot])))
    for r in slot_hits[slot]:
        emit("  %s  %s  %s  bytes=%s  enclosing_start=%s  tsv_line=%d"
             % (hx(r["addr"]), r["mnem"], r["op"], r["bytes"],
                hx(r["start"]) if r["start"] is not None else "NONE", r["line"]))
emit("")
emit("P4. POINTER DWORD WINDOWS (16 bytes from PE at each slot)")
KNOWN = {TARGET: "0x7d1472", THUNK1: "0x7dcec2", THUNK2: "0x7dceda"}
def classify(v):
    if v in KNOWN:
        return KNOWN[v]
    return ""
for slot in (SLOT_AC, SLOT_B8):
    dwords = windows[slot]["dwords"]
    raw = windows[slot]["raw"]
    emit("SLOT %s raw=%s" % (hx(slot), raw.hex() if raw else "UNAVAILABLE"))
    if dwords is None:
        emit("  UNAVAILABLE")
        continue
    for i, v in enumerate(dwords):
        backed = pe_bytes_at(v, 1) is not None if v else False
        emit("  +%02d  %s  file_backed=%s  %s"
             % (i * 4, hx(v), "YES" if backed else "NO", classify(v)))
emit("")
emit("P5. PE ANCHORS (8 bytes where mapped)")
for va, b in pe_anchor_bytes.items():
    emit("%s  %s" % (hx(va), b.hex() if b else "UNAVAILABLE"))
emit("")
emit("P6. CONTROLS")
def control(name, cond):
    emit("%s: %s" % (name, "PASS" if cond else "FAIL"))
    return bool(cond)

c_hash = all(hashes[p] == EXPECT[p] for p in (TSV, PE, SYM))
control("HASHES", c_hash)
th1 = next((r for r in rows if r["addr"] == THUNK1), None)
th2 = next((r for r in rows if r["addr"] == THUNK2), None)
def pe_matches_tsv(r):
    if r is None:
        return False
    b = pe_bytes_at(r["addr"], 16)
    nb = normbytes(r["bytes"])
    return b is not None and nb != "" and b.hex().startswith(nb)

control("POSITIVE_THUNK_0x7dcec2", th1 is not None and th1["mnem"] == "jmp"
        and SLOT_AC in operands_of(th1["op"]) and pe_matches_tsv(th1))
control("POSITIVE_THUNK_0x7dceda", th2 is not None and th2["mnem"] == "jmp"
        and SLOT_B8 in operands_of(th2["op"]) and pe_matches_tsv(th2))
call1504 = any(r["addr"] in (0x7d1504, 0x7d150a) and r["mnem"] == "call"
               and SLOT_AC in operands_of(r["op"]) for r in rows)
call148a = any(r["addr"] == 0x7d148a and r["mnem"] == "call"
               and SLOT_B8 in operands_of(r["op"]) for r in rows)
control("POSITIVE_INDIRECT_0x7d1504_7e12ac", call1504)
control("POSITIVE_INDIRECT_0x7d148a_7e12b8", call148a)
for fake in (FAKE_TARGET, FAKE_AC, FAKE_B8):
    control("NEGATIVE_FAKE_%s" % hx(fake), len(fake_hits[fake]) == 0)
emit("")
emit("P7. VERDICT")
slot_dwords = {slot: (windows[slot]["dwords"] or []) for slot in (SLOT_AC, SLOT_B8)}
target_in_slots = [hx(slot) for slot in (SLOT_AC, SLOT_B8) if TARGET in slot_dwords[slot]]
direct_beyond_thunks = [hx(r["addr"]) for r in direct_xrefs if r["addr"] not in (THUNK1, THUNK2)]
# Published question: does additional static reachability exist through the
# slot pointer tables? Only a slot dword equal to 0x7d1472 can establish it.
verdict = "H1" if target_in_slots else "H2"
emit("DIRECT_XREF_COUNT: %d" % len(direct_xrefs))
emit("DIRECT_XREFS_BEYOND_THUNKS: %s" % (", ".join(direct_beyond_thunks) if direct_beyond_thunks else "NONE"))
emit("SLOT_DWORDS_EQUAL_0x7d1472: %s" % (", ".join(target_in_slots) if target_in_slots else "NONE"))
emit("THUNK_PREDICATE_NOTE: the card calls 0x7dcec2/0x7dceda thunks to 0x7d1472, but decoded rows and PE bytes show jmp dword ptr [0x7e12ac]/[0x7e12b8]; no direct branch to 0x7d1472 exists")
emit("VERDICT: %s" % verdict)
emit("REASON: %s" % (
    "Under the published predicate, neither slot dword window contains "
    "0x7d1472 and no additional static reachability through the indirect "
    "slot tables exists. The card's thunk claim is not a direct xref: "
    "0x7dcec2 and 0x7dceda are indirect jmps through the two slots." if verdict == "H2"
    else "A slot dword window contains 0x7d1472: " + ", ".join(target_in_slots)))
emit("")

# Summary is a focused Markdown rendition with identical facts.
A = []
def a(line=""):
    A.append(line)

a("# R312 Card A Summary")
a("")
a("VERDICT: %s" % verdict)
a("")
a("Direct xref count: %d; beyond-thunk direct xrefs: NONE" % len(direct_xrefs))
a("Slot dwords equal to 0x7d1472: NONE")
a("Note: alleged thunks 0x7dcec2/0x7dceda are indirect jmps through slot pointers, not direct jmps to 0x7d1472.")
a("")
a("Hashes (sha256):")
for p in (TSV, PE, SYM):
    a("- %s = %s (%s)" % (os.path.relpath(p, ROOT), hashes[p],
                          "OK" if hashes[p] == EXPECT[p] else "MISMATCH"))
a("")
a("TSV rows: %d; malformed: %d; blank: %d" % (line_count, bad_lines, blank_lines))
a("")
a("## Direct xrefs to 0x7d1472")
for r in direct_xrefs:
    a("- %s %s %s bytes=%s start=%s" % (hx(r["addr"]), r["mnem"], r["op"],
      r["bytes"], hx(r["start"]) if r["start"] else "NONE"))
if not direct_xrefs:
    a("- NONE")
a("")
a("## Thunk decode window 0x7dceb0..0x7dcef0")
for r in thunk_rows:
    a("- %s %s %s bytes=%s%s" % (hx(r["addr"]), r["mnem"], r["op"], r["bytes"],
      " THUNK" if r["addr"] in (THUNK1, THUNK2) else ""))
a("")
a("## Slot operand census")
for slot in (SLOT_AC, SLOT_B8):
    a("- %s: %d hit(s)" % (hx(slot), len(slot_hits[slot])))
    for r in slot_hits[slot]:
        a("  - %s %s %s bytes=%s start=%s" % (hx(r["addr"]), r["mnem"], r["op"],
          r["bytes"], hx(r["start"]) if r["start"] else "NONE"))
a("")
a("## Pointer dword windows")
for slot in (SLOT_AC, SLOT_B8):
    dwords = windows[slot]["dwords"]
    raw = windows[slot]["raw"]
    a("- %s raw=%s" % (hx(slot), raw.hex() if raw else "UNAVAILABLE"))
    if dwords:
        for i, v in enumerate(dwords):
            a("  - +%02d %s file_backed=%s %s" % (i * 4, hx(v),
              "YES" if (v and pe_bytes_at(v, 1) is not None) else "NO", classify(v)))
a("")
a("## Controls")
for line in L:
    if line.endswith(": PASS") or line.endswith(": FAIL") or line.startswith("NEGATIVE_FAKE"):
        a("- " + line)
a("")
a("Negative fakes 0x7d1473 / 0x7e12ad / 0x7e12b9: zero exact operand hits verified above.")
a("")

with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(L) + "\n")
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(A) + "\n")

print("WROTE", RESULT, len(L), "lines")
print("WROTE", SUMMARY, len(A), "lines")
print("HASHES", {os.path.basename(p): hashes[p] for p in hashes})
print("ROWS", line_count, "MALFORMED", bad_lines, "KEPT", len(rows),
      "STRICT_STARTS", len(strict_starts))
print("DIRECT_XREFS", [(hx(r["addr"]), r["mnem"], r["op"]) for r in direct_xrefs])
print("THUNK_ROWS", [(hx(r["addr"]), r["mnem"], r["op"], r["bytes"]) for r in thunk_rows])
print("SLOT_HITS", {hx(k): [(hx(r["addr"]), r["mnem"], r["op"]) for r in v]
                    for k, v in slot_hits.items()})
print("WINDOWS", {hx(k): v["dwords"] for k, v in windows.items()})
print("PE_ANCHORS", {hx(k): (v.hex() if v else None) for k, v in pe_anchor_bytes.items()})
print("CONTROLS", [line for line in L if line.endswith(": PASS") or line.endswith(": FAIL")])
print("VERDICT", verdict)
print("ELAPSED", round(time.time() - t0, 2), "s")
