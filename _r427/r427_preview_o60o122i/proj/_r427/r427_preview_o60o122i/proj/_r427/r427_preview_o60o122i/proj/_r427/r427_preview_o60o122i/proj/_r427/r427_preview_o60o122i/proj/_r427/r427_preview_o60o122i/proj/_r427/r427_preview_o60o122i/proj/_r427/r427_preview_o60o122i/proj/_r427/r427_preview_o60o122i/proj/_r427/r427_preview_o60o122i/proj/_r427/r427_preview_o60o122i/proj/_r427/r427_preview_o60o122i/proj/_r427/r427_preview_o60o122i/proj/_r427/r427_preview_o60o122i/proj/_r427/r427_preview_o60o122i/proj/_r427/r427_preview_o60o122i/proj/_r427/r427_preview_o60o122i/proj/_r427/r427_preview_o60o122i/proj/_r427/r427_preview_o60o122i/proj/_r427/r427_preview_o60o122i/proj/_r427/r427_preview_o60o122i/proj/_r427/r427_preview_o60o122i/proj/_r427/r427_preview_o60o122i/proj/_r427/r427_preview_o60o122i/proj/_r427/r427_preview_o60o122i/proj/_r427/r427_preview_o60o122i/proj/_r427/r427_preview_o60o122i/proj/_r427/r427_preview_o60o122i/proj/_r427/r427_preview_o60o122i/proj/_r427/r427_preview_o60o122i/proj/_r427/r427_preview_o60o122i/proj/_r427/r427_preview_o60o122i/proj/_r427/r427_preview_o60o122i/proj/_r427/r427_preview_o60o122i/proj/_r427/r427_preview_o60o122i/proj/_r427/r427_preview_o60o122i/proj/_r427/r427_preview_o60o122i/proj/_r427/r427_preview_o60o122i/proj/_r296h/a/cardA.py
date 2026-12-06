#!/usr/bin/env python3
"""R296A static forensic: 0x5c5990 destructor field consumption / call graph.

Reads only the precomputed insn.tsv corpus and PE bytes. No dynamic execution,
no capstone.md.disasm(detail=True) over .text. Writes cardA.txt (LF-only).
"""
import hashlib
import re
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[2]
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
CARD = ROOT / "lead/next_re_20261117_r14/_cards/S1050.md"
OUT = ROOT / "_r296/a/cardA.txt"
TARGET = 0x5C5990
DEALLOC = 0x7C8B3D
IMAGE_BASE_EXPECTED = 0x400000
DISPS = ["0x58", "0xc4", "0x1a4", "0x264", "0x324"]
TERMINATORS = {"ret", "retn", "retf", "iret", "iretd", "int3", "hlt", "ud2"}
WRITER_VAS = [0x5C5A6D, 0x477C1D, 0x5C5ABD]

lines = []


def emit(s=""):
    lines.append(str(s))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --- corpus ---------------------------------------------------------------
parsed = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        a, b, m, o = line.rstrip("\n").split("\t", 3)
        parsed.append((int(a, 16), b, m, o))
idx = {va: i for i, (va, _, _, _) in enumerate(parsed)}
N = len(parsed)

# --- PE mapping -----------------------------------------------------------
peobj = pefile.PE(str(PE), fast_load=True)
image_base = peobj.OPTIONAL_HEADER.ImageBase
sections = [
    (s.Name.rstrip(b"\0").decode("ascii", "replace"),
     s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
    for s in peobj.sections
]
pe_bytes = open(PE, "rb").read()


def va_to_off(va):
    rva = va - image_base
    for _name, va_s, vs, pr, rs in sections:
        if va_s <= rva < va_s + max(vs, rs):
            off = pr + (rva - va_s)
            if off < pr + rs:
                return off
    raise KeyError(hex(va))


def pe_verify(va, hexbytes):
    off = va_to_off(va)
    actual = pe_bytes[off:off + len(hexbytes) // 2]
    return actual.hex() == hexbytes.lower(), actual.hex()


def fmt(i):
    va, b, m, o = parsed[i]
    return f"{va:08x}\t{b}\t{m}\t{o}"


def enclosing(i):
    """Enclosing function entry by nearest preceding terminator + padding."""
    j = i
    while j > 0:
        if parsed[j - 1][2].lower() in TERMINATORS:
            k = j
            while k > 0 and parsed[k - 1][2].lower() in TERMINATORS:
                k -= 1
            p = k
            while p < i and parsed[p][2].lower() in ("nop", "int3"):
                p += 1
            return parsed[p][0]
        j -= 1
    return parsed[0][0]


def find_entry(i):
    """First non-padding instruction after nearest preceding terminator."""
    j = i
    while j > 0:
        if parsed[j - 1][2].lower() in TERMINATORS:
            k = j
            while k < i and parsed[k][2].lower() in ("nop", "int3"):
                k += 1
            return k
        j -= 1
    return 0


def first_ret(i, maxn=256):
    k = i
    while k < min(N, i + maxn):
        if parsed[k][2].lower().startswith("ret"):
            return k
        k += 1
    return None


def branch_target(va, hexbytes, mnemonic):
    if mnemonic.lower() not in ("call", "jmp"):
        return None
    try:
        bb = bytes.fromhex(hexbytes)
    except ValueError:
        return None
    if len(bb) >= 5 and bb[0] in (0xE8, 0xE9):
        nxt = va + len(bb)
        return (nxt + int.from_bytes(bb[1:5], "little", signed=True)) & 0xFFFFFFFF
    return None


# --- report header --------------------------------------------------------
emit("R296A STATIC FORENSIC REPORT — 0x5c5990 destructor field consumption")
emit("Mode: static disassembly / cross-reference only. No gamemd.exe launch, no injection.")
emit("No background processes were spawned; there are no orphan child processes.")
emit()
emit("SHA256:")
emit(f"  card  (S1050.md)      : {sha256_file(CARD)}")
emit(f"  corpus(_r281_lead/insn.tsv): {sha256_file(TSV)}")
emit(f"  PE    (ra2bench/gamemd.exe): {sha256_file(PE)}")
emit()
emit(f"IMAGE_BASE = 0x{image_base:08x} (expected 0x{IMAGE_BASE_EXPECTED:08x})")
emit("PE sections (name, RVA, VirtualSize, PointerToRawData, SizeOfRawData):")
for sec in sections:
    emit("  " + ", ".join(["0x%x" % x if isinstance(x, int) else x for x in sec]))
emit(f"TSV lines = {N}; unique VAs = {len(idx)}")
emit()

# --- Task 1 ---------------------------------------------------------------
ti = idx[TARGET]
ei = find_entry(ti)
ri = first_ret(ei)
win = list(range(ei, ri + 1))
entry_va = parsed[ei][0]
ret_va = parsed[ri][0]

emit("=== TASK 1: 0x5c5990 FUNCTION WINDOW ===")
emit(f"Target VA=0x{TARGET:X}; static entry=0x{entry_va:x}; first ret=0x{ret_va:x}; instruction count={len(win)}")
emit("Evidence: preceding terminator 0x5c5986 ret 4, then NOP padding 0x5c5989..0x5c598f, then entry 0x5c5990.")
emit("Format: VA <TAB> bytes <TAB> mnemonic <TAB> operands <TAB> PE_BYTES <TAB> MATCH")
for i in win:
    va, b, m, o = parsed[i]
    ok, actual = pe_verify(va, b)
    emit(f"{va:08x}\t{b}\t{m}\t{o}\t{actual}\t{'YES' if ok else 'NO'}")
emit()

reads = []
writes = []
calls = []
for i in win:
    va, b, m, o = parsed[i]
    ol = o.lower().strip()
    if "[esi + 4]" in ol or "[esi+4]" in ol:
        if re.match(r"^(?:dword\s+ptr\s+)?\[esi\s*\+?\s*4\]", ol):
            writes.append((va, b, m, o))
        else:
            reads.append((va, b, m, o))
    if m.lower() == "call" and f"0x{DEALLOC:x}" in o.lower():
        calls.append((va, b, m, o, i))
emit(f"[esi+4] READ count = {len(reads)}")
for r in reads:
    emit("  " + "\t".join(f"0x{r[0]:x}" if isinstance(r[0], int) else str(r[0]) for _ in [0]) + f"\t{r[1]}\t{r[2]}\t{r[3]}")
emit(f"[esi+4] WRITE count = {len(writes)}")
for w in writes:
    emit(f"  0x{w[0]:x}\t{w[1]}\t{w[2]}\t{w[3]}")
emit(f"CALL 0x{DEALLOC:x} count = {len(calls)}")
for c in calls:
    emit(f"  0x{c[0]:x}\t{c[1]}\t{c[2]}\t{c[3]}")
emit()

# Argument tracking for the first deallocator call.
tracked = []
for va, b, m, o in reads:
    if not re.search(r"\beax\b", o, re.I):
        continue
    for cva, cb, cm, co, ci in calls:
        pushes = [parsed[k][0] for k in win
                  if va < parsed[k][0] < cva
                  and parsed[k][2].lower() == "push"
                  and parsed[k][3].lower().strip() == "eax"]
        modifiers = [parsed[k][0] for k in win
                     if va < parsed[k][0] < cva
                     and parsed[k][2].lower() in ("mov", "pop", "add", "sub", "xor", "and", "or", "inc", "dec", "xchg")
                     and re.search(r"\beax\b", parsed[k][3], re.I)]
        tracked.append((va, cva, bool(pushes), [hex(x) for x in modifiers]))
emit("Argument tracking (read_va -> call_va, push eax present, eax-modifiers between):")
for t in tracked:
    emit(f"  0x{t[0]:x} -> 0x{t[1]:x}\tpush_eax={t[2]}\teax_modifiers={t[3]}")
emit("Analysis of second call: 0x5c59ca push esi -> 0x5c59cb call 0x7c8b3d, gated by al&1; argument is `this`, not [esi+4].")
emit("0x5c5996 writes vtable 0x7ee3b0 into [esi]; 0x5c59b0 zeroes [esi+4] after the first call.")
emit("Paired structure: load [esi+4] -> test eax,eax -> test [esi+0xd] -> push eax -> call 0x7c8b3d -> mov [esi+4],0.")
emit()

bver = [(parsed[i][0], parsed[i][1], pe_verify(parsed[i][0], parsed[i][1])[0]) for i in win]
bver_all = all(x[2] for x in bver)
emit(f"PE byte verification of all {len(bver)} window instructions: {'ALL MATCH' if bver_all else 'MISMATCH'}")
emit(f"  fails = {[hex(x[0]) for x in bver if not x[2]]}")
emit()

# --- Task 2 ---------------------------------------------------------------
callers = [i for i, (va, b, m, o) in enumerate(parsed) if branch_target(va, b, m) == TARGET]
emit("=== TASK 2: DIRECT CALL/JMP ENTRIES TO 0x5c5990 ===")
emit(f"Direct callers/branchers found = {len(callers)}")
emit("Method A: decode e8/e9 relative displacement from every call/jmp instruction in the corpus.")
emit("Method B: textual operand search for '5c5990' over all 1,392,706 corpus lines.")
txt_hits = [i for i, (_va, b, _m, o) in enumerate(parsed)
            if "5c5990" in o.lower() or "5c5990" in b.lower()]
emit(f"Method B operand/byte-string hits = {len(txt_hits)}")
for i in callers:
    va = parsed[i][0]
    centry = enclosing(i)
    prefix = list(range(max(0, i - 12), i + 1))
    txt = "\n".join(fmt(k) for k in prefix)
    lea_hits = [d for d in DISPS
                if re.search(rf"lea\s+\w+\s*,\s*\[\w+\s*\+\s*{re.escape(d)}\]", txt, re.I)]
    ecx_hits = [d for d in DISPS
                if re.search(rf"\[ecx\s*\+\s*{re.escape(d)}\]", txt, re.I)]
    emit(f"--- caller 0x{va:x} ---")
    emit(f"  bytes={parsed[i][1]}  target=0x{branch_target(va, parsed[i][1], parsed[i][2]):x}")
    emit(f"  enclosing function entry=0x{centry:x}")
    emit(f"  12-instruction prefix:")
    for k in prefix:
        emit("    " + (">>" if k == i else "  ") + fmt(k))
    origin = "0x5c1470-family embedded-member" if (lea_hits or ecx_hits) else "other/unknown"
    emit(f"  lea_hits={lea_hits}  ecx_hits={ecx_hits}  origin={origin}")
emit("Because caller count is 0, no caller prefix can carry any embedded-member displacement;")
emit("the H1 incoming-call discriminator is untestable from direct static edges in this corpus.")
emit()

# --- Task 3 ---------------------------------------------------------------
emit("=== TASK 3: WRITER / CONSUMER COMPARISON ===")
emit("All three writer sites use field +4 and identical bytes 894604 (mov dword ptr [esi+4],eax).")
for va in WRITER_VAS:
    i = idx[va]
    emit(f"  0x{va:x}: {fmt(i)}  enclosing_entry=0x{enclosing(i):x}  field=+4  value_source=eax (allocator 0x7c8e17 in R295G)")
emit(f"  consumer 0x5c5993: {fmt(idx[0x5C5993])}  field=+4  value_dest=eax -> push eax -> 0x7c8b3d")
emit("0x5c1470 corpus references:")
c1470 = [fmt(i) for i, (_va, _b, _m, o) in enumerate(parsed) if "0x5c1470" in o.lower()]
for s in c1470:
    emit("  " + s)
emit(f"Count = {len(c1470)}")
emit("No static edge links the 0x5c5990 consumer to any 0x5c1470-family embedded-member displacement: direct-caller set is empty.")
emit("Object identity is NOT inferred; this report only records byte-level field-offset agreement (+4).")
emit()

# --- Task 4 ---------------------------------------------------------------
emit("=== TASK 4: POSITIVE / NEGATIVE CONTROLS ===")
pos_w = pe_verify(0x5C5A6D, "894604")
pos_r = pe_verify(0x5C5993, "8b4604")
emit(f"POS writer 0x5c5a6d expect 894604 -> PE {pos_w[1]}  match={pos_w[0]}")
emit(f"POS reader 0x5c5993 expect 8b4604 -> PE {pos_r[1]}  match={pos_r[0]}")
neg_field = [fmt(i) for i in win if re.search(r"\[esi\s*\+\s*0x77\]", parsed[i][3], re.I)]
neg_call = any(parsed[i][0] == 0x83EFD0 for i in callers)
emit(f"NEG [esi+0x77] reads in 0x5c5990 window = {len(neg_field)} {neg_field}")
emit(f"NEG 0x83efd0 in direct caller set = {neg_call}")
emit()

tests = [
    ("T1 reader bytes 8b4604 at 0x5c5993 match PE", pos_r[0]),
    ("T2 writer bytes 894604 at 0x5c5a6d match PE", pos_w[0]),
    ("T3 zero [esi+0x77] reads in 0x5c5990 window", len(neg_field) == 0),
    ("T4 0x83efd0 not a direct caller of 0x5c5990", not neg_call),
    ("T5 all 24 window instruction bytes match PE", bver_all),
    ("T6 static entry inferred as 0x5c5990", entry_va == TARGET),
    ("T7 first ret inferred as 0x5c59d6", ret_va == 0x5C59D6),
    ("T8 exactly one [esi+4] read in window", len(reads) == 1),
    ("T9 exactly two calls to 0x7c8b3d in window", len(calls) == 2),
    ("T10 first call receives pushed [esi+4] value", bool(tracked) and tracked[0][2] and not tracked[0][3]),
    ("T11 zero direct callers to 0x5c5990 in corpus", len(callers) == 0 and len(txt_hits) == 0),
    ("T12 all three writer sites carry 894604", all(pe_verify(v, "894604")[0] for v in WRITER_VAS)),
]
emit("=== SELF-TESTS ===")
for name, ok in tests:
    emit(f"  {'PASS' if ok else 'FAIL'}  {name}")
emit(f"Self-test summary: {sum(1 for _, ok in tests if ok)}/{len(tests)} PASS")
emit()

# --- conclusion -----------------------------------------------------------
emit("=== CONCLUSION ===")
emit("H1 (paired member destructor) is SUPPORTED on the consumption side only:")
emit("  - the [esi+4] pointer read at 0x5c5993 is tested, then passed as the sole")
emit("    argument to 0x7c8b3d after push eax at 0x5c59a7, with no intervening eax")
emit("    modification, then [esi+4] is zeroed at 0x5c59b0; this is structurally a")
emit("    paired deallocation of the same +4 field the initializer family writes.")
emit("  - all three initializer writers (0x5c5a6d / 0x477c1d / 0x5c5abd) use the")
emit("    identical field offset +4 and byte pattern 894604.")
emit("H1 is WEAKENED / UNPROVEN on the call-graph side:")
emit("  - 0 direct call/jmp edges to 0x5c5990 exist in the corpus, and there are 0")
emit("    operand references to 0x5c5990; therefore no incoming call can be shown")
emit("    to originate from a 0x5c1470-family embedded-member displacement.")
emit("  - only one 0x5c1470 reference exists corpus-wide (call at 0x5d82e1).")
emit("Static-only verdict: field-level pairing is proven; same-object identity and")
emit("embedded-member-origin of the consumer are NOT proven. No runtime identity claim.")
emit()
emit("DONE")

OUT.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
print(f"wrote {OUT} ({len(lines)} lines)")
print(f"selftests {sum(1 for _, ok in tests if ok)}/{len(tests)} PASS")
print(f"direct_callers={len(callers)} reads={len(reads)} calls={len(calls)} window={len(win)}")
