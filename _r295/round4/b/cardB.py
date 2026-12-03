#!/usr/bin/env python3
# R295 round4 card B - independent check of label and vtable correspondence
# Reads only PE and corpus. No backticks anywhere. LF only.
import sys, hashlib, re, struct, os

WORK = "/home/t628/projects/ra2-campaign-forge"
PE_PATH = os.path.join(WORK, "ra2bench/gamemd.exe")
CORPUS_PATH = os.path.join(WORK, "_r281_lead/insn.tsv")
IMAGE_BASE = 0x400000
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_CORPUS_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_CORPUS_LINES = 1392706
WIN_LO = 0x5d7ce0
WIN_HI = 0x5d7e49
LABEL_LO = 0x830b00
LABEL_HI = 0x830cff
VT_LO = 0x7eee80
VT_HI = 0x7eeebc
CALL_TARGETS = [0x7b4630, 0x5d7590, 0x7b46f0]
FAB_LABEL = 0x12345678
FAB_VT = 0x7eeec0
FAB_CALL = 0x5d7591
FAB_CALL_TARGET = "5d7591"

out = []
def emit(s):
    out.append(str(s))
    print(s)

# ---- B1: sha256 + line count ----
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

pe_sha = sha256_file(PE_PATH)
corpus_sha = sha256_file(CORPUS_PATH)
nlines = 0
with open(CORPUS_PATH, "rb") as f:
    for _ in f:
        nlines += 1
emit("B1 PE_SHA256 %s expected=%s ok=%s" % (pe_sha, EXP_PE_SHA, pe_sha == EXP_PE_SHA))
emit("B1 CORPUS_SHA256 %s expected=%s ok=%s" % (corpus_sha, EXP_CORPUS_SHA, corpus_sha == EXP_CORPUS_SHA))
emit("B1 CORPUS_LINES %d expected=%d ok=%s" % (nlines, EXP_CORPUS_LINES, nlines == EXP_CORPUS_LINES))
if pe_sha != EXP_PE_SHA or corpus_sha != EXP_CORPUS_SHA or nlines != EXP_CORPUS_LINES:
    emit("B1 FAIL_FAST: hash/line mismatch")
    sys.exit(1)

# ---- PE raw-bytes mapping using pefile section table ----
import pefile
pe = pefile.PE(PE_PATH, fast_load=True)
sections = []
for s in pe.sections:
    name = s.Name.decode("latin1").rstrip("\x00")
    rva = s.VirtualAddress
    vsize = s.Misc_VirtualSize
    praw = s.PointerToRawData
    rsize = s.SizeOfRawData
    sections.append((name, rva, vsize, praw, rsize))
emit("B0 IMAGEBASE %s" % hex(pe.OPTIONAL_HEADER.ImageBase))
for name, rva, vsize, praw, rsize in sections:
    emit("B0 SECTION %s rva=%s vsize=%s raw=%s rawsize=%s" % (name, hex(rva), hex(vsize), hex(praw), hex(rsize)))

with open(PE_PATH, "rb") as f:
    pe_bytes = f.read()

def va_to_off(va):
    rva = va - IMAGE_BASE
    for name, s_rva, vsize, praw, rsize in sections:
        if s_rva <= rva < s_rva + vsize:
            off = praw + (rva - s_rva)
            if off < praw + rsize:
                return off
    return None

def read_raw(va, n):
    off = va_to_off(va)
    if off is None:
        return None
    return pe_bytes[off:off + n]

def read_u32(va):
    b = read_raw(va, 4)
    if b is None or len(b) < 4:
        return None
    return struct.unpack("<I", b)[0]

# ---- one linear corpus pass, collect all needed evidence ----
push_lines = []       # (va, literal, rawline)
vtmov_lines = []      # (va, offset, imm, rawline)
call_lines = {t: [] for t in CALL_TARGETS}   # target -> list of (va, rawline)
e8_fab = 0            # fabricated call target corpus-wide E8 edge count
push_re = re.compile(r"^0x([0-9a-fA-F]+)$")
# mov dword ptr [esp + 0x10], 0x7eeebc  (note spaces around plus)
mov_re = re.compile(r"^dword ptr \[esp\s*\+\s*0x([0-9a-fA-F]+)\],\s*0x([0-9a-fA-F]+)$")
call_re = re.compile(r"^0x([0-9a-fA-F]+)$")

window_lines = 0
with open(CORPUS_PATH, "r", encoding="utf-8", errors="replace") as f:
    for ln in f:
        parts = ln.rstrip("\n").split("\t")
        if len(parts) != 4:
            continue
        va_s, bs, mn, op = parts
        try:
            va = int(va_s, 16)
        except ValueError:
            continue
        # corpus-wide count of E8 edges to fabricated target
        if mn == "call" and bs.lower().startswith("e8"):
            m = call_re.match(op)
            if m and int(m.group(1), 16) == FAB_CALL:
                e8_fab += 1
        if not (WIN_LO <= va <= WIN_HI):
            continue
        window_lines += 1
        if mn == "push" and bs.lower().startswith("68"):
            m = push_re.match(op)
            if m:
                lit = int(m.group(1), 16)
                if LABEL_LO <= lit <= LABEL_HI:
                    push_lines.append((va, lit, ln.rstrip("\n")))
        elif mn == "mov":
            m = mov_re.match(op)
            if m:
                off = int(m.group(1), 16)
                imm = int(m.group(2), 16)
                if VT_LO <= imm <= VT_HI:
                    vtmov_lines.append((va, off, imm, ln.rstrip("\n")))
        elif mn == "call" and bs.lower().startswith("e8"):
            m = call_re.match(op)
            if m:
                t = int(m.group(1), 16)
                if t in call_lines:
                    call_lines[t].append((va, ln.rstrip("\n")))

emit("B2 WINDOW_LINES %d" % window_lines)

# ---- B2: label push literals ----
emit("B2 PUSH_COUNT %d" % len(push_lines))
for va, lit, ln in push_lines:
    emit("B2 PUSH va=%s literal=%s line=%s" % (hex(va), hex(lit), ln))
lits = [x[1] for x in push_lines]
lit_desc = all(lits[i] > lits[i+1] for i in range(len(lits)-1))
emit("B2 PUSH_STRICT_DESCENDING %s count6=%s" % (lit_desc, len(lits) == 6))
lit_deltas = [lits[i] - lits[i+1] for i in range(len(lits)-1)]
emit("B2 PUSH_DELTAS %s" % ",".join(hex(d) for d in lit_deltas))

# ---- B3: vtable mov stores ----
emit("B3 VTMOV_COUNT %d" % len(vtmov_lines))
for va, off, imm, ln in vtmov_lines:
    emit("B3 VTMOV va=%s offset=%s imm=%s line=%s" % (hex(va), hex(off), hex(imm), ln))
imms = [x[2] for x in vtmov_lines]
imm_desc = all(imms[i] > imms[i+1] for i in range(len(imms)-1))
emit("B3 VTMOV_STRICT_DESCENDING %s count6=%s" % (imm_desc, len(imms) == 6))
imm_deltas = [imms[i] - imms[i+1] for i in range(len(imms)-1)]
emit("B3 VTMOV_DELTAS %s" % ",".join(hex(d) for d in imm_deltas))

# ---- B4: containing NUL-terminated strings for each label literal ----
def containing_string(va):
    # scan backward up to 16 bytes for previous NUL
    start = None
    for k in range(1, 17):
        b = read_raw(va - k, 1)
        if b is None:
            break
        if b == b"\x00":
            start = va - k + 1
            break
    if start is None:
        start = va  # no previous NUL within 16 bytes; use literal as start
    # scan forward up to 256 bytes for next NUL
    buf = bytearray()
    ptr = start
    for _ in range(256):
        b = read_raw(ptr, 1)
        if b is None:
            break
        if b == b"\x00":
            break
        buf += b
        ptr += 1
    s = bytes(buf)
    offset = va - start
    return s, offset, start

emit("B4 LABEL_STRINGS")
interior_flags = []
for va, lit, ln in push_lines:
    s, off, start = containing_string(lit)
    printable = "".join(chr(c) if 32 <= c < 127 else "." for c in s)
    interior = off > 0
    interior_flags.append(interior)
    emit("B4 LABEL %s str_start=%s str=%s ptr_offset=%d interior=%s" % (hex(lit), hex(start), printable, off, interior))
emit("B4 ANY_INTERIOR_POINTER %s count=%d" % (any(interior_flags), sum(1 for x in interior_flags if x)))

# negative control: fabricated literal has no PE mapping
fab_off = va_to_off(FAB_LABEL)
emit("B4 NEGCTRL FAB_LABEL %s mapping=%s" % (hex(FAB_LABEL), "NONE" if fab_off is None else hex(fab_off)))

# ---- B5: vtable first/second dword sets ----
emit("B5 VTABLE_DWORDS")
first_set = []
second_set = []
for va, off, imm, ln in vtmov_lines:
    d0 = read_u32(imm)
    d1 = read_u32(imm + 4)
    d2 = read_u32(imm + 8)
    emit("B5 VTABLE va=%s imm=%s d0=%s d1=%s d2=%s" % (
        hex(va), hex(imm),
        "NONE" if d0 is None else hex(d0),
        "NONE" if d1 is None else hex(d1),
        "NONE" if d2 is None else hex(d2)))
    if d0 is not None:
        first_set.append(d0)
    if d1 is not None:
        second_set.append(d1)
emit("B5 FIRST_SET_SORTED %s" % ",".join(hex(x) for x in sorted(first_set)))
emit("B5 SECOND_SET_SORTED %s" % ",".join(hex(x) for x in sorted(second_set)))
emit("B5 FIRST_DISTINCT6 %s distinct=%d" % (len(set(first_set)) == 6, len(set(first_set))))
emit("B5 SECOND_DISTINCT6 %s distinct=%d" % (len(set(second_set)) == 6, len(set(second_set))))

# negative control: fabricated vtable no mov store in window
fab_vt_in_window = [x for x in vtmov_lines if x[2] == FAB_VT]
emit("B5 NEGCTRL FAB_VT %s window_mov_stores=%d" % (hex(FAB_VT), len(fab_vt_in_window)))

# ---- B6: E8 call counts ----
emit("B6 CALL_COUNTS")
for t in CALL_TARGETS:
    lst = call_lines[t]
    emit("B6 TARGET %s count=%d exact6=%s" % (hex(t), len(lst), len(lst) == 6))
    for va, ln in lst:
        emit("B6 CALL va=%s line=%s" % (hex(va), ln))
emit("B6 NEGCTRL FAB_CALL_TARGET %s corpus_E8_edges=%d" % (hex(FAB_CALL), e8_fab))

# ---- B7 verdict and assertions ----
pos = []
neg = []
if len(lits) == 6 and lit_desc:
    pos.append("six_push_literals_strict_descending")
if len(imms) == 6 and imm_desc:
    pos.append("six_vtable_stores_strict_descending")
if len(set(first_set)) == 6 and len(set(second_set)) == 6:
    pos.append("vtable_first_and_second_dword_sets_distinct")
if all(len(call_lines[t]) == 6 for t in CALL_TARGETS):
    pos.append("three_call_targets_each_exactly_six")
if len(lits) == 6 and len(imms) == 6:
    pos.append("label_vtable_count_equal_six")
neg.append("fab_literal_0x12345678_no_PE_mapping=%s" % (fab_off is None))
neg.append("fab_vtable_0x7eeec0_no_window_mov_store=%s" % (len(fab_vt_in_window) == 0))
neg.append("fab_call_target_0x5d7591_zero_corpus_E8=%s" % (e8_fab == 0))

h1 = (len(lits) == 6 and lit_desc and len(imms) == 6 and imm_desc
      and len(set(first_set)) == 6 and len(set(second_set)) == 6
      and all(len(call_lines[t]) == 6 for t in CALL_TARGETS))
verdict = "H1" if h1 else "H2"
# If any evidence is missing/incomplete rather than contradicting, mark UNRESOLVED
if (len(lits) != 6 or len(imms) != 6 or any(d is None for d in first_set) or any(d is None for d in second_set)):
    verdict = "UNRESOLVED"
emit("B7 POSITIVE_ASSERTIONS %s" % ",".join(pos))
emit("B7 NEGATIVE_CONTROLS %s" % ",".join(neg))
emit("B7 VERDICT %s" % verdict)
emit("B7 NOTE correspondence is positional: each triple in descending VA order pairs the Nth descending push literal with the Nth descending vtable store")

# ---- self tests ----
emit("SELFTEST push_count_eq6 %s" % (len(lits) == 6))
emit("SELFTEST imm_count_eq6 %s" % (len(imms) == 6))
emit("SELFTEST push_desc %s" % lit_desc)
emit("SELFTEST imm_desc %s" % imm_desc)
emit("SELFTEST positive_count %d" % len(pos))
emit("SELFTEST negative_count %d" % len(neg))

# ---- sha256 of this script and of the evidence body (= stdout evidence) ----
script_sha = sha256_file(__file__)
body_text = "\n".join(out) + "\n"
body_sha = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
# SHA256_STDOUT is defined as the sha256 of the evidence body only, i.e. all
# emitted lines before the hash footer. This is self-consistent and verifiable
# by hashing the prefix of cardB.txt before the SHA256_SCRIPT line.
final_text = (
    "SHA256_SCRIPT %s\n" % script_sha +
    "SHA256_STDOUT %s\n" % body_sha +
    "DONE\n"
)
sys.stdout.write(final_text)
with open(os.path.join(WORK, "_r295/round4/b/cardB.txt"), "w", encoding="utf-8", newline="\n") as f:
    f.write(body_text + final_text)
