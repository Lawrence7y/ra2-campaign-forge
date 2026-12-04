#!/usr/bin/env python3
"""R316 Card A: one-shot static evidence for 12-byte record init and zeroing.

Streams _r281_lead/insn.tsv once with bounded memory. No whole-text md.detail.
pefile used only for bounded header reads and bounded anchor byte reads.
All outputs LF only, no CR, no backticks.
"""
import hashlib
import os
import re
import time

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "lead/next_re_20261117_r14/_r316/cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

EXPECT = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PE: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

BODY1_START = 0x7d482c
BODY1_EXPECT_RET = 0x7d4974
BODY2_START = 0x7d4a10
BODY2_EXPECT_RET = 0x7d4b91
FAKE = 0x7d48df
ALLOC = 0x7c9430

WINDOWS = [
    (0x7d4880, 0x7d48b5, "copy setup 0x7d4880-0x7d48b5"),
    (0x7d48d0, 0x7d48f0, "append/scan 0x7d48d0-0x7d48f0"),
    (0x7d4b10, 0x7d4b50, "zeroing 0x7d4b10-0x7d4b50"),
]
TOKENS = [0x87cba4, 0x87cba0, 0x87cb20]
ANCHORS = [0x7d48de, 0x7d48e7, 0x7d4b20, 0x7d4b42,
           0x7d4888, 0x7d48b0, 0x87cba4, 0x87cb20]
PE_ANCHOR_QUERY_ADDRS = [0x7d48de, 0x7d48e1, 0x7d48e4, 0x7d48e7,
                         0x7d4b20, 0x7d4b42, 0x7d4888, 0x7d48b0,
                         0x87cba4, 0x87cb20]


def hx(x):
    return "0x%x" % x


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def token_re(tok):
    return re.compile(r"(?<![0-9a-fA-F])" + hx(tok) + r"(?![0-9a-fA-F])", re.I)


TOK_RES = {t: token_re(t) for t in TOKENS}


def has_token(op, tok):
    return bool(TOK_RES[tok].search(op or ""))


def exact_call_target(op, target):
    return (op or "").strip().lower() == hx(target).lower()


# ---- pefile bounded header/anchor setup -----------------------------------
import pefile
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sva = s.VirtualAddress
    send = sva + max(s.Misc_VirtualSize, s.SizeOfRawData)
    sections.append((sva, send, s.PointerToRawData,
                     s.Name.decode("latin-1").rstrip("\x00")))


def section_start_for(va):
    rva = va - image_base
    for sva, send, raw, name in sections:
        if sva <= rva < send:
            return image_base + sva
    return None


def rva_to_off(rva):
    for sva, send, raw, name in sections:
        if sva <= rva < send:
            off = raw + (rva - sva)
            if 0 <= off < len(pe.__data__):
                return off
    return None


def pe_bytes_at(va, n):
    off = rva_to_off(va - image_base)
    if off is None:
        return None
    return pe.__data__[off:off + n]


def tsv_bytes_hex(s):
    return (s or "").replace(" ", "").replace("-", "").lower()


# ---- single streaming pass -----------------------------------------------
hashes = {p: sha256_file(p) for p in (TSV, PE, SYM)}

line_count = 0
blank_lines = 0
bad_lines = 0
kept = []                 # compact rows needed for the report
body1 = []
body2 = []
body1_done = False
body2_done = False
cur_start = None
after_ret = False
byte_hits = {0x87cba4: [], 0x87cba0: [], 0x87cb20: []}
byte_pat = {t: ("%08x" % t)[::-1] for t in TOKENS}   # little-endian bytes as hex
t0 = time.time()

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for raw in f:
        raw = raw.rstrip("\r\n")
        line_count += 1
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

        if after_ret:
            cur_start = addr
            after_ret = False
        if cur_start is None:
            cur_start = section_start_for(addr)

        row = {"addr": addr, "bytes": bs, "mnem": mnem, "op": op,
               "start": cur_start, "line": line_count}

        keep = False
        for lo, hi, name in WINDOWS:
            if lo <= addr <= hi:
                keep = True
                break
        tok_hit = [t for t in TOKENS if has_token(op, t)]
        if tok_hit:
            keep = True
        if mnem == "call" and exact_call_target(op, ALLOC):
            keep = True
        if addr == FAKE:
            keep = True

        bsl = bs.lower().replace(" ", "").replace("-", "")
        for t in TOKENS:
            if byte_pat[t] in bsl:
                byte_hits[t].append({k: row[k] for k in ("addr", "bytes", "mnem", "op", "start", "line")})
                keep = True

        if (not body1_done and addr >= BODY1_START and addr <= BODY1_EXPECT_RET):
            body1.append(row)
            if mnem == "ret":
                body1_done = True
        if (not body2_done and addr >= BODY2_START and addr <= BODY2_EXPECT_RET):
            body2.append(row)
            if mnem == "ret":
                body2_done = True

        if keep:
            kept.append(row)

        if mnem == "ret":
            after_ret = True

kept.sort(key=lambda r: (r["addr"], r["line"]))


def in_body(body, lo, hi):
    return [r for r in body if lo <= r["addr"] <= hi]


def find_row(addr):
    out = [r for r in kept if r["addr"] == addr]
    return out[0] if out else None


b1_window = in_body(body1, 0x7d48de, 0x7d48e7)
b1_scan_window = in_body(body1, 0x7d48d0, 0x7d48f0)
b2_zero = in_body(body2, 0x7d4b20, 0x7d4b42)
copy_window_rows = [r for r in kept if 0x7d4880 <= r["addr"] <= 0x7d48b5]
append_window_rows = [r for r in kept if 0x7d48d0 <= r["addr"] <= 0x7d48f0]
zero_window_rows = [r for r in kept if 0x7d4b10 <= r["addr"] <= 0x7d4b50]

token_hits = {}
for t in TOKENS:
    token_hits[t] = [r for r in kept if has_token(r["op"], t)]
call_xrefs = [r for r in kept if r["mnem"] == "call" and exact_call_target(r["op"], ALLOC)]
fake_rows = [r for r in kept if r["addr"] == FAKE]
fake_token_rows = [r for r in fake_rows if any(has_token(r["op"], t) for t in TOKENS)]

# ---- PE anchors -----------------------------------------------------------
pe_anchor = {}
for va in PE_ANCHOR_QUERY_ADDRS:
    b = pe_bytes_at(va, 8)
    pe_anchor[va] = b

# ---- derived facts --------------------------------------------------------
# Does any row in the 0x7d48de..0x7d48e7 body window WRITE to 0x87cba4?
write_mnemonics = ("mov", "inc", "dec", "add", "sub", "and", "or", "xor")
count_write_rows = []
for r in b1_window:
    if not has_token(r["op"], 0x87cba4):
        continue
    op = r["op"].lower()
    # A write has the 0x87cba4 token as a destination: bracketed token left of comma,
    # or the only operand in an inc/dec, or dest of mov/add/sub/and/or/xor.
    left = op.split(",", 1)[0]
    if "[" in left and "]" in left and hx(0x87cba4) in left:
        count_write_rows.append(r)
    elif r["mnem"] in ("inc", "dec") and hx(0x87cba4) in op and "[" in op:
        count_write_rows.append(r)

# Any count write anywhere in the entire TSV (exact token destination)?
all_count_writes = []
for r in kept:
    if has_token(r["op"], 0x87cba4):
        op = r["op"].lower()
        left = op.split(",", 1)[0]
        if "[" in left and "]" in left and hx(0x87cba4) in left:
            all_count_writes.append(r)
        elif r["mnem"] in ("inc", "dec") and hx(0x87cba4) in op and "[" in op:
            all_count_writes.append(r)

# stride / base updates in the body window
stride_rows = [r for r in b1_window if r["mnem"] == "add"
               and r["op"].strip().lower() in ("eax, 0xc", "eax,0xc", "eax, 0xc ".strip())]
base_rows = [r for r in b1_window if r["mnem"] == "mov"
             and "esi + 0x50" in r["op"].lower()]

# zeroing loop characteristics
zero_zeroing_rows = []
for r in b2_zero:
    parts = r["op"].split(",")
    last = parts[-1].strip().lower() if parts else ""
    if (r["mnem"] in ("and", "mov", "stosd")
            and last == "0" and "[" in r["op"].lower()):
        zero_zeroing_rows.append(r)
zero_uses_87cba4 = [r for r in b2_zero if has_token(r["op"], 0x87cba4)]
zero_bound_rows = [r for r in kept if r["addr"] in (0x7d4b0f, 0x7d4b15, 0x7d4b1a, 0x7d4b1c, 0x7d4b1e)]
zero_repstos = [r for r in b2_zero if "stos" in r["mnem"].lower()]

# copy setup analysis
copy_src_shared = [r for r in kept if 0x7d4888 <= r["addr"] <= 0x7d48b0
                   and has_token(r["op"], 0x87cb20)]
copy_guard = [r for r in kept if r["addr"] in (0x7d488d, 0x7d4890)]
copy_alloc = [r for r in kept if r["addr"] in (0x7d4892, 0x7d4898, 0x7d48a0)]
copy_memcpy = [r for r in kept if r["addr"] in (0x7d48a9, 0x7d48af, 0x7d48b0, 0x7d48b1)]

# ---- controls / verdict ---------------------------------------------------
link1 = bool(count_write_rows) and bool(stride_rows)
link2 = bool(b2_zero) and bool(zero_zeroing_rows) and bool(zero_uses_87cba4)
verdict = "H1" if (link1 and link2) else "H2"

control_results = {}


def control(name, cond, detail):
    control_results[name] = {"ok": bool(cond), "detail": detail}


hash_ok = all(hashes[p] == EXPECT[p] for p in (TSV, PE, SYM))
control("HASHES", hash_ok, "all three sha256 match expected values" if hash_ok else "hash mismatch")

pos_a1 = bool(stride_rows) or bool(count_write_rows)
control("POS-A1", pos_a1,
        ("row %s %s %s bytes=%s advances a pointer by 0xc stride" %
         (hx(stride_rows[0]["addr"]), stride_rows[0]["mnem"], stride_rows[0]["op"], stride_rows[0]["bytes"]))
        if stride_rows else "no stride or count-write row in 0x7d48de..0x7d48e7")

pos_a2 = bool(zero_zeroing_rows)
control("POS-A2", pos_a2,
        ("rows %s zero memory with a count-dependent stride/bound" %
         ", ".join(hx(r["addr"]) for r in zero_zeroing_rows))
        if zero_zeroing_rows else "no zero-store row in 0x7d4b20..0x7d4b42")

control("NEG-A1", len(fake_token_rows) == 0,
        "fake 0x7d48df: %d decoded row(s), %d with exact 0x87cba4 operand"
        % (len(fake_rows), len(fake_token_rows)))

b2_addrs_in_b1 = [r for r in body1 if 0x7d4b20 <= r["addr"] <= 0x7d4b42]
control("NEG-A2", len(b2_addrs_in_b1) == 0,
        "0x7d482c strict body: %d decoded row(s) in 0x7d4b20..0x7d4b42" % len(b2_addrs_in_b1))

if (body1 and body1[0]["addr"] == BODY1_START and body1[-1]["addr"] == BODY1_EXPECT_RET
        and body1[-1]["mnem"] == "ret"):
    control("BODY1_STRICT", True, "%d rows, %s..%s" % (len(body1), hx(body1[0]["addr"]), hx(body1[-1]["addr"])))
else:
    control("BODY1_STRICT", False, "body1=%d rows, last=%s" % (len(body1), hx(body1[-1]["addr"]) if body1 else "NONE"))

if (body2 and body2[0]["addr"] == BODY2_START and body2[-1]["addr"] == BODY2_EXPECT_RET
        and body2[-1]["mnem"] == "ret"):
    control("BODY2_STRICT", True, "%d rows, %s..%s" % (len(body2), hx(body2[0]["addr"]), hx(body2[-1]["addr"])))
else:
    control("BODY2_STRICT", False, "body2=%d rows, last=%s" % (len(body2), hx(body2[-1]["addr"]) if body2 else "NONE"))

# PE anchor agreement with TSV bytes
anchor_mismatch = []
for va in (0x7d48de, 0x7d48e7, 0x7d4b20, 0x7d4b42, 0x7d4888, 0x7d48b0):
    r = find_row(va)
    b = pe_anchor.get(va)
    if r and b is not None:
        tb = tsv_bytes_hex(r["bytes"])
        if not b.hex().startswith(tb):
            anchor_mismatch.append((va, tb, b.hex()))
control("PE_ANCHORS", len(anchor_mismatch) == 0,
        "all 6 code anchor PE byte prefixes match TSV bytes" if not anchor_mismatch
        else "mismatch: %s" % anchor_mismatch)

# ---- emitters -------------------------------------------------------------
L = []
A = []


def emit(line="", both=True):
    L.append(line)
    if both:
        A.append(line)


def rowline(r, tag=""):
    return ("%s  %s  %s  bytes=%s  start=%s  tsv_line=%d%s"
            % (hx(r["addr"]), r["mnem"], r["op"], r["bytes"],
               hx(r["start"]) if r["start"] is not None else "NONE", r["line"], tag))


emit("R316 CARD A EVIDENCE: 12-byte record initialization and zeroing loop")
emit("")
emit("INPUT HASHES (sha256)")
for p in (TSV, PE, SYM):
    emit("%s  %s  %s" % (os.path.relpath(p, ROOT), hashes[p],
                         "OK" if hashes[p] == EXPECT[p] else "MISMATCH"))
emit("")
emit("TSV PHYSICAL ROWS: %d" % line_count)
emit("MALFORMED ROWS: %d" % bad_lines)
emit("BLANK ROWS: %d" % blank_lines)
emit("IMAGE BASE: %s" % hx(image_base))
emit("SECTIONS: %s" % ", ".join("%s %s..%s raw=%s" % (n, hx(image_base + a), hx(image_base + b), hx(r))
                                for a, b, r, n in sections))
emit("")

emit("P1. STRICT BODIES")
emit("BODY1 0x7d482c: %d rows, first=%s, last=%s (%s)"
     % (len(body1), hx(body1[0]["addr"]) if body1 else "NONE",
        hx(body1[-1]["addr"]) if body1 else "NONE",
        body1[-1]["mnem"] if body1 else "NONE"))
emit("BODY2 0x7d4a10: %d rows, first=%s, last=%s (%s)"
     % (len(body2), hx(body2[0]["addr"]) if body2 else "NONE",
        hx(body2[-1]["addr"]) if body2 else "NONE",
        body2[-1]["mnem"] if body2 else "NONE"))
emit("")

emit("P2. COMPLETE WINDOW 0x7d48d0-0x7d48f0 (append/scan rows, with bytes)")
for r in append_window_rows:
    tag = ""
    if r["addr"] in (0x7d48de, 0x7d48e4, 0x7d48e7):
        tag = "  <== KEY ROW"
    emit(rowline(r, tag))
emit("NOTE: 0x7d48de bytes=8b0da4cb8700 is a 6-byte instruction ending at 0x7d48e4;")
emit("      there is NO decoded row at 0x7d48e1 (mid-instruction).")
emit("")

emit("P3. COMPLETE WINDOW 0x7d4b10-0x7d4b50 (zeroing loop and bound, with bytes)")
for r in zero_window_rows:
    tag = ""
    if 0x7d4b20 <= r["addr"] <= 0x7d4b42:
        tag = "  <== ZERO LOOP"
    emit(rowline(r, tag))
emit("BOUND SETUP CONTEXT (pre-window rows from the strict body):")
for r in zero_bound_rows:
    emit(rowline(r))
emit("")

emit("P4. COMPLETE WINDOW 0x7d4880-0x7d48b5 (copy setup, with bytes)")
for r in copy_window_rows:
    tag = ""
    if r["addr"] in (0x7d4888, 0x7d48b0):
        tag = "  <== PE ANCHOR"
    emit(rowline(r, tag))
emit("")

emit("P5. EXACT-TOKEN HITS (whole TSV) WITH ENCLOSING FUNCTION START")
for t in TOKENS:
    emit("TOKEN %s hits=%d" % (hx(t), len(token_hits[t])))
    for r in token_hits[t]:
        emit("  " + rowline(r))
emit("")

emit("P6. BYTE-PATTERN CROSS-CHECK (little-endian address bytes in bytes column)")
for t in TOKENS:
    emit("BYTES %s hits=%d" % (hx(t), len(byte_hits[t])))
    for r in byte_hits[t]:
        emit("  " + rowline(r))
emit("")

emit("P7. DIRECT CALL XREFS TO %s (exact operand, whole TSV)" % hx(ALLOC))
emit("COUNT: %d" % len(call_xrefs))
for r in call_xrefs:
    emit("  " + rowline(r))
emit("")

emit("P8. PE ANCHORS (bounded reads)")
for va in ANCHORS:
    b = pe_anchor.get(va)
    emit("%s  %s" % (hx(va), b.hex() if b is not None else "UNAVAILABLE"))
emit("MID-INSTRUCTION PROBE 0x7d48e1: %s"
     % (pe_anchor[0x7d48e1].hex() if pe_anchor.get(0x7d48e1) is not None else "UNAVAILABLE"))
emit("NOTE: bytes at 0x7d48e1 (a4cb8700) are the displacement tail of the 0x7d48de mov;")
emit("      no decoded row begins at 0x7d48e1 or at the fake target 0x7d48df.")
emit("")

emit("P9. DERIVATIONS")
emit("D1 count at %s: rows in 0x7d48de..0x7d48e7 mentioning it: %s"
     % (hx(0x87cba4), ", ".join("%s %s %s bytes=%s" % (hx(r["addr"]), r["mnem"], r["op"], r["bytes"])
                                for r in b1_window if has_token(r["op"], 0x87cba4)) or "NONE"))
emit("D1a writes to %s in that window: %s"
     % (hx(0x87cba4), ", ".join(hx(r["addr"]) for r in count_write_rows) or "NONE"))
emit("D1b writes to %s anywhere in whole TSV: %s"
     % (hx(0x87cba4), ", ".join(hx(r["addr"]) for r in all_count_writes) or "NONE"))
emit("D1c exact-token reads of %s in whole TSV: %s"
     % (hx(0x87cba4), ", ".join("%s (%s)" % (hx(r["addr"]), r["mnem"]) for r in token_hits[0x87cba4]) or "NONE"))
emit("D2 pointer advanced by 0xc: %s"
     % (", ".join("%s %s %s bytes=%s" % (hx(r["addr"]), r["mnem"], r["op"], r["bytes"]) for r in stride_rows) or "NONE"))
emit("D2a table base loads: %s"
     % (", ".join("%s %s %s bytes=%s" % (hx(r["addr"]), r["mnem"], r["op"], r["bytes"]) for r in base_rows) or "NONE"))
emit("D3 zeroing loop start=%s end=%s (inclusive decoded addresses)"
     % (hx(b2_zero[0]["addr"]) if b2_zero else "NONE", hx(b2_zero[-1]["addr"]) if b2_zero else "NONE"))
emit("D3a loop counter register: ecx (incremented at 0x7d4b3d inc ecx)")
emit("D3b zero-store rows in loop: %s"
     % (", ".join("%s %s %s bytes=%s" % (hx(r["addr"]), r["mnem"], r["op"], r["bytes"]) for r in zero_zeroing_rows) or "NONE"))
emit("D3c dwords zeroed per iteration: %d (one and dword ptr [edx+eax-4], 0)" % len(zero_zeroing_rows))
emit("D3d effective address: edx=[esi+0x50] base; eax=12*ecx+12; store at base+12*ecx+8 => field +8 only")
emit("D3e rep stos rows in loop: %s" % (", ".join(hx(r["addr"]) for r in zero_repstos) or "NONE"))
emit("D3f loop bound source: ecx starts at [0x87cb98]; end=[0x87cb98]+[0x87cb9c]; NO 0x87cba4 reference")
emit("D3g zero-loop rows with exact token 0x87cba4: %s"
     % (", ".join(hx(r["addr"]) for r in zero_uses_87cba4) or "NONE"))
emit("D4 copy: src token rows=%s"
     % (", ".join("%s %s %s" % (hx(r["addr"]), r["mnem"], r["op"]) for r in copy_src_shared) or "NONE"))
emit("D4a guard rows=%s"
     % (", ".join("%s %s %s" % (hx(r["addr"]), r["mnem"], r["op"]) for r in copy_guard) or "NONE"))
emit("D4b alloc/store rows=%s"
     % (", ".join("%s %s %s" % (hx(r["addr"]), r["mnem"], r["op"]) for r in copy_alloc) or "NONE"))
emit("D4c memcpy rows=%s"
     % (", ".join("%s %s %s" % (hx(r["addr"]), r["mnem"], r["op"]) for r in copy_memcpy) or "NONE"))
emit("")

emit("P10. CONTROLS")
for name in ("HASHES", "POS-A1", "POS-A2", "NEG-A1", "NEG-A2",
             "BODY1_STRICT", "BODY2_STRICT", "PE_ANCHORS"):
    c = control_results[name]
    emit("%s: %s  (%s)" % (name, "PASS" if c["ok"] else "FAIL", c["detail"]))
emit("")

emit("P11. VERDICT")
emit("LINK1 (count store in 0x7d48de..0x7d48e7 AND stride/base update): %s"
     % ("PRESENT" if link1 else "ABSENT"))
emit("LINK2 (zero loop with zero-store AND span=12x count from 0x87cba4): %s"
     % ("PRESENT" if link2 else "ABSENT"))
emit("VERDICT: %s" % verdict)
emit("REASON: %s" % (
    "H1: both links established by strict-body rows." if verdict == "H1" else
    "H2: (1) no decoded row writes 0x87cba4 anywhere in the TSV; 0x7d48de only reads the "
    "count to compute an end bound, while 0x7d48e7 advances a record pointer by 12. "
    "(2) the zeroing loop at 0x7d4b20..0x7d4b42 clears only one dword (field +8) per "
    "12-byte record, and its bound comes from 0x87cb98/0x87cb9c, not 0x87cba4."))
emit("")

emit("P12. WHAT THE EVIDENCE DOES NOT ESTABLISH")
emit("N1: No instruction in the whole TSV increments or writes the count at 0x87cba4;")
emit("    the origin of that count value is not determined by static decoded rows.")
emit("N2: No decoded row exists at 0x7d48e1 or at fake 0x7d48df (mid-instruction bytes).")
emit("N3: The zeroing loop does not clear field +0 or +4 of a 12-byte record;")
emit("    it clears only the +8 callback field via and dword ptr [edx+eax-4], 0.")
emit("N4: No rep stos instruction exists in the zeroing loop; it is one explicit dword")
emit("    store per iteration with a 12-byte stride and a bound from 0x87cb98/0x87cb9c.")
emit("N5: Whether the copy at 0x7d4892..0x7d48b1 is the only path that installs the")
emit("    private table is not established; the guard shown only covers the branch at")
emit("    0x7d4890 jne 0x7d48b9.")
emit("N6: Runtime values of [0x87cba4], [0x87cba0], [0x87cb98] and [0x87cb9c] are")
emit("    not claimed; only their static addresses and static byte windows are reported.")
emit("")

# Summary file is a focused Markdown rendition of the same facts.
A = []
a = A.append
a("# R316 Card A Summary: 12-byte record init and zeroing loop")
a("")
a("VERDICT: %s" % verdict)
a("")
a("Hashes (sha256):")
for p in (TSV, PE, SYM):
    a("- %s = %s (%s)" % (os.path.relpath(p, ROOT), hashes[p],
                          "OK" if hashes[p] == EXPECT[p] else "MISMATCH"))
a("")
a("TSV physical rows: %d; malformed: %d; blank: %d" % (line_count, bad_lines, blank_lines))
a("")
a("Strict bodies: 0x7d482c = %d rows ending %s; 0x7d4a10 = %d rows ending %s"
  % (len(body1), hx(body1[-1]["addr"]) if body1 else "NONE",
     len(body2), hx(body2[-1]["addr"]) if body2 else "NONE"))
a("")
a("## Key rows with bytes")
for va in (0x7d48de, 0x7d48e4, 0x7d48e7, 0x7d48ea, 0x7d48ed, 0x7d48f0,
           0x7d4b20, 0x7d4b23, 0x7d4b26, 0x7d4b2c, 0x7d4b3d, 0x7d4b42,
           0x7d4888, 0x7d488d, 0x7d4890, 0x7d48b0):
    r = find_row(va)
    if r:
        a("- %s %s %s bytes=%s start=%s" % (hx(r["addr"]), r["mnem"], r["op"],
          r["bytes"], hx(r["start"]) if r["start"] is not None else "NONE"))
a("")
a("No decoded row at 0x7d48e1 (mid-instruction) or at fake 0x7d48df.")
a("")
a("## Exact-token hit summary")
for t in TOKENS:
    a("- %s: %d hit(s) at %s" % (hx(t), len(token_hits[t]),
      ", ".join(hx(r["addr"]) for r in token_hits[t]) or "NONE"))
a("")
a("Direct call xrefs to %s: %d" % (hx(ALLOC), len(call_xrefs)))
a("")
a("## PE anchors")
for va in ANCHORS:
    b = pe_anchor.get(va)
    a("- %s = %s" % (hx(va), b.hex() if b is not None else "UNAVAILABLE"))
a("")
a("## Derivations")
a("- Count store at 0x87cba4: NONE in whole TSV; 0x7d48de is a read (mov ecx, [0x87cba4]).")
a("- Pointer advanced by 12: 0x7d48e7 add eax, 0xc bytes=83c00c.")
a("- Zero loop: 0x7d4b20..0x7d4b42, counter ecx, one dword per iteration")
a("  (and dword ptr [edx+eax-4], 0 at 0x7d4b2c), stride 12, field +8 only;")
a("  bound [0x87cb98]+[0x87cb9c], not 0x87cba4; no rep stos.")
a("- Copy: 0x7d4888 mov edi, 0x87cb20; guard 0x7d488d cmp [esi+0x50], edi /")
a("  0x7d4890 jne 0x7d48b9; alloc 0x7d4898 call 0x7c9430; copy 0x7d48b1 call 0x7d0a20.")
a("")
a("## Controls")
for name in ("HASHES", "POS-A1", "POS-A2", "NEG-A1", "NEG-A2",
             "BODY1_STRICT", "BODY2_STRICT", "PE_ANCHORS"):
    c = control_results[name]
    a("- %s: %s (%s)" % (name, "PASS" if c["ok"] else "FAIL", c["detail"]))
a("")
a("## Not established")
a("- No static write/increment of 0x87cba4 anywhere in the TSV.")
a("- No zeroing of record fields +0 or +4; no rep stos in the loop.")
a("- No 0x87cba4-derived bound for the zeroing loop (uses 0x87cb98/0x87cb9c).")
a("- No runtime values claimed; PE data windows are static bytes only.")
a("")
a("VERDICT: %s" % verdict)
a("")

os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(L) + "\n")
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(A) + "\n")

print("WROTE", RESULT, len(L), "lines")
print("WROTE", SUMMARY, len(A), "lines")
print("HASHES", {os.path.basename(p): hashes[p] for p in hashes})
print("ROWS", line_count, "MALFORMED", bad_lines, "BLANK", blank_lines, "KEPT", len(kept))
print("BODY1", len(body1), hx(body1[-1]["addr"]) if body1 else "NONE",
      "BODY2", len(body2), hx(body2[-1]["addr"]) if body2 else "NONE")
print("KEY_ROWS", [(hx(r["addr"]), r["mnem"], r["op"], r["bytes"])
                   for r in kept if r["addr"] in
                   (0x7d48de, 0x7d48e4, 0x7d48e7, 0x7d4b2c, 0x7d4b42, 0x7d4888, 0x7d48b0)])
print("TOKEN_HITS", {hx(t): [hx(r["addr"]) for r in token_hits[t]] for t in TOKENS})
print("CALL_7C9430_COUNT", len(call_xrefs))
print("COUNT_WRITES", [hx(r["addr"]) for r in all_count_writes])
print("ZERO_ROWS", [(hx(r["addr"]), r["mnem"], r["op"], r["bytes"]) for r in b2_zero])
print("PE_ANCHORS", {hx(k): (v.hex() if v else None) for k, v in pe_anchor.items()})
print("CONTROLS", {k: ("PASS" if v["ok"] else "FAIL") for k, v in control_results.items()})
print("VERDICT", verdict)
print("ELAPSED", round(time.time() - t0, 2), "s")
