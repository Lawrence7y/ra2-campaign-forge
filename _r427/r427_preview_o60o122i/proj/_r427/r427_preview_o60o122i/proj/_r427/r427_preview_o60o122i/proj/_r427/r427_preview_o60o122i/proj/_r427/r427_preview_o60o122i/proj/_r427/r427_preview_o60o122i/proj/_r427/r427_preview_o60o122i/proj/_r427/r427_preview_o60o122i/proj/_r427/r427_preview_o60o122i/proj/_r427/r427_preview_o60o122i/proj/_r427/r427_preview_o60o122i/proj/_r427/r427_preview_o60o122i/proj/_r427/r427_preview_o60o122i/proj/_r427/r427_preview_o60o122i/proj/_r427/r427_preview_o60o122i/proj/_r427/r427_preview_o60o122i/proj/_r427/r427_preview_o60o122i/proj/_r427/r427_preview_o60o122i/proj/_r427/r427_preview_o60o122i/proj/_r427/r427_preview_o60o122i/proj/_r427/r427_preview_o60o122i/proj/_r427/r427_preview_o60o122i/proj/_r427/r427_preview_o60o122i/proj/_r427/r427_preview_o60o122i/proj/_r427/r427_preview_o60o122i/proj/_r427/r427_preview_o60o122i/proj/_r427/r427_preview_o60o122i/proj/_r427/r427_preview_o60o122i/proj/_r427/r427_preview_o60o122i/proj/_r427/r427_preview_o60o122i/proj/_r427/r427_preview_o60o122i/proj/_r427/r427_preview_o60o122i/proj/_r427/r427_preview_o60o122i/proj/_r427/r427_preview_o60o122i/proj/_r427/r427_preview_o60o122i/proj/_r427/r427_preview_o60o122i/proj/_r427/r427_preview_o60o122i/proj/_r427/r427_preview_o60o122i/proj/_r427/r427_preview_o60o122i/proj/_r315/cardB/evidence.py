#!/usr/bin/env python3
# R315 Card B: single-invocation static evidence for enclosing function of 0x7d4a7b.
# Streams insn.tsv once with bounded memory; pefile only for bounded anchor reads.
import hashlib
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT = os.path.join(ROOT, "_r315", "cardB", "result.txt")
SUM = os.path.join(ROOT, "_r315", "cardB", "SUMMARY_B.md")

EXPECT = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    EXE: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

# Anchors named by the card; also PE image base and target section mapping.
ANCHORS = [0x7D4A0E, 0x7D4A6E, 0x7D4A75, 0x7D4A7B, 0x7D482C, 0x7D4974, 0x7D140B, 0x87CB20]
WIN_A_LO, WIN_A_HI = 0x7D4A10, 0x7D4B91
WIN_ARG_LO, WIN_ARG_HI = 0x7D4A60, 0x7D4A85
WIN_C_LO, WIN_C_HI = 0x7D482C, 0x7D4974

START_A = 0x7D4A0E
START_C = 0x7D482C
TARGET_A = 0x7D4A7B


def fmt(row):
    a, b, m, o = row
    return "%08x\t%s\t%s\t%s" % (a, b, m, o)


def token_re(hex_addr):
    # exact hex token: not part of a longer hexadecimal literal
    s = "%x" % hex_addr
    return re.compile(r"(?<![0-9a-fA-F])0x" + s + r"(?![0-9a-fA-F])")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def peek_exe(addr, n=16):
    """Bounded RVA->file read via pefile section table; no image is materialized."""
    import pefile
    pe = pefile.PE(EXE, fast_load=True)
    try:
        base = pe.OPTIONAL_HEADER.ImageBase
        rva = addr - base
        section = None
        for s in pe.sections:
            va = s.VirtualAddress
            span = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if va <= rva < va + span:
                section = s
                break
        if section is None:
            return None
        delta = rva - section.VirtualAddress
        if delta >= section.SizeOfRawData:
            return {"rva": rva, "section": section.Name.decode(errors="replace").rstrip("\x00"),
                    "delta": delta, "bytes": None, "note": "delta beyond raw data"}
        with open(EXE, "rb") as f:
            f.seek(section.PointerToRawData + delta)
            data = f.read(min(n, section.SizeOfRawData - delta))
        return {"rva": rva, "section": section.Name.decode(errors="replace").rstrip("\x00"),
                "delta": delta, "bytes": data.hex(), "file_offset": section.PointerToRawData + delta}
    finally:
        pe.close()


hashes = {p: sha256(p) for p in (TSV, EXE, SYM)}

# Single streaming pass. Keep only bounded window buffers and xref/token hit lists.
rows_a = []            # 0x7d4a10..0x7d4b91 inclusive
rows_arg = []          # 0x7d4a60..0x7d4a85 inclusive
rows_c = []            # 0x7d482c..0x7d4974 inclusive
xrefs_a = []           # call 0x7d4a0e rows
tokens_a = []          # exact-token 0x7d4a0e rows
tokens_fake = []       # exact-token 0x7d4a0f rows
all_ret_addresses = [] # bounded: only rets inside windows A/C; global count only

ret_re = re.compile(r"^ret\b")
token_a = token_re(START_A)
token_fake = token_re(0x7D4A0F)

physical_rows = 0
last_addr_in_a = None
first_ret_a = None
first_ret_c = None
with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for line in f:
        physical_rows += 1
        line = line.rstrip("\r\n")
        p = line.split("\t")
        if len(p) != 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        mnemonic = p[2]
        operands = p[3]
        is_ret = bool(ret_re.match(mnemonic))
        if WIN_A_LO <= a <= WIN_A_HI:
            row = (a, p[1], mnemonic, operands)
            rows_a.append(row)
            last_addr_in_a = a
            if WIN_ARG_LO <= a <= WIN_ARG_HI:
                rows_arg.append(row)
            if is_ret and first_ret_a is None:
                first_ret_a = a
        if WIN_C_LO <= a <= WIN_C_HI:
            if WIN_C_LO <= a <= WIN_C_HI:
                rows_c.append((a, p[1], mnemonic, operands))
            if is_ret and first_ret_c is None:
                first_ret_c = a
        if mnemonic == "call" and operands == "0x%x" % START_A:
            xrefs_a.append((a, p[1], mnemonic, operands))
        if token_a.search(operands):
            tokens_a.append((a, p[1], mnemonic, operands))
        if token_fake.search(operands):
            tokens_fake.append((a, p[1], mnemonic, operands))

rows_a.sort()
rows_arg.sort()
rows_c.sort()

# Enclosing function start of each xref: nearest earlier ret row + 1, or section start.
# Second bounded pass only over addresses < min(xrefs), collecting the latest ret seen.
def enclosing_starts(xrefs):
    if not xrefs:
        return []
    max_x = max(r[0] for r in xrefs)
    ret_addrs = []
    with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
        for line in f:
            p = line.rstrip("\r\n").split("\t")
            if len(p) != 4 or not ret_re.match(p[2]):
                continue
            try:
                a = int(p[0], 16)
            except ValueError:
                continue
            if a > max_x:
                break
            ret_addrs.append(a)
    ret_addrs.sort()
    out = []
    import bisect
    for row in xrefs:
        a = row[0]
        idx = bisect.bisect_right(ret_addrs, a - 1) - 1
        start = ret_addrs[idx] + 1 if idx >= 0 else 0x401000
        out.append((row, start, ret_addrs[idx] if idx >= 0 else None))
    return out

xref_context = enclosing_starts(xrefs_a)

# Derived aggregates.
call_140b_A = [r for r in rows_a if r[2] == "call" and r[3] == "0x7d140b"]
call_140b_C = [r for r in rows_c if r[2] == "call" and r[3] == "0x7d140b"]
esi50_A = [r for r in rows_a if re.search(r"\[esi\s*\+\s*0x50\]", r[3], re.I)]
esi50_C = [r for r in rows_c if re.search(r"\[esi\s*\+\s*0x50\]", r[3], re.I)]
call_7d4b92_A = [r for r in rows_a if r[2] == "call" and r[3] == "0x7d4b92"]
call_7d4b92_C = [r for r in rows_c if r[2] == "call" and r[3] == "0x7d4b92"]
target_row_A = [r for r in rows_a if r[0] == TARGET_A]
target_row_C = [r for r in rows_c if r[0] == TARGET_A]
push_esi50_A = [r for r in rows_a if r[2] == "push" and re.search(r"\[esi\s*\+\s*0x50\]", r[3], re.I)]
mov_esi_eax_A = [r for r in rows_a if r[2] == "mov" and r[3].lower().replace(" ", "") == "esi,eax"]

# PE anchor bytes (bounded reads).
anchors_info = []
for addr in ANCHORS:
    info = peek_exe(addr, 16)
    if info is None:
        anchors_info.append("0x%x\tOUT_OF_IMAGE" % addr)
    elif info.get("bytes") is None:
        anchors_info.append("0x%x\trva=0x%x\tsection=%s\tdelta=0x%x\tbytes=NONE (%s)" %
                            (addr, info["rva"], info["section"], info["delta"], info["note"]))
    else:
        anchors_info.append("0x%x\trva=0x%x\tsection=%s\tdelta=0x%x\tfile_offset=0x%x\tbytes=%s" %
                            (addr, info["rva"], info["section"], info["delta"],
                             info["file_offset"], info["bytes"]))

# Controls.
POS_B1 = bool(call_140b_A)
POS_B2 = bool(push_esi50_A) and bool(call_7d4b92_A) and push_esi50_A[0][0] < call_7d4b92_A[0][0]
NEG_B1 = len(tokens_fake) == 0
NEG_B2 = len(target_row_C) == 0
# H1 requires: own TLS accessor call, esi derived from eax, push of [esi+0x50]
# before the call to 0x7d4b92, all inside the strict body with a first ret.
H1 = (POS_B1 and POS_B2 and bool(mov_esi_eax_A) and
      mov_esi_eax_A[0][0] > call_140b_A[0][0] and
      push_esi50_A[0][0] > mov_esi_eax_A[0][0] and
      first_ret_a is not None)
verdict = "H1" if H1 else "H2"

L = []
def add(s=""):
    L.append(s)

add("R315 CARD B STATIC EVIDENCE: enclosing function of 0x7d4a7b")
add("VERDICT: %s" % verdict)
add("")
add("=== CORPUS INTEGRITY ===")
for p in (TSV, EXE, SYM):
    ok = "MATCH" if hashes[p] == EXPECT[p] else "MISMATCH"
    add("%s\t%s\texpected=%s\t%s" % (p, hashes[p], EXPECT[p], ok))
add("physical TSV rows (wc-style line count): %d" % physical_rows)
add("")
add("=== PUBLISHED PREDICATES APPLIED ===")
add("strict body: decoded rows from function start through its first ret inclusive")
add("direct call xref to X: mnemonic exactly call and operand exactly 0xX")
add("enclosing function start: nearest earlier ret row + 1, else section start 0x401000")
add("exact-token hit: operands contain the exact hex token, not a substring")
add("")
add("=== PE ANCHORS (bounded pefile reads) ===")
for s in anchors_info:
    add(s)
add("")
add("=== COMPLETE STRICT BODY OF 0x7d4a0e THROUGH FIRST RET ===")
add("derived start: 0x%x (preceded by ret 4 at 0x7d4a0d); first decoded row: 0x%x" %
    (START_A, rows_a[0][0] if rows_a else 0))
add("first ret of body: %s" % ("0x%x" % first_ret_a if first_ret_a is not None else "NONE"))
add("body row count (decoded rows from 0x%x through first ret inclusive): %d" %
    (rows_a[0][0] if rows_a else START_A, len(rows_a)))
add("last address in body window: %s" % ("0x%x" % last_addr_in_a if last_addr_in_a is not None else "none"))
add("--- rows (address bytes mnemonic operands) ---")
for r in rows_a:
    add(fmt(r))
add("")
add("=== ROWS IN BODY CALLING 0x7d140b ===")
for r in call_140b_A:
    add(fmt(r))
if not call_140b_A:
    add("NONE")
add("")
add("=== ROWS IN BODY READING OR WRITING [esi+0x50] ===")
for r in esi50_A:
    add(fmt(r))
if not esi50_A:
    add("NONE")
add("")
add("=== ROWS IN BODY DERIVING esi FROM RETURN VALUE eax ===")
for r in mov_esi_eax_A:
    add(fmt(r))
if not mov_esi_eax_A:
    add("NONE")
add("")
add("=== COMPLETE ARGUMENT-SETUP WINDOW 0x7d4a60..0x7d4a85 ===")
add("row count: %d" % len(rows_arg))
for r in rows_arg:
    add(fmt(r))
add("")
add("=== ALL DIRECT CALL XREFS TO 0x7d4a0e IN WHOLE TSV ===")
add("count: %d" % len(xrefs_a))
for row, start, prev_ret in xref_context:
    add("xref=%s\tenclosing_start=0x%x\tprevious_ret=%s" %
        (fmt(row), start, ("0x%x" % prev_ret if prev_ret is not None else "none")))
if not xrefs_a:
    add("NONE")
add("")
add("=== ALL EXACT-TOKEN ROWS FOR 0x7d4a0e IN WHOLE TSV ===")
add("count: %d" % len(tokens_a))
for r in tokens_a:
    add(fmt(r))
if not tokens_a:
    add("NONE")
add("")
add("=== COMPARISON WITH 0x7d482c ===")
add("strict-body first ret: %s" % ("0x%x" % first_ret_c if first_ret_c is not None else "NONE"))
add("strict-body row count: %d" % len(rows_c))
add("contains call to 0x7d140b: %s (%d row(s))" %
    ("YES" if call_140b_C else "NO", len(call_140b_C)))
for r in call_140b_C:
    add("  " + fmt(r))
add("contains row with address 0x7d4a7b: %s (%d row(s))" %
    ("YES" if target_row_C else "NO", len(target_row_C)))
for r in target_row_C:
    add("  " + fmt(r))
add("contains call to 0x7d4b92: %s (%d row(s))" %
    ("YES" if call_7d4b92_C else "NO", len(call_7d4b92_C)))
for r in call_7d4b92_C:
    add("  " + fmt(r))
add("rows reading/writing [esi+0x50] in 0x7d482c body: %d" % len(esi50_C))
for r in esi50_C:
    add("  " + fmt(r))
separate = bool(first_ret_a is not None and first_ret_c is not None and
                first_ret_c < min(r[0] for r in rows_a))
add("are 0x7d4a0e and 0x7d482c separate strict bodies under the predicate: %s" %
    ("YES" if separate else "NO"))
add("body boundary: 0x7d482c first ret 0x%x; 0x7d4a0e first decoded row 0x%x" %
    (first_ret_c if first_ret_c is not None else 0,
     rows_a[0][0] if rows_a else 0))
add("")
add("=== CONTROLS ===")
add("POS-B1: %s - %s" %
    ("PASS" if POS_B1 else "FAIL",
     "; ".join(fmt(r) for r in call_140b_A) if call_140b_A else
     "no decoded call row to 0x7d140b in 0x7d4a0e strict body"))
add("POS-B2: %s - %s" %
    ("PASS" if POS_B2 else "FAIL",
     "push=%s ; call=%s" %
     (fmt(push_esi50_A[0]) if push_esi50_A else "NONE",
      fmt(call_7d4b92_A[0]) if call_7d4b92_A else "NONE")))
add("NEG-B1: %s - fake start 0x7d4a0f exact-token call xrefs=%d; fake exact-token rows=%d" %
    ("PASS" if NEG_B1 else "FAIL",
     len([r for r in xrefs_a if r[3] == "0x7d4a0f"]), len(tokens_fake)))
add("NEG-B2: %s - 0x7d482c body (end 0x%x) rows at 0x7d4a7b=%d" %
    ("PASS" if NEG_B2 else "FAIL",
     first_ret_c if first_ret_c is not None else 0, len(target_row_C)))
add("")
add("=== WHAT THIS EVIDENCE DOES NOT ESTABLISH ===")
add("- No runtime values: the actual pointer stored in [esi+0x50], the identity of the table,")
add("  and whether the pushed table was allocated or mutated at runtime are not established.")
add("- No dynamic call trace: that control actually reaches 0x7d4a6e or that the call at")
add("  0x7d4a7b executes with this object is not established; only static decode is reported.")
add("- No semantic proof that the accessor 0x7d140b returns a TLS object beyond the decoded")
add("  call and the subsequent mov esi,eax; symbol names are not inferred from this evidence.")
add("- No xref to 0x7d4a0e was found by the published predicate; how this function is entered")
add("  (direct call, indirect call, or jump table) is not established by exact-token scanning.")
add("- The copied-on-write characterization is a static interpretation; whether it is the")
add("  intended design or a patch artifact is not established by bytes alone.")
add("")
add("VERDICT: %s" % verdict)

text = "\n".join(L) + "\n"
text = text.replace("\r", "")
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)
with open(SUM, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)

print("WROTE", OUT, len(text.encode("utf-8")), "bytes")
print("WROTE", SUM, len(text.encode("utf-8")), "bytes")
print("VERDICT", verdict)
print("HASHES", " ".join("%s=%s" % (os.path.basename(p), hashes[p]) for p in (TSV, EXE, SYM)))
print("ROWS", physical_rows)
print("BODY_A rows=%d first_ret=%s args=%d" %
      (len(rows_a), ("0x%x" % first_ret_a if first_ret_a else "none"), len(rows_arg)))
print("CALL_140B_A=%d ESI50_A=%d PUSH_ESI50_A=%d MOV_ESI_EAX=%d CALL_4B92_A=%d" %
      (len(call_140b_A), len(esi50_A), len(push_esi50_A), len(mov_esi_eax_A), len(call_7d4b92_A)))
print("XREFS_A=%d TOKENS_A=%d TOKENS_FAKE=%d" % (len(xrefs_a), len(tokens_a), len(tokens_fake)))
print("BODY_C rows=%d first_ret=%s call_140b=%d target_row=%d call_4b92=%d" %
      (len(rows_c), ("0x%x" % first_ret_c if first_ret_c else "none"),
       len(call_140b_C), len(target_row_C), len(call_7d4b92_C)))
print("CONTROLS POS-B1=%s POS-B2=%s NEG-B1=%s NEG-B2=%s" %
      ("PASS" if POS_B1 else "FAIL", "PASS" if POS_B2 else "FAIL",
       "PASS" if NEG_B1 else "FAIL", "PASS" if NEG_B2 else "FAIL"))
print("ANCHORS", " | ".join(anchors_info))
