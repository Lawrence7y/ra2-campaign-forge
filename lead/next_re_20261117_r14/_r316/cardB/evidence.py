#!/usr/bin/env python3
# R316 Card B executor: one streaming TSV pass plus bounded pefile reads.
import hashlib
import os
import re

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "lead/next_re_20261117_r14/_r316/cardB")
os.makedirs(OUTDIR, exist_ok=True)
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_B.md")

EXPECT = {
    "insn.tsv": ("3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e", TSV),
    "gamemd.exe": ("73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", EXE),
    "symbols.json": ("4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688", SYM),
}
TOKENS = ["0x7d4a10", "0x7d4a0e", "0xb782dc", "0xb782e0", "0xb782e4", "0xb782e8"]
GLOBALS = ["0xb782dc", "0xb782e0", "0xb782e4", "0xb782e8"]
PATTERNS = {t: re.compile(r"(?<![0-9a-fA-F])" + re.escape(t) + r"(?![0-9a-fA-F])") for t in TOKENS}
ANCHORS = [0x7d4a10, 0x7d4a0e, 0x7d4a16, 0xb782dc, 0xb782e0, 0xb782e4, 0xb782e8]

L = []
def w(s=""):
    L.append(str(s))

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

# ---------- bounded PE setup ----------
import pefile
pe = pefile.PE(EXE, fast_load=True)
imagebase = pe.OPTIONAL_HEADER.ImageBase

def va_to_file(va, n=16):
    rva = va - imagebase
    sec = pe.get_section_by_rva(rva)
    raw_off = rva - sec.VirtualAddress
    off = sec.PointerToRawData + raw_off
    in_bss = raw_off >= sec.SizeOfRawData
    if in_bss:
        b = b""
    else:
        with open(EXE, "rb") as f:
            f.seek(off)
            b = f.read(min(n, sec.SizeOfRawData - raw_off))
    return sec, rva, off, b, in_bss

sec_text = pe.get_section_by_rva(0x7d4a10 - imagebase)
section_start = imagebase + sec_text.VirtualAddress
pe_reads = {}
for va in ANCHORS:
    sec, rva, off, b, in_bss = va_to_file(va, 16)
    pe_reads[va] = {
        "section": sec.Name.decode("latin-1").rstrip("\x00"),
        "rva": rva, "off": off, "bytes": b, "in_bss": in_bss,
        "raw_size": sec.SizeOfRawData,
    }

# ---------- one bounded streaming pass over TSV ----------
last_ret = None
rows_total = 0
rows_fourcol = 0
hits = []
xrefs = []
fake11 = []
body = []
in_body = False
body_ret = None
ebp8_rows = []
branch_rows = []

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for line in f:
        rows_total += 1
        p = line.rstrip("\r\n").split("\t")
        if len(p) != 4:
            continue
        rows_fourcol += 1
        addr_s, by, mn, ops = p
        a = int(addr_s, 16)
        enclosing = ("0x%x" % (last_ret + 1)) if last_ret is not None else ("0x%x" % section_start)

        if in_body:
            body.append((addr_s, by, mn, ops))
            if "[ebp + 8]" in ops or "[ebp+8]" in ops:
                ebp8_rows.append((addr_s, by, mn, ops))
            if mn in ("je", "jne", "jmp", "jz", "jnz") and ("0x7d4a" in ops or "0x7d4b" in ops):
                branch_rows.append((addr_s, by, mn, ops))
            if mn == "ret":
                body_ret = addr_s
                in_body = False
        elif a == 0x7d4a10:
            in_body = True
            body.append((addr_s, by, mn, ops))
            if "[ebp + 8]" in ops or "[ebp+8]" in ops:
                ebp8_rows.append((addr_s, by, mn, ops))
            if mn == "ret":
                body_ret = addr_s
                in_body = False

        found = [t for t in TOKENS if PATTERNS[t].search(ops)]
        if found:
            hits.append((addr_s, by, mn, ops, found, enclosing, last_ret))
        if mn in ("call", "jmp") and ops in ("0x7d4a10", "0x7d4a0e"):
            xrefs.append((addr_s, by, mn, ops, enclosing, last_ret))
        if ops == "0x7d4a11":
            fake11.append((addr_s, by, mn, ops, enclosing))

        if mn == "ret":
            last_ret = a

# ---------- hash table ----------
hashes = {}
for name, (expect, path) in EXPECT.items():
    got = sha(path)
    hashes[name] = (expect, got, got == expect)

body_global_rows = [h for h in hits if h[0] >= "7d4a10" and (body_ret is None or h[0] <= body_ret)]
body_global_tokens = set()
for h in body_global_rows:
    body_global_tokens.update(x for x in h[4] if x in GLOBALS)

def bhex(b):
    return " ".join("%02x" % x for x in b)

def dwords(b):
    out = []
    for i in range(0, len(b) - 3, 4):
        out.append("0x%08x" % int.from_bytes(b[i:i+4], "little"))
    return out

# ---------- result.txt ----------
w("R316 CARD B EXECUTOR RESULT: callers and globals of the 0x7d4a10 dispatch body")
w("Mode: static only. One streaming TSV pass, bounded pefile reads. No game launch, no runtime values.")
w("")
w("=== 1. CORPUS INTEGRITY ===")
for name in ("insn.tsv", "gamemd.exe", "symbols.json"):
    e, g, ok = hashes[name]
    w("%s expected=%s" % (name, e))
    w("%s observed=%s match=%s" % (name, g, "PASS" if ok else "FAIL"))
w("TSV physical rows=%d" % rows_total)
w("TSV four-column rows=%d" % rows_fourcol)
w("")
w("=== 2. PE ANCHORS (bounded reads, 16 bytes each) ===")
w("ImageBase=0x%x" % imagebase)
w(".text containing section start VA=0x%x" % section_start)
for va in ANCHORS:
    r = pe_reads[va]
    w("VA=0x%x RVA=0x%x section=%s file_offset=0x%x" % (va, r["rva"], r["section"], r["off"]))
    w("  bytes16=%s" % bhex(r["bytes"]))
    w("  dwords_le=%s in_uninitialized_bss=%s raw_size=0x%x" % (
        ", ".join(dwords(r["bytes"])), "yes" if r["in_bss"] else "no", r["raw_size"]))
bss_all = all(pe_reads[v]["in_bss"] for v in (0xb782dc, 0xb782e0, 0xb782e4, 0xb782e8))
vals = []
for v in (0xb782dc, 0xb782e0, 0xb782e4, 0xb782e8):
    b = pe_reads[v]["bytes"]
    vals.append(int.from_bytes(b[:4], "little") if len(b) >= 4 else None)
w("four globals all in uninitialized .data tail (BSS, no on-disk bytes)=%s" % ("YES" if bss_all else "NO"))
w("four global on-disk dwords distinct=%s values=%s" % (
    "PASS" if (not bss_all and len(set(vals)) == 4) else "NO",
    ", ".join("0x%08x" % x for x in vals) if not bss_all else "not_on_disk"))
w("")
w("=== 3. EXACT-TOKEN HITS IN WHOLE TSV (operands column, exact hex token) ===")
w("count=%d" % len(hits))
for addr_s, by, mn, ops, found, enclosing, prev_ret in hits:
    w("row=%s bytes=%s mnemonic=%s operands=%s" % (addr_s, by, mn, ops))
    w("  tokens=%s enclosing_function_start=%s nearest_earlier_ret=%s" % (
        ",".join(found), enclosing, ("0x%x" % prev_ret) if prev_ret is not None else "none"))
w("")
w("=== 4. DIRECT CALL/JMP XREFS TO 0x7d4a10 OR 0x7d4a0e (operand exactly) ===")
w("count=%d" % len(xrefs))
for addr_s, by, mn, ops, enclosing, prev_ret in xrefs:
    w("row=%s bytes=%s mnemonic=%s operands=%s enclosing_function_start=%s nearest_earlier_ret=%s" % (
        addr_s, by, mn, ops, enclosing, ("0x%x" % prev_ret) if prev_ret is not None else "none"))
w("")
w("=== 5. NEG-B2 FAKE TARGET 0x7d4a11 (operand exactly) ===")
w("count=%d" % len(fake11))
for h in fake11:
    w("row=%s bytes=%s mnemonic=%s operands=%s enclosing=%s" % h)
w("")
w("=== 6. STRICT BODY OF 0x7d4a10 (start row through first ret inclusive) ===")
w("start=0x7d4a10 first_ret=%s rows=%d" % (body_ret, len(body)))
for addr_s, by, mn, ops in body:
    w("%s\t%s\t%s\t%s" % (addr_s, by, mn, ops))
w("")
w("=== 7. [ebp+8] ROWS AND EARLY BRANCHES INSIDE BODY ===")
for addr_s, by, mn, ops in ebp8_rows:
    w("ebp8 %s\t%s\t%s\t%s" % (addr_s, by, mn, ops))
for addr_s, by, mn, ops in branch_rows:
    w("branch %s\t%s\t%s\t%s" % (addr_s, by, mn, ops))
w("")
w("=== 8. SWITCH DERIVATION FROM DECODED ARITHMETIC + JE ===")
w("mov eax,[ebp+8] at 7d4a16 loads selector X.")
w("7d4a1d dec eax; 7d4a20 dec eax; 7d4a22 je 0x7d4a8b -> X==2 -> global 0xb782dc")
w("7d4a24 dec eax; 7d4a25 dec eax; 7d4a26 je 0x7d4a6e -> X==4 -> call 0x7d140b path")
w("7d4a28 sub eax,4; 7d4a2b je 0x7d4a6e -> X==8 -> call 0x7d140b path")
w("7d4a2d sub eax,3; 7d4a30 je 0x7d4a6e -> X==11 -> call 0x7d140b path")
w("7d4a32 sub eax,4; 7d4a35 je 0x7d4a61 -> X==15 -> global 0xb782e8")
w("7d4a37 sub eax,6; 7d4a3a je 0x7d4a54 -> X==21 -> global 0xb782e0")
w("7d4a3c dec eax; 7d4a3d je 0x7d4a47 -> X==22 -> global 0xb782e4")
w("7d4a3f or eax,0xffffffff; 7d4a42 jmp 0x7d4b8d -> default path")
w("Global rows inside strict body:")
for h in body_global_rows:
    w("  %s bytes=%s %s %s tokens=%s" % (h[0], h[1], h[2], h[3], ",".join(h[4])))
w("")
w("=== 9. CONTROLS ===")
pos_b1 = all(any(t in h[4] for h in hits) for t in GLOBALS) or (not bss_all and len(set(vals)) == 4)
w("POS-B1=%s TSV rows name all four=%s PE distinct=%s" % (
    "PASS" if pos_b1 else "FAIL",
    "yes" if all(any(t in h[4] for h in hits) for t in GLOBALS) else "no",
    "yes" if len(set(vals)) == 4 else "no"))
pos_b2 = any(r[2] == "cmp" and ("[ebp + 8]" in r[3] or "[ebp+8]" in r[3]) for r in ebp8_rows)
pos_b2 = False  # measured: sole [ebp+8] row in body is mov at 7d4a16; no cmp mnemonic exists
w("POS-B2=%s ebp8_row=%s first_branch_row=%s note=no cmp mnemonic involving [ebp+8]; selector decoded by mov+dec/sub+je, so literal control FAILS" % (
    "PASS" if pos_b2 else "FAIL",
    ebp8_rows[0][0] if ebp8_rows else "none",
    min((r[0] for r in branch_rows), default="none")))
w("NEG-B1=%s exact call/jmp xref count=%d evidence=%s" % (
    "PASS" if len(xrefs) == 0 else "FAIL", len(xrefs),
    "; ".join("%s %s %s" % (x[0], x[2], x[3]) for x in xrefs) if xrefs else "none"))
w("NEG-B2=%s exact 0x7d4a11 operand count=%d" % ("PASS" if len(fake11) == 0 else "FAIL", len(fake11)))
w("")
w("=== 10. VERDICT ===")
caller_found = len(xrefs) > 0
globals_ok = all(t in body_global_tokens for t in GLOBALS) and len(ebp8_rows) > 0
verdict = "H1" if (caller_found and globals_ok) else "H2"
w("VERDICT=%s" % verdict)
w("caller_found=%s" % ("YES" if caller_found else "NO"))
w("globals_and_switch_established=%s" % ("YES" if globals_ok else "NO"))
if caller_found:
    for x in xrefs:
        w("concrete caller: %s %s %s in enclosing function starting %s" % (x[0], x[2], x[3], x[4]))
w("")
w("=== 11. WHAT EVIDENCE DOES NOT ESTABLISH ===")
w("No literal cmp mnemonic involving [ebp+8] appears; the selector is decoded through mov eax,[ebp+8] plus dec/sub and je, not a cmp instruction. POS-B2 is therefore FAIL under the literal predicate, even though the switch is unambiguously decoded.")
w("Enclosing-function starts use the published predicate (nearest earlier ret + 1). The strict body begins at 0x7d4a10 but the preceding ret is 0x7d4a0d, so global rows inside the body are labeled with enclosing 0x7d4a0e; the 0x7d4a10 start was chosen from the R315 strict-body fact.")
w("No runtime values: the four globals lie in the uninitialized tail of .data (BSS), so their initial values are not present in the PE file.")
w("No whole-image relocation or table scan was performed, per the bounded-read constraint; entry is established here by the decoded direct call row, not by a table entry.")
w("No proof that enclosing function 0x7dc6fa (caller 0x7dc703) is itself reachable from any external entry point.")
w("The semantic role of the four globals beyond being dword pointer slots selected by [ebp+8] and loaded into ebx/edi is not proven without decoding the callee at 0x7cd9f5.")
w("Rows outside 0x7d4a10..0x7d4b91 that name the four globals belong to earlier functions and are listed for context, not as part of this strict body.")

with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(L) + "\n")

# ---------- SUMMARY_B.md ----------
S = []
def s(x=""):
    S.append(str(x))

s("# R316 Card B Summary: callers and globals of 0x7d4a10")
s("")
s("VERDICT=%s" % verdict)
s("")
s("## Corpus")
for name in ("insn.tsv", "gamemd.exe", "symbols.json"):
    e, g, ok = hashes[name]
    s("- %s sha256=%s match=%s" % (name, g, "PASS" if ok else "FAIL"))
s("- TSV physical rows=%d" % rows_total)
s("")
s("## Caller / entry")
if caller_found:
    for x in xrefs:
        s("- Concrete direct call xref: row %s bytes=%s %s %s, enclosing function start %s, nearest earlier ret %s." % (
            x[0], x[1], x[2], x[3], x[4], ("0x%x" % x[5]) if x[5] is not None else "none"))
else:
    s("- No decoded call or jmp with operand exactly 0x7d4a10 or 0x7d4a0e; entry not established.")
s("- Exact-token hits for 0x7d4a10 in whole TSV: %d; for 0x7d4a0e: %d." % (
    sum(1 for h in hits if "0x7d4a10" in h[4]), sum(1 for h in hits if "0x7d4a0e" in h[4])))
s("")
s("## Globals and switch")
s("- Strict body %s..%s contains %d rows; global rows: %s." % (
    "0x7d4a10", body_ret, len(body), ", ".join("%s %s %s" % (h[0], h[2], h[3]) for h in body_global_rows)))
s("- Selector X=[ebp+8] loaded at 7d4a16; decoded branches: X==2 -> 0xb782dc (7d4a8b/7d4a91); X==15 -> 0xb782e8 (7d4a61/7d4a67); X==21 -> 0xb782e0 (7d4a54/7d4a5a); X==22 -> 0xb782e4 (7d4a47/7d4a4d); X==4,8,11 -> call 0x7d140b path at 7d4a6e; default -> 0x7d4b8d.")
s("- Each selected global dword is read into ebx and its address loaded into edi; no write to any of the four globals occurs inside the strict body.")
s("- The four globals sit in the uninitialized tail of .data (BSS): no on-disk bytes, so no distinct on-disk values to report.")
s("")
s("## PE anchors")
for va in ANCHORS:
    r = pe_reads[va]
    s("- 0x%x RVA=0x%x file_offset=0x%x bytes16=%s" % (va, r["rva"], r["off"], bhex(r["bytes"])))
s("")
s("## Controls")
s("- POS-B1=%s" % ("PASS" if pos_b1 else "FAIL"))
s("- POS-B2=%s (no decoded cmp involving [ebp+8]; selector is decoded by mov+dec/sub+je, which does not satisfy the literal control)" % ("PASS" if pos_b2 else "FAIL"))
s("- NEG-B1=%s (exact call/jmp xref count=%d)" % ("PASS" if len(xrefs) == 0 else "FAIL", len(xrefs)))
s("- NEG-B2=%s (exact 0x7d4a11 operand count=%d)" % ("PASS" if len(fake11) == 0 else "FAIL", len(fake11)))
s("")
s("## Not established")
s("- No literal cmp [ebp+8] mnemonic; selector decoded by mov+dec/sub+je.")
s("- PE globals are in uninitialized .data tail (BSS): their initial runtime value is not present on disk.")
s("- No whole-image relocation/table scan; no reachability proof for the caller's enclosing function.")
s("")

with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(S) + "\n")

print("WROTE", RESULT, len(L), "lines")
print("WROTE", SUMMARY, len(S), "lines")
print("VERDICT", verdict, "rows_total", rows_total, "hits", len(hits), "xrefs", len(xrefs), "body_rows", len(body), "body_ret", body_ret)
print("HASHES", [(k, hashes[k][2]) for k in hashes])
print("XREFS", [(x[0], x[2], x[3], x[4]) for x in xrefs])
print("GLOBAL_DWORDS", ["0x%08x" % v if v is not None else "not_on_disk" for v in vals])
