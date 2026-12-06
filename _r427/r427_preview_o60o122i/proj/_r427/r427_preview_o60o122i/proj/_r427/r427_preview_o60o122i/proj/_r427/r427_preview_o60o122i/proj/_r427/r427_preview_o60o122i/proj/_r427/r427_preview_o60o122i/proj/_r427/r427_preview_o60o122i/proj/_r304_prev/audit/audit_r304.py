#!/usr/bin/env python3
# R304 AUDIT: read-only cross-family audit of cardA and cardB.
# Single pass over the TSV; PE accessed only via small random reads.
# No capstone. No gamemd.exe execution. No writes outside _r304/audit/.
import hashlib
import os
import re
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
CARDA = os.path.join(ROOT, "_r304", "cardA")
CARDB = os.path.join(ROOT, "_r304", "cardB")
OUTDIR = os.path.join(ROOT, "_r304", "audit")

EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
CALLER_STARTS = [0x7C9745, 0x7DAABA, 0x7DAAE2]
B_CALL_SITE = 0x7CFBDF
IMM3F8 = re.compile(r"(?<![0-9a-fA-F])0x3f8(?![0-9a-fA-F])", re.I)

results = []


def rec(label, ok, detail):
    results.append((label, "PASS" if ok else "FAIL", detail))
    print("%s %s %s" % (label, "PASS" if ok else "FAIL", detail))


# ---------- PE section map ----------
fh = open(PE, "rb")
head = fh.read(0x400)
lfanew = struct.unpack_from("<I", head, 0x3C)[0]
assert head[lfanew:lfanew + 4] == b"PE\0\0"
nsec = struct.unpack_from("<H", head, lfanew + 6)[0]
optsz = struct.unpack_from("<H", head, lfanew + 20)[0]
opt = lfanew + 24
magic = struct.unpack_from("<H", head, opt)[0]
imagebase = struct.unpack_from("<I", head, opt + 28)[0]
secbase = opt + optsz
sections = []
for i in range(nsec):
    o = secbase + i * 40
    name = head[o:o + 8].rstrip(b"\0").decode("latin1")
    vsize = struct.unpack_from("<I", head, o + 8)[0]
    vaddr = struct.unpack_from("<I", head, o + 12)[0]
    rsize = struct.unpack_from("<I", head, o + 16)[0]
    raddr = struct.unpack_from("<I", head, o + 20)[0]
    sections.append((name, vaddr, vsize, raddr, rsize))


def va_bytes(va, n):
    rva = va - imagebase
    for name, vaddr, vsize, raddr, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            fh.seek(raddr + (rva - vaddr))
            return fh.read(n)
    return b""


print("PE_IMAGE_BASE 0x%x PE_SECTIONS %s" % (imagebase, " ".join(
    "%s:v%x/%x" % (s[0], s[1], s[4]) for s in sections)))
print()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


# ---------- single streaming TSV pass ----------
tsv_h = hashlib.sha256()
rows = 0
call_rows = 0
byte_direct = {}          # target -> list of (addr, bytes)
text_direct = {}          # target -> list of (addr, ops)
operand_refs_7cfe1c = []
operand_refs_7cf769 = 0
operand_refs_7d0f46 = 0
imm3f8_total = 0
amp87c584_total = 0
needed = set([0x7CF768, 0x7CF769, 0x7D0F45, 0x7D0F46, 0x7CFE1C, 0x7CFE1D,
              B_CALL_SITE] + CALLER_STARTS)
last40 = []
snap40 = []
snap30 = {}
snap200 = {}
win_sites = dict((s, []) for s in CALLER_STARTS)
pred_row = None
setter_row = None
rows_between = None
cmp875_at = None
idx = 0

with open(TSV, "rb") as f:
    for raw in f:
        tsv_h.update(raw)
        rows += 1
        idx += 1
        text = raw.decode("utf-8", "replace").rstrip("\r\n")
        parts = text.split("\t")
        if len(parts) < 4:
            last40.append(None)
            continue
        addr = int(parts[0], 16)
        rawhex = parts[1]
        mnem = parts[2].strip().lower()
        ops = parts[3]

        last40.append((addr, rawhex, mnem, ops))
        if len(last40) > 200:
            del last40[0]

        if addr == 0x7CF767:
            pred_row = (addr, rawhex, mnem, ops)
        if addr == 0x7CF768:
            setter_row = (addr, rawhex, mnem, ops)
        if addr == 0x7C9473:
            cmp875_at = (addr, rawhex, mnem, ops, idx)

        if "3f8" in ops.lower():
            imm3f8_total += 1
            if IMM3F8.search(ops):
                pass
        if "87c584" in ops.lower():
            amp87c584_total += 1

        if mnem == "call":
            call_rows += 1
            tgt = None
            try:
                bb = bytes.fromhex(rawhex)
            except ValueError:
                bb = b""
            if len(bb) == 5 and bb[0] == 0xE8:
                rel = struct.unpack("<i", bb[1:5])[0]
                tgt = addr + 5 + rel
            if tgt is not None and tgt in needed:
                byte_direct.setdefault(tgt, []).append((addr, rawhex))
            low = ops.lower().replace("0x", "").replace(" ", "")
            m = re.match(r"^(?:nearptr)?([0-9a-f]{1,8})$", low)
            if m:
                t2 = int(m.group(1), 16)
                if t2 in needed:
                    text_direct.setdefault(t2, []).append((addr, ops))
            if "7cfe1c" in low:
                operand_refs_7cfe1c.append((addr, rawhex, ops))
            if "7cf769" in low:
                operand_refs_7cf769 += 1
            if "7d0f46" in low:
                operand_refs_7d0f46 += 1

        if addr in CALLER_STARTS:
            win = [r for r in last40[-30:] if r is not None]
            snap30[addr] = win
            snap200[addr] = [r for r in last40[-200:] if r is not None]
        if addr == B_CALL_SITE:
            snap40 = [r for r in last40[-40:] if r is not None]

tsv_sha = tsv_h.hexdigest()
pe_sha = sha256_file(PE)
print("CORPUS TSV_ROWS %d TSV_SHA256 %s PE_SHA256 %s CALL_ROWS %d"
      % (rows, tsv_sha, pe_sha, call_rows))
print("CORPUS_SHA_MATCH TSV=%s PE=%s"
      % (tsv_sha == EXPECT_TSV_SHA, pe_sha == EXPECT_PE_SHA))
print("CORPUS_COUNTS rows_with_0x3f8_text=%d rows_with_87c584_text=%d"
      % (imm3f8_total, amp87c584_total))
print()

# ---------- A1 ----------
b76c = va_bytes(0x7CF76C, 5).hex()
b0f9a = va_bytes(0x7D0F9A, 6).hex()
print("A1_ANCHOR 0x7cf76c pe=%s expect=3df8030000 %s"
      % (b76c, "MATCH" if b76c == "3df8030000" else "MISMATCH"))
print("A1_ANCHOR 0x7d0f9a pe=%s expect=3b3584c58700 %s"
      % (b0f9a, "MATCH" if b0f9a == "3b3584c58700" else "MISMATCH"))
print("A1_CONTEXT 0x7cf760..0x7cf76b pe=%s 0x7cf767 pe=%s"
      % (va_bytes(0x7CF760, 12).hex(), va_bytes(0x7CF767, 1).hex()))
rec("A1", b76c == "3df8030000" and b0f9a == "3b3584c58700",
    "both positive-control byte anchors reproduced from PE")
print()

# ---------- A2 ----------
c769_byte = byte_direct.get(0x7CF769, [])
c0f46_byte = byte_direct.get(0x7D0F46, [])
print("A2_FAKE_0x7cf769 byte_direct_calls=%d text_operand_refs=%d"
      % (len(c769_byte), operand_refs_7cf769))
print("A2_FAKE_0x7d0f46 byte_direct_calls=%d text_operand_refs=%d"
      % (len(c0f46_byte), operand_refs_7d0f46))
print("A2_REAL_0x7cf768 byte_direct_calls=%d" % len(byte_direct.get(0x7CF768, [])))
print("A2_REAL_0x7d0f45 byte_direct_calls=%d at %s"
      % (len(byte_direct.get(0x7D0F45, [])),
         ",".join("%x" % a for a, _ in byte_direct.get(0x7D0F45, []))))
rec("A2_FAKE_SETTER", len(c769_byte) == 0,
    "zero direct calls to fake target 0x7cf769 in whole TSV")
rec("A2_FAKE_COMPARATOR", len(c0f46_byte) == 0,
    "zero direct calls to fake target 0x7d0f46 in whole TSV")
print()

# ---------- A3 ----------
print("A3_INDEPENDENT_WINDOWS: last 30 TSV rows ending at each comparator call")
shared = True
for s in CALLER_STARTS:
    win = snap30.get(s, [])
    if not win or win[-1][0] != s:
        print("A3_WINDOW 0x%08x MISSING_OR_MISALIGNED last=%s"
              % (s, ("%x" % win[-1][0]) if win else "NONE"))
        shared = False
        continue
    g = [(a, hx, m, o) for a, hx, m, o in win
         if (m.startswith("cmp") or m.startswith("test")) and "87c584" in o.lower()]
    i3 = [(a, hx, m, o) for a, hx, m, o in win if IMM3F8.search(o)]
    print("A3_WINDOW 0x%08x span=0x%x..0x%x count=%d cmp87c584=%d imm3f8=%d"
          % (s, win[0][0], win[-1][0], len(win), len(g), len(i3)))
    for a, hx, m, o in g:
        print("A3_HIT_87C584 0x%08x %s %s %s" % (a, hx, m, o))
    for a, hx, m, o in i3:
        print("A3_HIT_3F8 0x%08x %s %s %s" % (a, hx, m, o))
    w200 = snap200.get(s, [])
    g200 = [r for r in w200
            if (r[2].startswith("cmp") or r[2].startswith("test")) and "87c584" in r[3].lower()]
    i200 = [r for r in w200 if IMM3F8.search(r[3])]
    print("A3_WINDOW200 0x%08x count=%d cmp87c584=%d imm3f8=%d"
          % (s, len(w200), len(g200), len(i200)))
    for a, hx, m, o in g200[:4]:
        print("A3_W200_HIT_87C584 0x%08x %s %s %s" % (a, hx, m, o))
    for a, hx, m, o in i200[:4]:
        print("A3_W200_HIT_3F8 0x%08x %s %s %s" % (a, hx, m, o))
if cmp875_at:
    print("A3_NEARBY 0x%08x %s %s %s (row_index=%d)"
          % (cmp875_at[0], cmp875_at[1], cmp875_at[2], cmp875_at[3], cmp875_at[4]))
a3_detail = []
a3_ok = True
for s in CALLER_STARTS:
    win = snap30.get(s, [])
    g = [r for r in win
         if (r[2].startswith("cmp") or r[2].startswith("test")) and "87c584" in r[3].lower()]
    i3 = [r for r in win if IMM3F8.search(r[3])]
    if g or i3:
        a3_ok = False
    a3_detail.append("%x:cmp87c584=%d imm3f8=%d" % (s, len(g), len(i3)))
rec("A3", a3_ok, "30-instruction windows ending at each call: " + " ".join(a3_detail))
print()

# ---------- A4 ----------
a_res = os.path.join(CARDA, "result.txt")
a_sum = os.path.join(CARDA, "SUMMARY_A.md")
a_evi = os.path.join(CARDA, "evidence.py")
a_res_sha = sha256_file(a_res)
a_sum_txt = open(a_sum, "r", encoding="utf-8", errors="replace").read()
claim = re.search(r"result\.txt sha256 ([0-9a-f]{64})", a_sum_txt)
claim_a = claim.group(1) if claim else "NONE"
print("A4_CARDA_RESULT actual=%s summary_claim=%s %s"
      % (a_res_sha, claim_a, "MATCH" if claim_a == a_res_sha else "MISMATCH"))
rec("A4", claim_a == a_res_sha, "cardA result.txt sha256 vs SUMMARY_A claim")
print()

# ---------- A5 ----------
a_body = open(a_res, "r", encoding="utf-8", errors="replace").read()
body_verdict = re.search(r"^VERDICT (\S+)$", a_body, re.M)
sum_verdict = re.search(r"Verdict: (\S+)", a_sum_txt)
flags = dict(re.findall(r"^(SHARED_IDENTICAL_3F8_CHECK|SETTER_PREDECESSOR_OK|"
                        r"ZERO_DIRECT_CALLS_TO_0x7CF768_CONFIRMED) (\S+)$", a_body, re.M))
print("A5_CARDA body_verdict=%s summary_verdict=%s flags=%s"
      % (body_verdict.group(1) if body_verdict else "NONE",
         sum_verdict.group(1) if sum_verdict else "NONE", flags))
a5_ok = bool(body_verdict and sum_verdict and body_verdict.group(1) == sum_verdict.group(1))
rec("A5", a5_ok, "cardA VERDICT label matches in result.txt body and SUMMARY_A.md")
print()

# ---------- B1 ----------
b_c = va_bytes(0x7CFEBC, 6).hex()
b_b = va_bytes(0x7CFE1C, 5).hex()
print("B1_ANCHOR 0x7cfebc pe=%s expect=ff05948bb700 %s"
      % (b_c, "MATCH" if b_c == "ff05948bb700" else "MISMATCH"))
print("B1_ANCHOR 0x7cfe1c pe=%s expect=a1948bb700 %s"
      % (b_b, "MATCH" if b_b == "a1948bb700" else "MISMATCH"))
print("B1_ANCHOR 0x7cfbdf pe=%s 0x7cfbdd pe=%s 0x7cfbdb pe=%s"
      % (va_bytes(0x7CFBDF, 5).hex(), va_bytes(0x7CFBDD, 2).hex(), va_bytes(0x7CFBDB, 2).hex()))
rec("B1", b_c == "ff05948bb700" and b_b == "a1948bb700",
    "both positive-control byte anchors reproduced from PE")
print()

# ---------- B2 ----------
fake1d = byte_direct.get(0x7CFE1D, [])
win40 = snap40
grefs = [r for r in win40 if "b78b9d" in r[3].lower().replace("0x", "")]
allglob = [r for r in win40 if any(g in r[3].lower().replace("0x", "")
                                   for g in ("b78b8c", "b78b90", "b78b94",
                                             "b78b98", "b78b9c", "b78b9d"))]
print("B2_WINDOW40 count=%d span=0x%x..0x%x aligned_end=%s"
      % (len(win40), win40[0][0] if win40 else 0, win40[-1][0] if win40 else 0,
         bool(win40) and win40[-1][0] == B_CALL_SITE))
print("B2_FAKE_0x7cfe1d byte_direct_calls=%d" % len(fake1d))
print("B2_FAKE_GLOBAL_0xb78b9d window40_refs=%d" % len(grefs))
print("B2_ANY_LISTED_GLOBAL window40_refs=%d" % len(allglob))
rec("B2_FAKE_TARGET", len(fake1d) == 0, "zero direct calls to fake target 0x7cfe1d")
rec("B2_FAKE_GLOBAL", len(grefs) == 0, "zero 0xb78b9d references in the 40-instruction window")
print()

# ---------- B3 ----------
real = byte_direct.get(0x7CFE1C, [])
print("B3_DIRECT 0x7cfe1c byte_direct_calls=%d sites=%s text_operand_refs=%d"
      % (len(real), ",".join("%x/%s" % (a, hx) for a, hx in real),
         len(operand_refs_7cfe1c)))
b_body = open(os.path.join(CARDB, "result.txt"), "r", encoding="utf-8",
              errors="replace").read()
claim_b3 = re.search(r"^DIRECT_CALL_COUNT_0x7cfe1c (\d+)$", b_body, re.M)
claim_b3 = int(claim_b3.group(1)) if claim_b3 else -1
print("B3_CARDB_CLAIM %d RECOMPUTED %d" % (claim_b3, len(real)))
rec("B3", claim_b3 == len(real) == 1 and real[0][0] == B_CALL_SITE,
    "cardB claim %d vs recomputed %d at 0x7cfbdf" % (claim_b3, len(real)))
print()

# ---------- B4 ----------
b_res = os.path.join(CARDB, "result.txt")
b_data = open(b_res, "rb").read()
line_start = b_data.rfind(b"RESULT_TXT_SHA256 ")
claimed_b4 = b_data[line_start:].split()[1].decode() if line_start >= 0 else "NONE"
actual_b4 = hashlib.sha256(b_data[:line_start]).hexdigest() if line_start >= 0 else "NONE"
whole_b4 = sha256_file(b_res)
print("B4_CARDB_BODY_HASH line_claim=%s recomputed_prefix=%s whole_file=%s %s"
      % (claimed_b4, actual_b4, whole_b4,
         "MATCH" if claimed_b4 == actual_b4 else "MISMATCH"))
rec("B4", claimed_b4 == actual_b4, "cardB result.txt self-hash verified against body prefix")
print()

# ---------- B5 ----------
b_sum_txt = open(os.path.join(CARDB, "SUMMARY_B.md"), "r", encoding="utf-8",
                 errors="replace").read()
b_body_verdict = re.search(r"^VERDICT (\S+)$", b_body, re.M)
b_sum_verdict = re.search(r"Verdict: (\S+?)\.", b_sum_txt)
print("B5_CARDB body_verdict=%s summary_verdict=%s"
      % (b_body_verdict.group(1) if b_body_verdict else "NONE",
         b_sum_verdict.group(1) if b_sum_verdict else "NONE"))
b5_ok = bool(b_body_verdict and b_sum_verdict
             and b_body_verdict.group(1) == b_sum_verdict.group(1))
rec("B5", b5_ok, "cardB VERDICT label matches in result.txt body and SUMMARY_B.md")
print()

# ---------- C1 ----------
files = [a_res, a_sum, b_res, os.path.join(CARDB, "SUMMARY_B.md")]
hyg = []
c1_ok = True
for p in files:
    d = open(p, "rb").read()
    cr = d.count(b"\r")
    bt = d.count(b"\x60")
    if cr or bt:
        c1_ok = False
    hyg.append("%s:CR=%d:BT=%d" % (os.path.basename(os.path.dirname(p)) + "/"
                                   + os.path.basename(p), cr, bt))
print("C1_HYGIENE " + " ".join(hyg))
rec("C1", c1_ok, "zero CR bytes and zero backticks in all four card text files")
print()

# ---------- C2 ----------
c2_ok = True
for p in (a_evi, os.path.join(CARDB, "evidence.py")):
    src = open(p, "r", encoding="utf-8", errors="replace").read()
    bad = []
    for pat in ("import capstone", "from capstone", "md.detail", "cs_disasm",
                "disasm_lite", "detail=True"):
        if pat in src:
            bad.append(pat)
    lines = len(src.splitlines())
    print("C2_SCRIPT %s lines=%d capstone_markers=%s"
          % (os.path.basename(os.path.dirname(p)) + "/" + os.path.basename(p),
             lines, ",".join(bad) if bad else "NONE"))
    if bad:
        c2_ok = False
rec("C2_NO_DETAIL", c2_ok, "neither evidence.py imports capstone or sets detail")
c2b_ok = True
for name, txt in (("cardA/result.txt", a_body), ("cardB/result.txt", b_body)):
    has_tsv = EXPECT_TSV_SHA in txt
    has_pe = EXPECT_PE_SHA in txt
    print("C2_HASHES %s tsv=%s pe=%s" % (name, has_tsv, has_pe))
    if not (has_tsv and has_pe):
        c2b_ok = False
rec("C2_HASHES", c2b_ok, "both corpus sha256 values present in each result.txt")
print()

# ---------- summary ----------
fails = [l for l, s, _ in results if s == "FAIL"]
print("AUDIT_ITEMS %d" % len(results))
print("AUDIT_FINAL %d/15 %s" % (len(results) - len(fails),
                                ("PASS" if not fails else "FAILS=" + ",".join(fails))))
