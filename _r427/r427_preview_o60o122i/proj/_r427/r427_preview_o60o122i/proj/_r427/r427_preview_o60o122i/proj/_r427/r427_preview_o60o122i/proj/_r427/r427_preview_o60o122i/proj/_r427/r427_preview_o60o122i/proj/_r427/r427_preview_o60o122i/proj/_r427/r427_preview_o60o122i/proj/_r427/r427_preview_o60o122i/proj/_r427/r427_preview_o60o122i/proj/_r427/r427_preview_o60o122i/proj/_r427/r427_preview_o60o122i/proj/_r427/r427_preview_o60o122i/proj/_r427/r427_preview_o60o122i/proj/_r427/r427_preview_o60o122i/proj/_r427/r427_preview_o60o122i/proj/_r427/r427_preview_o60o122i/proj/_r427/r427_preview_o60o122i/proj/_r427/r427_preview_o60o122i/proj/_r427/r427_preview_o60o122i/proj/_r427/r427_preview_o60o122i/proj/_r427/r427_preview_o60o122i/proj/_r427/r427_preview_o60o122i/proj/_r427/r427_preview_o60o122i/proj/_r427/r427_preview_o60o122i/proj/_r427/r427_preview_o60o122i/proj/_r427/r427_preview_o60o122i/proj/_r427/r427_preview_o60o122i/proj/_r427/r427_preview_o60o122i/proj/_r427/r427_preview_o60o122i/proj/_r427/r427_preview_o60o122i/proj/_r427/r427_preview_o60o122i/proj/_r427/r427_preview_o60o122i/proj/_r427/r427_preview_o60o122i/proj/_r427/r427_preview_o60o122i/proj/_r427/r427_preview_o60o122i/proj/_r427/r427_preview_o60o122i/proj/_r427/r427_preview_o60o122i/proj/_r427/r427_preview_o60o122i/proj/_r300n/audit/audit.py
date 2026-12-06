#!/usr/bin/env python3
"""R300N AUDIT - read-only cross-check of cardA and cardB static evidence.

One self-contained run: streams insn.tsv once, reads bounded PE bytes, hashes
and compares card files, prints every check and writes AUDIT.md (LF-only).
No gamemd.exe execution. No whole-section Capstone detail disassembly.
Read-only outside _r300n/audit/.
"""
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))  # .../ra2-campaign-forge
TSV = os.path.join(REPO, "_r281_lead", "insn.tsv")
PE = os.path.join(REPO, "ra2bench", "gamemd.exe")
CARD_A = os.path.join(REPO, "_r300n", "cardA")
CARD_B = os.path.join(REPO, "_r300n", "cardB")
OUT = os.path.join(HERE, "AUDIT.md")

L = []
def emit(s=""):
    L.append(str(s))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def readfile(path):
    with open(path, "rb") as f:
        return f.read()

def text(path):
    return readfile(path).decode("utf-8", "replace")

# ---------- PE VA -> file offset (bounded reads only) ----------
def pe_reader(path):
    import pefile
    pe = pefile.PE(path, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode("ascii", "replace")
        va = base + s.VirtualAddress
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        secs.append((name, va, size, s.PointerToRawData))
    def read(va, n):
        for name, vstart, vsize, raw in secs:
            if vstart <= va < vstart + vsize:
                off = raw + (va - vstart)
                if off + n > os.path.getsize(path):
                    return name, off, b""
                with open(path, "rb") as f:
                    f.seek(off)
                    data = f.read(n)
                return name, off, data
        return None, None, b""
    return base, secs, read

# ---------- stream insn.tsv once ----------
# decoded direct call: mnemonic == call AND immutable operand 0xHEX AND byte E8 rel32
calls = {}          # target int -> list of (line_no, addr_int, bytes_hex)
line_count = 0
tsv_hash = hashlib.sha256()
with open(TSV, "rb") as f:
    for raw in f:
        line_count += 1
        tsv_hash.update(raw)
        parts = raw.decode("utf-8", "replace").rstrip("\r\n").split("\t")
        if len(parts) < 4 or parts[2] != "call":
            continue
        m = re.fullmatch(r"0x([0-9a-fA-F]+)", parts[3].strip())
        if not m:
            continue
        target = int(m.group(1), 16)
        b = parts[1].strip().lower()
        if not re.fullmatch(r"e8[0-9a-f]{8}", b):
            continue
        addr = int(parts[0], 16)
        disp = int.from_bytes(bytes.fromhex(b[2:]), "little")
        if disp >= 0x80000000:
            disp -= 0x100000000
        computed = (addr + 5 + disp) & 0xFFFFFFFF
        if computed != target:
            continue  # byte-level target must agree with decoded operand
        calls.setdefault(target, []).append((line_count, addr, b))

TSV_SHA = tsv_hash.hexdigest()
base, secs, pe_read = pe_reader(PE)
PE_SHA = sha256_file(PE)

# snapshot card files once at start so all checks see the same bytes
CARD_FILES = {
    "cardA/result.txt": os.path.join(CARD_A, "result.txt"),
    "cardA/SUMMARY_A.md": os.path.join(CARD_A, "SUMMARY_A.md"),
    "cardA/evidence.py": os.path.join(CARD_A, "evidence.py"),
    "cardB/result.txt": os.path.join(CARD_B, "result.txt"),
    "cardB/SUMMARY_B.md": os.path.join(CARD_B, "SUMMARY_B.md"),
    "cardB/evidence.py": os.path.join(CARD_B, "evidence.py"),
}
snap = {}
for label, p in CARD_FILES.items():
    if os.path.isfile(p):
        d = readfile(p)
        snap[label] = (hashlib.sha256(d).hexdigest(), len(d), os.stat(p).st_mtime_ns, d)
    else:
        snap[label] = (None, 0, None, None)

emit("R300N AUDIT REPORT (read-only cross-check, one script run)")
emit("REPO %s" % REPO)
emit("TSV_PATH _r281_lead/insn.tsv")
emit("TSV_SHA256 %s" % TSV_SHA)
emit("TSV_LINES %d" % line_count)
emit("PE_PATH ra2bench/gamemd.exe")
emit("PE_SHA256 %s" % PE_SHA)
emit("PE_IMAGEBASE 0x%x" % base)
emit("PE_SECTIONS %d" % len(secs))
emit("CARD_SNAPSHOT " + "; ".join("%s sha=%s size=%d" %
     (k, (v[0][:16] if v[0] else "MISSING"), v[1]) for k, v in sorted(snap.items())))
emit("")

tags = {}
def check(cid, tag, detail):
    tags[cid] = tag
    emit("%s %s %s" % (cid, tag, detail))

def pe_hex(va, n):
    sec, off, data = pe_read(va, n)
    return sec, off, data.hex()

def snap_text(label):
    d = snap[label][3]
    return None if d is None else d.decode("utf-8", "replace")

def find_sha_in(text, label, strict_summary=False):
    """Find the result.txt sha256 printed in a summary/report body."""
    pats = [
        r"result\.txt\s+sha256:\s*([0-9a-fA-F]{64})",
        r"result\.txt\s+sha256\s+([0-9a-fA-F]{64})",
        r"sha256\s*\(\s*result\.txt\s*\)\s*:\s*([0-9a-fA-F]{64})",
        r"sha256\s*\(\s*result\.txt\s*\)\s+([0-9a-fA-F]{64})",
        r"^RESULT_SHA256\s+([0-9a-fA-F]{64})",
    ]
    for p in pats:
        m = re.search(p, text, re.M | re.I)
        if m:
            return m.group(1).lower()
    return None

def find_verdict(text):
    """Find H1/H2 verdict label in a report or summary."""
    m = re.search(r"(?:^|\n)[^\n]{0,60}?VERDICT\s*:?\s*(H[12])\b", text, re.I)
    if m:
        return m.group(1).upper()
    m = re.search(r"(?:^|\n)\s*(H[12])\s*\n", text)
    if m:
        return m.group(1).upper()
    return None

def parse_addresses(body, target_hex, style):
    """Extract reported call addresses for target from either card format."""
    if style == "A":
        # current: "  line=N addr=0xXXXX bytes=... mnemonic=call operands=0x7d06e8"
        # legacy:  "CALL_1 line=N addr=7c9461 bytes=... mnemonic=call operands=0x7d06e8"
        out = []
        for line in body.splitlines():
            if "call" not in line.lower() or target_hex.lower() not in line.lower():
                continue
            m = re.search(r"\baddr=0x([0-9a-fA-F]+)\b", line)
            if not m:
                m = re.search(r"\baddr=([0-9a-fA-F]{6,8})\b", line)
            if m:
                out.append(int(m.group(1), 16))
        return sorted(set(out))
    return []

# ---------- A1 ----------
a1_items = [(0x7c9461, "e882720000"), (0x7d1063, "e880f6ffff"), (0x7d33df, "e804d3ffff")]
a1_ok = True
a1_detail = []
for va, exp in a1_items:
    sec, off, got = pe_hex(va, len(exp) // 2)
    ok = (got == exp)
    a1_ok = a1_ok and ok
    a1_detail.append("0x%x got=%s exp=%s sec=%s off=0x%x %s" %
                     (va, got, exp, sec, off, "OK" if ok else "MISMATCH"))
check("A1", "PASS" if a1_ok else "FAIL", "PE bytes @3 addresses; " + "; ".join(a1_detail))

# ---------- A2 ----------
a2_rows = calls.get(0x7d06e8, [])
a2_addrs = sorted(r[1] for r in a2_rows)
a2_lines = [r[0] for r in a2_rows]
a_body = snap_text("cardA/result.txt")
if a_body is None:
    check("A2", "MISSING", "cardA/result.txt absent; recount=%d addrs=%s (cannot compare)" %
          (len(a2_rows), [hex(a) for a in a2_addrs]))
else:
    m_cnt = (re.search(r"^DECODED_DIRECT_CALL_COUNT\s+(\d+)", a_body, re.M)
             or re.search(r"count\s*=\s*(\d+)\s+expected\s+\d+\s+match=", a_body, re.I)
             or re.search(r"Direct decoded calls to 0x7d06e8:\s*(\d+)", a_body, re.I))
    reported = int(m_cnt.group(1)) if m_cnt else None
    reported_addrs = parse_addresses(a_body, "0x7d06e8", "A")
    agree = (reported == len(a2_rows) and reported_addrs == a2_addrs)
    check("A2", "PASS" if agree else "FAIL",
          "recount=%d addrs=%s tsv_lines=%s ; cardA reported count=%s addrs=%s ; %s" %
          (len(a2_rows), [hex(a) for a in a2_addrs], a2_lines, reported,
           [hex(a) for a in reported_addrs], "AGREE" if agree else "DISAGREE"))

# ---------- A3 ----------
a3_rows = calls.get(0x7d06e9, [])
check("A3", "PASS" if len(a3_rows) == 0 else "FAIL",
      "fake target 0x7d06e9 decoded direct call count=%d expected=0 rows=%s" %
      (len(a3_rows), a3_rows[:5]))

# ---------- A4 ----------
a_sum = snap_text("cardA/SUMMARY_A.md")
if a_body is None or a_sum is None:
    check("A4", "MISSING", "cardA result.txt or SUMMARY_A.md absent")
else:
    actual = hashlib.sha256(readfile(CARD_FILES["cardA/result.txt"])).hexdigest()
    printed = find_sha_in(a_sum, "SUMMARY_A")
    if printed is None:
        printed = find_sha_in(a_body, "cardA/result.txt")
        src = "result.txt fallback"
    else:
        src = "SUMMARY_A.md"
    if printed is None:
        check("A4", "UNSUPPORTED", "no parseable result.txt sha256 in SUMMARY_A.md")
    else:
        check("A4", "PASS" if printed == actual else "FAIL",
              "actual=%s printed=%s source=%s %s" %
              (actual, printed, src, "MATCH" if printed == actual else "MISMATCH"))

# ---------- A5 ----------
if a_body is None or a_sum is None:
    check("A5", "MISSING", "cardA result.txt or SUMMARY_A.md absent")
else:
    bv, sv = find_verdict(a_body), find_verdict(a_sum)
    if not bv or not sv:
        check("A5", "UNSUPPORTED", "verdict label not parseable body=%s summary=%s" % (bv, sv))
    else:
        check("A5", "PASS" if bv == sv else "FAIL",
              "body verdict=%s summary verdict=%s %s" %
              (bv, sv, "MATCH" if bv == sv else "MISMATCH"))

# ---------- B1 ----------
b1_items = [(0x7c8a93, "c70694957f00"), (0x7c8d8e, "6a13e8604c0000")]
b1_ok = True
b1_detail = []
for va, exp in b1_items:
    sec, off, got = pe_hex(va, len(exp) // 2)
    ok = (got == exp)
    b1_ok = b1_ok and ok
    b1_detail.append("0x%x got=%s exp=%s sec=%s off=0x%x %s" %
                     (va, got, exp, sec, off, "OK" if ok else "MISMATCH"))
check("B1", "PASS" if b1_ok else "FAIL", "PE bytes @2 addresses; " + "; ".join(b1_detail))

# ---------- B2 ----------
b2_rows = sorted(calls.get(0x7cd9f5, []) + calls.get(0x7cda56, []), key=lambda r: r[1])
b_body = snap_text("cardB/result.txt")
b_sum = snap_text("cardB/SUMMARY_B.md")
if b_body is None:
    check("B2", "MISSING",
          "cardB/result.txt absent; recount=%d (0x7cd9f5=%d, 0x7cda56=%d)" %
          (len(b2_rows), len(calls.get(0x7cd9f5, [])), len(calls.get(0x7cda56, []))))
else:
    m_tot = re.search(r"\btotal=(\d+)", b_body) or re.search(r"Recomputed\s+(\d+)\s+decoded", b_body, re.I)
    m_p5 = re.search(r"0x7cd9f5=(\d+)", b_body)
    m_p6 = re.search(r"0x7cda56=(\d+)", b_body)
    reported = int(m_tot.group(1)) if m_tot else None
    p5 = int(m_p5.group(1)) if m_p5 else None
    p6 = int(m_p6.group(1)) if m_p6 else None
    agree = (reported == len(b2_rows)
             and (p5 is None or p5 == len(calls.get(0x7cd9f5, [])))
             and (p6 is None or p6 == len(calls.get(0x7cda56, []))))
    check("B2", "PASS" if agree else "FAIL",
          "recount=%d (0x7cd9f5=%d, 0x7cda56=%d) lines_first=%s ; cardB reported total=%s "
          "(0x7cd9f5=%s, 0x7cda56=%s) ; %s" %
          (len(b2_rows), len(calls.get(0x7cd9f5, [])), len(calls.get(0x7cda56, [])),
           [hex(r[1]) for r in b2_rows[:5]], reported, p5, p6,
           "AGREE" if agree else "DISAGREE"))

# ---------- B3 ----------
b3_rows = calls.get(0x7cd9f6, [])
check("B3", "PASS" if len(b3_rows) == 0 else "FAIL",
      "fake target 0x7cd9f6 decoded direct call count=%d expected=0 rows=%s" %
      (len(b3_rows), b3_rows[:5]))

# ---------- B4 ----------
if b_body is None or b_sum is None:
    check("B4", "MISSING", "cardB result.txt and/or SUMMARY_B.md absent")
else:
    actual = hashlib.sha256(readfile(CARD_FILES["cardB/result.txt"])).hexdigest()
    printed = find_sha_in(b_sum, "SUMMARY_B.md")
    src = "SUMMARY_B.md"
    if printed is None:
        printed = find_sha_in(b_body, "cardB/result.txt")
        src = "result.txt fallback"
    if printed is None:
        check("B4", "UNSUPPORTED", "no parseable result.txt sha256 in SUMMARY_B.md")
    else:
        check("B4", "PASS" if printed == actual else "FAIL",
              "actual=%s printed=%s source=%s %s" %
              (actual, printed, src, "MATCH" if printed == actual else "MISMATCH"))

# ---------- B5 ----------
if b_body is None or b_sum is None:
    check("B5", "MISSING", "cardB result.txt and/or SUMMARY_B.md absent")
else:
    bv, sv = find_verdict(b_body), find_verdict(b_sum)
    if not bv or not sv:
        check("B5", "UNSUPPORTED", "verdict label not parseable body=%s summary=%s" % (bv, sv))
    else:
        check("B5", "PASS" if bv == sv else "FAIL",
              "body verdict=%s summary verdict=%s %s" %
              (bv, sv, "MATCH" if bv == sv else "MISMATCH"))

# ---------- C1 ----------
c1_files = [("cardA/result.txt", "cardA/result.txt"),
            ("cardA/SUMMARY_A.md", "cardA/SUMMARY_A.md"),
            ("cardB/result.txt", "cardB/result.txt"),
            ("cardB/SUMMARY_B.md", "cardB/SUMMARY_B.md")]
c1_bad, c1_missing = [], []
for label, key in c1_files:
    data = snap[key][3]
    if data is None:
        c1_missing.append(label)
        continue
    cr, bt = data.count(b"\r"), data.count(b"`")
    if cr or bt:
        c1_bad.append("%s CR=%d BACKTICK=%d" % (label, cr, bt))
    else:
        emit("C1_DETAIL %s CR=0 BACKTICK=0 bytes=%d" % (label, len(data)))
if c1_missing:
    tag = "FAIL" if c1_bad else "MISSING"
    check("C1", tag, "missing=%s violations=%s" % (c1_missing, c1_bad or "none"))
else:
    check("C1", "FAIL" if c1_bad else "PASS",
          "CR/BACKTICK counts zero in all 4 files" if not c1_bad else "; ".join(c1_bad))

# ---------- C2 ----------
c2_detail = [
    r"\.detail\s*=\s*True",
    r"Cs\s*\(",
    r"Capstone\s*\(",
    r"disasm\s*\([^)]*\.text",
]
c2_launch = [
    r"\bsubprocess\b", r"\bPopen\b", r"\bos\.system\b", r"\bos\.popen\b",
    r"\bexec[lvpe]*\b", r"\bspawn[lvpe]*\b",
]
for label in ("cardA", "cardB"):
    key = label + "/evidence.py"
    src = snap[key][3]
    if src is None:
        check("C2_" + label, "MISSING", "%s/evidence.py absent (no file to inspect)" % label)
        continue
    stxt = src.decode("utf-8", "replace")
    det = [p for p in c2_detail if re.search(p, stxt)]
    lun = [p for p in c2_launch if re.search(p, stxt)]
    gamemd = "gamemd.exe" in stxt.lower()
    # a launch API plus either an explicit gamemd.exe reference or any process API is disallowed
    bad = bool(det) or (bool(lun) and (gamemd or len(lun) >= 1))
    check("C2_" + label, "FAIL" if bad else "PASS",
          "bytes=%d detail_patterns=%s launch_patterns=%s gamemd_ref=%s method=%s" %
          (len(src), det, lun, gamemd,
           "REJECT" if bad else "no whole-section detail / no process launch"))

# ---------- final ----------
unstable = []
for label, p in CARD_FILES.items():
    d = snap[label][3]
    if d is None:
        continue
    if not os.path.isfile(p):
        unstable.append(label + ":DISAPPEARED")
        continue
    nd = readfile(p)
    if hashlib.sha256(nd).hexdigest() != snap[label][0]:
        unstable.append(label + ":CHANGED")
emit("INPUT_STABILITY " + ("; ".join(unstable) if unstable else "all card files unchanged during run"))
bad = [k for k, v in tags.items() if v != "PASS"]
final = "PASS" if not bad else "PARTIAL"
emit("")
emit("TAG_SUMMARY " + ", ".join("%s=%s" % (k, v) for k, v in sorted(tags.items())))
emit("NONPASS_CHECKS " + (", ".join(bad) if bad else "none"))
emit("AUDIT_FINAL " + final)

report = "\n".join(L) + "\n"
sys.stdout.write(report)
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(report)
