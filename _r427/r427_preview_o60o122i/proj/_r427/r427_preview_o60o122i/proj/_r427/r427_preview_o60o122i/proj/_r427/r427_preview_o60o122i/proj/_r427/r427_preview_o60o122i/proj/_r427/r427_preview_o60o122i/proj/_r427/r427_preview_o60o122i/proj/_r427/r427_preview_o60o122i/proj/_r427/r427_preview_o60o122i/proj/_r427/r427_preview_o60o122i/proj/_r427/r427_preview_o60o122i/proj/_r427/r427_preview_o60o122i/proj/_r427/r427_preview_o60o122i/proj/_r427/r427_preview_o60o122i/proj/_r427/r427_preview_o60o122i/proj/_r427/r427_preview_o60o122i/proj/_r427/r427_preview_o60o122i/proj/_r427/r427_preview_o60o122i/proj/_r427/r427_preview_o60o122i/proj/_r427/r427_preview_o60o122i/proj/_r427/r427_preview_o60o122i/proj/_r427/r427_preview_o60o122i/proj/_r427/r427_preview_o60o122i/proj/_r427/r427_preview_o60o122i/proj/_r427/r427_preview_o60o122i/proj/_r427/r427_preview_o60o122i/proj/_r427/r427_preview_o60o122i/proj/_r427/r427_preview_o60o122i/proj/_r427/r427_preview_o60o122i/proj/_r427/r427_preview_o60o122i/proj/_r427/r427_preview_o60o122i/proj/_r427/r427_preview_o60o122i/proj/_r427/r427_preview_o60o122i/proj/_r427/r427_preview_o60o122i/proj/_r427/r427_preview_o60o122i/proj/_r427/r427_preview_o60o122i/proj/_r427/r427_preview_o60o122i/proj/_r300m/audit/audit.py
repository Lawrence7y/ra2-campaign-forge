#!/usr/bin/env python3
"""R300M read-only auditor. One streaming pass; no capstone detail; no gamemd launch."""
import hashlib
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CARD_A = os.path.join(ROOT, "_r300m", "cardA")
CARD_B = os.path.join(ROOT, "_r300m", "cardB")
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
AUDIT = os.path.abspath(__file__)
REPORT = os.path.join(os.path.dirname(AUDIT), "AUDIT.md")
IMAGE_BASE = 0x400000

FILES = {
    "A.evidence": os.path.join(CARD_A, "evidence.py"),
    "A.result": os.path.join(CARD_A, "result.txt"),
    "A.summary": os.path.join(CARD_A, "SUMMARY_A.md"),
    "B.evidence": os.path.join(CARD_B, "evidence.py"),
    "B.result": os.path.join(CARD_B, "result.txt"),
    "B.summary": os.path.join(CARD_B, "SUMMARY_B.md"),
}

out = []
def emit(s=""):
    out.append(str(s))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_sections(path):
    with open(path, "rb") as f:
        head = f.read(4096)
    lfanew = struct.unpack_from("<I", head, 0x3c)[0]
    coff = lfanew + 4
    nsec = struct.unpack_from("<H", head, coff + 2)[0]
    optsz = struct.unpack_from("<H", head, coff + 16)[0]
    opt = coff + 20
    image_base = struct.unpack_from("<I", head, opt + 28)[0]
    secs = []
    for i in range(nsec):
        o = opt + optsz + 40 * i
        name = head[o:o+8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", head, o + 8)
        secs.append((name, vaddr, vsize, rawsize, rawptr))
    return image_base, secs


def pe_bytes(secs, va, count):
    rva = va - IMAGE_BASE
    for name, vaddr, vsize, rawsize, rawptr in secs:
        if vaddr <= rva < vaddr + vsize:
            off = rawptr + (rva - vaddr)
            if off + count > rawptr + rawsize:
                return None, name
            with open(PE, "rb") as f:
                f.seek(off)
                return f.read(count).hex(), name
    return None, None


# ---- one self-contained evidence pass ------------------------------------
data = {}
for key, path in FILES.items():
    data[key] = open(path, "rb").read() if os.path.isfile(path) else None

image_base, secs = load_sections(PE)

rows = 0
tok_a = tok_fake = 0          # numeric 0x... operand tokens equal 0xb782c8 / 0xb782c9
tokA_exact = tokF_exact = 0   # exact 8-hex operand tokens 00b782c8 / 00b782c9
call_h1 = call_h2 = call_fake = 0
call_direct = 0
NUM_RE = re.compile(r"(?<![0-9a-fA-F])0x([0-9a-fA-F]+)")
TOKA_RE = re.compile(r"(?<![0-9a-fA-F])(?:0x)?0*b782c8(?![0-9a-fA-F])", re.I)
TOKF_RE = re.compile(r"(?<![0-9a-fA-F])(?:0x)?0*b782c9(?![0-9a-fA-F])", re.I)
CALL_RE = re.compile(r"0x([0-9a-f]+)$", re.I)
with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for rows, line in enumerate(f, 1):
        parts = line.rstrip("\n").split("\t")
        if len(parts) != 4:
            raise SystemExit("malformed TSV row %d" % rows)
        operands = parts[3]
        for v in NUM_RE.findall(operands):
            n = int(v, 16)
            if n == 0xB782C8:
                tok_a += 1
            elif n == 0xB782C9:
                tok_fake += 1
        tokA_exact += len(TOKA_RE.findall(operands))
        tokF_exact += len(TOKF_RE.findall(operands))
        if parts[2] == "call":
            m = CALL_RE.fullmatch(operands.strip().lower())
            if m:
                call_direct += 1
                t = m.group(1)
                if t == "7cd9f5":
                    call_h1 += 1
                elif t == "7cda56":
                    call_h2 += 1
                elif t == "7cd9f6":
                    call_fake += 1

RES_A = data["A.result"]
RES_B = data["B.result"]
SUM_A = data["A.summary"]
SUM_B = data["B.summary"]
EV_A = data["A.evidence"]
EV_B = data["B.evidence"]

def txt(b):
    return b.decode("utf-8", "replace") if b is not None else ""

res_a = txt(RES_A)
res_b = txt(RES_B)
sum_a = txt(SUM_A)
sum_b = txt(SUM_B)

def found(pattern, s, group=1, flags=0):
    m = re.search(pattern, s, flags)
    return m.group(group) if m else None

declared_a = found(r"(?m)^report_sha256=([0-9a-f]{64})\s*$", res_a)
declared_a_summary = found(r"report sha256:\s*([0-9a-f]{64})", sum_a)
declared_b_summary = found(r"(?m)^sha256_result=([0-9a-f]{64})\s*$", sum_b)
declared_b_count = found(r"(?m)^direct_call_count=(\d+)\s*$", res_b)
declared_a_count = found(r"(?m)^numeric_operand_tokens_equal_0xb782c8=(\d+)\s*$", res_a)
declared_a_exact = found(r"(?m)^exact_hit_rows=(\d+)\s*$", res_a)
report_a_verdict = found(r"(?m)^No same-body materialization plus indirect-call pairing:\s*(H[12])\.", res_a)
report_b_verdict = found(r"(?m)^VERDICT=(H[12])\s*$", res_b)
sum_a_verdict = found(r"(?m)^# R300M Card A verdict:\s*(H[12])", sum_a) or found(r"Verdict:\s*(H[12])", sum_a)
sum_b_verdict = found(r"(?m)^verdict=(H[12])\s*$", sum_b)

raw_sha_a = sha256_file(FILES["A.result"]) if RES_A is not None else None
raw_sha_b = sha256_file(FILES["B.result"]) if RES_B is not None else None
# Card A writes a self-referential hash: final_sha is computed over the report
# containing the bare 'report_sha256_placeholder' line, then substituted.
recon_a = None
if RES_A is not None and declared_a:
    placeholder = "report_sha256_placeholder\n"
    pat = r"report_sha256=" + re.escape(declared_a) + r"\n\n"
    recon_a = hashlib.sha256(re.sub(pat, placeholder, res_a).encode("utf-8")).hexdigest() if re.search(pat, res_a) else None

results = []
def check(tag, name, detail, ok):
    label = "PASS" if ok else ("MISSING" if tag == "MISSING" else "FAIL")
    results.append((label, name, detail))
    emit("%s %s | %s" % (label, name, detail))

emit("R300M AUDIT REPORT")
emit("root=%s" % ROOT)
emit("pe_image_base_from_header=0x%x pe_image_base_used=0x%x" % (image_base, IMAGE_BASE))
emit("sections=%s" % ", ".join("%s va=0x%x vsize=0x%x rawsize=0x%x rawptr=0x%x" % s for s in secs))
emit("tsv_rows=%d sha256=%s" % (rows, sha256_file(TSV)))
emit("pe_sha256=%s" % sha256_file(PE))
emit("")

# ---- A checks ----
emit("=== A ===")
if any(data[k] is None for k in ("A.evidence", "A.result", "A.summary")):
    for k in ("A.evidence", "A.result", "A.summary"):
        if data[k] is None:
            check("MISSING", "A-target", "%s absent" % FILES[k], False)
else:
    b1, s1 = pe_bytes(secs, 0x7D06CA, 6)
    b2, s2 = pe_bytes(secs, 0x7D06D2, 5)
    emit("A1 0x7d06ca pe=%s section=%s ; 0x7d06d2 pe=%s section=%s" % (b1, s1, b2, s2))
    check("A1", "A1", "0x7d06ca=8b35c882b700 (%s) 0x7d06d2=a3c882b700 (%s) rows=%d" % (b1, b2, rows),
          b1 == "8b35c882b700" and b2 == "a3c882b700")
    emit("A2 numeric_tokens=%d exact_token_rows=%d declared_tokens=%s declared_exact=%s" % (
        tok_a, tokA_exact, declared_a_count, declared_a_exact))
    check("A2", "A2", "0xb782c8 operand tokens=%d exact 8-hex operand hits=%d report=%s/%s rows=%d" % (
        tok_a, tokA_exact, declared_a_count, declared_a_exact, rows),
        declared_a_count is not None and int(declared_a_count) == tok_a and declared_a_exact is not None and int(declared_a_exact) == tokA_exact)
    check("A3", "A3", "fake 00b782c9: numeric tokens=%d exact 8-hex operand hits=%d rows=%d" % (
        tok_fake, tokF_exact, rows), tok_fake == 0 and tokF_exact == 0)
    emit("A4 raw_sha=%s declared=%s summary_declared=%s reconstructed=%s" % (
        raw_sha_a, declared_a, declared_a_summary, recon_a))
    check("A4", "A4", "result.txt sha256(raw)=%s printed=%s summary=%s pre-substitution=%s rows=%d" % (
        raw_sha_a, declared_a, declared_a_summary, recon_a, rows),
        declared_a is not None and recon_a is not None and recon_a == declared_a and declared_a_summary == declared_a)
    emit("A5 report_verdict=%s summary_verdict=%s H1_pairings_line=%s" % (
        report_a_verdict, sum_a_verdict, found(r"(?m)^H1_pairings=(\d+)\s*$", res_a)))
    check("A5", "A5", "report body=%s summary=%s H1_pairings=%s (label mismatch if unequal)" % (
        report_a_verdict, sum_a_verdict, found(r"(?m)^H1_pairings=(\d+)\s*$", res_a)),
        report_a_verdict is not None and sum_a_verdict is not None and report_a_verdict == sum_a_verdict)
emit("")

# ---- B checks ----
emit("=== B ===")
if any(data[k] is None for k in ("B.evidence", "B.result", "B.summary")):
    for k in ("B.evidence", "B.result", "B.summary"):
        if data[k] is None:
            check("MISSING", "B-target", "%s absent" % FILES[k], False)
else:
    c1, cs1 = pe_bytes(secs, 0x7CD991, 5)
    c2, cs2 = pe_bytes(secs, 0x7CDA5C, 7)
    emit("B1 0x7cd991 pe=%s section=%s ; 0x7cda5c pe=%s section=%s" % (c1, cs1, c2, cs2))
    check("B1", "B1", "0x7cd991=bea8c28700 (%s) 0x7cda5c=ff3485a8c28700 (%s) rows=%d" % (c1, c2, rows),
          c1 == "bea8c28700" and c2 == "ff3485a8c28700")
    emit("B2 target0x7cd9f5=%d target0x7cda56=%d total=%d declared=%s all_direct=%d" % (
        call_h1, call_h2, call_h1 + call_h2, declared_b_count, call_direct))
    check("B2", "B2", "decoded direct calls 0x7cd9f5=%d 0x7cda56=%d total=%d report=%s rows=%d" % (
        call_h1, call_h2, call_h1 + call_h2, declared_b_count, rows),
        declared_b_count is not None and int(declared_b_count) == call_h1 + call_h2)
    check("B3", "B3", "fake 0x7cd9f6 decoded direct calls=%d rows=%d" % (call_fake, rows), call_fake == 0)
    emit("B4 raw_sha=%s declared_in_summary=%s" % (raw_sha_b, declared_b_summary))
    check("B4", "B4", "result.txt sha256=%s printed in summary=%s rows=%d" % (
        raw_sha_b, declared_b_summary, rows), declared_b_summary is not None and raw_sha_b == declared_b_summary)
    emit("B5 report_verdict=%s summary_verdict=%s" % (report_b_verdict, sum_b_verdict))
    check("B5", "B5", "report body=%s summary=%s (label mismatch if unequal)" % (
        report_b_verdict, sum_b_verdict),
        report_b_verdict is not None and sum_b_verdict is not None and report_b_verdict == sum_b_verdict)
emit("")

# ---- C checks ----
emit("=== C ===")
for label, key in (("A.result", "A.result"), ("A.summary", "A.summary"),
                   ("B.result", "B.result"), ("B.summary", "B.summary")):
    b = data[key]
    if b is None:
        check("MISSING", "C1", "%s absent" % FILES[key], False)
        continue
    cr, bt = b.count(b"\r"), b.count(b"`")
    emit("C1 %s CR=%d backticks=%d bytes=%d" % (label, cr, bt, len(b)))
    check("C1", "C1", "%s CR=%d backtick=%d bytes=%d" % (label, cr, bt, len(b)), cr == 0 and bt == 0)

CAP_PAT = re.compile(r"\bcapstone\b(?!\s+detail)|\bCs\s*\(|\bmd\.detail\s*=|\.disasm\s*\(|detail\s*=\s*True", re.I)
SUB_PAT = re.compile(r"\bsubprocess\b|\bPopen\s*\(|\bos\.system\s*\(|\bos\.popen\s*\(|\bos\.exec\w*\s*\(|\bos\.spawn\w*\s*\(|\bSTARTUPINFO\b", re.I)
for label, key in (("A.evidence", "A.evidence"), ("B.evidence", "B.evidence")):
    b = data[key]
    if b is None:
        check("MISSING", "C2", "%s absent" % FILES[key], False)
        continue
    s = txt(b)
    caps = [m.group(0) for m in CAP_PAT.finditer(s)]
    subs = [m.group(0) for m in SUB_PAT.finditer(s)]
    emit("C2 %s capstone_tokens=%s subprocess_tokens=%s bytes=%d" % (label, caps, subs, len(b)))
    check("C2", "C2", "%s capstone_detail/disasm=%d subprocess_launch=%d bytes=%d" % (
        label, len(caps), len(subs), len(b)), not caps and not subs)

emit("")
labels = [r[0] for r in results]
emit("checks=%d PASS=%d FAIL=%d MISSING=%d" % (
    len(labels), labels.count("PASS"), labels.count("FAIL"), labels.count("MISSING")))
final = "AUDIT_FINAL PASS" if all(x == "PASS" for x in labels) else "AUDIT_FINAL PARTIAL"
emit(final)

text = "\n".join(out) + "\n"
sys.stdout.write(text)
with open(REPORT, "w", encoding="utf-8", newline="\n") as f:
    f.write(text.replace("\r", ""))
