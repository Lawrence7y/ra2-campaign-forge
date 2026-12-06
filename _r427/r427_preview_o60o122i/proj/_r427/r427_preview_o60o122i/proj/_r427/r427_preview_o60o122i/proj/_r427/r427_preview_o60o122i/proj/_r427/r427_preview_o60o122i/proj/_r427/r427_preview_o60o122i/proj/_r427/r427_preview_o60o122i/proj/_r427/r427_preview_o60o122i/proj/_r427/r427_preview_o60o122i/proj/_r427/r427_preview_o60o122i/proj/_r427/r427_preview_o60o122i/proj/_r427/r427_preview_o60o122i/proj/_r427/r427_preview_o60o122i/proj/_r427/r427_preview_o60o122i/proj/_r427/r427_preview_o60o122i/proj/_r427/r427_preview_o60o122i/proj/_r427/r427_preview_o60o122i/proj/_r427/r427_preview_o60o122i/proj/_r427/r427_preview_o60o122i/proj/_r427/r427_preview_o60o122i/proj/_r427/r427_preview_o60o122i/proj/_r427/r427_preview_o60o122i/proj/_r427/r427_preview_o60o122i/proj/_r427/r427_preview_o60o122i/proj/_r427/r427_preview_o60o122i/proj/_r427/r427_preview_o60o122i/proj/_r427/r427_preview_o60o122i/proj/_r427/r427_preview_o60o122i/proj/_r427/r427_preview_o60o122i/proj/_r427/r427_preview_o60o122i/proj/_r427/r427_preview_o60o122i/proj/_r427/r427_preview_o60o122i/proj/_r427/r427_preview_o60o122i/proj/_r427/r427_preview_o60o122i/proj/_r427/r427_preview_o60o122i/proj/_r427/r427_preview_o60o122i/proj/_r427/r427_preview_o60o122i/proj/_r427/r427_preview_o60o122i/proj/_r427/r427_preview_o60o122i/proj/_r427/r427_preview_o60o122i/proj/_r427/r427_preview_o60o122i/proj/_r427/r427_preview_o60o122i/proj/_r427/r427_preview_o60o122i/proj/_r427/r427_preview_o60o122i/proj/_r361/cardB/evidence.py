#!/usr/bin/env python3
# S361-R361-B one-pass static evidence collector.
# Parses PE once, streams TSV once, emits result.txt once.
import hashlib
import os
import re
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PEF = ROOT + "/ra2bench/gamemd.exe"
EVID = ROOT + "/_r360/EVIDENCE_R360.md"
OUT = ROOT + "/_r361/cardB/result.txt"

EXPECT = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PEF: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    EVID: "840916800f57bc94a5fceb9a2bbeb832ec095302d973d056913a832db33c7693",
}
EXPECT_ROWS_RAW = 1392706
EXPECT_IMAGE_BASE = 0x400000

SLICES = [
    ("S_callee_7c978a", 0x7C9780, 0x7C97D0),
    ("S_callee_7b46f0", 0x7B46E0, 0x7B4730),
    ("S_consumer_77c960", 0x77C960, 0x77C99D),
]

# canonical operand tokens (exact text equality at token level)
TARGETS = [
    ("glob_00b76980", "0xb76980"),
    ("glob_00b76984", "0xb76984"),
    ("glob_00b76988", "0xb76988"),
    ("call_7c978a", "0x7c978a"),
    ("call_7b46f0", "0x7b46f0"),
    ("fake_glob_00b7697c", "0xb7697c"),
    ("fake_call_7c978b", "0x7c978b"),
]
TARGET_MAP = dict(TARGETS)
GLOB_TOKENS = {"0xb76980", "0xb76984", "0xb76988"}
HEX_RE = re.compile(r"(?<![0-9a-fA-F])0[xX][0-9a-fA-F]+")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canon(tok):
    return "0x" + format(int(tok, 16), "x")


def op_tokens(operands):
    return [canon(m.group(0)) for m in HEX_RE.finditer(operands)]


hashes = {p: sha256_file(p) for p in (TSV, PEF, EVID)}

pe = pefile.PE(PEF)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.split(b"\0", 1)[0].decode("ascii", "replace")
    sections.append({
        "name": name,
        "va": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "praw": s.PointerToRawData,
        "rawsz": s.SizeOfRawData,
        "chars": s.Characteristics,
    })


def va_info(va):
    rva = va - image_base
    for sec in sections:
        if sec["va"] <= rva < sec["va"] + sec["rawsz"]:
            return sec, sec["praw"] + (rva - sec["va"])
    for sec in sections:
        if sec["va"] <= rva < sec["va"] + max(sec["vsize"], sec["rawsz"]):
            return sec, None
    return None, None


pe_blob = open(PEF, "rb").read()

# slice rows indexed by slice name; xref rows indexed by canonical token
slice_rows = {name: [] for name, _, _ in SLICES}
xref_rows = {tok: [] for _, tok in TARGETS}
xref_count = {tok: 0 for _, tok in TARGETS}
MAX_ROWS = 30

physical_rows = 0
parse_failures = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        physical_rows += 1
        line = line.rstrip("\n")
        parts = line.split("\t")
        if len(parts) != 4:
            parse_failures += 1
            continue
        astr, bstr, mnemonic, operands = parts
        try:
            addr = int(astr, 16)
        except ValueError:
            parse_failures += 1
            continue
        toks = op_tokens(operands)
        for tok in toks:
            if tok in xref_count:
                xref_count[tok] += 1
                if len(xref_rows[tok]) < MAX_ROWS:
                    xref_rows[tok].append(line)
        row = {"addr": addr, "bytes": bstr, "mn": mnemonic,
               "ops": operands, "line": line}
        for name, lo, hi in SLICES:
            if lo <= addr < hi:
                slice_rows[name].append(row)

# enrich slice rows with section and byte agreement
for name, lo, hi in SLICES:
    rows = slice_rows[name]
    for r in rows:
        sec, off = va_info(r["addr"])
        r["section"] = sec["name"] if sec else "NONE"
        try:
            want = bytes.fromhex(r["bytes"])
        except ValueError:
            want = None
        if off is None or want is None:
            r["agree"] = False
            r["agree_note"] = "no_file_bytes" if off is None else "bad_tsv_bytes"
        else:
            got = pe_blob[off:off + len(want)]
            r["agree"] = (got == want)
            r["agree_note"] = "ok" if r["agree"] else "mismatch"
    rows.sort(key=lambda x: x["addr"])


def fmt_rows(rows):
    return "\n".join("  " + (r["line"] if isinstance(r, dict) else r) for r in rows) if rows else "  (none)"


def slice_header(name, lo, hi):
    rows = slice_rows[name]
    secs = sorted({r["section"] for r in rows})
    bad = [r for r in rows if not r["agree"]]
    lines = []
    lines.append("--- %s [%08x,%08x) rows=%d sections=%s ---" %
                 (name, lo, hi, len(rows), ",".join(secs) if secs else "NONE"))
    if len(rows) < 2:
        lines.append("  SHORT_SLICE reason= fewer than 2 decoded rows in range")
    if len(secs) > 1:
        lines.append("  SECTION_CROSS reason= more than one section in slice")
    if bad:
        lines.append("  BYTE_DISAGREE count=%d" % len(bad))
    for r in rows:
        lines.append("  %08x | %s | %-8s | %-42s | %s | agree=%s(%s)" %
                     (r["addr"], r["bytes"], r["mn"], r["ops"],
                      r["section"], r["agree"], r["agree_note"]))
    return "\n".join(lines)


out = []
out.append("=== 1 INPUTS AND CONTROLS ===")
for p in (TSV, PEF, EVID):
    out.append("file=%s" % p)
    out.append("  sha256=%s expected=%s match=%s size=%d" %
               (hashes[p], EXPECT[p], hashes[p] == EXPECT[p], os.path.getsize(p)))
out.append("tsv_physical_rows=%d expected=%d match=%s" %
           (physical_rows, EXPECT_ROWS_RAW, physical_rows == EXPECT_ROWS_RAW))
out.append("tsv_parse_failures=%d" % parse_failures)
out.append("pe_image_base=%08x expected=%08x match=%s" %
           (image_base, EXPECT_IMAGE_BASE, image_base == EXPECT_IMAGE_BASE))
out.append("pe_section_count=%d" % len(sections))
for s in sections:
    out.append("  section=%-8s va=%08x vsize=%08x praw=%08x rawsz=%08x chars=%08x" %
               (s["name"], s["va"], s["vsize"], s["praw"], s["rawsz"], s["chars"]))

out.append("")
out.append("=== 2 INSTRUCTION SLICES ===")
for name, lo, hi in SLICES:
    out.append(slice_header(name, lo, hi))

out.append("")
out.append("=== 3 OPERAND XREFS (token text equality) ===")
for label, tok in TARGETS:
    cnt = xref_count[tok]
    out.append("target=%s token=%s count=%d" % (label, tok, cnt))
    if cnt <= MAX_ROWS:
        out.append(fmt_rows(xref_rows[tok]))
        out.append("  (all rows emitted)")
    else:
        out.append(fmt_rows(xref_rows[tok]))
        out.append("  TRUNCATED first=%d of %d rows" % (MAX_ROWS, cnt))

out.append("")
out.append("=== 4 CONSUMER 0x77c960-0x77c99d KEY ROWS ===")
cons = slice_rows["S_consumer_77c960"]
keys = []
for r in cons:
    t = op_tokens(r["ops"])
    if (r["mn"] == "mov" and "0xb76980" in t and "dword ptr [" in r["ops"] and "eax" in r["ops"].split(",")[0]):
        keys.append(("read_glob_00b76980", r))
    if (r["mn"] == "mov" and "0xb76988" in t and "dword ptr [" in r["ops"]):
        keys.append(("read_glob_00b76988", r))
    if r["mn"] == "lea" and "esi*4" in r["ops"].replace(" ", ""):
        keys.append(("scale4_lea", r))
    if r["mn"] in ("jl", "jle", "jmp") and "0x77c96c" in r["ops"]:
        keys.append(("loop_back_edge", r))
    if r["mn"] == "mov" and "0xb76980" in t and r["ops"].strip().endswith(", 0"):
        keys.append(("zero_write_glob_00b76980", r))
for tag, r in keys:
    out.append("  %-28s %08x | %s | %s | %s | agree=%s" %
               (tag, r["addr"], r["bytes"], r["mn"], r["ops"], r["agree"]))

out.append("")
out.append("=== 5 CALLEE 0x7b46f0 ECX / POINTER ROWS ===")
sl = slice_rows["S_callee_7b46f0"]
for r in sl:
    ops = r["ops"]
    hit = ("ecx" in ops) or ("[esi]" in ops.replace(" ", "")) or ("[ecx" in ops.replace(" ", ""))
    if hit:
        inbody = 0x7B46F0 <= r["addr"] <= 0x7B4709
        out.append("  %08x | %s | %s | %s | in_7b46f0_body=%s | agree=%s" %
                   (r["addr"], r["bytes"], r["mn"], ops, inbody, r["agree"]))
body = [r for r in sl if 0x7B46F0 <= r["addr"] <= 0x7B4709]
last_body = body[-1] if body else None
last_slice = sl[-1] if sl else None
out.append("  callee_7b46f0_last_body_row=%s" %
           ("%08x %s" % (last_body["addr"], last_body["mn"]) if last_body else "NONE"))
out.append("  callee_7b46f0_ends_with_ret=%s" %
           (str(bool(last_body and last_body["mn"] == "ret"))))
out.append("  slice_last_row=%s" %
           ("%08x %s" % (last_slice["addr"], last_slice["mn"]) if last_slice else "NONE"))
out.append("  slice_ends_with_ret_or_jump=%s" %
           (str(bool(last_slice and (last_slice["mn"] == "ret" or last_slice["mn"].startswith("j"))))))

out.append("")
out.append("=== 6 CALLEE 0x7c978a GLOBAL ACCESS / CALL / RET ===")
cb = [r for r in slice_rows["S_callee_7c978a"] if 0x7C978A <= r["addr"] <= 0x7C979B]
for r in cb:
    hits = [t for t in op_tokens(r["ops"]) if t in GLOB_TOKENS]
    out.append("  %08x | %s | %s | %s | globals_hit=%s | agree=%s" %
               (r["addr"], r["bytes"], r["mn"], r["ops"], ",".join(hits) if hits else "none", r["agree"]))
for r in cb:
    if r["mn"] == "call":
        out.append("  CALL_ROW %08x %s %s" % (r["addr"], r["bytes"], r["ops"]))
    if r["mn"] == "ret":
        out.append("  RET_ROW %08x %s %s" % (r["addr"], r["bytes"], r["ops"]))
any_glob = [r for r in cb if any(t in GLOB_TOKENS for t in op_tokens(r["ops"]))]
out.append("  reads_or_writes_00b76980_84_88=%s" % str(bool(any_glob)))

out.append("")
out.append("=== 7 CONTROLS AND VERDICT ===")
hash_ok = all(hashes[p] == EXPECT[p] for p in hashes)
rows_ok = physical_rows == EXPECT_ROWS_RAW
base_ok = image_base == EXPECT_IMAGE_BASE
parse_ok = parse_failures == 0
all_text = sorted({r["section"] for name, _, _ in SLICES for r in slice_rows[name]})
text_ok = (all_text == [".text"])
all_slice_rows = [r for name, _, _ in SLICES for r in slice_rows[name]]
byte_ok = all(r["agree"] for r in all_slice_rows)
counts = xref_count
fake_g = counts["0xb7697c"]
real_g = [counts["0xb76980"], counts["0xb76984"], counts["0xb76988"]]
fake_c = counts["0x7c978b"]
real_c = [counts["0x7c978a"], counts["0x7b46f0"]]
fake_ok = (fake_g <= min(real_g)) and (fake_c < min(real_c))
out.append("hashes_match=%s" % hash_ok)
out.append("row_count_match=%s" % rows_ok)
out.append("image_base_match=%s" % base_ok)
out.append("tsv_parse_clean=%s" % parse_ok)
out.append("all_sections_text=%s sections=%s" % (text_ok, ",".join(all_text)))
out.append("all_slice_rows_byte_agree=%s rows=%d" % (byte_ok, len(all_slice_rows)))
out.append("fake_global_count=%d real_global_counts=%s lower_or_equal=%s" %
           (fake_g, real_g, fake_g <= min(real_g)))
out.append("fake_call_count=%d real_call_counts=%s lower=%s" %
           (fake_c, real_c, fake_c < min(real_c)))
out.append("fake_controls_ok=%s" % fake_ok)

# hypothesis decision from static operand evidence only
cons_ok = any(r["addr"] == 0x77C960 and r["mn"] == "mov" and "0xb76980" in op_tokens(r["ops"]) for r in cons)
cons_base = any(r["addr"] == 0x77C96C and r["mn"] == "mov" and "0xb76988" in op_tokens(r["ops"]) for r in cons)
cons_lea = any(r["addr"] == 0x77C971 and r["mn"] == "lea" and "esi*4" in r["ops"].replace(" ", "") for r in cons)
cons_call = any(r["addr"] == 0x77C974 and r["mn"] == "call" and "0x7b46f0" in op_tokens(r["ops"]) for r in cons)
callee_ptr = any(r["addr"] in (0x7B46F3, 0x7B4702) and "[esi]" in r["ops"].replace(" ", "") for r in sl)
controls_ok = all([hash_ok, rows_ok, base_ok, parse_ok, text_ok, byte_ok, fake_ok])
if controls_ok and cons_ok and cons_base and cons_lea and cons_call and callee_ptr:
    verdict = "H1"
elif controls_ok:
    verdict = "H2"
else:
    verdict = "H3"
out.append("consumer_count_read=%s base_read=%s scale4_lea=%s call_7b46f0=%s" %
           (cons_ok, cons_base, cons_lea, cons_call))
out.append("callee_7b46f0_uses_esi_pointer=%s" % callee_ptr)
out.append("VERDICT: %s" % verdict)

with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(out) + "\n")
print("WROTE", OUT, "lines", len(out), "verdict", verdict)
