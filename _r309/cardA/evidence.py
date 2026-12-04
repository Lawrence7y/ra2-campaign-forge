#!/usr/bin/env python3
# R309 Card A evidence collector.
# One streaming pass over insn.tsv, bounded PE byte reads, single result.txt emission.
# No backticks and no CR characters are emitted anywhere.

import hashlib
import os
import re
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEF = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r309/cardA")
RESULT = os.path.join(OUTDIR, "result.txt")

EXPECTED = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PEF: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

TARGET_ADDRS = [0x87C2A8, 0x87C2AC, 0x87C2CC, 0x87C2DC, 0x87C2EC]
RESERVED = [0x87C2AC, 0x87C2CC, 0x87C2DC, 0x87C2EC]
GLOBALS = [0x7E11E4, 0x7E11E8, 0x7E11EC, 0x7E11F4]
FAKE = 0x87C2AD
POSCTRL = 0x87C368

WALKER = 0x7CD989
WIN_LO, WIN_HI = 0x7CC000, 0x7CF000
CODE_ANCHORS = [0x7CD98B, 0x7CD99C, 0x7CD9BC, 0x7CD9D2, 0x7CDA4D, 0x7CDA63]
DATA_ANCHORS = RESERVED
ANCHOR_SET = set(CODE_ANCHORS + DATA_ANCHORS)

L = []
def w(s=""):
    L.append(str(s))

def hx(v):
    return format(v, "x")

def mkpat(v):
    h = hx(v)
    return re.compile(r"(?<![0-9a-fA-F])(?:0[xX])?" + re.escape(h) + r"(?![0-9a-fA-F])", re.I)

pats = {v: mkpat(v) for v in set(TARGET_ADDRS + GLOBALS + [FAKE, POSCTRL])}

w("=== R309 CARD A EVIDENCE ===")
w("=== 1. CORPUS HASHES ===")
hashes = {}
for p in (TSV, PEF, SYM):
    d = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            d.update(chunk)
    hashes[p] = d.hexdigest()
    w("sha256 %s path=%s expected=%s match=%s" % (hashes[p], p, EXPECTED[p], hashes[p] == EXPECTED[p]))

# Exactly one streaming pass over the TSV.
row_count = 0
census = {v: [] for v in TARGET_ADDRS}
census_any = []
glob_rows = {v: [] for v in GLOBALS}
fake_rows = []
pos_rows = []
window = []
anchor_rows = {}

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
    for raw in fh:
        row_count += 1
        line = raw.rstrip("\n")
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        mn = parts[2]
        op = parts[3]
        hit = False
        for v in TARGET_ADDRS:
            if pats[v].search(op):
                census[v].append(line)
                hit = True
        if hit:
            census_any.append((addr, line))
        for v in GLOBALS:
            if pats[v].search(op):
                glob_rows[v].append(line)
        if pats[FAKE].search(op):
            fake_rows.append(line)
        if pats[POSCTRL].search(op):
            pos_rows.append(line)
        if WIN_LO <= addr <= WIN_HI:
            window.append((addr, parts[1], mn, op, line))
        if addr in ANCHOR_SET:
            anchor_rows[addr] = line

w("tsv_row_count=%d expected=1392706 match=%s" % (row_count, row_count == 1392706))

w("=== 2. STRICT BODY OF WALKER 0x%s ===" % hx(WALKER))
window.sort(key=lambda r: r[0])
rets = [r for r in window if r[2].lower().startswith("ret")]
pre = [r for r in rets if r[0] < WALKER]
fol = [r for r in rets if r[0] > WALKER]
w("ret_count_in_window=%d" % len(rets))
for r in rets:
    w("RET_BOUNDARY addr=0x%s row=%s" % (hx(r[0]), r[4]))
if pre:
    pre_ret = pre[-1]
    wb_entry_addr = min(r[0] for r in window if r[0] > pre_ret[0])
else:
    wb_entry_addr = window[0][0] if window else 0
if fol:
    wb_end_addr = fol[0][0]
else:
    wb_end_addr = window[-1][0] if window else 0
w("nearest_preceding_ret=0x%s" % hx(pre_ret[0]) if pre else "nearest_preceding_ret=NONE")
w("nearest_following_ret=0x%s" % hx(fol[0][0]) if fol else "nearest_following_ret=NONE")
w("strict_entry=0x%s strict_end_ret=0x%s" % (hx(wb_entry_addr), hx(wb_end_addr)))
w("walker_exact_rows=%d" % sum(1 for r in window if r[0] == WALKER))
body = [r for r in window if wb_entry_addr <= r[0] <= wb_end_addr]
w("strict_body_row_count=%d" % len(body))
for r in body:
    w("BODY %s" % r[4])

w("=== 3. GLOBAL ONE-PASS CENSUS (operands token match) ===")
w("census_any_rows=%d" % len(census_any))
for addr, line in census_any:
    w("CENSUS %s" % line)
for v in TARGET_ADDRS:
    w("HISTOGRAM 0x%s count=%d" % (hx(v), len(census[v])))

w("=== 4. ONE EXPLICIT EXCLUSION PREDICATE ===")
w("PREDICATE row in strict body [0x%s,0x%s], mnemonic cmp or push, operand contains a RESERVED token with hex-digit boundaries, case-insensitive" % (hx(wb_entry_addr), hx(wb_end_addr)))
cmp_rows = [r for r in body if r[2].lower().startswith("cmp") and any(pats[v].search(r[3]) for v in RESERVED)]
push_rows = [r for r in body if r[2].lower().startswith("push") and any(pats[v].search(r[3]) for v in RESERVED)]
w("loop_comparison_count=%d" % len(cmp_rows))
for r in cmp_rows:
    w("LOOP_CMP %s" % r[4])
w("post_loop_push_count=%d" % len(push_rows))
for r in push_rows:
    w("POST_PUSH %s" % r[4])

def extract(rowset):
    s = set()
    for r in rowset:
        for v in RESERVED:
            if pats[v].search(r[3]):
                s.add(v)
    return s

cmp_set = extract(cmp_rows)
push_set = extract(push_rows)
match_bool = (cmp_set == push_set == set(RESERVED))
w("exclusion_set=%s" % ",".join(hx(v) for v in sorted(cmp_set)))
w("push_set=%s" % ",".join(hx(v) for v in sorted(push_set)))
w("expected_set=%s" % ",".join(hx(v) for v in sorted(RESERVED)))
w("SET_MATCH_BOOL=%s" % str(match_bool))
for v in RESERVED:
    w("SLOT 0x%s index=%d offset=0x%s" % (hx(v), (v - 0x87C2A8) // 4, hx(v - 0x87C2A8)))
cmp_max = max((r[0] for r in cmp_rows), default=0)
push_min = min((r[0] for r in push_rows), default=0)
w("ordering_last_cmp=0x%s first_push=0x%s push_after_cmp=%s" % (hx(cmp_max), hx(push_min), cmp_max < push_min))
call_rows = [r for r in body if r[2].lower().startswith("call")]
for r in call_rows:
    w("BODY_CALL %s" % r[4])
indirect = [r for r in call_rows if r[0] > push_min and not re.match(r"^\s*0x[0-9a-fA-F]+", r[3])]
w("indirect_call_after_pushes=%d" % len(indirect))
for r in indirect:
    w("INDIRECT_CALL %s" % r[4])
w("anchor_0x7cd989_rows_near:")
for r in body:
    if 0x7CD980 <= r[0] <= 0x7CD9B0:
        w("NEAR98B %s" % r[4])

w("=== 5. GLOBAL REFERENCES 0x7e11e4/0x7e11e8/0x7e11ec/0x7e11f4 ===")
for v in GLOBALS:
    w("GLOBAL 0x%s count=%d" % (hx(v), len(glob_rows[v])))
    for line in glob_rows[v]:
        w("GREF %s" % line)

w("=== 6. PE BYTE ANCHORS (VA to file offset via section table) ===")
pe = pefile.PE(PEF, fast_load=True)
imagebase = pe.OPTIONAL_HEADER.ImageBase
w("image_base=0x%s" % hx(imagebase))
w("section_count=%d" % len(pe.sections))
for sec in pe.sections:
    w("SECTION name=%s va=0x%s vsize=0x%s raw_ptr=0x%s raw_size=0x%s" % (
        sec.Name.decode("latin-1").rstrip("\0"),
        hx(imagebase + sec.VirtualAddress),
        hx(sec.Misc_VirtualSize),
        hx(sec.PointerToRawData),
        hx(sec.SizeOfRawData),
    ))
with open(PEF, "rb") as pf:
    for va in CODE_ANCHORS + DATA_ANCHORS:
        rva = va - imagebase
        n = 16 if va in CODE_ANCHORS else 4
        status = "NO_SECTION"
        off_s = "NA"
        data_s = "NA"
        dword_s = "NA"
        secname = "NA"
        for sec in pe.sections:
            s_va = sec.VirtualAddress
            span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if s_va <= rva < s_va + span:
                secname = sec.Name.decode("latin-1").rstrip("\0")
                delta = rva - s_va
                if delta < sec.SizeOfRawData:
                    off = sec.PointerToRawData + delta
                    pf.seek(off)
                    data = pf.read(n)
                    status = "READABLE"
                    off_s = hx(off)
                    data_s = data.hex()
                    dword_s = hx(int.from_bytes(data[:4], "little"))
                else:
                    status = "BSS_ONLY"
                    off_s = "NO_FILE_BYTES"
                break
        w("ANCHOR va=0x%s rva=0x%s section=%s status=%s file_off=%s bytes=%s le_dword=%s" % (
            hx(va), hx(rva), secname, status, off_s, data_s, dword_s))
        if va in anchor_rows:
            w("ANCHOR_TSV 0x%s %s" % (hx(va), anchor_rows[va]))
        else:
            w("ANCHOR_TSV 0x%s NO_EXACT_ROW" % hx(va))

w("=== 7. CONTROLS ===")
w("POSCTRL_CMP_GLOBAL_COUNT=%d" % len(pos_rows))
for line in pos_rows:
    w("POSCTRL_CMP %s" % line)
pos_in_body = [r for r in body if pats[POSCTRL].search(r[3])]
w("POSCTRL_CMP_IN_STRICT_BODY=%d" % len(pos_in_body))
for r in pos_in_body:
    w("POSCTRL_BODY %s" % r[4])
add4 = [r for r in body if r[2].lower() == "add" and re.search(r"(?:^|,)\s*(?:0[xX])?4(?:\s|,|$)", r[3])]
w("STRIDE_ADD4_COUNT_IN_BODY=%d" % len(add4))
for r in add4:
    w("STRIDE_ADD4 %s" % r[4])
w("NEGCTRL_FAKE_0x%s_HITS=%d" % (hx(FAKE), len(fake_rows)))
for line in fake_rows:
    w("NEGCTRL_UNEXPECTED %s" % line)
pos_ok = bool(pos_in_body) and bool(add4)
neg_ok = (len(fake_rows) == 0)
w("POSITIVE_CONTROL_PASS=%s NEGATIVE_CONTROL_PASS=%s" % (str(pos_ok), str(neg_ok)))

w("=== 8. VERDICT ===")
cond = {
    "hash_match": all(hashes[p] == EXPECTED[p] for p in hashes),
    "four_loop_cmps": len(cmp_rows) == 4,
    "four_post_pushes": len(push_rows) == 4,
    "set_match": match_bool,
    "push_after_cmp": cmp_max < push_min,
    "indirect_callee": len(indirect) > 0,
    "positive_control": pos_ok,
    "negative_control": neg_ok,
}
for k, v in cond.items():
    w("COND %s=%s" % (k, str(v)))
verdict = "H1" if all(cond.values()) else "H2"
w("VERDICT=%s" % verdict)
w("VERDICT_BASIS exclusion_set and post_loop_push_set are %s under PREDICATE with %s" % (
    "identical" if match_bool else "different",
    "matching indirect callee" if indirect else "no confirmed indirect callee"))

# Exactly one emission, LF only, zero CR, zero backticks.
text = "\n".join(L) + "\n"
text += "result_cr_count=%d\n" % text.count("\r")
text += "result_backtick_count=%d\n" % text.count(chr(96))
os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
final = open(RESULT, "rb").read()
print("wrote %s bytes=%d lines=%d cr=%d backticks=%d verdict=%s" % (
    RESULT, len(final), final.count(b"\n"), final.count(b"\r"), final.count(bytes([96])), verdict))
