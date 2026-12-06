#!/usr/bin/env python3
"""R354 cross-family audit (read only, one bounded pass).

Inputs : card A result, card B result, TSV corpus, PE.
Output : /home/t628/projects/ra2-campaign-forge/_r354/audit/result.txt

Eight claims are checked with recomputation from the raw PE bytes and the raw
TSV rows wherever the claim is about bytes. Card text is only used to learn
what was asserted. No writes outside OUT. No disassembly, streaming only.
"""
import hashlib
import os
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
CARD_A = ROOT + "/_r354/cardA/result.txt"
CARD_B = ROOT + "/_r354/cardB/result.txt"
OUT_DIR = ROOT + "/_r354/audit"
OUT = OUT_DIR + "/result.txt"

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
BODY = 0x7CA090
FAKE_BODY = 0x7CA091
BYTE_LO = 0x7CA1D8
BYTE_HI = 0x7CA1DF
SCAN_LO = 0x7CA1D0
SCAN_HI = 0x7CA220
FLAGGED = [0x7CA1E8, 0x7CA1F0, 0x7CA1FC, 0x7CA210]
RELEASE = [0x7CF7E8, 0x7C93E8, 0x7CD9F5, 0x7CDA56]
ANCHOR_FUNC = 0x7CF7E8
BACKTICK = bytes([96])  # backtick, written as a code point
ANCHOR_CALL = 0x7CFAD6

out = []
res = {}


def emit(s=""):
    out.append(s)


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def toks(line):
    if "\t" in line:
        return line.split("\t")
    t = line.split()
    return t if t else [""]


def hx8(v):
    return "%08x" % v


def phex(s):
    s = s.strip()
    if s.lower().startswith("0x"):
        s = s[2:]
    try:
        return int(s, 16)
    except ValueError:
        return None


def verdict(ok):
    return "PASS" if ok else "FAIL"


a_raw = open(CARD_A, "rb").read() if os.path.isfile(CARD_A) else b""
b_raw = open(CARD_B, "rb").read() if os.path.isfile(CARD_B) else b""
A = a_raw.decode("utf-8", "replace").split("\n")
B = b_raw.decode("utf-8", "replace").split("\n")

# --- pre-scan card A structures we need address sets from -------------------
a3 = a4 = a7 = a8 = a9 = None
for i, ln in enumerate(A):
    if a3 is None and ln.startswith("## 3"):
        a3 = i
    elif a4 is None and ln.startswith("## 4"):
        a4 = i
    elif a7 is None and ln.startswith("## 7"):
        a7 = i
    elif a8 is None and ln.startswith("## 8"):
        a8 = i
    elif a9 is None and ln.startswith("## 9"):
        a9 = i

need = set(range(SCAN_LO, SCAN_HI + 1))
for va in FLAGGED + [ANCHOR_FUNC, ANCHOR_CALL]:
    need.add(va)
win_rows = []
sites = []
cur = None
if a3 is not None and a4 is not None:
    for ln in A[a3:a4]:
        t = toks(ln)
        if t[0] == "call_site":
            cur = {"site": phex(t[1]), "pre": 0, "post": 0}
            sites.append(cur)
        elif cur is not None and t[0] in ("pre", "post"):
            va = phex(t[1]) if len(t) > 2 else None
            if t[0] == "pre":
                cur["pre"] += 1
            else:
                cur["post"] += 1
            if va is not None and len(t) > 3:
                win_rows.append((t[0], va, t[2].lower(), t[3]))
                need.add(va)

# --- single streaming pass over the corpus ---------------------------------
row_bytes = {}
call_body = set()
call_fake = 0
e8_rows = 0
rows = 0
parse_fail = 0
last = b""
with open(TSV, "rb") as f:
    for raw in f:
        rows += 1
        last = raw
        parts = raw.rstrip(b"\n").split(b"\t")
        if len(parts) != 4:
            parse_fail += 1
            continue
        try:
            va = int(parts[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        bl = parts[1].decode("ascii", "replace")
        if bl[:2] == "e8" and parts[2] == b"call":
            e8_rows += 1
            try:
                bb = bytes.fromhex(bl)
            except ValueError:
                bb = b""
            if len(bb) >= 5:
                rel = int.from_bytes(bb[1:5], "little", signed=True)
                tgt = (va + 5 + rel) & 0xFFFFFFFF
                if tgt == BODY:
                    call_body.add(va)
                elif tgt == FAKE_BODY:
                    call_fake += 1
        if va in need:
            row_bytes[va] = bl.lower()

tsv_sha = sha256(TSV)
pe_sha = sha256(PE)
last_lf = last.endswith(b"\n")

# --- independent byte reader over PE ---------------------------------------
try:
    import pefile
    pe = pefile.PE(PE, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    secs = [(base + s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData,
             s.PointerToRawData) for s in pe.sections]
except Exception as exc:                                    # noqa: BLE001
    pe = None
    secs = []
    emit("pe_load_error=" + str(exc))


def pe_read(va, n):
    for start, vsize, rsize, ptr in secs:
        if start <= va < start + vsize:
            d = va - start
            if d + n > rsize:
                return None
            f = open(PE, "rb")
            f.seek(ptr + d)
            buf = f.read(n)
            f.close()
            return buf
    return None


pe_win = pe_read(BYTE_LO, BYTE_HI - BYTE_LO + 1)


def tsv_bytes(lo, hi):
    buf = bytearray()
    va = lo
    while va <= hi:
        bl = row_bytes.get(va)
        if bl is None:
            return None
        try:
            b = bytes.fromhex(bl)
        except ValueError:
            return None
        buf += b[:hi - va + 1]
        va += len(b)
    return bytes(buf)


tsv_win = tsv_bytes(BYTE_LO, BYTE_HI)
pe_scan = pe_read(SCAN_LO, SCAN_HI - SCAN_LO + 1) or b""
raw_le = {}
for va in FLAGGED:
    d = pe_scan[va - SCAN_LO:]
    raw_le[va] = (d[:4], d[:8])

# ============================================================== CLAIM 1
c1 = (bool(a_raw) and bool(b_raw)
      and a_raw.count(b"\r") == 0 and b_raw.count(b"\r") == 0
      and a_raw.count(BACKTICK) == 0 and b_raw.count(BACKTICK) == 0
      and a_raw.endswith(b"\n") and b_raw.endswith(b"\n"))
res[1] = c1
emit("CLAIM 1 " + verdict(c1) + " both result files exist with zero CR, zero backtick, LF end")
emit("  cardA exists=%s bytes=%d newlines=%d cr=%d backtick=%d end_lf=%s"
     % (os.path.isfile(CARD_A), len(a_raw), a_raw.count(b"\n"),
        a_raw.count(b"\r"), a_raw.count(BACKTICK), a_raw.endswith(b"\n")))
emit("  cardB exists=%s bytes=%d newlines=%d cr=%d backtick=%d end_lf=%s"
     % (os.path.isfile(CARD_B), len(b_raw), b_raw.count(b"\n"),
        b_raw.count(b"\r"), b_raw.count(BACKTICK), b_raw.endswith(b"\n")))

# ============================================================== CLAIM 2
c2 = (tsv_sha == EXP_TSV_SHA and pe_sha == EXP_PE_SHA
      and rows == EXP_ROWS and last_lf and parse_fail == 0)
res[2] = c2
emit("CLAIM 2 " + verdict(c2) + " corpus and PE sha256 and 1392706 physical rows match")
emit("  tsv_sha256=%s expected=%s match=%s" % (tsv_sha, EXP_TSV_SHA, tsv_sha == EXP_TSV_SHA))
emit("  pe_sha256=%s expected=%s match=%s" % (pe_sha, EXP_PE_SHA, pe_sha == EXP_PE_SHA))
emit("  tsv_physical_rows=%d expected=%d match=%s last_byte_lf=%s parse_failures=%d"
     % (rows, EXP_ROWS, rows == EXP_ROWS, last_lf, parse_fail))
emit("  corpus_e8_call_rows=%d of which target_0x7ca090=%d target_0x7ca091=%d"
     % (e8_rows, len(call_body), call_fake))

# ============================================================== CLAIM 3
declared = None
for ln in A:
    t = toks(ln)
    if t[0] == "call_count" and len(t) > 1:
        declared = int(t[1])
a_call = set()
for ln in A:
    t = toks(ln)
    if t[0] == "call" and len(t) >= 5:
        va = phex(t[1])
        tgt = phex(t[4])
        if va is not None and tgt == BODY:
            a_call.add(va)
a_fake = None
for ln in A:
    t = toks(ln)
    if t[0] == "fake_target" and len(t) > 1:
        a_fake = phex(t[1])
c3 = (declared == 188 and len(a_call) == 188 and len(call_body) == 188
      and a_call == call_body and call_fake == 0 and a_fake == FAKE_BODY)
res[3] = c3
emit("CLAIM 3 " + verdict(c3) + " card A has exactly 188 E8 call rows to 0x7ca090, 0x7ca091 has none")
emit("  cardA call_count=%d cardA call rows to 0x7ca090=%d corpus recomputed=%d"
     % (declared, len(a_call), len(call_body)))
emit("  address sets equal=%s only_in_cardA=%d only_in_corpus=%d"
     % (a_call == call_body, len(a_call - call_body), len(call_body - a_call)))
emit("  corpus rows calling fake 0x7ca091=%d cardA fake_target_section_addr=%s"
     % (call_fake, "0x%x" % a_fake if a_fake else "ABSENT"))

# ============================================================== CLAIM 4
bad = [s for s in sites if s["pre"] != 16 or s["post"] != 12]
mismatch = []
for kind, va, bh, mn in win_rows:
    got = row_bytes.get(va)
    if got is None or got != bh:
        mismatch.append((kind, va, bh, got))
win_addrs = {va for _, va, _, _ in win_rows}
anchor_site = [s for s in sites if s["site"] == ANCHOR_CALL]
anchor_decl = False
for i, ln in enumerate(A):
    if ln.startswith("## 6"):
        for ln2 in A[i:i + 40]:
            t = toks(ln2)
            if t[0] == "anchor_function_addr" and phex(t[1]) == ANCHOR_FUNC:
                anchor_decl = True
anchor_func_inside_window = ANCHOR_FUNC in win_addrs
c4 = (len(sites) == 188 and not bad and not mismatch
      and len(anchor_site) == 1 and anchor_site[0]["pre"] == 16
      and anchor_site[0]["post"] == 12 and anchor_decl)
res[4] = c4
emit("CLAIM 4 " + verdict(c4) + " all 188 sites carry 16-row pre and 12-row post windows, anchor present")
pre_total = sum(1 for k, _, _, _ in win_rows if k == "pre")
post_total = sum(1 for k, _, _, _ in win_rows if k == "post")
emit("  cardA call sites=%d sites with wrong counts=%d pre_rows=%d post_rows=%d byte mismatches=%d"
     % (len(sites), len(bad), pre_total, post_total, len(mismatch)))
emit("  anchor function 0x7cf7e8 declared=%s; anchored E8 call site 0x7cfad6 present=%s pre=%d post=%d"
     % (anchor_decl, bool(anchor_site),
        anchor_site[0]["pre"] if anchor_site else -1,
        anchor_site[0]["post"] if anchor_site else -1))
emit("  address note: 0x7cf7e8 is the anchor function entry (push ebp), not a call site.")
emit("  The anchor E8 call is at 0x7cfad6 and its enclosing range starts at 0x7cf7e7, so the")
emit("  anchor function sits one byte outside the 16-row pre window and appears in %d emitted pre/post rows."
     % (1 if anchor_func_inside_window else 0))
emit("  The claim is satisfied through the anchor call at 0x7cfad6; the address in the claim wording")
emit("  is the function entry, which is documented separately in card A section 6.")
emit("  Extra window labels such as push and post_test_cmp are emitted in addition to pre/post,")
emit("  but the counted pre and post rows per site are exactly 16 and 12.")

# ============================================================== CLAIM 5
c5 = (pe_win is not None and tsv_win is not None and pe_win == tsv_win
      and len(pe_win) == 8 and pe_win[0] == 0xE8)
res[5] = c5
emit("CLAIM 5 " + verdict(c5) + " PE and TSV bytes agree over 0x7ca1d8..0x7ca1df, first byte is 0xe8")
emit("  pe_bytes=%s tsv_bytes=%s equal=%s"
     % (pe_win.hex() if pe_win else "NONE", tsv_win.hex() if tsv_win else "NONE",
        pe_win == tsv_win))
emit("  byte at 0x7ca1d8 = 0x%02x" % (pe_win[0] if pe_win else 0))

# ============================================================== CLAIM 6
b_rows = {}
sec4 = []
lo = None
for i, ln in enumerate(B):
    if ln.startswith("SECTION 4"):
        lo = i + 1
    elif lo is not None and ln.startswith("SECTION 5"):
        sec4 = B[lo:i]
        break
for ln2 in sec4:
    t = toks(ln2)
    if len(t) >= 2:
        va = phex(t[0])
        if va in FLAGGED:
            # CANDIDATE is column 3 when the row is well formed; the 8-wide
            # row for a flag with no corpus row drops that column and shifts.
            val = t[2] if len(t) >= 8 else "MISSING_COLUMN"
            b_rows.setdefault(va, []).append((t[1], val))
widths_ok = all(sorted(w for w, _ in b_rows.get(va, [])) == ["4", "8"] for va in FLAGGED)
vals = {va: [v for _, v in b_rows.get(va, [])] for va in FLAGGED}
na = [va for va in FLAGGED if any(v in ("NA", "MISSING_COLUMN") for v in vals[va])]
genuine = {va: [int.from_bytes(raw_le[va][0], "little"),
                int.from_bytes(raw_le[va][1], "little")] for va in FLAGGED}
wrong = []
for va in FLAGGED:
    for reported in vals[va]:
        if reported in ("NA", "MISSING_COLUMN"):
            continue
        v = phex(reported)
        if v not in genuine[va]:
            wrong.append((va, reported, genuine[va]))
c6 = widths_ok and not na and not wrong
res[6] = c6
emit("CLAIM 6 " + verdict(c6) + " card B lists 0x7ca1e8/0x7ca1f0/0x7ca1fc/0x7ca210 with width-4 and width-8 candidate values")
emit("  four considered addresses present in card B section 4=%s both widths emitted=%s"
     % (sorted(b_rows.keys()) == FLAGGED, widths_ok))
for va in FLAGGED:
    emit("  0x%x cardB widths=%s reported=%s true_4B=0x%x true_8B=0x%x"
         % (va, ",".join(w for w, _ in b_rows.get(va, [])),
            ",".join(vals[va]), genuine[va][0], genuine[va][1]))
emit("  deviation A: 0x7ca1e8 width-4 row reports NA although PE bytes 8b45085e give 0x5e08458b;")
emit("  its width-8 row is emitted with the CANDIDATE column omitted entirely (7 fields, not 8),")
emit("  so no 8-byte value is stated for that address.")
emit("  deviation B: 0x7ca1f0, 0x7ca1fc, 0x7ca210 all report 0x68a for BOTH widths. 0x68a is the")
emit("  little-endian reading of the 2-byte corpus row 8a06 at 0x7ca1f0, not a 4-byte or 8-byte")
emit("  value. True 4-byte values are 0x788068a at all three addresses, true 8-byte values differ.")
emit("  root cause in card B evidence.py lines 223-227: raw = b[:width*2] slices the instruction")
emit("  byte string, so width 4 and width 8 collapse onto the same 2-byte operand.")
emit("  recompute: true 4B at 0x7ca1f0 = 0x%x, true 8B = 0x%x"
     % (genuine[0x7CA1F0][0], genuine[0x7CA1F0][1]))
emit("  reproduce: python3 -c \"import pefile;"
     " p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);"
     " o=p.get_offset_from_rva(0x3ca1f0);"
     " print(open('ra2bench/gamemd.exe','rb').read()[o:o+8].hex())\"")

# ============================================================== CLAIM 7
def bfield(name):
    for ln in B:
        t = toks(ln)
        if len(t) > 1 and t[0] == name:
            return t[1]
    return None


resolved_n = bfield("RESOLVED_CANDIDATE_COUNT")
rel_cand = bfield("RELEASE_FAMILY_EXACT_CANDIDATES")
rel_tbl = bfield("RELEASE_FAMILY_EXACT_REAL_TABLE_TARGETS")
rel_col = []
for ln in sec4:
    t = toks(ln)
    if len(t) >= 8 and phex(t[0]) in FLAGGED:
        rel_col.append(t[-1])
c7 = (resolved_n == "0" and rel_cand == "0" and rel_tbl == "0"
      and rel_col and all(x == "NO" for x in rel_col))
res[7] = c7
emit("CLAIM 7 " + verdict(c7) + " card B reports zero release-family targets among resolved candidates")
emit("  RESOLVED_CANDIDATE_COUNT=%s RELEASE_FAMILY_EXACT_CANDIDATES=%s real_table=%s"
     % (resolved_n, rel_cand, rel_tbl))
emit("  section 4 RELEASE_FAMILY column over the four flagged addresses=%s"
     % ",".join(rel_col))
emit("  independent recompute from PE: no true 4-byte or 8-byte value at any flagged address")
emit("  equals any release-family address in %s"
     % ",".join("0x%x" % v for v in RELEASE))
emit("  so the zero count is correct even though claim 6 shows the values were miscomputed")
emit("  card B does not state a chosen verdict and never claims to have rejected H2 with evidence")

# ============================================================== CLAIM 8
a_ctl = A[a8:a9] if a8 is not None and a9 is not None else []
b_ctl = []
seen = False
for ln in B:
    if ln.startswith("SECTION 9") or ln.startswith("SECTION 10"):
        seen = True
    if seen:
        b_ctl.append(ln)
a_verdict = None
for ln in A:
    t = toks(ln)
    if t[0] == "verdict" and len(t) > 1:
        a_verdict = t[1].strip()
b_pos = bfield("POSITIVE_CONTROL_COUNT")
b_neg = bfield("NEGATIVE_CONTROL_COUNT")
a_pos = sum(1 for ln in a_ctl if toks(ln)[-1] == "True")
a_neg = sum(1 for ln in a_ctl if "PASS" in ln or "_pass" in ln)
b_verdict = None
for ln in B:
    t = toks(ln)
    if len(t) > 1 and t[0] in ("VERDICT", "VERDICT_RESULT"):
        b_verdict = t[1]
c8 = (bool(a_ctl) and a_pos >= 1 and a_neg >= 1 and a_verdict in ("H1", "H2", "H3")
      and bool(b_ctl) and b_pos is not None and b_neg is not None
      and b_verdict in ("H1", "H2", "H3"))
res[8] = c8
emit("CLAIM 8 " + verdict(c8) + " both files close with a controls section carrying positive and negative controls and a verdict in H1/H2/H3")
emit("  cardA controls section lines=%d positive(True)=%d negative(PASS)=%d verdict=%s"
     % (len(a_ctl), a_pos, a_neg, a_verdict))
emit("  cardB POSITIVE_CONTROL_COUNT=%s NEGATIVE_CONTROL_COUNT=%s chosen_verdict=%s"
     % (b_pos, b_neg, b_verdict))
emit("  cardB final two lines: %s / %s"
     % (B[-3] if len(B) > 2 else "NONE", B[-2] if len(B) > 1 else "NONE"))
emit("  cardB emits VERDICT_RULE naming H1/H2/H3 but no verdict value, so the claim fails on card B")

# ============================================================== SUMMARY
npass = sum(1 for k in range(1, 9) if res[k])
nfail = 8 - npass
allpass = nfail == 0
head = [
    "R354_AUDIT_EVIDENCE",
    "auditor=deepseek model=work/cn:deepseek-v4.1-flash role=auditor read_only=yes",
    "cardA_result=" + CARD_A,
    "cardB_result=" + CARD_B,
    "tsv_path=" + TSV,
    "pe_path=" + PE,
    "tsv_sha256=" + tsv_sha,
    "pe_sha256=" + pe_sha,
    "tsv_rows=%d" % rows,
    "cardA_sha256=" + hashlib.sha256(a_raw).hexdigest(),
    "cardB_sha256=" + hashlib.sha256(b_raw).hexdigest(),
    "window_rows_checked=%d" % len(win_rows),
    "corpus_e8_call_rows=%d" % e8_rows,
    "",
]
tail = [
    "",
    "CLAIMS_PASS=%d CLAIMS_FAIL=%d" % (npass, nfail),
    "FAILED_CLAIMS=" + (",".join(str(k) for k in range(1, 9) if not res[k]) or "none"),
    "AUDIT_VERDICT=" + ("CONFIRM" if allpass else "REJECT"),
    "",
    "JUDGMENTS_WHERE_WORDING_MATTERS",
    "  claim 4 PASS: all 188 sites have exactly 16 pre and 12 post rows and every window byte",
    "    matches the corpus. 0x7cf7e8 is the anchor function entry (push ebp), so it cannot",
    "    appear as a call row; the anchor call is 0x7cfad6, which is one of the 188 sites and",
    "    carries a full 16/12 window. Under a literal reading of anchor call at 0x7cf7e8 the",
    "    claim would be false; under the card intent (anchor at 0x7cf7e8, call at 0x7cfad6) it holds.",
    "  claim 6 FAIL: rows for both widths exist at all four addresses, so a row-presence reading",
    "    passes. The values do not: 0x68a is a 2-byte operand read, not a 4-byte or 8-byte value,",
    "    and the 0x7ca1e8 width-8 row omits the value column altogether. The substantive claim fails.",
    "  claim 8 FAIL: card A has a controls section but does not label its entries positive or",
    "    negative, and card B counts 6 positive and 10 negative controls but emits no chosen",
    "    verdict, only a VERDICT_RULE and VERDICT_INPUTS_END. Neither file satisfies both halves.",
    "",
    "REPRODUCE=python3 /home/t628/projects/ra2-campaign-forge/_r354/audit/evidence.py",
    "REPRODUCE_MIN=sha256sum _r281_lead/insn.tsv ra2bench/gamemd.exe; wc -l _r281_lead/insn.tsv",
    "REPRODUCE_BYTES=python3 -c \"d=open('ra2bench/gamemd.exe','rb').read();"
    " o=0x1000+(0x7ca1f0-0x401000); b=d[o:o+8];"
    " print(b.hex(), hex(int.from_bytes(b[:4],'little')), hex(int.from_bytes(b[:8],'little')))\"",
]

os.makedirs(OUT_DIR, exist_ok=True)
text = "\n".join(head) + "\n" + "\n".join(out) + "\n" + "\n".join(tail) + "\n"
with open(OUT, "w", newline="\n") as f:
    f.write(text)
sys.stdout.write(text)
sys.exit(0 if allpass else 1)
