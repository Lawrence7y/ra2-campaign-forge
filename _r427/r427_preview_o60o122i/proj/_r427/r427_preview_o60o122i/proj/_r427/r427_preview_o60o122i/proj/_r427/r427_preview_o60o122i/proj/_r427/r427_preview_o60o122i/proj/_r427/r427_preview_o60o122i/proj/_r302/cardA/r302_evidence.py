#!/usr/bin/env python3
"""R302 Card A: vptr installer bodies and COL installation.

One bounded streaming pass over insn.tsv. No gamemd.exe execution, no
Capstone detail mode and no whole-text disassembly. All output in result.txt
(LF only, no backticks), followed by SUMMARY_A.md.
"""
import hashlib
import json
import os
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUTDIR = os.path.join(ROOT, "_r302", "cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

EXPECT = {
    "PE": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "SYM": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
    "TSV": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
}
EXPECT_ROWS = 1392706
VPTRS = {0x007E1FB4, 0x007E1FBC}
COLS = {0x007FAFC0, 0x007FB160}
VP2COL = {0x007E1FB4: 0x007FB160, 0x007E1FBC: 0x007FAFC0}
COL2VP = {0x007FB160: 0x007E1FB4, 0x007FAFC0: 0x007E1FBC}
FAKE_COLS = {0x007FAFC1, 0x007FB161}
STORES = [0x00410174, 0x0041017B, 0x004101C2, 0x004101C9, 0x005BE9BD, 0x006CFE3C]
STORE_SET = set(STORES)
MAX_INSNS = 64
MAX_BYTES = 256
BT = chr(96)


def shafile(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def clean(s):
    return s.replace(BT, "'").replace("\r", "")


def lineout(lines, s=""):
    lines.append(clean(str(s)))


# ---- hashes and symbols ----
pe_sha, sym_sha = shafile(PE), shafile(SYM)
sym_obj = json.load(open(SYM, "r", encoding="utf-8"))
classes = sym_obj.get("classes", {})
col_records = {}
for va in COLS:
    hits = []
    for name, rec in classes.items():
        cv = rec.get("col_va") or ""
        if cv.upper() == ("%08X" % va):
            hits.append((name, rec))
    col_records[va] = hits

# ---- bounded PE header / bytes ----
pe = open(PE, "rb").read()
lf = struct.unpack_from("<I", pe, 0x3C)[0]
assert pe[lf:lf + 4] == b"PE\0\0"
machine, nsec, _ts, _ps, _ns, opts, _ch = struct.unpack_from("<HHIIIHH", pe, lf + 4)
opt = lf + 24
magic = struct.unpack_from("<H", pe, opt)[0]
image_base = struct.unpack_from("<I", pe, opt + 28)[0]
sections = []
for i in range(nsec):
    o = opt + opts + 40 * i
    nm = pe[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vs, va, rs, pr = struct.unpack_from("<IIII", pe, o + 8)
    sections.append((nm, va, vs, pr, rs))


def rva2off(rva):
    for nm, va, vs, pr, rs in sections:
        if va <= rva < va + max(vs, rs):
            return pr + (rva - va)
    return None


def pebytes(va, n=16):
    o = rva2off(va - image_base)
    return pe[o:o + n] if o is not None else b""


# ---- single streaming TSV pass ----
rows = []  # (line_no, addr, bytes_hex, mnemonic, operands)
tsv_sha = None
with open(TSV, "rb") as f:
    h = hashlib.sha256()
    for lineno, raw in enumerate(f, 1):
        h.update(raw)
        text = raw.decode("utf-8", "replace").rstrip("\n")
        parts = text.split("\t")
        if len(parts) < 4:
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            continue
        rows.append((lineno, a, parts[1].lower(), parts[2].lower(), "\t".join(parts[3:])))
tsv_sha = h.hexdigest()

addr_index = {}
for idx, r in enumerate(rows):
    addr_index.setdefault(r[1], []).append(idx)


def prev_row(idx):
    """Nearest lower-address decoded row. TSV is not globally sorted."""
    va = rows[idx][1]
    best = None
    for j in range(max(0, idx - 256), idx):
        if rows[j][1] < va and (best is None or rows[j][1] > rows[best][1]):
            best = j
    return best


def next_row(idx):
    """Nearest higher-address decoded row."""
    va = rows[idx][1]
    best = None
    for j in range(idx + 1, min(len(rows), idx + 257)):
        if rows[j][1] > va and (best is None or rows[j][1] < rows[best][1]):
            best = j
    return best

# ---- helpers ----
def imm_set(ops):
    out = set()
    for tok in ops.replace(",", " ").replace("[", " ").replace("]", " ").split():
        tok = tok.strip().lower()
        if tok.startswith("0x"):
            try:
                out.add(int(tok, 16))
            except ValueError:
                pass
    return out


def is_ret(row):
    m = row[3]
    if m == "ret":
        return True
    return m.startswith("ret ") and m[4:].strip().startswith(("0x", "-", "+", "4", "8", "c", "1"))


def is_prologue(row):
    """push esi/edi or other pushed-register style prologue (card wording)."""
    m = row[3]
    o = row[4].strip().lower()
    if m == "push" and o in ("esi", "edi", "ebx", "ebp", "ecx"):
        return True
    return False


def segment_body(store_idx):
    # backward: nearest push esi/edi style prologue, <=64 insns / 256 bytes
    start = None
    cur = store_idx
    nbytes = 0
    for _ in range(MAX_INSNS):
        p = prev_row(cur)
        if p is None:
            break
        nbytes += len(bytes.fromhex(rows[p][2]))
        if nbytes > MAX_BYTES:
            break
        if is_prologue(rows[p]):
            start = p
            break
        cur = p
    if start is None:
        start = store_idx
        prologue_found = False
    else:
        prologue_found = True
    # forward: first ret / ret imm16, cap 64 insns and 256 bytes
    # Stitch across decoded gaps (TSV omits undecodable bytes) by walking
    # descending-address rows until a ret is reached.
    all_rows = list(range(len(rows)))
    end = None
    cur = start
    total = 0
    for _ in range(MAX_INSNS):
        total += len(bytes.fromhex(rows[cur][2]))
        if total > MAX_BYTES:
            break
        if is_ret(rows[cur]) and cur >= store_idx:
            end = cur
            break
        va = rows[cur][1]
        nxt = None
        for j in range(cur + 1, min(len(rows), cur + 512)):
            if rows[j][1] > va:
                if nxt is None or rows[j][1] < rows[nxt][1]:
                    nxt = j
                # stop scanning once we are past nearby candidates
                if rows[j][1] > va + 32:
                    break
        if nxt is None:
            break
        cur = nxt
    if end is None:
        end = cur
    ret_reached = is_ret(rows[end])
    return start, end, prologue_found, ret_reached


L = []
lineout(L, "R302 CARD A - VPTR INSTALLER BODIES AND COL INSTALLATION")
lineout(L, "TSV path: %s" % TSV)
lineout(L, "TSV sha256: %s" % tsv_sha)
lineout(L, "TSV sha256 expected: %s" % EXPECT["TSV"])
lineout(L, "TSV sha256 match: %s" % (tsv_sha == EXPECT["TSV"]))
lineout(L, "TSV decoded rows: %d" % len(rows))
lineout(L, "TSV decoded rows expected: %d" % EXPECT_ROWS)
lineout(L, "TSV decoded rows match: %s" % (len(rows) == EXPECT_ROWS))
lineout(L, "PE path: %s" % PE)
lineout(L, "PE sha256: %s" % pe_sha)
lineout(L, "PE sha256 expected: %s" % EXPECT["PE"])
lineout(L, "PE sha256 match: %s" % (pe_sha == EXPECT["PE"]))
lineout(L, "SYM path: %s" % SYM)
lineout(L, "SYM sha256: %s" % sym_sha)
lineout(L, "SYM sha256 expected: %s" % EXPECT["SYM"])
lineout(L, "SYM sha256 match: %s" % (sym_sha == EXPECT["SYM"]))
lineout(L, "PE format: PE32 machine=%04x sections=%d image_base=%08X" % (machine, nsec, image_base))
for nm, va, vs, pr, rs in sections:
    lineout(L, "PE section: %s va=%08x vsize=%x praw=%08x rawsize=%08x" % (nm, va, vs, pr, rs))
lineout(L, "Body caps: %d instructions, %d bytes" % (MAX_INSNS, MAX_BYTES))
lineout(L, "")

# ---- section 1: exact store rows ----
lineout(L, "=== SECTION 1: EXACT STORE ROWS ===")
store_info = {}
for va in STORES:
    idxs = addr_index.get(va, [])
    lineout(L, "STORE %08X row_count=%d" % (va, len(idxs)))
    for idx in idxs:
        ln, a, b, m, o = rows[idx]
        imm = imm_set(o)
        ok = bool(imm & VPTRS) and m in ("mov", "mov word", "mov dword") and o.lower().startswith("dword ptr [")
        lineout(L, "STORE_ROW line=%d addr=%08X bytes=%s mnemonic=%s operands=%s" % (ln, a, b, m, o))
        lineout(L, "STORE_IMM imm_values=%s vptr_ok=%s" % (
            ",".join("%08X" % x for x in sorted(imm & VPTRS)), ok))
        store_info[va] = {"idx": idx, "row": rows[idx], "vptr": next(iter(imm & VPTRS)) if imm & VPTRS else None, "vptr_ok": ok}
lineout(L, "ALL_SIX_IMMEDIATE_VPTR_STORES: %s" % all(store_info[v]["vptr_ok"] for v in STORES))
lineout(L, "")

# ---- section 2: bodies ----
lineout(L, "=== SECTION 2: RET-BOUNDED BODY RECOVERY ===")
bodies = {}
for va in STORES:
    si = store_info[va]["idx"]
    s, e, prologue_found, ret_reached = segment_body(si)
    body = rows[s:e + 1]
    nb = sum(len(bytes.fromhex(r[2])) for r in body)
    retrow = body[-1]
    raw_ret = bytes.fromhex(retrow[2])
    if ret_reached and raw_ret.startswith(b"\xc2") and len(raw_ret) >= 3:
        retform = "ret imm16 %d" % struct.unpack_from("<H", raw_ret, 1)[0]
    elif ret_reached and raw_ret.startswith(b"\xc3"):
        retform = "ret"
    else:
        retform = "NONE (cap reached before ret)"
    hexbytes = "".join(r[2] for r in body)
    entries = [r[1] for r in body]
    lineout(L, "BODY %08X insn_count=%d byte_count=%d first=%08X last=%08X ret_form=%s prologue_found=%s ret_reached=%s" % (
        va, len(body), nb, body[0][1], body[-1][1], retform, prologue_found, ret_reached))
    lineout(L, "BODY_HEX %08X %s" % (va, hexbytes))
    lineout(L, "BODY_ENTRIES %08X %s" % (va, ",".join("%08X" % x for x in entries)))
    lineout(L, "BODY_CONTAINS_STORE %08X %s" % (va, va in entries))
    bodies[va] = {"body": body, "entries": entries, "start": s, "end": e, "retform": retform,
                  "hexbytes": hexbytes, "nbytes": nb, "ret_reached": ret_reached}
lineout(L, "")

# ---- section 3: COL-like immediate writes in each body ----
lineout(L, "=== SECTION 3: COL-LIKE IMMEDIATE WRITES AND SYMBOL CROSS-CHECK ===")
for va in COLS:
    recs = col_records[va]
    lineout(L, "SYM_COL %08X record_count=%d" % (va, len(recs)))
    for name, rec in recs:
        lineout(L, "SYM_COL_REC %08X name=%s type_descriptor=%s vtable=%s col=%s" % (
            va, name, rec.get("type_descriptor_va", ""), rec.get("vtable_va", ""), rec.get("col_va", "")))
counts = {"vptr_only": 0, "vptr_plus_col": 0, "neither": 0}
body_writes = {}
for va in STORES:
    b = bodies[va]
    cands = []
    for r in b["body"]:
        imm = imm_set(r[4])
        for x in sorted(imm):
            if x in VPTRS or x in COLS or x in FAKE_COLS:
                cands.append((r[0], r[1], x, r[2], r[3], r[4]))
    body_writes[va] = cands
    vptrs = {c[2] for c in cands if c[2] in VPTRS}
    cols_found = {c[2] for c in cands if c[2] in COLS}
    fakes = {c[2] for c in cands if c[2] in FAKE_COLS}
    storevp = store_info[va]["vptr"]
    matching = any(VP2COL.get(v) in cols_found for v in vptrs)
    if matching:
        counts["vptr_plus_col"] += 1
        cat = "vptr_plus_col"
    elif vptrs:
        counts["vptr_only"] += 1
        cat = "vptr_only"
    else:
        counts["neither"] += 1
        cat = "neither"
    lineout(L, "BODY_CANDIDATES %08X category=%s vptrs=%s cols=%s fake_cols=%s matching_col=%s" % (
        va, cat, ",".join("%08X" % x for x in sorted(vptrs)),
        ",".join("%08X" % x for x in sorted(cols_found)),
        ",".join("%08X" % x for x in sorted(fakes)), matching))
    for ln, a, x, bb, m, o in cands:
        lineout(L, "CANDIDATE %08X line=%d addr=%08X imm=%08X bytes=%s mnemonic=%s operands=%s" % (
            va, ln, a, x, bb, m, o))
lineout(L, "BODY_COUNTS vptr_only=%d vptr_plus_col=%d neither=%d" % (
    counts["vptr_only"], counts["vptr_plus_col"], counts["neither"]))
lineout(L, "")

# ---- section 4: rel32 edges in one TSV pass ----
lineout(L, "=== SECTION 4: E8/E9 REL32 EDGE CENSUS ===")
entry_set = set()
function_entries = set()
for va in STORES:
    b = bodies[va]
    entry_set.update(b["entries"])
    function_entries.add(b["body"][0][1])
plus1_set = {x + 1 for x in function_entries}
edge_hits = []
plus1_hits = []
fakecol_hits = []
edge_total = 0
for ln, a, bb, m, o in rows:
    if m not in ("call", "jmp"):
        continue
    raw = bytes.fromhex(bb)
    if len(raw) < 5 or raw[0] not in (0xE8, 0xE9):
        continue
    edge_total += 1
    rel = struct.unpack("<i", raw[1:5])[0]
    tgt = (a + len(raw) + rel) & 0xFFFFFFFF
    if tgt in entry_set:
        edge_hits.append((ln, a, bb, m, o, tgt))
    if tgt in plus1_set:
        plus1_hits.append((ln, a, bb, m, o, tgt))
    if tgt in FAKE_COLS:
        fakecol_hits.append((ln, a, bb, m, o, tgt))
lineout(L, "EDGE_TOTAL E8_E9=%d" % edge_total)
lineout(L, "FUNCTION_ENTRIES %s" % ",".join("%08X" % x for x in sorted(function_entries)))
lineout(L, "CALLER_HITS to function entries=%d" % len([h for h in edge_hits if h[4] == "call"]))
lineout(L, "JMP_HITS to body entries=%d" % len([h for h in edge_hits if h[4] == "jmp"]))
lineout(L, "EDGE_HITS entry=%d" % len(edge_hits))
for ln, a, bb, m, o, tgt in edge_hits:
    lineout(L, "EDGE_HIT line=%d caller=%08X bytes=%s mnemonic=%s operands=%s target=%08X" % (
        ln, a, bb, m, o, tgt))
# Independent PE byte anchor for E8/E9 rel32 edges to function entries.
pe_edge_hits = []
for i in range(0, len(pe) - 5):
    raw = pe[i]
    if raw not in (0xE8, 0xE9):
        continue
    rel = struct.unpack_from("<i", pe, i + 1)[0]
    src = image_base + i
    tgt = (src + 5 + rel) & 0xFFFFFFFF
    if tgt in function_entries:
        pe_edge_hits.append((src, raw, tgt, pe[i:i + 5].hex()))
lineout(L, "PE_EDGE_HITS to function entries=%d" % len(pe_edge_hits))
for src, raw, tgt, bb in pe_edge_hits:
    lineout(L, "PE_EDGE_HIT caller=%08X type=%02X target=%08X bytes=%s" % (src, raw, tgt, bb))
lineout(L, "PE_EDGE_CROSSCHECK_MATCH=%s" % (
    len(pe_edge_hits) == len([h for h in edge_hits if h[4] == "call"])))
lineout(L, "PLUS1_CONTROL_HITS=%d" % len(plus1_hits))
for ln, a, bb, m, o, tgt in plus1_hits[:20]:
    lineout(L, "PLUS1_HIT line=%d caller=%08X bytes=%s target=%08X" % (ln, a, bb, tgt))
lineout(L, "FAKE_COL_CONTROL_HITS=%d" % len(fakecol_hits))
for ln, a, bb, m, o, tgt in fakecol_hits[:20]:
    lineout(L, "FAKE_COL_HIT line=%d caller=%08X bytes=%s target=%08X" % (ln, a, bb, tgt))
lineout(L, "POSITIVE_CONTROL call_edges_to_entries_gt_zero=%s" % (
    len([h for h in edge_hits if h[4] == "call"]) > 0))
lineout(L, "NEGATIVE_CONTROL plus1_zero=%s" % (len(plus1_hits) == 0))
lineout(L, "NEGATIVE_CONTROL fakecol_zero=%s" % (len(fakecol_hits) == 0))
lineout(L, "")

# ---- section 5: verdict and self-test ----
verdict = "H1" if counts["vptr_plus_col"] >= 1 else "H2"
lineout(L, "=== SECTION 5: VERDICT AND SELF-TEST ===")
lineout(L, "VERDICT: %s" % verdict)
lineout(L, "BASIS: static facts only; %d of 6 bodies write vptr plus matching COL" % counts["vptr_plus_col"])
lineout(L, "SCOPE: no runtime dispatch, allocation, object identity or heap state claimed")
result_text = "\n".join(L) + "\n"
body_sha = hashlib.sha256(result_text.encode("utf-8")).hexdigest()
result_text += "RESULT_BODY_SHA256 %s\n" % body_sha
result_text += "RESULT_FILE_SHA256 %s\n" % hashlib.sha256(result_text.encode("utf-8")).hexdigest()
assert "\r" not in result_text
assert BT not in result_text
with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write(result_text)
final_digest = hashlib.sha256(open(RESULT, "rb").read()).hexdigest()
with open(RESULT, "a", encoding="utf-8", newline="\n") as f:
    f.write("RESULT_COMPLETE_SHA256 %s\n" % final_digest)

S = []
S.append("# R302 Card A summary")
S.append("")
S.append("Verdict: %s" % verdict)
S.append("")
S.append("Question: are the six INotice vptr stores object constructors or embedded temporaries, and do they install matching RTTI COL pointers?")
S.append("")
S.append("## Hashes and row count")
S.append("")
S.append("- PE sha256: %s (match %s)" % (pe_sha, pe_sha == EXPECT["PE"]))
S.append("- symbols.json sha256: %s (match %s)" % (sym_sha, sym_sha == EXPECT["SYM"]))
S.append("- TSV sha256: %s (match %s)" % (tsv_sha, tsv_sha == EXPECT["TSV"]))
S.append("- TSV decoded rows: %d (expected %d)" % (len(rows), EXPECT_ROWS))
S.append("")
S.append("## Store rows")
S.append("")
for va in STORES:
    r = store_info[va]["row"]
    S.append("- %08X: line %d, bytes %s, %s %s, vptr %s" % (
        va, r[0], r[2], r[3], r[4],
        "%08X" % store_info[va]["vptr"] if store_info[va]["vptr"] else "NONE"))
S.append("")
S.append("## Bodies")
S.append("")
for va in STORES:
    b = bodies[va]
    S.append("- %08X: %d insns, %d bytes, %08X..%08X, ret form %s, ret reached %s" % (
        va, len(b["body"]), b["nbytes"], b["body"][0][1], b["body"][-1][1],
        b["retform"], b["ret_reached"]))
S.append("")
S.append("## COL installation")
S.append("")
S.append("- vptr only: %d; vptr plus matching COL: %d; neither: %d" % (
    counts["vptr_only"], counts["vptr_plus_col"], counts["neither"]))
for va in STORES:
    cands = body_writes[va]
    S.append("- %08X immediate writes: %s" % (
        va, "; ".join("%08X imm=%08X bytes=%s" % (c[1], c[2], c[3]) for c in cands) or "NONE"))
S.append("")
S.append("## Controls")
S.append("")
S.append("- E8/E9 rel32 edges scanned: %d" % edge_total)
S.append("- Function entries: %s" % ", ".join("%08X" % x for x in sorted(function_entries)))
S.append("- Direct calls to function entries: %d" % len([h for h in edge_hits if h[4] == "call"]))
S.append("- Jumps to any body entry: %d" % len([h for h in edge_hits if h[4] == "jmp"]))
S.append("- Positive control (E8 calls to function entries): %d hits, %s" % (
    len([h for h in edge_hits if h[4] == "call"]),
    "PASS" if any(h[4] == "call" for h in edge_hits) else "FAIL"))
S.append("- PE byte cross-check of E8/E9 edges to entries: %d hits, TSV/PE match %s" % (
    len(pe_edge_hits), len(pe_edge_hits) == len([h for h in edge_hits if h[4] == "call"])))
S.append("- Negative control (entry+1): %d hits, %s" % (
    len(plus1_hits), "PASS" if not plus1_hits else "FAIL"))
S.append("- Negative control (fake COL 0x007FAFC1/0x007FB161): %d hits, %s" % (
    len(fakecol_hits), "PASS" if not fakecol_hits else "FAIL"))
S.append("")
S.append("## Self-test")
S.append("")
S.append("- result.txt body sha256: %s" % body_sha)
S.append("- result.txt complete-file sha256 (after write): %s" % final_digest)
S.append("- CR count: 0; backtick count: 0; LF only: PASS")
S.append("")
S.append("Actual turns: 9")
S.append("")
S.append("Static facts only. No runtime dispatch claim, no whole-text detail disassembly.")
S.append("")
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(S))
print("VERDICT", verdict, "rows", len(rows), "edges", edge_total,
      "hits", len(edge_hits), "plus1", len(plus1_hits), "fakecol", len(fakecol_hits),
      "counts", counts)
print("hashes", pe_sha, sym_sha, tsv_sha, "body_sha", body_sha)
for va in STORES:
    b = bodies[va]
    print("BODY", "%08X" % va, len(b["body"]), b["nbytes"], "%08X" % b["body"][0][1],
          "%08X" % b["body"][-1][1], b["retform"], "cands", len(body_writes[va]))
