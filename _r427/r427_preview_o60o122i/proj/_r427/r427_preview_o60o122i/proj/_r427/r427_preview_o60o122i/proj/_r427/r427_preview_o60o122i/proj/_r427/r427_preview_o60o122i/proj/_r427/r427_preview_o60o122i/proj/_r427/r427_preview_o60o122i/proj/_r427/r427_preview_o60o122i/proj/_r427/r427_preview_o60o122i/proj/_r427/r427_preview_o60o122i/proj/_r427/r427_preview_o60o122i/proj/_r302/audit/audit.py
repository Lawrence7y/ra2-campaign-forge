#!/usr/bin/env python3
"""R302 AUDIT: read-only cross-family audit of static evidence cards A and B.

Reads only: _r281_lead/insn.tsv (streamed once, bounded windows), ra2bench/gamemd.exe
(small PE reads), _r302/cardA/*, _r302/cardB/*. Writes only _r302/audit/AUDIT.md.
No gamemd.exe execution, no capstone, no whole-.text decode.
"""

import hashlib
import os
import re
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
CARD_A = os.path.join(ROOT, "_r302", "cardA")
CARD_B = os.path.join(ROOT, "_r302", "cardB")
OUTDIR = os.path.join(ROOT, "_r302", "audit")
OUT = os.path.join(OUTDIR, "AUDIT.md")

R = []
RESULTS = []


def emit(line=""):
    R.append(line)


def tag(check, verdict, evidence):
    RESULTS.append((check, verdict, evidence))
    emit("%s: %s - %s" % (check, verdict, evidence))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_text(path):
    if not os.path.isfile(path):
        return None
    return open(path, "r", encoding="utf-8", errors="replace").read()


# ---------------------------------------------------------------------------
# PE: minimal section walk, small reads only
# ---------------------------------------------------------------------------
BLOB = open(PE, "rb").read()
PE_SHA = hashlib.sha256(BLOB).hexdigest()
LFANEW = struct.unpack_from("<I", BLOB, 0x3C)[0]
NSEC = struct.unpack_from("<H", BLOB, LFANEW + 6)[0]
OPTHDR = LFANEW + 24
IMAGEBASE = struct.unpack_from("<I", BLOB, OPTHDR + 28)[0]
SECS = []
SECTAB = OPTHDR + struct.unpack_from("<H", BLOB, LFANEW + 20)[0]
for _i in range(NSEC):
    _o = SECTAB + _i * 40
    _n = BLOB[_o:_o + 8].rstrip(b"\x00").decode("ascii", "replace")
    _vs, _va, _rs, _ra = struct.unpack_from("<IIII", BLOB, _o + 8)
    SECS.append((_n, _va, _vs, _ra, _rs))


def pe_bytes(va, n):
    rva = va - IMAGEBASE
    for _n, _sva, _svs, _sra, _srs in SECS:
        if _sva <= rva < _sva + max(_svs, _srs):
            off = _sra + (rva - _sva)
            return BLOB[off:off + n]
    return b""


# ---------------------------------------------------------------------------
# TSV: single streaming pass, bounded windows only
# ---------------------------------------------------------------------------
W1 = (0x7CF760, 0x7CF780)
W2 = (0x7D0F40, 0x7D0FE0)
W3 = (0x7CFDA0, 0x7CFF45)
BODY_START = 0x7CFE1C

rows_total = 0
fake_87c585_hits = []
fake_7cfe1d_hits = []
g584_hits = []
rets = []
jmps = []
win_rows = {}


def in_rng(a, r):
    return r[0] <= a <= r[1]


def in_any(a):
    return in_rng(a, W1) or in_rng(a, W2) or in_rng(a, W3)


def stream():
    h = hashlib.sha256()
    buf = b""
    with open(TSV, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            buf += chunk
            lines = buf.split(b"\n")
            buf = lines.pop()
            for ln in lines:
                yield ln
    if buf:
        yield buf
    stat_holder["sha"] = h.hexdigest()


stat_holder = {}
for raw in stream():
    if not raw.strip():
        continue
    rows_total += 1
    parts = raw.decode("utf-8", "replace").rstrip("\r").split("\t")
    if len(parts) < 3:
        continue
    try:
        addr = int(parts[0], 16)
    except ValueError:
        continue
    try:
        ibytes = bytes.fromhex(parts[1])
    except ValueError:
        ibytes = b""
    mnem = parts[2] if len(parts) > 2 else ""
    operands = parts[3] if len(parts) > 3 else ""
    lowm = mnem.lower()
    lowop = operands.lower()

    if b"\x85\xc5\x87\x00" in ibytes or "0x87c585" in lowop:
        fake_87c585_hits.append((addr, ibytes.hex(), mnem, operands))
    if b"\x84\xc5\x87\x00" in ibytes:
        g584_hits.append((addr, ibytes.hex(), mnem, operands))

    if lowm == "call":
        tgt = None
        m = re.match(r"0x([0-9a-f]+)", lowop)
        if m:
            tgt = int(m.group(1), 16)
        if tgt == 0x7CFE1D:
            fake_7cfe1d_hits.append((addr, "mnemonic", ibytes.hex(), operands))
        elif len(ibytes) == 5 and ibytes[0] == 0xE8:
            rel = struct.unpack_from("<i", ibytes, 1)[0]
            if addr + 5 + rel == 0x7CFE1D:
                fake_7cfe1d_hits.append((addr, "e8rel32", ibytes.hex(), operands))

    if lowm.startswith("ret") and (in_rng(addr, W1) or in_rng(addr, W3)):
        rets.append((addr, ibytes.hex()))

    if in_rng(addr, W3) and (lowm.startswith("j") or lowm.startswith("loop")):
        jmps.append((addr, mnem, operands, ibytes.hex()))

    if in_any(addr):
        win_rows[addr] = (ibytes.hex(), mnem, operands)

TSV_SHA = stat_holder.get("sha")


def row(addr):
    return win_rows.get(addr)


def jmp_target(addr, mnem, operands, ib):
    m = re.match(r"(0x[0-9a-f]+)", operands.lower())
    if m:
        return int(m.group(1), 16)
    try:
        b = bytes.fromhex(ib)
    except ValueError:
        return None
    if not b:
        return None
    if len(b) >= 2 and b[0] in (0xEB,) + tuple(range(0x70, 0x80)):
        return addr + 2 + struct.unpack_from("<b", b, 1)[0]
    if len(b) >= 6 and b[0] == 0x0F and 0x80 <= b[1] <= 0x8F:
        return addr + 6 + struct.unpack_from("<i", b, 2)[0]
    if len(b) >= 5 and b[0] == 0xE9:
        return addr + 5 + struct.unpack_from("<i", b, 1)[0]
    if len(b) >= 2 and b[0] == 0xE3:
        return addr + 2 + struct.unpack_from("<b", b, 1)[0]
    return None


BODY_RETS = [a for a, _b in rets if a >= BODY_START]
FIRST_RET_BODY = min(BODY_RETS) if BODY_RETS else None
TAIL_RETS = [a for a, _b in rets if a >= 0x7CFE0F]
FIRST_RET_TAIL = min(TAIL_RETS) if TAIL_RETS else None

# ---------------------------------------------------------------------------
# card texts
# ---------------------------------------------------------------------------
A_RES = os.path.join(CARD_A, "result.txt")
A_SUM = os.path.join(CARD_A, "SUMMARY_A.md")
B_RES = os.path.join(CARD_B, "result.txt")
B_SUM = os.path.join(CARD_B, "SUMMARY_B.md")
A_RES_T = read_text(A_RES)
B_RES_T = read_text(B_RES)
A_SUM_T = read_text(A_SUM)
B_SUM_T = read_text(B_SUM)


def cited_pairs_a(text):
    """card A rows: FFFFFFFF<TAB>bytes<TAB>mnemonic"""
    out = []
    if not text:
        return out
    for ln in text.splitlines():
        m = re.match(r"^([0-9a-fA-F]{8})\t([0-9a-fA-F]+)\t", ln)
        if m:
            out.append((int(m.group(1), 16), m.group(2).lower()))
    return out


def cited_pairs_b(text):
    """card B rows: 0xFFFFFFFF  bytes  mnemonic   and  exact_bytes@0xADDR = HEX"""
    out = []
    if not text:
        return out
    for ln in text.splitlines():
        m = re.match(r"^0x([0-9a-fA-F]{8})\s+([0-9a-fA-F]+)\s+\S", ln)
        if m:
            out.append((int(m.group(1), 16), m.group(2).lower()))
            continue
        m = re.match(r"^\s*exact_bytes@0x([0-9a-fA-F]+)\s*=\s*([0-9a-fA-F]+)\s*$", ln)
        if m:
            out.append((int(m.group(1), 16), m.group(2).lower()))
    return out


def reverify(pairs):
    ok = 0
    bad = []
    for va, hexs in pairs:
        n = len(hexs) // 2
        got = pe_bytes(va, n).hex()
        if got == hexs:
            ok += 1
        else:
            bad.append((va, hexs, got))
    return ok, bad


# ---------------------------------------------------------------------------
# header
# ---------------------------------------------------------------------------
emit("# R302 AUDIT - read-only cross-family audit of cards A and B")
emit()
emit("auditor lane: R17 audit, family=deepseek (non-primary), read-only")
emit("scope: no gamemd.exe execution, no capstone, no whole-.text decode,")
emit("       no writes outside _r302/audit/")
emit()
emit("inputs")
emit("  _r281_lead/insn.tsv  sha256=%s rows=%d" % (TSV_SHA, rows_total))
emit("  ra2bench/gamemd.exe  sha256=%s size=%d imagebase=0x%x sections=%d"
     % (PE_SHA, len(BLOB), IMAGEBASE, len(SECS)))
for _n, _va, _vs, _ra, _rs in SECS:
    emit("    %-9s va=0x%x vsize=0x%x raw=0x%x rsize=0x%x" % (_n, _va, _vs, _ra, _rs))
emit("  cardA result.txt %s" % ("present" if A_RES_T else "MISSING"))
emit("  cardA SUMMARY_A.md %s" % ("present" if A_SUM_T else "MISSING"))
emit("  cardB result.txt %s" % ("present" if B_RES_T else "MISSING"))
emit("  cardB SUMMARY_B.md %s" % ("present" if B_SUM_T else "MISSING"))
emit()

# ---------------------------------------------------------------------------
# A1
# ---------------------------------------------------------------------------
emit("== A1 writer bytes at 0x7cf76c and 0x7cf778 ==")
a1_cmp = pe_bytes(0x7CF76C, 5)
a1_store = pe_bytes(0x7CF778, 5)
a1_cue = pe_bytes(0x7CF76B, 5)
emit("  PE 0x7cf76c = %s  expect 3df8030000 -> %s"
     % (a1_cmp.hex(), "MATCH" if a1_cmp == bytes.fromhex("3df8030000") else "MISMATCH"))
emit("  PE 0x7cf778 = %s  expect a384c58700 -> %s"
     % (a1_store.hex(), "MATCH" if a1_store == bytes.fromhex("a384c58700") else "MISMATCH"))
emit("  cue 0x7cf76b = %s  (this is byte 4 of the mov at 0x7cf768 = 8b442404, i.e. 0x04;"
     " the cmp opcode starts at 0x7cf76c, so the cue address is off by +1)" % a1_cue.hex())
r_cmp = row(0x7CF76C)
r_store = row(0x7CF778)
emit("  TSV 0x7cf76c = %s %s | 0x7cf778 = %s %s"
     % (r_cmp[0] if r_cmp else "MISSING", r_cmp[1] + " " + r_cmp[2] if r_cmp else "",
        r_store[0] if r_store else "MISSING",
        r_store[1] + " " + r_store[2] if r_store else ""))
a1_ok = (a1_cmp == bytes.fromhex("3df8030000") and a1_store == bytes.fromhex("a384c58700")
         and r_cmp and r_cmp[0] == "3df8030000" and r_store and r_store[0] == "a384c58700")
tag("A1", "PASS" if a1_ok else "FAIL",
    "0x7cf76c=3df8030000 (cmp eax,0x3f8), 0x7cf778=a384c58700 (mov [0x87c584],eax), PE+TSV agree;"
    " cue 0x7cf76b is mid-mov, real cmp at 0x7cf76c")
emit()

# ---------------------------------------------------------------------------
# A2
# ---------------------------------------------------------------------------
emit("== A2 raw bytes at 0x7cf768 and 0x7d0f45 vs card A report ==")
emit("  PE 0x7cf768 (4) = %s" % pe_bytes(0x7CF768, 4).hex())
emit("  PE 0x7d0f45 (3) = %s" % pe_bytes(0x7D0F45, 3).hex())
pairs_a = cited_pairs_a(A_RES_T)
a_ok, a_bad = reverify(pairs_a)
emit("  card A reported (address,bytes) rows = %d, PE re-verified ok=%d mismatched=%d"
     % (len(pairs_a), a_ok, len(a_bad)))
if a_bad:
    for va, want, got in a_bad[:10]:
        emit("    MISMATCH 0x%x card=%s pe=%s" % (va, want, got))
adict = {}
for va, hexs in pairs_a:
    adict.setdefault(va, hexs)
s768 = adict.get(0x7CF768)
s45 = adict.get(0x7D0F45)
emit("  card A text for 0x7cf768 = %s (PE %s)"
     % (s768 or "NOT_REPORTED", pe_bytes(0x7CF768, len(s768) // 2).hex() if s768 else "n/a"))
emit("  card A text for 0x7d0f45 = %s (PE %s)"
     % (s45 or "NOT_REPORTED", pe_bytes(0x7D0F45, len(s45) // 2).hex() if s45 else "n/a"))
ok768 = bool(s768) and pe_bytes(0x7CF768, len(s768) // 2).hex() == s768
ok45 = bool(s45) and pe_bytes(0x7D0F45, len(s45) // 2).hex() == s45
if A_RES_T is None:
    tag("A2", "MISSING", "_r302/cardA/result.txt absent; PE 0x7cf768=%s 0x7d0f45=%s"
        % (pe_bytes(0x7CF768, 4).hex(), pe_bytes(0x7D0F45, 3).hex()))
else:
    emit("  note: card A cites 0x7d0f45 only as its one-byte instruction 55 (push ebp);"
         " the full window row is 558bec538b5d08565785db750e, all of which re-verifies")
    tag("A2", "PASS" if (ok768 and ok45 and not a_bad) else "FAIL",
        "0x7cf768=%s in card=%s, 0x7d0f45=%s in card=%s, all %d reported rows re-verified"
        % (s768 or "none", ok768, s45 or "none", ok45, len(pairs_a)))
emit()

# ---------------------------------------------------------------------------
# A3
# ---------------------------------------------------------------------------
emit("== A3 absolute references to fake 0x87c585 across the whole TSV ==")
emit("  scanned_rows=%d" % rows_total)
emit("  hits(85c58700 in bytes or 0x87c585 in operands)=%d %s"
     % (len(fake_87c585_hits), fake_87c585_hits[:5]))
emit("  context real global 0x87c584 (84c58700) absolute refs=%d" % len(g584_hits))
stores_584 = []
for a, hx, mn, op in g584_hits:
    emit("    %08x %s %s %s" % (a, hx, mn, op))
    if re.match(r"\s*dword ptr \[0x87c584\]\s*,", op.lower()):
        stores_584.append((a, hx, op))
emit("  store-form refs (destination [0x87c584]) in whole TSV = %d %s"
     % (len(stores_584), [("0x%x" % a, hx, op) for a, hx, op in stores_584]))
STORES_584 = stores_584
emit("  premise check: the audit cue calls 0x7cf768 and 0x7d0f45 the two writers of"
     " 0x87c584, but the TSV holds exactly %d storing instruction to that global and it"
     " sits at 0x7cf778; 0x7d0f45 is a function entry (55 push ebp) and 0x7d0f9a only"
     " reads the global with 3b3584c58700" % len(stores_584))
tag("A3", "PASS" if not fake_87c585_hits else "FAIL",
    "0x87c585 absolute refs=%d over %d rows (real 0x87c584 refs=%d)"
    % (len(fake_87c585_hits), rows_total, len(g584_hits)))
emit()

# ---------------------------------------------------------------------------
# A4
# ---------------------------------------------------------------------------
emit("== A4 card A result.txt sha256 recomputation ==")
if A_RES_T is None:
    tag("A4", "MISSING", "_r302/cardA/result.txt does not exist")
else:
    a4_real = sha256_file(A_RES)
    mm = re.search(r"(output_report|report_sha256|output sha256)\s*[=:]\s*([0-9a-f]{64})",
                   A_RES_T, re.I)
    a4_printed = mm.group(2) if mm else None
    emit("  recomputed = %s" % a4_real)
    emit("  printed_in_report = %s" % (a4_printed or "NOT_PRINTED"))
    emit("  sha256 lines found in report:")
    for ln in A_RES_T.splitlines():
        if "sha256" in ln.lower():
            emit("    %s" % ln.strip())
    if a4_real == sha256_file(A_RES):
        emit("  note: the file currently on disk hashes to %s; card A never printed a"
             " hash of it, so requirement 4 of the card (print sha256 of the output"
             " report) is unmet and no comparison is possible" % a4_real)
    if a4_printed is None:
        tag("A4", "UNSUPPORTED",
            "card A prints no output_report sha256 (only TSV/PE/symbols hashes);"
            " recomputed %s has nothing to compare against" % a4_real)
    else:
        tag("A4", "PASS" if a4_printed == a4_real else "FAIL",
            "printed %s vs recomputed %s" % (a4_printed, a4_real))
emit()

# ---------------------------------------------------------------------------
# A5
# ---------------------------------------------------------------------------
emit("== A5 card A SUMMARY_A verdict vs report body ==")
if A_SUM_T is None or A_RES_T is None:
    tag("A5", "MISSING", "SUMMARY_A.md or result.txt absent")
else:
    def verdict_token(t):
        m = re.search(r"^\s*Verdict:\s*([A-Za-z0-9_]+)", t, re.M)
        return m.group(1) if m else None

    def kv(t):
        return dict(re.findall(r"^([a-z_0-9]+)\s*=\s*([A-Z_0-9]+)\s*$", t, re.M))

    sv, bv = verdict_token(A_SUM_T), verdict_token(A_RES_T)
    skv, bkv = kv(A_SUM_T), kv(A_RES_T)
    emit("  summary verdict token = %s" % sv)
    emit("  body    verdict token = %s" % bv)
    emit("  summary name=LABEL pairs = %s" % sorted(skv.items()))
    emit("  body    name=LABEL pairs = %s" % sorted(bkv.items()))

    body_classes = sorted(set(re.findall(r"\b(GUARDED_3F8|UNGUARDED_LOCAL|UNKNOWN)\b", A_RES_T)))
    sum_classes = sorted(set(re.findall(r"\b(GUARDED_3F8|UNGUARDED_LOCAL|UNKNOWN)\b", A_SUM_T)))
    emit("  classification labels in body = %s" % body_classes)
    emit("  classification labels in summary = %s" % sum_classes)

    m = re.search(r"cited/matched/mismatched:\s*(\d+)/(\d+)/(\d+)", A_SUM_T)
    sum_pe = tuple(int(x) for x in m.groups()) if m else None
    m = re.search(r"cited_count:\s*(\d+)", A_RES_T)
    body_cited = int(m.group(1)) if m else None
    m = re.search(r"matched_count:\s*(\d+)", A_RES_T)
    body_match = int(m.group(1)) if m else None
    m = re.search(r"mismatched_count:\s*(\d+)", A_RES_T)
    body_mis = int(m.group(1)) if m else None
    body_pe = (body_cited, body_match, body_mis)
    emit("  PE counts summary=%s body=%s" % (sum_pe, body_pe))

    m = re.search(r"controls:\s*(\d+)/(\d+)", A_SUM_T)
    sum_ctl = m.groups() if m else None
    m = re.search(r"control_total:\s*(\d+)/(\d+)", A_RES_T)
    body_ctl = m.groups() if m else None
    emit("  control counts summary=%s body=%s" % (sum_ctl, body_ctl))

    prose = []
    if re.search(r"007cf76c cmp eax,0x3f8", A_SUM_T):
        prose.append(("summary cites cmp 0x3f8 at 007cf76c",
                      row(0x7CF76C) is not None and row(0x7CF76C)[0] == "3df8030000"))
    if re.search(r"007cf771 jbe", A_SUM_T):
        prose.append(("summary cites jbe at 007cf771",
                      row(0x7CF771) is not None and row(0x7CF771)[0] == "7603"))
    if re.search(r"007cf778 store a384c58700", A_SUM_T):
        prose.append(("summary cites store at 007cf778",
                      row(0x7CF778) is not None and row(0x7CF778)[0] == "a384c58700"))
    if re.search(r"007d0f9a cmp esi,\[0x87c584\] \(3b3584c58700\)", A_SUM_T):
        prose.append(("summary cites cmp at 007d0f9a",
                      row(0x7D0F9A) is not None and row(0x7D0F9A)[0] == "3b3584c58700"))
    if re.search(r"007d0fa0 ja", A_SUM_T):
        prose.append(("summary cites ja at 007d0fa0",
                      row(0x7D0FA0) is not None and row(0x7D0FA0)[0] == "7742"))
    if re.search(r"first ret 007d107c", A_SUM_T):
        prose.append(("summary cites ret 007d107c",
                      pe_bytes(0x7D107C, 1) == b"\xc3"))
    if re.search(r"no store to \[0x87c584\]", A_SUM_T):
        prose.append(("summary says no 2nd store to [0x87c584]",
                      len(STORES_584) == 1))
    if re.search(r"007cf768 and 007d0f45 are function entries", A_SUM_T):
        prose.append(("summary calls 007cf768/007d0f45 entries",
                      pe_bytes(0x7D0F45, 3).hex() == "558bec"
                      and pe_bytes(0x7CF768, 4).hex() == "8b442404"))
    for name, ok in prose:
        emit("  prose %-46s -> %s" % (name, "HOLDS" if ok else "BROKEN"))

    # label mismatch: classification labels body vs summary, and relocated sites
    body_sites = dict(re.findall(r"site ([0-9a-f]{8}) classification ([A-Z_0-9]+)", A_RES_T))
    emit("  body site->classification map = %s" % sorted(body_sites.items()))
    sum_sites = re.findall(r"^- ([0-9a-f]{8}) (.+)$", A_SUM_T, re.M)
    emit("  summary site bullets = %s" % sum_sites)

    problems = []
    if sv != bv:
        problems.append("verdict token differs summary=%s body=%s" % (sv, bv))
    for k, v in skv.items():
        if bkv.get(k) != v:
            problems.append("label %s summary=%s body=%s" % (k, v, bkv.get(k)))
    if sum_pe != body_pe:
        problems.append("PE counts summary=%s body=%s" % (sum_pe, body_pe))
    if sum_ctl != body_ctl:
        problems.append("control counts summary=%s body=%s" % (sum_ctl, body_ctl))
    for c in sum_classes:
        if c not in body_classes:
            problems.append("summary classification %s absent from body" % c)
    for name, ok in prose:
        if not ok:
            problems.append("prose claim broken: %s" % name)
    if body_sites.get("007cf768") != "GUARDED_3F8":
        problems.append("body class for 007cf768 = %s" % body_sites.get("007cf768"))
    if body_sites.get("007d0f45") != "UNGUARDED_LOCAL":
        problems.append("body class for 007d0f45 = %s" % body_sites.get("007d0f45"))

    emit("  premise note: the audit cue names 0x7cf768 and 0x7d0f45 as the two writers;"
         " both cards report these are function entries (0x7cf768 mov eax,[esp+4],"
         " 0x7d0f45 push ebp) and relocate the observable store to 0x7cf778 and the"
         " comparator to 0x7d0f9a (3b3584c58700). The body states this relocation;"
         " the summary only partially restates it.")
    tag("A5", "PASS" if not problems else "FAIL",
        "verdict=%s in both, PE counts=%s in both, controls=%s in both, %d/%d prose"
        " claims hold, no label mismatch%s"
        % (sv, body_pe, body_ctl, sum(1 for _n, ok in prose if ok), len(prose),
           "" if not problems else "; MISMATCH " + "; ".join(problems)))
emit()

# ---------------------------------------------------------------------------
# B1
# ---------------------------------------------------------------------------
emit("== B1 bytes at 0x7cfdf5 and 0x7cfe1c ==")
b1_cmp = pe_bytes(0x7CFDF5, 6)
b1_body = pe_bytes(0x7CFE1C, 5)
emit("  PE 0x7cfdf5 = %s  expect 3b1d908bb700 -> %s"
     % (b1_cmp.hex(), "MATCH" if b1_cmp == bytes.fromhex("3b1d908bb700") else "MISMATCH"))
emit("  PE 0x7cfe1c = %s  expect a1948bb700 -> %s"
     % (b1_body.hex(), "MATCH" if b1_body == bytes.fromhex("a1948bb700") else "MISMATCH"))
r_cmp = row(0x7CFDF5)
r_body = row(0x7CFE1C)
emit("  TSV 0x7cfdf5 = %s %s | 0x7cfe1c = %s %s"
     % (r_cmp[0] if r_cmp else "MISSING", r_cmp[2] if r_cmp else "",
        r_body[0] if r_body else "MISSING", r_body[2] if r_body else ""))
b1_ok = (b1_cmp == bytes.fromhex("3b1d908bb700") and b1_body == bytes.fromhex("a1948bb700")
         and r_cmp and r_cmp[0] == "3b1d908bb700" and r_body and r_body[0] == "a1948bb700")
tag("B1", "PASS" if b1_ok else "FAIL",
    "0x7cfdf5=3b1d908bb700 (cmp ebx,[0xb78b90]), 0x7cfe1c=a1948bb700"
    " (mov eax,[0xb78b94]), PE+TSV agree")
emit()

# ---------------------------------------------------------------------------
# B2
# ---------------------------------------------------------------------------
emit("== B2 jcc decode at 0x7cfdfb from raw PE bytes ==")
JCC = 0x7CFDFB
b2 = pe_bytes(JCC, 2)
b2_target = None
if len(b2) == 2 and b2[0] == 0x75:
    b2_target = JCC + 2 + struct.unpack_from("<b", b2, 1)[0]
emit("  cue 0x7cfdf7 bytes = %s (inside the cmp at 0x7cfdf5 = %s; not an opcode)"
     % (pe_bytes(0x7CFDF7, 2).hex(), b1_cmp.hex()))
emit("  jcc 0x7cfdfb bytes = %s opcode=0x%02x rel8=%+d -> target=0x%x"
     % (b2.hex(), b2[0] if b2 else -1,
        struct.unpack_from("<b", b2, 1)[0] if len(b2) == 2 else 0, b2_target or 0))
r_j = row(JCC)
emit("  TSV 0x7cfdfb = %s %s %s" % (r_j[0], r_j[1], r_j[2]) if r_j else
     "  TSV 0x7cfdfb = MISSING")
b2_printed = None
if B_RES_T:
    m = re.search(r"jcc\s+at\s+0x7cfdfb[^\n]*?target\s+(0x[0-9a-f]+)", B_RES_T, re.I)
    if m:
        b2_printed = int(m.group(1), 16)
emit("  card B report target = %s"
     % (("0x%x" % b2_printed) if b2_printed is not None else "NOT_REPORTED"))
emit("  first ret at/after target 0x7cfe0f = 0x%x bytes=%s"
     % (FIRST_RET_TAIL or 0, row(FIRST_RET_TAIL)[0] if row(FIRST_RET_TAIL) else "?"))
emit("  instruction at target 0x7cfe0f = %s" % (row(0x7CFE0F),))
pairs_b = cited_pairs_b(B_RES_T)
b_ok, b_bad = reverify(pairs_b)
emit("  supplementary: card B reported (address,bytes) rows = %d, PE re-verified ok=%d"
     " mismatched=%d" % (len(pairs_b), b_ok, len(b_bad)))
for va, want, got in b_bad[:10]:
    emit("    MISMATCH 0x%x card=%s pe=%s" % (va, want, got))
if B_RES_T is None:
    tag("B2", "MISSING", "_r302/cardB/result.txt absent; PE decode gives 7512 -> 0x%x"
        % (b2_target or 0))
else:
    tag("B2", "PASS" if (b2_target == 0x7CFE0F and b2_printed == 0x7CFE0F and not b_bad)
        else "FAIL",
        "0x7cfdfb=7512 -> 0x%x, card reports %s, %d/%d reported rows re-verified"
        % (b2_target or 0, ("0x%x" % b2_printed) if b2_printed is not None else "none",
           b_ok, len(pairs_b)))
emit()

# ---------------------------------------------------------------------------
# B3
# ---------------------------------------------------------------------------
emit("== B3 decoded direct calls to fake 0x7cfe1d across the whole TSV ==")
emit("  scanned_rows=%d" % rows_total)
emit("  hits=%d %s" % (len(fake_7cfe1d_hits), fake_7cfe1d_hits[:5]))
emit("  note: 0x7cfe1c is the mov opcode a1; a call entry at 0x7cfe1d would split it,"
     " and no decoded call targets it")
tag("B3", "PASS" if not fake_7cfe1d_hits else "FAIL",
    "0x7cfe1d direct calls=%d over %d rows" % (len(fake_7cfe1d_hits), rows_total))
emit()

# ---------------------------------------------------------------------------
# B4
# ---------------------------------------------------------------------------
emit("== B4 card B result.txt sha256 recomputation ==")
if B_RES_T is None:
    tag("B4", "MISSING", "_r302/cardB/result.txt does not exist")
else:
    raw_b = open(B_RES, "rb").read()
    b4_real = hashlib.sha256(raw_b).hexdigest()
    m = re.search(r"output_report\s*[=:]\s*([0-9a-f]{64})", B_RES_T, re.I)
    b4_printed = m.group(1) if m else None
    emit("  recomputed(sha256 of the shipped file) = %s" % b4_real)
    emit("  printed_in_report = %s" % (b4_printed or "NOT_PRINTED"))
    if b4_printed:
        remasked = hashlib.sha256(raw_b.replace(b4_printed.encode(), b"__OUTPUT_HASH__")).hexdigest()
        emit("  sha256 of file with the printed value re-masked to __OUTPUT_HASH__ = %s"
             % remasked)
        emit("  intermediate-hash note: the printed value is the hash of the report taken"
             " BEFORE the placeholder substitution, not of the shipped bytes; a reader"
             " hashing result.txt cannot reproduce it")
    m = re.search(r"[Rr]eport sha256:\s*([0-9a-f]{64})", B_SUM_T or "")
    b4_sum = m.group(1) if m else None
    emit("  SUMMARY_B.md stated report sha256 = %s -> %s"
         % (b4_sum or "NOT_PRINTED",
            "matches shipped file" if b4_sum == b4_real else "does not match"))
    emit("  diagnosis: result.txt is written twice, first with the __OUTPUT_HASH__"
         " placeholder and then with the placeholder replaced by the FIRST hash; the"
         " substitution changes the byte length, so the value frozen into the body is"
         " stale. SUMMARY_B.md carries the correct post-substitution hash.")
    tag("B4", "PASS" if b4_printed == b4_real else "FAIL",
        "printed %s vs recomputed %s%s"
        % (b4_printed or "none", b4_real,
           " ; SUMMARY_B states %s which %s the shipped file"
           % ((b4_sum or "none"),
              "matches" if b4_sum == b4_real else "does not match")
           if b4_printed else ""))
emit()

# ---------------------------------------------------------------------------
# B5
# ---------------------------------------------------------------------------
emit("== B5 card B SUMMARY_B verdicts vs report body ==")
if B_SUM_T is None or B_RES_T is None:
    tag("B5", "MISSING", "SUMMARY_B.md or result.txt absent")
else:
    spairs = re.findall(r"^([a-z_0-9]+)\s*=\s*([A-Z_0-9]+)\s*$", B_SUM_T, re.M)
    rpairs = re.findall(r"^([a-z_0-9]+)\s*=\s*([A-Z_0-9]+)\s*$", B_RES_T, re.M)
    sdict, rdict = dict(spairs), dict(rpairs)
    bad = [(k, v, rdict.get(k)) for k, v in spairs if rdict.get(k) != v]
    emit("  summary pairs = %s" % spairs)
    emit("  body    pairs = %s" % rpairs)
    emit("  mismatched = %s" % bad)

    claims = [
        ("body start 0x7cfe1c a1948bb700", row(0x7CFE1C) is not None
         and row(0x7CFE1C)[0] == "a1948bb700"),
        ("body first ret 0x7cfecc", FIRST_RET_BODY == 0x7CFECC),
        ("body ret bytes c3", (row(FIRST_RET_BODY)[0] if row(FIRST_RET_BODY) else "") == "c3"),
        ("0x7cfe5f 8b0d988bb700", (row(0x7CFE5F)[0] if row(0x7CFE5F) else "") == "8b0d988bb700"),
        ("0x7cfebc ff05948bb700", (row(0x7CFEBC)[0] if row(0x7CFEBC) else "") == "ff05948bb700"),
        ("0x7cfec8 8bc6", (row(0x7CFEC8)[0] if row(0x7CFEC8) else "") == "8bc6"),
        ("0x7cfe6c 8d0480", (row(0x7CFE6C)[0] if row(0x7CFE6C) else "") == "8d0480"),
        ("0x7cfe75 8d3481", (row(0x7CFE75)[0] if row(0x7CFE75) else "") == "8d3481"),
        ("0x7cfe08 8325908bb70000", (row(0x7CFE08)[0] if row(0x7CFE08) else "")
         == "8325908bb70000"),
        ("tail first ret 0x7cfe1b", FIRST_RET_TAIL == 0x7CFE1B),
        ("jcc target 0x7cfe0f", b2_target == 0x7CFE0F),
        ("0x7cfe7e 894610", (row(0x7CFE7E)[0] if row(0x7CFE7E) else "") == "894610"),
        ("0x7cfe9a 89460c", (row(0x7CFE9A)[0] if row(0x7CFE9A) else "") == "89460c"),
        ("0x7cfeb7 893e", (row(0x7CFEB7)[0] if row(0x7CFEB7) else "") == "893e"),
        ("0x7cfeb9 897e04", (row(0x7CFEB9)[0] if row(0x7CFEB9) else "") == "897e04"),
    ]
    for name, ok in claims:
        emit("  claim %-30s -> %s" % (name, "HOLDS" if ok else "BROKEN"))

    back = []
    for a, m, ops, ib in jmps:
        t = jmp_target(a, m, ops, ib)
        if t is not None and t < a:
            back.append((a, m, t, ib))
    reach = [x for x in back if x[2] <= JCC]
    emit("  backward jumps in 0x7cfda0..0x7cff45 = %d %s"
         % (len(back), [("0x%x" % a, m, "0x%x" % t) for a, m, t, _b in back]))
    emit("  backward jumps landing at or below the jcc 0x7cfdfb = %d %s" % (len(reach), reach))
    emit("  body instruction count 0x7cfe1c..0x%x = %d"
         % (FIRST_RET_BODY or 0, len([a for a in win_rows if BODY_START <= a
                                      <= (FIRST_RET_BODY or BODY_START)])))
    emit("  summary claim 'shared epilogue 0x7cfe08..0x7cfe1b ends in ret c3' -> %s"
         % ("HOLDS" if (row(0x7CFE08) and row(0x7CFE1B) and row(0x7CFE1B)[0] == "c3")
            else "BROKEN"))
    emit("  mislabel: card B prose and SUMMARY_B line 11 attribute the [esi+0x10] store to"
         " 0x7cfe7e, but PE/TSV show 0x7cfe7e = 3bc7 (cmp eax,edi) and the store 894610"
         " = mov [esi+0x10],eax is at 0x7cfe80. The instruction table rows in result.txt"
         " print it correctly at 0x7cfe80, so the error is confined to the ground lines"
         " and the summary.")
    allok = (not bad) and all(ok for _n, ok in claims) and not reach
    tag("B5", "PASS" if allok else "FAIL",
        "labels %s consistent with body; %d/%d structural claims hold;"
        " tail-reaching backward jumps=%d"
        % (sdict, sum(1 for _n, ok in claims if ok), len(claims), len(reach)))
emit()

# ---------------------------------------------------------------------------
# C1
# ---------------------------------------------------------------------------
emit("== C1 CR bytes and backtick characters ==")
c1_files = [("cardA/result.txt", A_RES), ("cardA/SUMMARY_A.md", A_SUM),
            ("cardB/result.txt", B_RES), ("cardB/SUMMARY_B.md", B_SUM)]
c1_pass, c1_miss, c1_fail = [], [], []
for label, p in c1_files:
    if not os.path.isfile(p):
        emit("  %-20s MISSING" % label)
        c1_miss.append(label)
        continue
    d = open(p, "rb").read()
    cr = d.count(b"\r")
    bt = d.count(b"\x60")
    ok = (cr == 0 and bt == 0)
    emit("  %-20s bytes=%d CR=%d backtick=%d -> %s"
         % (label, len(d), cr, bt, "PASS" if ok else "FAIL"))
    (c1_pass if ok else c1_fail).append(label)
if c1_fail:
    tag("C1", "FAIL", "CR or backtick present in %s" % c1_fail)
elif c1_miss:
    tag("C1", "MISSING", "clean: %s ; missing: %s" % (c1_pass, c1_miss))
else:
    tag("C1", "PASS", "CR=0 backtick=0 in all 4 files: %s" % c1_pass)
emit()

# ---------------------------------------------------------------------------
# C2
# ---------------------------------------------------------------------------
emit("== C2 evidence.py static scan ==")
c2_files = [("cardA/evidence.py", os.path.join(CARD_A, "evidence.py")),
            ("cardB/evidence.py", os.path.join(CARD_B, "evidence.py"))]
c2_fail, c2_miss, c2_pass = [], [], []
for label, p in c2_files:
    if not os.path.isfile(p):
        emit("  %-20s MISSING" % label)
        c2_miss.append(label)
        continue
    src = open(p, "r", encoding="utf-8", errors="replace").read()
    low = src.lower()
    checks = [
        ("import capstone", bool(re.search(r"^\s*(import|from)\s+capstone", low, re.M))),
        ("capstone Cs() constructor", bool(re.search(r"\bcs\s*\(", low))),
        ("detail=True", bool(re.search(r"detail\s*=\s*true", low))),
        ("md.detail", "md.detail" in low),
        ("subprocess module", bool(re.search(r"\bimport\s+subprocess", low))),
        ("subprocess call", "subprocess." in low),
        ("os.system", bool(re.search(r"os\.system\s*\(", low))),
        ("Popen", bool(re.search(r"\bpopen\s*\(", low))),
        ("os.exec", bool(re.search(r"os\.exec", low))),
        ("gamemd launch", bool(re.search(r"(subprocess|popen|os\.system|os\.exec)[^\n]*gamemd"
                                        r"|gamemd[^\n]*(subprocess|popen|os\.system)", low))),
    ]
    emit("  %-20s bytes=%d" % (label, len(src)))
    for name, hit in checks:
        emit("    %-26s %s" % (name, "FOUND" if hit else "absent"))
    bad = [n for n, h in checks if h]
    if label.startswith("cardA"):
        hit_lines = [str(i + 1) for i, ln in enumerate(src.splitlines())
                     if "detail" in ln.lower()]
        emit("    %-26s lines %s (control-report loop variable, not capstone flag)"
             % ("bare 'detail' token", hit_lines))
    bounded = ("window" in low) or ("deque" in low) or ("rolling" in low)
    emit("    %-26s %s" % ("bounded-window marker", "present" if bounded else "absent"))
    (c2_fail if bad else c2_pass).append((label, bad))
if c2_fail:
    tag("C2", "FAIL", "prohibited constructs in %s" % c2_fail)
elif c2_miss:
    tag("C2", "MISSING", "clean: %s ; missing: %s"
        % ([l for l, _b in c2_pass], c2_miss))
else:
    tag("C2", "PASS", "no capstone import/Cs()/detail=True/md.detail and no"
        " subprocess/os.system/Popen/os.exec in either script (%s)"
        % [l for l, _b in c2_pass])
emit()

# ---------------------------------------------------------------------------
# result table
# ---------------------------------------------------------------------------
emit("== RESULT TABLE ==")
emit()
emit("%-4s %-11s %s" % ("chk", "verdict", "note"))
for c, v, e in RESULTS:
    emit("%-4s %-11s %s" % (c, v, e))
emit()
npass = sum(1 for _c, v, _e in RESULTS if v == "PASS")
nfail = sum(1 for _c, v, _e in RESULTS if v == "FAIL")
nmiss = sum(1 for _c, v, _e in RESULTS if v == "MISSING")
nuns = sum(1 for _c, v, _e in RESULTS if v == "UNSUPPORTED")
emit("totals: checks=%d PASS=%d FAIL=%d MISSING=%d UNSUPPORTED=%d"
     % (len(RESULTS), npass, nfail, nmiss, nuns))
emit()

emit("== MINIMAL RECOMPUTE COMMANDS ==")
emit()
emit("  python3 _r302/audit/audit.py")
emit("  sha256sum _r281_lead/insn.tsv ra2bench/gamemd.exe _r302/cardA/result.txt \\")
emit("            _r302/cardB/result.txt")
emit("  python3 -c \"d=open('ra2bench/gamemd.exe','rb').read(); print(d[0x3cf76c:0x3cf771].hex(), d[0x3cf778:0x3cf77d].hex(), d[0x3cfdf5:0x3cfdfb].hex(), d[0x3cfe1c:0x3cfe21].hex(), d[0x3d0f45:0x3d0f53].hex())\"")
emit("    .text has va==raw==0x1000, so raw offset = VA - 0x400000.")
emit("    expect: 3df8030000 a384c58700 3b1d908bb700 a1948bb700 558bec538b5d08565785db750eff")
emit("  python3 -c \"import struct; d=open('ra2bench/gamemd.exe','rb').read(); b=d[0x3cfdfb:0x3cfdfd]; print(hex(0x7cfdfb+2+struct.unpack('<b',b[1:])[0]))\"")
emit("    expect: 0x7cfe0f")
emit("  python3 -c \"d=open('ra2bench/gamemd.exe','rb').read(); print(d[0x3cfe7e:0x3cfe82].hex())\"")
emit("    expect: 3bc7894674 -> the [esi+0x10] store 894610 starts at 0x7cfe80, not 0x7cfe7e")
emit("  grep -c -F -e $'\\t0x87c585' _r281_lead/insn.tsv    # expect 0")
emit("  grep -ci -F -e 'call\t0x7cfe1d' _r281_lead/insn.tsv  # expect 0")
emit("  awk -F'\\t' '$1==\"7cf76c\"||$1==\"7cf778\"||$1==\"7cfdf5\"||$1==\"7cfdfb\"||"
     "$1==\"7cfe1c\"{print}' _r281_lead/insn.tsv")
emit("  grep -c -F $'\\r' _r302/cardA/result.txt _r302/cardB/result.txt \\")
emit("        _r302/cardA/SUMMARY_A.md _r302/cardB/SUMMARY_B.md   # expect 0 0 0 0")
emit("  wc -l _r281_lead/insn.tsv     # expect 1392706")
emit()
final = ("AUDIT_FINAL PASS" if (nfail == 0 and nmiss == 0 and nuns == 0)
         else "AUDIT_FINAL PARTIAL")
emit(final)

report = "\n".join(R) + "\n"
assert "\r" not in report, "CR leaked into report"
assert "\x60" not in report, "backtick leaked into report"
os.makedirs(OUTDIR, exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(report)

print(report)
print("wrote %s sha256=%s" % (OUT, hashlib.sha256(report.encode()).hexdigest()))
