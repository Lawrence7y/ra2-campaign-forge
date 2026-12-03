#!/usr/bin/env python3
"""R296 read-only cross-family audit of card A and card B deliverables.

One command recomputes every number claimed by SUMMARY_A.md, SUMMARY_B.md and
their result.txt files from _r281_lead/insn.tsv and ra2bench/gamemd.exe. The
TSV is streamed exactly once (rolling 16-row backlog plus bounded 8-row
forward capture); PE bytes come from small section-mapped seeks. No full
disassembly, no gamemd.exe launch, no writes outside _r296/audit/audit_out.txt.
"""
import bisect
import hashlib
import re
import struct
import subprocess
import sys
from collections import deque
from pathlib import Path

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
CARDS = ROOT / "lead/next_re_20261117_r14/_cards"
CARD_A = CARDS / "S296-R21-A.md"
CARD_B = CARDS / "S296-R21-B.md"
A_SUM = ROOT / "_r296/cardA/SUMMARY_A.md"
A_RES = ROOT / "_r296/cardA/result.txt"
A_PY = ROOT / "_r296/cardA/evidence.py"
A_STDOUT = ROOT / "_r296/cardA/_stdout.txt"
B_SUM = ROOT / "_r296/cardB/SUMMARY_B.md"
B_RES = ROOT / "_r296/cardB/result.txt"
B_PY = ROOT / "_r296/cardB/evidence.py"
OUT = ROOT / "_r296/audit/audit_out.txt"

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_TSV_ROWS = 1392706
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_IMAGEBASE = 0x400000

A_SITES = [0x7C9473, 0x7D0F9A, 0x7D339B]
A_NEGS = [0x7C9474, 0x7D0F9B]
B_TARGETS = [0x7CF7AC, 0x7CF7BC, 0x7CFAF8, 0x7CFB63, 0x7CFC08, 0x7CFE08]
B_COMPARES = [0x7CFAE7, 0x7CFDF5]
SITES = set(A_SITES) | set(B_TARGETS) | set(B_COMPARES)

TOK_A = re.compile(r"(?<![0-9a-f])87c584(?![0-9a-f])")
TOK_8C = re.compile(r"(?<![0-9a-f])b78b8c(?![0-9a-f])")
TOK_90 = re.compile(r"(?<![0-9a-f])b78b90(?![0-9a-f])")
TOK_8D = re.compile(r"(?<![0-9a-f])b78b8d(?![0-9a-f])")

BWIN_RANGES = [(0x7CF790, 0x7CFE20), (0x7D02B0, 0x7D0395)]
COND_JUMP = re.compile(r"^j(?!mp$)")

LINES = []
CLAIMS = []


def emit(s=""):
    LINES.append(str(s).replace("\r", "").replace("`", "'"))


def claim(cid, status, text, detail=""):
    assert status in ("PASS", "FAIL")
    CLAIMS.append((cid, status, text, detail))


def norm(s):
    return re.sub(r"\s+", " ", s or "").strip().lower()


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_pe(path):
    data = path.read_bytes()
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    ok_sig = data[lfanew:lfanew + 4] == b"PE\0\0"
    nsec = struct.unpack_from("<H", data, lfanew + 6)[0]
    optsz = struct.unpack_from("<H", data, lfanew + 20)[0]
    opt = lfanew + 24
    imagebase = struct.unpack_from("<I", data, opt + 28)[0]
    secs = []
    for i in range(nsec):
        o = opt + optsz + 40 * i
        name = data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsz, va, rsz, ro = struct.unpack_from("<IIII", data, o + 8)
        secs.append((name, va, vsz, ro, rsz))
    return data, imagebase, secs, ok_sig


def pe_at(data, imagebase, secs, va, n=16):
    rva = va - imagebase
    for name, sva, vsz, ro, rsz in secs:
        if sva <= rva < sva + max(vsz, rsz):
            off = ro + (rva - sva)
            return off, data[off:off + n]
    return None, b""


def interval(rets, addr):
    """Card B convention: start = previous ret + 1, end = first ret at or after addr."""
    i = bisect.bisect_left(rets, addr)
    hi = rets[i] if i < len(rets) else None
    lo = rets[i - 1] + 1 if i > 0 else None
    return lo, hi


def cls_of(mnem, ops):
    dest = ops.split(",")[0].strip().lower()
    if mnem == "cmp":
        return "compare"
    if mnem in ("mov", "and", "or", "xor", "add", "sub", "inc", "dec", "lea", "imul", "pop"):
        is_write = dest.startswith("dword ptr [0xb78b8c]") or dest.startswith("dword ptr [0xb78b90]")
        if is_write and mnem == "and" and ops.split(",")[-1].strip() == "0":
            return "write (clear)"
        return "write" if is_write else "read"
    return "other"


def stream_tsv(path):
    """Single streaming pass: ret census, exact-operand censuses, per-site windows."""
    rows = 0
    cols_ok = True
    rets = []
    refs_a = []
    refs_8c = []
    refs_90 = []
    neg8d_token = 0
    neg8d_bytes = 0
    sites = {}
    pending = []
    bw = deque(maxlen=16)
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 4:
                cols_ok = False
            rows += 1
            addr = int(parts[0], 16)
            hexb = parts[1].lower()
            mnem = parts[2].strip().lower()
            ops = parts[3] if len(parts) > 3 else ""
            if mnem.startswith("ret"):
                rets.append(addr)
            if TOK_A.search(ops):
                refs_a.append((rows, addr, hexb, mnem, ops))
            if TOK_8C.search(ops):
                refs_8c.append((rows, addr, hexb, mnem, ops))
            if TOK_90.search(ops):
                refs_90.append((rows, addr, hexb, mnem, ops))
            if TOK_8D.search(ops):
                neg8d_token += 1
            neg8d_bytes += hexb.count("8d8bb700")
            # capture the current row only into windows opened on earlier rows
            for q in pending:
                sites[q[0]]["fwd"].append((addr, hexb, mnem, ops))
                q[1] -= 1
            pending = [q for q in pending if q[1] > 0]
            if addr in SITES:
                sites[addr] = {"back": list(bw), "fwd": [], "row": (addr, hexb, mnem, ops)}
                pending.append([addr, 8])
            bw.append((addr, hexb, mnem, ops))
    return dict(rows=rows, cols_ok=cols_ok, rets=rets, refs_a=refs_a, refs_8c=refs_8c,
                refs_90=refs_90, neg8d_token=neg8d_token, neg8d_bytes=neg8d_bytes, sites=sites)


def load_text(p):
    return p.read_text(encoding="utf-8", errors="replace").splitlines()


def win_rows(site, which):
    return site[which]


def row_text(r):
    return "%x %s %s" % (r[0], r[2], r[3])


def main():
    emit("R296 AUDIT (read-only, cross-family deepseek, role=audit)")
    emit("script=_r296/audit/audit_r296.py")
    emit("no gamemd.exe launch, no full-disassembly pass, single TSV streaming pass")
    emit()

    a_sum = load_text(A_SUM)
    b_sum = load_text(B_SUM)
    a_res = load_text(A_RES)
    b_res = load_text(B_RES)

    emit("== PART 1: hashes, sizes, line and CR/backtick census ==")
    tsv_sha = sha_file(TSV)
    pe_sha = sha_file(PE)
    a_res_sha = sha_file(A_RES)
    b_res_sha = sha_file(B_RES)
    a_py_sha = sha_file(A_PY)
    b_py_sha = sha_file(B_PY)
    a_sum_sha = sha_file(A_SUM)
    b_sum_sha = sha_file(B_SUM)
    emit("TSV_SHA256 %s EXPECT %s MATCH %s" % (tsv_sha, EXP_TSV_SHA, tsv_sha == EXP_TSV_SHA))
    emit("PE_SHA256 %s EXPECT %s MATCH %s" % (pe_sha, EXP_PE_SHA, pe_sha == EXP_PE_SHA))
    emit("A_result_sha256 %s" % a_res_sha)
    emit("B_result_sha256 %s" % b_res_sha)
    emit("A_SUMMARY_sha256 %s" % a_sum_sha)
    emit("B_SUMMARY_sha256 %s" % b_sum_sha)
    emit("A_evidence_py_sha256 %s" % a_py_sha)
    emit("B_evidence_py_sha256 %s" % b_py_sha)
    claim("A1", "PASS" if tsv_sha == EXP_TSV_SHA else "FAIL",
          "card A: TSV sha256 equals expected", tsv_sha)
    claim("B1", "PASS" if tsv_sha == EXP_TSV_SHA else "FAIL",
          "card B: TSV sha256 equals expected", tsv_sha)
    claim("A2", "PASS" if pe_sha == EXP_PE_SHA else "FAIL",
          "card A: PE sha256 equals expected", pe_sha)
    claim("B2", "PASS" if pe_sha == EXP_PE_SHA else "FAIL",
          "card B: PE sha256 equals expected", pe_sha)

    for tag, p, txt in (("A_SUMMARY", A_SUM, a_sum), ("A_result", A_RES, a_res),
                        ("B_SUMMARY", B_SUM, b_sum), ("B_result", B_RES, b_res)):
        cr = sum(t.count("\r") for t in txt)
        bt = sum(t.count(chr(96)) for t in txt)
        emit("%s lines=%d cr=%d backticks=%d bytes=%d" % (tag, len(txt), cr, bt, p.stat().st_size))
        claim(tag + "_LF_ONLY", "PASS" if cr == 0 and bt == 0 else "FAIL",
              "%s is LF-only with zero backticks" % tag, "cr=%d bt=%d" % (cr, bt))

    a_res_declared = next((t.split(":", 1)[1].strip() for t in a_sum if t.startswith("result.txt sha256:")), None)
    b_res_declared = next((t.split(":", 1)[1].strip() for t in b_sum if t.startswith("- result.txt sha256:")), None)
    claim("A3", "PASS" if a_res_declared == a_res_sha else "FAIL",
          "card A: declared result.txt sha256 equals recomputed", str(a_res_declared))
    claim("B3", "PASS" if b_res_declared == b_res_sha else "FAIL",
          "card B: declared result.txt sha256 equals recomputed", str(b_res_declared))
    a_py_declared = next((t.split(":", 1)[1].strip() for t in a_sum if t.startswith("evidence.py sha256:")), None)
    claim("A4", "PASS" if a_py_declared == a_py_sha else "FAIL",
          "card A: declared evidence.py sha256 equals recomputed", str(a_py_declared))

    b_tr_declared = next((t.split()[-1] for t in b_res if t.startswith("TRANSCRIPT_SHA256 ")), None)
    tr_recomputed = hashlib.sha256("".join(t + "\n" for t in b_res[:-1]).encode("utf-8")).hexdigest()
    emit("B_TRANSCRIPT declared=%s recomputed_over_all_but_last_line=%s" % (b_tr_declared, tr_recomputed))
    claim("B4", "PASS" if b_tr_declared == tr_recomputed else "FAIL",
          "card B: TRANSCRIPT_SHA256 is the sha256 of all preceding result.txt lines",
          "declared=%s recomputed=%s" % (b_tr_declared, tr_recomputed))
    b_declared_tr = next((t.split(":")[-1].strip() for t in b_sum if t.startswith("- Transcript sha256")), None)
    claim("B5", "PASS" if b_declared_tr == tr_recomputed else "FAIL",
          "card B: summary transcript sha256 equals recomputed transcript sha256", str(b_declared_tr))

    emit()
    emit("== PART 2: single streaming pass over insn.tsv ==")
    S = stream_tsv(TSV)
    emit("TSV_ROWS_RECOMPUTED %d EXPECT %d MATCH %s" % (S["rows"], EXP_TSV_ROWS, S["rows"] == EXP_TSV_ROWS))
    emit("TSV_ALL_ROWS_4_COLUMNS %s" % S["cols_ok"])
    claim("A5", "PASS" if S["rows"] == EXP_TSV_ROWS else "FAIL",
          "card A: TSV row count equals expected", S["rows"])
    claim("B6", "PASS" if S["rows"] == EXP_TSV_ROWS else "FAIL",
          "card B: TSV row count equals expected", S["rows"])

    data, imagebase, secs, sig_ok = parse_pe(PE)
    emit("PE_SECTIONS %s" % ", ".join("%s va=0x%x vsz=0x%x raw=0x%x rawsz=0x%x" % s for s in secs))
    emit("PE_IMAGEBASE 0x%x EXPECT 0x%x MATCH %s" % (imagebase, EXP_IMAGEBASE, imagebase == EXP_IMAGEBASE))
    claim("B7", "PASS" if imagebase == EXP_IMAGEBASE else "FAIL",
          "card B: PE ImageBase equals 0x400000", hex(imagebase))

    emit()
    emit("== PART 3: card A 0x87c584 references and three reader windows ==")
    refs_a = S["refs_a"]
    emit("A_EXACT_GLOBAL_REFS %d" % len(refs_a))
    for seq, addr, hexb, mnem, ops in refs_a:
        emit("A_GREF %d %x %s %s %s" % (seq, addr, hexb, mnem, ops))
    claim("A6", "PASS" if len(refs_a) == 5 else "FAIL",
          "card A: exactly 5 exact operand references to 0x87c584", len(refs_a))
    claim("A7", "PASS" if [r[1] for r in refs_a] == [0x7C9473, 0x7CF762, 0x7CF778, 0x7D0F9A, 0x7D339B] else "FAIL",
          "card A: the 5 reference addresses and their order match result.txt GREF lines",
          ",".join("%x" % r[1] for r in refs_a))

    a_res_gref = {}
    for t in a_res:
        if t.startswith("GREF "):
            p = t.split("\t")
            a_res_gref[int(p[2], 16)] = (int(p[1]), p[3], p[4], p[5])
    gr_match = all(a_res_gref.get(addr) == (seq, hexb, mnem, ops) for seq, addr, hexb, mnem, ops in refs_a) and len(a_res_gref) == len(refs_a)
    claim("A8", "PASS" if gr_match else "FAIL", "card A: result.txt GREF rows are byte-identical to recomputed census", str(gr_match))

    def cond_jump(site_addr, fwd):
        for r in fwd:
            if r[0] <= site_addr:
                continue
            if COND_JUMP.match(r[2]):
                return r
            if r[2].startswith("ret"):
                break
        return None

    def dest_reg(ops):
        if not ops:
            return None
        return ops.split(",")[0].strip().lower()

    a_res_window = {}
    cur = None
    for t in a_res:
        if t.startswith("SITE="):
            cur = int(t.split("=")[1], 16)
            a_res_window[cur] = []
        elif cur is not None and (t.startswith("B\t") or t.startswith("F\t")):
            p = t.split("\t")
            a_res_window[cur].append((int(p[1]), p[2], p[0], p[3], p[4]))

    for site_addr in A_SITES:
        st = S["sites"][site_addr]
        back16 = st["back"][-16:]
        fwd8 = [r for r in st["fwd"] if r[0] > site_addr][:8]
        cj = cond_jump(site_addr, fwd8)
        ops = st["row"][3]
        left = ops.split(",")[0].strip()
        right = ops.split(",")[1].strip()
        emit("A_SITE 0x%x row=%s %s %s back_rows=%d fwd_rows=%d" % (site_addr, st["row"][1], st["row"][2], ops, len(back16), len(fwd8)))
        emit("A_SITE 0x%x first_cond_after_compare=%s" % (site_addr, "%x %s %s" % (cj[0], cj[1], cj[3]) if cj else "NONE"))
        emit("A_SITE 0x%x left=%s right=%s dest_of_last_setup=%s" % (site_addr, left, right, dest_reg(back16[-1][3]) if back16 else None))
        emit("A_SITE 0x%x setup_tail=%s" % (site_addr, " ; ".join("%x %s %s" % (r[0], r[2], r[3]) for r in back16[-4:])))
        calls = [r[3].strip() for r in back16 + [st["row"]] + fwd8 if r[2] == "call" and r[3].strip().lower().startswith("0x")]
        emit("A_SITE 0x%x direct_calls_in_window=%s" % (site_addr, ",".join(calls)))
        res_rows = a_res_window.get(site_addr, [])
        res_back = [r for r in res_rows if r[2] == "B"]
        res_fwd = [r for r in res_rows if r[2] == "F"]
        back_ok = [(r[0], r[3], r[4]) for r in res_back] == [(r[0], r[2], r[3]) for r in back16]
        fwd_ok = [(r[0], r[3], r[4]) for r in res_fwd] == [(r[0], r[2], r[3]) for r in fwd8]
        emit("A_SITE 0x%x window_reproduced back=%s fwd=%s (result.txt rows, same 16/8 split)" % (site_addr, back_ok, fwd_ok))
        claim("A9_%x" % site_addr, "PASS" if back_ok and fwd_ok else "FAIL",
              "card A: 16-row backward + 8-row forward window at 0x%x reproduced exactly" % site_addr,
              "back=%s fwd=%s" % (back_ok, fwd_ok))
        claim("A10_%x" % site_addr, "PASS" if left != right and right.lower() == "dword ptr [0x87c584]" else "FAIL",
              "card A: compare at 0x%x is reg/esi-ebx vs dword ptr [0x87c584]" % site_addr, ops)
        # esi written inside the 16-row window? (scoped to rows, not dataflow)
        esi_writes = [r for r in back16 if dest_reg(r[3]) == "esi" and r[2] in
                      ("mov", "lea", "xor", "add", "sub", "and", "or", "pop", "imul", "shl", "shr", "inc", "dec", "xchg")]
        emit("A_SITE 0x%x esi_destination_writes_in_back16=%d %s" % (site_addr, len(esi_writes), ",".join("%x" % r[0] for r in esi_writes)))
        if site_addr == 0x7D0F9A:
            claim("A11", "PASS" if not esi_writes else "FAIL",
                  "card A: esi is not assigned in the 16-row window of 0x7d0f9a", len(esi_writes))
