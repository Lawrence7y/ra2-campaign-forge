#!/usr/bin/env python3
# R306 CARD A evidence collector: one-pass TSV census plus small PE reads.
# No backticks, no CR bytes, no capstone detail, no process launches.

import hashlib
import os
import re
import struct
import sys
from collections import deque

OUTDIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(OUTDIR))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

TARGET_HEX = 0x87C584
TARGET_DEC = 8897924
FAKE_HEX = 0x87C585
FAKE_DEC = 8897925
GETTER = 0x7CF762
SETTER = 0x7CF768
WINDOW = 16
ARITH = set("add sub and or xor adc sbb inc dec neg not shl shr sar rol ror imul mul".split())
REGS = set("eax ebx ecx edx esi edi ebp esp ax bx cx dx si di bp sp".split())

tok_re = re.compile(r"(?<![0-9A-Fa-f])0x87c584(?![0-9A-Fa-f])")
dec_re = re.compile(r"(?<![0-9])8897924(?![0-9])")
fake_re = re.compile(r"(?<![0-9A-Fa-f])0x87c585(?![0-9A-Fa-f])")
fake_dec_re = re.compile(r"(?<![0-9])8897925(?![0-9])")

L = []


def emit(s=""):
    L.append(s)


def rowstr(r):
    idx, addr, raw, mnem, ops, cls = r
    return "%08d | %08x | %-28s | %-10s | %-1s | %s" % (
        idx, addr, raw, mnem, cls, ops)


def has_tok(s, hexre, decre):
    return bool(hexre.search(s) or decre.search(s))


def classify(mnem, ops):
    dest = ops.split(",", 1)[0]
    if has_tok(dest, tok_re, dec_re) and (mnem.startswith("mov") or mnem in ARITH):
        return "W"
    return "R"


def is_ret(m):
    return m.startswith("ret")


def is_prologue(m, o):
    o = o.strip().lower()
    if m == "push" and o in ("ebp", "ebx", "esi", "edi"):
        return True
    if m == "mov" and o.replace(" ", "") in ("ebp,esp",):
        return True
    if m == "sub" and o.startswith("esp,"):
        return True
    if m == "enter":
        return True
    return False


def is_indirect_reg(m, o):
    return m in ("call", "jmp") and o.strip().lower() in REGS


emit("R306 CARD A - global 0x87c584 writer/reader census")
emit("Corpus: _r281_lead/insn.tsv streamed exactly once; PE: ra2bench/gamemd.exe")
emit("ImageBase 0x400000; no process launch; no whole-section capstone detail.")
emit("")

h_tsv = hashlib.sha256()
hits = []
pending_after = {}
direct_calls = {GETTER: [], SETTER: []}
indirect_ctx = []
all_indirect = []
fake_hits = 0
row_count = 0
last_prologue = None
last_ret = None
window = deque()

with open(TSV, "rb") as f:
    for raw_line in f:
        h_tsv.update(raw_line)
        row_count += 1
        s = raw_line.rstrip(b"\n").rstrip(b"\r")
        parts = s.split(b"\t", 3)
        if len(parts) < 3:
            continue
        try:
            addr = int(parts[0].decode("ascii"), 16)
        except ValueError:
            continue
        raw = parts[1].decode("ascii", "replace")
        mnem = parts[2].decode("ascii", "replace").strip()
        ops = parts[3].decode("utf-8", "replace") if len(parts) > 3 else ""

        # After-context for previously seen hits, same single pass.
        for hid in list(pending_after.keys()):
            if row_count > hid and row_count - hid <= WINDOW:
                pending_after[hid]["after"].append(
                    (row_count, addr, raw, mnem, ops, "-"))
            if row_count - hid >= WINDOW:
                del pending_after[hid]

        hit = target_hit = has_tok(ops, tok_re, dec_re)
        if target_hit:
            before = list(window)
            rec = {
                "idx": row_count,
                "row": (row_count, addr, raw, mnem, ops, classify(mnem, ops)),
                "before5": before[-5:],
                "before16": before,
                "after": [],
                "prev_prologue": last_prologue,
                "prev_ret": last_ret,
            }
            hits.append(rec)
            pending_after[row_count] = rec

        if has_tok(ops, fake_re, fake_dec_re):
            fake_hits += 1

        if mnem == "call" and raw.lower().startswith("e8"):
            o = ops.strip().lower()
            for target in (GETTER, SETTER):
                if o in ("0x%x" % target, "%d" % target):
                    direct_calls[target].append((row_count, addr, raw, mnem, ops))

        if is_indirect_reg(mnem, ops):
            # Collected in the single pass; paired with hits in a small
            # post-pass over this bounded list (no second TSV read).
            all_indirect.append((row_count, addr, raw, mnem, ops))

        if is_prologue(mnem, ops):
            last_prologue = (row_count, addr)
        if is_ret(mnem):
            last_ret = (row_count, addr)

        window.append((row_count, addr, raw, mnem, ops, "-"))

tsv_sha = h_tsv.hexdigest()
hit_rows = set(h["idx"] for h in hits)
for ri, addr, raw, mnem, ops in all_indirect:
    near = sorted(hit_rows, key=lambda x: abs(ri - x))[:1]
    if near and abs(ri - near[0]) <= WINDOW:
        indirect_ctx.append((ri, addr, raw, mnem, ops, hits[[h['idx'] for h in hits].index(near[0])]["row"][1]))
with open(PE, "rb") as f:
    pe_sha = hashlib.sha256(f.read()).hexdigest()

emit("=== 1. TSV census ===")
emit("rows=%d tsv_sha256=%s" % (row_count, tsv_sha))
emit("hit_count=%d write_count=%d read_count=%d" % (
    len(hits), sum(1 for h in hits if h["row"][5] == "W"),
    sum(1 for h in hits if h["row"][5] == "R")))
emit("columns: rowidx | address | raw bytes | mnemonic | class(W/R/-) | operands")
for rec in hits:
    emit(rowstr(rec["row"]))

emit("")
emit("=== 2. Context around each hit (5 before, 5 after) ===")
for rec in hits:
    emit("HIT %08x row=%d class=%s" % (rec["row"][1], rec["idx"], rec["row"][5]))
    emit(" before5:")
    for r in rec["before5"]:
        emit("  " + rowstr(r))
    emit(" after5:")
    for r in rec["after"][:5]:
        emit("  " + rowstr(r))
    after16 = rec["after"]
    next_ret = next((r for r in after16 if is_ret(r[3])), None)
    next_pro = next((r for r in after16 if is_prologue(r[3], r[4])), None)
    inside = next_ret is not None and (
        next_pro is None or next_ret[0] < next_pro[0])
    bnd = "YES" if inside else "NO"
    emit(" ret_boundary: %s | prev_prologue=%s prev_ret=%s next_ret=%s next_prologue=%s" % (
        bnd,
        ("%08x@%d" % (rec["prev_prologue"][1], rec["prev_prologue"][0])) if rec["prev_prologue"] else "none",
        ("%08x@%d" % (rec["prev_ret"][1], rec["prev_ret"][0])) if rec["prev_ret"] else "none",
        ("%08x@%d" % (next_ret[1], next_ret[0])) if next_ret else "none-in-window",
        ("%08x@%d" % (next_pro[1], next_pro[0])) if next_pro else "none-in-window"))

emit("")
emit("=== 3. PE byte reads (64 bytes each, <=256) ===")

# Minimal PE32 VA-to-file-offset mapper, self-contained.
with open(PE, "rb") as f:
    pe_data = f.read()


def va_to_off(va):
    pe_off = struct.unpack_from("<I", pe_data, 0x3C)[0]
    assert pe_data[pe_off:pe_off + 4] == b"PE\0\0"
    coff = pe_off + 4
    nsec = struct.unpack_from("<H", pe_data, coff + 2)[0]
    optsz = struct.unpack_from("<H", pe_data, coff + 16)[0]
    opt = coff + 20
    image_base = struct.unpack_from("<I", pe_data, opt + 28)[0]
    rva = va - image_base
    sect = opt + optsz
    for i in range(nsec):
        e = sect + 40 * i
        sva = struct.unpack_from("<I", pe_data, e + 12)[0]
        vraw = struct.unpack_from("<I", pe_data, e + 8)[0]
        praw = struct.unpack_from("<I", pe_data, e + 20)[0]
        if sva <= rva < sva + max(vraw, struct.unpack_from("<I", pe_data, e + 16)[0]):
            return praw + (rva - sva)
    return None


pe_addresses = [GETTER, SETTER, 0x7CF778] + sorted(set(h["row"][1] for h in hits))
pe_bytes = {}
for va in pe_addresses:
    off = va_to_off(va)
    if off is None:
        emit("%08x: mapping-failed" % va)
        continue
    b = pe_data[off:off + 64]
    pe_bytes[va] = b
    emit("%08x off=%08x bytes=%s" % (va, off, b.hex()))


def has_seq(va, seq):
    return va in pe_bytes and seq in pe_bytes[va].hex()


pos1 = has_seq(GETTER, "a184c58700") and pe_bytes[GETTER][:5].hex() == "a184c58700"
pos2 = has_seq(SETTER, "8b442404") and pe_bytes[SETTER][:4].hex() == "8b442404"
pos3 = has_seq(0x7CF778, "a384c58700")
emit("POS_CONTROL_1 0x7cf762 begins a184c58700: %s" % ("PASS" if pos1 else "FAIL"))
emit("POS_CONTROL_2 0x7cf768 begins 8b442404: %s" % ("PASS" if pos2 else "FAIL"))
emit("POS_CONTROL_3 0x7cf778 contains a384c58700: %s" % ("PASS" if pos3 else "FAIL"))
emit("NEG_CONTROL fake global 0x87c585 / 8897925 operand-token hits=%d: %s" % (
    fake_hits, "PASS" if fake_hits == 0 else "FAIL"))

emit("")
emit("=== 4. Direct E8 calls and indirect register context ===")
for target in (GETTER, SETTER):
    calls = direct_calls[target]
    emit("direct E8 calls to %08x: count=%d" % (target, len(calls)))
    for c in calls:
        emit("  %08d | %08x | %s | %s | %s" % c)
emit("indirect register call/jmp rows within %d decoded rows of a hit: count=%d" % (
    WINDOW, len(indirect_ctx)))
for r in indirect_ctx:
    emit("  %08d | %08x | %s | %s | %s | near=%08x" % r)

emit("")
emit("=== 5. Verdict ===")
wset = sorted(h["row"][1] for h in hits if h["row"][5] == "W")
rset = sorted(h["row"][1] for h in hits if h["row"][5] == "R")
h1 = (wset == [0x7CF778] and rset == [0x7CF762])
verdict = "H1" if h1 else "H2"
reason = ("only writer 0x7cf778 and only reader 0x7cf762 in the full decoded corpus"
          if h1 else "additional writers or readers of 0x87c584 exist in the corpus")
emit("VERDICT %s" % verdict)
emit("reason: %s" % reason)
emit("table: address | classification | nearby_ret_boundary | callers")
for rec in hits:
    addr = rec["row"][1]
    after16 = rec["after"]
    nr = next((r for r in after16 if is_ret(r[3])), None)
    np_ = next((r for r in after16 if is_prologue(r[3], r[4])), None)
    inside = nr is not None and (np_ is None or nr[0] < np_[0])
    callers = "0x%x:%d" % (GETTER, len(direct_calls[GETTER])) if addr == GETTER else (
        "0x%x:%d" % (SETTER, len(direct_calls[SETTER])) if addr == SETTER else "n/a")
    emit("  %08x | %s | %s | %s" % (
        addr, rec["row"][5], "YES" if inside else "NO", callers))
emit("controls: POS1=%s POS2=%s POS3=%s NEG=%s" % (
    "PASS" if pos1 else "FAIL", "PASS" if pos2 else "FAIL",
    "PASS" if pos3 else "FAIL", "PASS" if fake_hits == 0 else "FAIL"))

emit("")
emit("=== 6. Hashes ===")
emit("TSV_SHA256 %s" % tsv_sha)
emit("PE_SHA256 %s" % pe_sha)
emit("TSV_ROWS %d" % row_count)

final = ("\n".join(L) + "\n").encode("utf-8")
with open(RESULT, "wb") as f:
    f.write(final)
actual_sha = hashlib.sha256(final).hexdigest()

S = []
S.append("# R306 Card A - SUMMARY")
S.append("")
S.append("Verdict: " + verdict + ". " + reason + ".")
S.append("")
S.append("Hits: %d total, %d writes, %d reads." % (
    len(hits), len(wset), len(rset)))
for rec in hits:
    S.append("0x%08x class=%s mnemonic=%s operands=%s" % (
        rec["row"][1], rec["row"][5], rec["row"][3], rec["row"][4]))
S.append("")
S.append("Direct E8 callers: getter 0x7cf762 = %d, setter 0x7cf768 = %d." % (
    len(direct_calls[GETTER]), len(direct_calls[SETTER])))
S.append("Indirect register call/jmp rows within 16 decoded rows of a hit: %d." % len(indirect_ctx))
S.append("Negative control 0x87c585 operand-token hits: %d." % fake_hits)
S.append("Positive controls: getter a184c58700 %s; setter 8b442404 %s; setter-store a384c58700 %s." % (
    "PASS" if pos1 else "FAIL", "PASS" if pos2 else "FAIL", "PASS" if pos3 else "FAIL"))
S.append("")
S.append("TSV sha256: " + tsv_sha)
S.append("PE sha256: " + pe_sha)
S.append("TSV rows: %d" % row_count)
S.append("Result txt sha256: " + actual_sha)
S.append("")
with open(SUMMARY, "wb") as f:
    f.write(("\n".join(S) + "\n").encode("utf-8"))

sys.stdout.buffer.write(final)
sys.stdout.buffer.write(("RESULT_TXT_SHA256 %s\n" % actual_sha).encode("ascii"))
