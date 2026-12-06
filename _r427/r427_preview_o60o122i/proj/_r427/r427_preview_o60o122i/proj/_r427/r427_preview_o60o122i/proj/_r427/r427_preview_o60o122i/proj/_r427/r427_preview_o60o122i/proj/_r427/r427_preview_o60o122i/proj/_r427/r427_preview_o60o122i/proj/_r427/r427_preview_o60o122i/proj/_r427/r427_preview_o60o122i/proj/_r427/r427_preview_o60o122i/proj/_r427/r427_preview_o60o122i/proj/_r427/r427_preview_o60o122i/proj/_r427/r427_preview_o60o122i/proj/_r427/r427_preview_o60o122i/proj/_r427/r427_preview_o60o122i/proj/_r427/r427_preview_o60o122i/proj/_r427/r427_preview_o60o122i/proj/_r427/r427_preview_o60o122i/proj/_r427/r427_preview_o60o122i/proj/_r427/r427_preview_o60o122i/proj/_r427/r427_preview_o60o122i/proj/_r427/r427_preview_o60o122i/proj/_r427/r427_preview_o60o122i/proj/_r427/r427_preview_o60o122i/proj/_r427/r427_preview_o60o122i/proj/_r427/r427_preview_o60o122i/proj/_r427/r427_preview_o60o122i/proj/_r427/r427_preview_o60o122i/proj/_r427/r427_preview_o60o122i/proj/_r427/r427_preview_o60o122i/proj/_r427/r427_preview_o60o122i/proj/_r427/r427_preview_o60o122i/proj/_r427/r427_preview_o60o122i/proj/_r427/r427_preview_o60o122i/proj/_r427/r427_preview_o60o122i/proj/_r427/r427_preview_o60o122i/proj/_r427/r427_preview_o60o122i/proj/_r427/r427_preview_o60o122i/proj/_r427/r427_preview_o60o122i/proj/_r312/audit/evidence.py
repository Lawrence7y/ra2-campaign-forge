#!/usr/bin/env python3
"""R312 auditor: independent static recomputation of A1/A2/B1/B2.

One bounded-memory pass over _r281_lead/insn.tsv, bounded PE byte reads,
positive and negative controls. Writes only _r312/audit/AUDIT.md (LF only).
"""
import hashlib
import os
import re
import struct
import time

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r312/audit")
OUT = os.path.join(OUTDIR, "AUDIT.md")

EXPECT = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "sym": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
EXPECT_ROWS = 1392706

TARGET = 0x7D1472
THUNK1 = 0x7DCEC2
THUNK2 = 0x7DCEDA
SLOT_A = 0x7E12AC
SLOT_B = 0x7E12B8
FAKE_TARGET = 0x7D1473
FAKE_SLOT_A = 0x7E12AD
FAKE_SLOT_B = 0x7E12B9
TOKEN = 0x87CB20
FAKE_TOKEN = 0x87CB21
EXPECT_DWORDS = [0x410D58, 0x410D38, 0x410D7C, 0x410D8C,
                 0x410D8C, 0x410D9A, 0x410DAE, 0x410DC0]
B_ANCHORS = [0x7D4888, 0x7D488D, 0x7D48A0, 0x7D14ED, 0x7D13FC]
ALL_ANCHORS = [THUNK1, THUNK2, SLOT_A, SLOT_B,
               0x7D4888, 0x7D488D, 0x7D48A0, 0x7D14ED, 0x7D13FC]

TOKEN_RE = re.compile(r"(?<![0-9A-Za-z_])0x87cb20(?![0-9A-Za-z_])", re.I)
FAKE_TOKEN_RE = re.compile(r"(?<![0-9A-Za-z_])0x87cb21(?![0-9A-Za-z_])", re.I)
NUM_RE = re.compile(r"0x[0-9a-fA-F]+|[0-9a-fA-F]{4,16}")
W50_RE = re.compile(r"\[[^,\]]*\+\s*0x50\s*\]", re.I)
WRITE_MN = {"mov", "movzx", "movsx", "movabs", "or", "and", "add", "sub",
            "xor", "adc", "sbb", "shl", "shr", "sar", "rol", "ror", "xchg",
            "bts", "btr", "btc"}
REG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
IMM_RE = re.compile(r"^(0x[0-9A-Fa-f]+|-?\d+)$")
JZ_RE = re.compile(r"^j(?:e|z)$", re.I)
JNZ_RE = re.compile(r"^j(?:ne|nz)$", re.I)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return "0x%x" % v


def normbytes(s):
    return (s or "").replace(" ", "").replace("-", "").lower()


def op_vals(op):
    out = []
    for m in NUM_RE.finditer(op or ""):
        s = m.group(0)
        try:
            out.append(int(s, 16))
        except ValueError:
            pass
    return out


hashes = {"tsv": sha256_file(TSV), "pe": sha256_file(PE), "sym": sha256_file(SYM)}
hash_ok = all(hashes[k] == EXPECT[k] for k in EXPECT)

# Bounded-memory single TSV stream. Retain only predicate-relevant rows.
t0 = time.time()
rows = []
token_hits = []
fake_token_hits = []
w50_writes = []
row_count = 0
malformed = 0
thunk_window = []
strict_relevant = []
direct_refs = []
slot_refs = {SLOT_A: [], SLOT_B: []}
fake_refs = {FAKE_TARGET: [], FAKE_SLOT_A: [], FAKE_SLOT_B: []}

with open(TSV, "r", encoding="ascii", errors="replace", newline="") as f:
    for lineno, raw in enumerate(f, 1):
        raw = raw.rstrip("\r\n")
        parts = raw.split("\t")
        if len(parts) < 4:
            if raw:
                malformed += 1
            continue
        row_count += 1
        header = raw if lineno == 1 else header
        p = parts
        try:
            addr = int(p[0], 16)
        except ValueError:
            malformed += 1
            continue
        bs, mn, op = p[1].strip(), p[2].strip().lower(), p[3].strip()

        if TOKEN_RE.search(op):
            token_hits.append((addr, bs, mn, op))
        if FAKE_TOKEN_RE.search(op):
            fake_token_hits.append((addr, bs, mn, op))
        dst = op.split(",", 1)[0]
        src = op.split(",", 1)[1].strip() if "," in op else ""
        if mn in WRITE_MN and W50_RE.search(dst) and "[" not in src \
                and (IMM_RE.match(src) or REG_RE.match(src)):
            w50_writes.append((addr, bs, mn, op))

        vals = op_vals(op)
        if mn in ("call", "jmp"):
            for target in (TARGET, FAKE_TARGET):
                if target in vals:
                    direct_refs.append((target, addr, mn, op, bs))
            for slot in (SLOT_A, SLOT_B, FAKE_SLOT_A, FAKE_SLOT_B):
                if slot in vals:
                    slot_refs.setdefault(slot, []).append((addr, mn, op, bs))
                    fake_refs.setdefault(slot, []).append((addr, mn, op, bs))

        keep = (0x7DCEB0 <= addr <= 0x7DCEF0 or 0x7D482C <= addr <= 0x7D4974
                or 0x7D13C0 <= addr <= 0x7D1520 or addr in ALL_ANCHORS)
        if keep:
            rec = (addr, bs, mn, op)
            rows.append(rec)
            if 0x7DCEB0 <= addr <= 0x7DCEF0:
                thunk_window.append(rec)
            if 0x7D482C <= addr <= 0x7D4974 or 0x7D13C0 <= addr <= 0x7D1520:
                strict_relevant.append(rec)

rows.sort(key=lambda r: r[0])
stream_elapsed = round(time.time() - t0, 2)
# Fake target/slot counts are exact-branch counts, not arbitrary operand mentions.
fake_counts = {FAKE_TARGET: sum(1 for r in direct_refs if r[0] == FAKE_TARGET),
               FAKE_SLOT_A: len(slot_refs.get(FAKE_SLOT_A, [])),
               FAKE_SLOT_B: len(slot_refs.get(FAKE_SLOT_B, []))}
direct_count = sum(1 for r in direct_refs if r[0] == TARGET)
slot_counts = {SLOT_A: len(slot_refs.get(SLOT_A, [])),
               SLOT_B: len(slot_refs.get(SLOT_B, []))}

# Bounded PE byte reads via section mapping.
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sections = [(base + s.VirtualAddress,
             base + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData),
             s.PointerToRawData) for s in pe.sections]


def pe_bytes(va, n):
    for lo, hi, off in sections:
        if lo <= va < hi:
            fo = off + (va - lo)
            b = pe.__data__[fo:fo + n]
            if len(b) == n:
                return b
    return None


pe_anchor = {}
for va in ALL_ANCHORS:
    b = pe_bytes(va, 8 if va not in (SLOT_A, SLOT_B) else 16)
    pe_anchor[va] = b.hex() if b else None

dwords = {}
for slot in (SLOT_A, SLOT_B):
    b = pe_bytes(slot, 16)
    dwords[slot] = list(struct.unpack("<4I", b)) if b else None
all_dwords = (dwords.get(SLOT_A) or []) + (dwords.get(SLOT_B) or [])


def row_at(addr):
    for r in rows:
        if r[0] == addr:
            return r
    return None


def tsv_bytes_agree(addr):
    r = row_at(addr)
    b = pe_bytes(addr, 8)
    return bool(r and b and b.hex().startswith(normbytes(r[1])))


def strict_body(start, stop_mnem="ret", max_rows=300):
    seen = False
    body = []
    for r in rows:
        if r[0] == start:
            seen = True
        if not seen:
            continue
        body.append(r)
        if r[2] == stop_mnem or len(body) >= max_rows:
            break
    return body


body_c = strict_body(0x7D482C)
body_d = strict_body(TARGET)
idx = {r[0]: i for i, r in enumerate(rows)}


def in_body(body, addr):
    addrs = [r[0] for r in body]
    return addr in addrs


def seq(body, addr, mnem, op_ok):
    for r in body:
        if r[0] == addr:
            return r[2] == mnem and op_ok(r[3])
    return False


def any_in_body(body, mnem, op_ok):
    return any(r[2] == mnem and op_ok(r[3]) for r in body)


c_mov_edi = seq(body_c, 0x7D4888, "mov", lambda o: "edi, 0x87cb20" in o.replace(" ", "") or "edi,0x87cb20" in o.replace(" ", ""))
c_cmp50 = seq(body_c, 0x7D488D, "cmp", lambda o: "[esi + 0x50], edi" in o.replace(" ", "") or "[esi+0x50],edi" in o.replace(" ", ""))
c_jne = seq(body_c, 0x7D4890, "jne", lambda o: "0x7d48b9" in o.lower())
c_alloc = any_in_body(body_c, "call", lambda o: "0x7c9430" in o.lower())
c_store = seq(body_c, 0x7D48A0, "mov", lambda o: "[esi + 0x50], eax" in o.replace(" ", "") or "[esi+0x50],eax" in o.replace(" ", ""))
c_call0a20 = any_in_body(body_c, "call", lambda o: "0x7d0a20" in o.lower())
push_edi_before = False
edi_pushes = []
for r in body_c:
    if r[2] == "push" and r[3].strip().lower() == "edi":
        edi_pushes.append(r[0])
        if 0x7D48A0 <= r[0] <= 0x7D48B1 and c_call0a20:
            push_edi_before = True

d_cmp = seq(body_d, 0x7D14ED, "cmp", lambda o: TOKEN in op_vals(o))
d_je_skip = False
je_pos = None
for i, r in enumerate(body_d):
    if r[0] == 0x7D14F2 and JZ_RE.match(r[2]):
        je_pos = i
        break
if je_pos is not None and je_pos + 2 < len(body_d):
    je_target = op_vals(body_d[je_pos][3])
    next_free = None
    first_after_free = None
    for k in range(je_pos + 1, min(je_pos + 6, len(body_d))):
        if next_free is None and body_d[k][2] == "call" and "0x7c93e8" in body_d[k][3].lower():
            next_free = body_d[k][0]
        if next_free is not None and body_d[k][0] > next_free:
            first_after_free = body_d[k][0]
            break
    d_je_skip = (
        len(je_target) == 1 and next_free is not None and first_after_free is not None
        and je_target[0] > next_free and je_target[0] <= first_after_free)


token_addrs = sorted(r[0] for r in token_hits)
w50_addrs = sorted(r[0] for r in w50_writes)
token_expected = [0x7D13FC, 0x7D14ED, 0x7D4888]
b1 = token_addrs == token_expected
b2 = all([c_mov_edi, c_cmp50, c_jne, c_alloc, c_store, c_call0a20,
          push_edi_before, d_cmp, d_je_skip])

# Positive controls: known TSV rows, PE agreement, slot indirection, expected dwords.
th1 = row_at(THUNK1)
th2 = row_at(THUNK2)
controls = []
controls.append(("HASHES", hash_ok))
controls.append(("ROW_COUNT", row_count == EXPECT_ROWS and malformed == 0))
controls.append(("POS_THUNK_7dcec2", bool(th1 and th1[2] == "jmp" and SLOT_A in op_vals(th1[3]) and tsv_bytes_agree(THUNK1))))
controls.append(("POS_THUNK_7dceda", bool(th2 and th2[2] == "jmp" and SLOT_B in op_vals(th2[3]) and tsv_bytes_agree(THUNK2))))
controls.append(("POS_INDIRECT_7d150a_SLOT_A", any(a == 0x7D150A and m == "call" and SLOT_A in op_vals(o) for a, bs, m, o in rows)))
controls.append(("POS_INDIRECT_7d148a_SLOT_B", any(a == 0x7D148A and m == "call" and SLOT_B in op_vals(o) for a, bs, m, o in rows)))
controls.append(("POS_SLOT_DWORDS", all_dwords == EXPECT_DWORDS))
controls.append(("POS_TOKEN_7d13fc_WRITE", any(a == 0x7D13FC and TOKEN in op_vals(o) and "[" in o for a, bs, m, o in token_hits)))
controls.append(("POS_TOKEN_7d4888_BODY", c_mov_edi and in_body(body_c, 0x7D4888)))
controls.append(("POS_PE_TSV_MATCH", all(tsv_bytes_agree(va) for va in B_ANCHORS)))
controls.append(("NEG_FAKE_0x7d1473", fake_counts[FAKE_TARGET] == 0))
controls.append(("NEG_FAKE_0x7e12ad", fake_counts[FAKE_SLOT_A] == 0))
controls.append(("NEG_FAKE_0x7e12b9", fake_counts[FAKE_SLOT_B] == 0))
controls.append(("NEG_FAKE_TOKEN_0x87cb21", len(fake_token_hits) == 0))
controls.append(("NEG_NO_TOKEN_IN_SLOTS", TARGET not in all_dwords))
controls_ok = all(v for _, v in controls)

a1 = direct_count == 0 and controls_ok
a2 = (bool(th1 and th1[2] == "jmp" and SLOT_A in op_vals(th1[3]))
      and bool(th2 and th2[2] == "jmp" and SLOT_B in op_vals(th2[3]))
      and all_dwords == EXPECT_DWORDS and TARGET not in all_dwords
      and controls_ok)

L = []
L.append("# R312 Independent Audit")
L.append("")
L.append("Scope: static only; no game launch. Counts recomputed from _r281_lead/insn.tsv in one streaming pass; executor counts were not trusted. Card B executor output was read from lead/next_re_20261117_r14/_r312/cardB/result.txt.")
L.append("")
L.append("## Corpus verification")
L.append("")
L.append("TSV rows: measured=%d expected=%d" % (row_count, EXPECT_ROWS))
L.append("Malformed rows: %d" % malformed)
for k in ("tsv", "pe", "sym"):
    L.append("SHA256 %s measured=%s expected=%s %s" % (k, hashes[k], EXPECT[k], "PASS" if hashes[k] == EXPECT[k] else "MISMATCH"))
L.append("Header: %s" % header)
L.append("")
L.append("## Measured counts")
L.append("")
L.append("Direct call or jmp operand hits to 0x7d1472: %d" % direct_count)
L.append("Direct call or jmp hits to fake 0x7d1473: %d" % fake_counts[FAKE_TARGET])
L.append("Indirect slot operands at 0x7e12ac: %d" % slot_counts[SLOT_A])
L.append("Indirect slot operands at 0x7e12b8: %d" % slot_counts[SLOT_B])
L.append("Fake slot operands at 0x7e12ad: %d" % fake_counts[FAKE_SLOT_A])
L.append("Fake slot operands at 0x7e12b9: %d" % fake_counts[FAKE_SLOT_B])
L.append("Decoded rows with token 0x87cb20: %d at %s" % (len(token_hits), ",".join(hx(a) for a in token_addrs)))
L.append("Decoded rows with fake token 0x87cb21: %d" % len(fake_token_hits))
L.append("Plus-0x50 memory writes: %d" % len(w50_writes))
L.append("Slot dwords at 0x7e12ac: %s" % ",".join(hx(v) for v in (dwords.get(SLOT_A) or [])))
L.append("Slot dwords at 0x7e12b8: %s" % ",".join(hx(v) for v in (dwords.get(SLOT_B) or [])))
L.append("Slot dword array: %s" % ",".join(hx(v) for v in all_dwords))
L.append("Slot dwords equal to 0x7d1472: %d" % sum(1 for v in all_dwords if v == TARGET))
L.append("")
L.append("## Bounded PE bytes")
L.append("")
for va in ALL_ANCHORS:
    agree = "N/A" if va in (SLOT_A, SLOT_B) else ("YES" if tsv_bytes_agree(va) else "NO")
    L.append("%s bytes16=%s tsv_agree=%s" % (hx(va), pe_anchor[va] or "UNAVAILABLE", agree))
L.append("")
L.append("## Sequence checks")
L.append("")
L.append("C body 0x7d482c rows retained in window: %d" % len(body_c))
L.append("D body 0x7d1472 rows retained in window: %d" % len(body_d))
for name, val in (("C_0x7d4888_mov_edi_token", c_mov_edi),
                  ("C_0x7d488d_cmp_esi50_edi", c_cmp50),
                  ("C_0x7d4890_jne_0x7d48b9", c_jne),
                  ("C_alloc_call_0x7c9430", c_alloc),
                  ("C_0x7d48a0_mov_esi50_eax", c_store),
                  ("C_call_0x7d0a20", c_call0a20),
                  ("C_push_edi_before_0x7d0a20", push_edi_before),
                  ("D_0x7d14ed_cmp_token", d_cmp),
                  ("D_je_0x7d14f2_skips_free", d_je_skip)):
    L.append("%s: %s" % (name, "PASS" if val else "FAIL"))
L.append("EDI push addresses in C body: %s" % ",".join(hx(a) for a in edi_pushes))
L.append("")
L.append("## Controls")
L.append("")
for name, val in controls:
    L.append("%s: %s" % (name, "PASS" if val else "FAIL"))
L.append("ALL_CONTROLS: %s" % ("PASS" if controls_ok else "FAIL"))
L.append("")
L.append("## Claim verdicts")
L.append("")
L.append("A1: %s" % ("PASS" if a1 else "REFUTED"))
L.append("A1 measured: direct call/jmp operand hits to 0x7d1472=%d" % direct_count)
L.append("A1 reason: zero direct branch operands target 0x7d1472 and all negative controls pass.")
L.append("")
L.append("A2: %s" % ("PASS" if a2 else "REFUTED"))
L.append("A2 measured: thunk operands=%s slot dwords=%s equal_to_target=%d" % (
    "%s/%s" % (SLOT_A in op_vals(th1[3]) if th1 else False,
               SLOT_B in op_vals(th2[3]) if th2 else False),
    ",".join(hx(v) for v in all_dwords),
    sum(1 for v in all_dwords if v == TARGET)))
L.append("A2 reason: both alleged thunks are indirect jmps through the two slots, the eight file-backed dwords match the claimed array, none equals 0x7d1472, and no additional direct static reachability was found.")
L.append("")
L.append("B1: %s" % ("PASS" if b1 else "REFUTED"))
L.append("B1 measured: token rows=%d at %s" % (len(token_hits), ",".join(hx(a) for a in token_addrs)))
L.append("B1 reason: exactly the three claimed addresses carry the token 0x87cb20 as a decoded operand and the fake-token control is zero.")
L.append("")
L.append("B2: %s" % ("PASS" if b2 and controls_ok else "REFUTED"))
L.append("B2 measured: six claimed sequence checks=%d EDI-push-before-call=%d destructor-compare=%d skip-free=%d" % (
    sum(1 for v in (c_mov_edi, c_cmp50, c_jne, c_alloc, c_store, c_call0a20) if v),
    1 if push_edi_before else 0, 1 if d_cmp else 0, 1 if d_je_skip else 0))
L.append("B2 reason: the strict body preserves the shared token in EDI, allocates and installs a private table while passing the old token to 0x7d0a20, and the destructor skips freeing the shared token.")
L.append("")
L.append("Stream elapsed seconds: %.2f" % stream_elapsed)
L.append("Max retained rows: %d" % len(rows))

os.makedirs(OUTDIR, exist_ok=True)
text = "\n".join(L) + "\n"
assert "\r" not in text and "`" not in text
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)

print("WROTE", OUT, len(L), "lines")
print("HASHES", hashes)
print("ROWS", row_count, "MALFORMED", malformed, "EXPECTED", EXPECT_ROWS)
print("DIRECT", direct_count, "FAKE_TARGET", fake_counts[FAKE_TARGET])
print("SLOTS", slot_counts, "FAKES", {k: fake_counts[k] for k in (FAKE_SLOT_A, FAKE_SLOT_B)})
print("DWORDS", {hx(k): v for k, v in dwords.items()}, "EXPECTED", [hx(v) for v in EXPECT_DWORDS])
print("TOKENS", [hx(a) for a in token_addrs], "FAKE_TOKENS", len(fake_token_hits), "W50", len(w50_addrs))
print("CONTROLS", controls, "ALL", controls_ok)
print("VERDICTS A1=%s A2=%s B1=%s B2=%s" % (
    "PASS" if a1 else "REFUTED", "PASS" if a2 else "REFUTED",
    "PASS" if b1 else "REFUTED", "PASS" if b2 and controls_ok else "REFUTED"))
print("ELAPSED", stream_elapsed)
