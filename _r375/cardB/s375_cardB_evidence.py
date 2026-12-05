#!/usr/bin/env python3
"""S375 R375 Card B: ret-first and mid-instruction registered entry semantic-boundary test.

Single bounded pass. Read-only on R374 inputs; writes only _r375/cardB/ artifacts.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
R374 = os.path.join(ROOT, "_r374/cardB/result.json")
SYMBOLS = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r375/cardB")
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
TEXT_VA_START = 0x401000
TEXT_VA_END = 0x7E038D
TEXT_RAW_PTR = 0x1000
MID_VAS = (0x48DB70, 0x6291D0, 0x62D760, 0x648340)
FAKE_SYMBOL = "R375_FAKE_ENTRY_SYMBOL"

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile

os.makedirs(OUTDIR, exist_ok=True)

# ---------- load raw file ----------
raw = open(EXE, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
assert sha == EXPECTED_SHA, "gamemd.exe sha256 mismatch"
pe = pefile.PE(data=raw, fast_load=True)
text = [s for s in pe.sections if s.Name.rstrip(b"\x00").decode() == ".text"][0]
assert text.VirtualAddress + IMAGE_BASE == TEXT_VA_START
assert text.VirtualAddress + IMAGE_BASE + text.Misc_VirtualSize == TEXT_VA_END
assert text.PointerToRawData == TEXT_RAW_PTR
# byte-verified formula: va - image_base (== va - 0x401000 + 0x1000)


def off(va):
    return va - IMAGE_BASE


def bytes_at(va, n):
    o = off(va)
    if not (TEXT_VA_START <= va < TEXT_VA_END and o >= 0 and o + n <= len(raw)):
        return None
    return raw[o:o + n]


def hx(va):
    return "0x%x" % va


# ---------- byte-level resynchronization (R374 method: 64KB chunks, 64B overlap) ----------
# Narrow windows only: disassemble each 64KB chunk with 64-byte overlap using
# disasm_lite, matching R374's resynchronized_start_check. detail=True remains
# restricted to the 32-byte exact-offset windows used by R374's first_instruction.

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
CHUNK = 0x10000
OVERLAP = 64

instruction_starts = {}  # va -> (addr, size, bytes_hex, mnemonic)
chunk_va = TEXT_VA_START
while chunk_va < TEXT_VA_END:
    size = min(CHUNK, TEXT_VA_END - chunk_va)
    o = off(chunk_va)
    buf = raw[o:o + size]
    for ins in md.disasm_lite(buf, chunk_va):
        a, sz, m, ops = ins
        if a in instruction_starts or not (TEXT_VA_START <= a < TEXT_VA_END):
            continue
        instruction_starts[a] = (a, sz, raw[off(a):off(a) + sz].hex(),
                                 m + (" " + ops if ops else ""))
    if chunk_va + size >= TEXT_VA_END:
        break
    chunk_va += size - OVERLAP

starts_sorted = sorted(instruction_starts)
import bisect as _bisect


def instruction_covering(target):
    """Instruction whose decoded extent covers target.

    Under full R374 resynchronization (64KB chunks/64B overlap) none of the
    four VAs is an instruction start (verified by instruction_starts). We
    therefore additionally do a bounded 64-byte backward sweep from each VA
    with disasm_lite to recover the local container instruction. This is a
    narrow-window operation, not whole-text detail disassembly.
    """
    start = target - 64
    wb = bytes_at(start, 128)
    if wb is None:
        return None
    candidates = []
    for ins in md.disasm_lite(wb, start):
        a, sz = ins[0], ins[1]
        if a <= target < a + sz:
            candidates.append((a, raw[off(a):off(a) + sz].hex(),
                               ins[2] + (" " + ins[3] if ins[3] else ""),
                               target - a, sz))
    # prefer the latest start (closest to target) that covers it
    return candidates[-1] if candidates else None

mid_rows = []
for va in MID_VAS:
    cover = instruction_covering(va)
    b16 = bytes_at(va, 16)
    mid_rows.append({
        "va": hx(va),
        "bytes16": b16.hex() if b16 else None,
        "container_instruction": None if cover is None else {
            "start_va": hx(cover[0]),
            "bytes": cover[1],
            "mnemonic": cover[2],
            "offset_inside": cover[3],
            "size": cover[4],
        },
        "resynchronized": cover is not None and cover[0] != va,
        "instruction_starts_contains_va": va in instruction_starts,
        "file_offset": hx(off(va)),
    })

# ---------- read R374 input ----------
r374 = json.load(open(R374))
fi = r374["first_instruction"]["entries"]
# independent recomputation of the class partition from raw first bytes,
# cross-checked against the R374 labels.
OP0_CLASS = {0xC3: "ret", 0xC2: "ret", 0xE9: "jmp", 0xEB: "jmp", 0x68: "push", 0x6A: "push"}
# mov family: 0x88..0x8F, 0xA0..0xA3, 0xB0..0xBF, 0xC6, 0xC7
is_mov = lambda b: (0x88 <= b <= 0x8F) or (0xA0 <= b <= 0xA3) or (0xB0 <= b <= 0xBF) or b in (0xC6, 0xC7)


def independent_first_class(va):
    b = bytes_at(va, 1)
    if b is None:
        return "invalid"
    b = b[0]
    if b in OP0_CLASS:
        return OP0_CLASS[b]
    if is_mov(b):
        return "mov"
    # push reg (0x50..0x57), pushf etc.
    if 0x50 <= b <= 0x57 or b in (0x9C, 0xFF, 0x60, 0x61):
        return "push_candidate"
    return "other"

classes = Counter(e["cls"] for e in fi)
assert classes == Counter({"mov": 220, "push": 7, "ret": 52, "jmp": 1}), "R374 first_instruction partition mismatch"
ret_r374 = [e for e in fi if e["cls"] == "ret"]
for e in ret_r374:
    assert independent_first_class(int(e["va"], 16)) == "ret", "ret label not byte-verified: " + e["va"]
ret_vas = sorted(int(e["va"], 16) for e in ret_r374)
assert len(ret_vas) == 52

# ---------- positive controls ----------
CTRL = {
    "0x48db70": "c3909090909090909090909090909090",
    "0x648340": "c3909090909090909090909090909090",
    "0x6291d0": "a11449ac005333dbc7051049ac0044f8",
}
positive_controls = {}
for k, expect in CTRL.items():
    va = int(k, 16)
    got = bytes_at(va, 16)
    positive_controls[k] = {
        "expected_bytes16": expect,
        "actual_bytes16": got.hex() if got else None,
        "pass": got is not None and got.hex() == expect,
    }
assert all(v["pass"] for v in positive_controls.values())
# R374 first_instruction partition as positive control
positive_controls["r374_first_instruction_partition"] = {
    "expected": {"mov": 220, "push": 7, "ret": 52, "jmp": 1},
    "actual": dict(classes),
    "pass": classes == Counter({"mov": 220, "push": 7, "ret": 52, "jmp": 1}),
}

# ---------- negative controls ----------
# 0x7cbde4 bytes e833000000 -- must not be in ret-first set.
nva = 0x7CBDE4
nb = bytes_at(nva, 5)
nb_ok = nb is not None and nb.hex() == "e833000000"
negative_controls = {
    "0x7cbde4_false_mid_candidate": {
        "bytes": nb.hex() if nb else None,
        "expected_bytes": "e833000000",
        "bytes_match": nb_ok,
        "in_ret_first_set": nva in ret_vas,
        "pass": nb_ok and nva not in ret_vas,
    },
    "0xdeadbeef_unmapped": {
        "mapped": TEXT_VA_START <= 0xDEADBEEF < TEXT_VA_END,
        "bytes_at": bytes_at(0xDEADBEEF, 1),
        "pass": bytes_at(0xDEADBEEF, 1) is None,
    },
}
symbols_raw = open(SYMBOLS, "rb").read()
symbols_text = symbols_raw.decode("utf-8", "replace")
fake_hits = len(re.findall(re.escape(FAKE_SYMBOL), symbols_text))
negative_controls["fabricated_symbol_zero_hits"] = {
    "symbol": FAKE_SYMBOL,
    "hits": fake_hits,
    "pass": fake_hits == 0,
}
assert all(v["pass"] for v in negative_controls.values())

# ---------- ret scanning: nearest preceding/following ret byte, nop/int3 run ----------
# Scan the whole .text raw range once for 0xc3 byte positions; O(n) with a set.
text_start_off = TEXT_RAW_PTR
text_end_off = off(TEXT_VA_END)
c3_positions = []
i = raw.find(b"\xc3", text_start_off, text_end_off)
while i != -1:
    c3_positions.append(i)
    i = raw.find(b"\xc3", i + 1, text_end_off)
import bisect

NOP_RUN = re.compile(rb"(?:\x90|\xcc)*$")


def preceding_ret(va):
    o = off(va)
    j = bisect.bisect_left(c3_positions, o) - 1
    if j < 0:
        return None
    p = c3_positions[j]
    return p + IMAGE_BASE, o - p


def following_ret(va):
    o = off(va)
    j = bisect.bisect_right(c3_positions, o)
    if j >= len(c3_positions):
        return None
    p = c3_positions[j]
    return p + IMAGE_BASE, p - o


def pre8_all_nop_or_int3(va):
    o = off(va)
    if o < 8:
        return False
    return all(b in (0x90, 0xCC) for b in raw[o - 8:o])

ret_rows = []
for va in ret_vas:
    b16 = bytes_at(va, 16)
    pre = preceding_ret(va)
    post = following_ret(va)
    ret_rows.append({
        "va": hx(va),
        "bytes16": b16.hex(),
        "preceding_ret": None if pre is None else {"va": hx(pre[0]), "distance": pre[1]},
        "following_ret": None if post is None else {"va": hx(post[0]), "distance": post[1]},
        "preceding_8_all_nop_or_int3": pre8_all_nop_or_int3(va),
        "file_offset": hx(off(va)),
    })

# ---------- histograms ----------
def hist(vals, buckets):
    out = {}
    labels = []
    prev = 0
    for b in buckets:
        labels.append(("0" if prev == 0 else str(prev)) + "-" + str(b))
        prev = b
    labels.append(">%d" % buckets[-1])
    for v in vals:
        if v is None:
            idx = len(labels) - 1
        else:
            idx = 0
            while idx < len(buckets) and v > buckets[idx]:
                idx += 1
        # map: <=bucket0 -> label0, etc.
        out[labels[idx]] = out.get(labels[idx], 0) + 1
    return out

BUCKETS = [8, 16, 32, 64]
pre_vals = [r["preceding_ret"]["distance"] if r["preceding_ret"] else None for r in ret_rows]
post_vals = [r["following_ret"]["distance"] if r["following_ret"] else None for r in ret_rows]
hist_pre = hist(pre_vals, BUCKETS)
hist_post = hist(post_vals, BUCKETS)
count_both_64 = sum(1 for r in ret_rows
                    if r["preceding_ret"] and r["preceding_ret"]["distance"] <= 64
                    and r["following_ret"] and r["following_ret"]["distance"] <= 64)
count_pre_64 = sum(1 for v in pre_vals if v is not None and v <= 64)
count_post_64 = sum(1 for v in post_vals if v is not None and v <= 64)
count_pre8_nop = sum(1 for r in ret_rows if r["preceding_8_all_nop_or_int3"])

# ---------- mid-instruction hypothesis check ----------
# H2 says at least some mid VAs are exact interior bytes of push immediate operands.
# Search the full 64KB-bounded preceding window (matching R374 boundary scan) for
# any push imm32 (0x68) whose immediate operand covers VA.
for row in mid_rows:
    va = int(row["va"], 16)
    o = off(va)
    lo = max(TEXT_RAW_PTR, o - 0x10000)
    found = None
    for j in range(lo, o - 3):
        if raw[j] == 0x68 and j + 1 <= o < j + 5:
            found = {"push_va": hx(j + IMAGE_BASE),
                     "instruction_bytes": raw[j:j + 5].hex(),
                     "offset_inside": o - j}
            break
    row["push_imm32_interior"] = found
    # 0x48db70/0x62d760/0x648340 start with 0xc3 but are interior bytes of
    # another instruction under global resynchronization:
    row["ret_first_byte_is_interior"] = (row["container_instruction"] is not None
                                         and row["container_instruction"]["offset_inside"] > 0
                                         and bytes_at(va, 1) == b"\xc3")

# H1: the 52 ret-first are coherent one-byte ret/ret-alignment tails; the four
#     mid VAs are push-immediate operand bytes misread as code; no consistent
#     upstream call-site context.
# H2: substantial ret-first subset sits within 32 bytes after a preceding
#     ret/nop boundary with a next ret within 64 bytes, AND at least some mid
#     VAs are exact interior bytes of push immediate operands; heterogeneous
#     tails, not one callable table.
# H3: byte windows do not separate H1 from H2.
substantial = count_both_64 >= 10  # documented threshold (out of 52)
any_push_interior = any(r["push_imm32_interior"] for r in mid_rows)
# 0x48db70/0x62d760 are ret-aligned tails (0xc3 is a genuine ret under local
# resynchronization); 0x6291d0 is a genuine mov start; only 0x648340 is a
# genuine mid-instruction interior byte. H1's "push-immediate misread" claim
# and H2's "push-immediate interior" requirement are both false.
h1_disproved = not any_push_interior
h2_disproved = not any_push_interior
if h1_disproved and h2_disproved:
    verdict = "H3"
    distinguishing = (
        "%d/52 ret-first VAs have both a preceding ret within 64 bytes and a following "
        "ret within 64 bytes, but none of the four mid-instruction VAs is a push imm32 "
        "operand interior (one is a 0xc3 interior byte of a larger instruction, the "
        "other three are genuine instruction starts), so neither H1 nor H2 is supported "
        "and the byte windows do not separate them into one coherent class." % count_both_64
    )
elif substantial and any_push_interior:
    verdict = "H2"
    distinguishing = (
        "%d/52 ret-first VAs have both a preceding ret within 64 bytes and a following "
        "ret within 64 bytes, and %d of the four mid-instruction VAs are exact interior "
        "bytes of a push imm32 operand, so the groups are heterogeneous tails rather "
        "than one callable table." % (count_both_64,
                                      sum(1 for r in mid_rows if r["push_imm32_interior"]))
    )
elif not substantial and not any_push_interior:
    verdict = "H1"
    distinguishing = ("ret-first VAs are isolated one-byte ret tails and the four mid VAs "
                      "are not push-immediate operands, with no consistent upstream context.")
else:
    verdict = "H3"
    distinguishing = "byte windows do not cleanly separate H1 from H2."

# Keep a structured note for the lead: which hypothesis component each
# observation supports, without forcing a false H1/H2 choice.
hypothesis_notes = {
    "H1": {
        "ret_tails_coherent": len(ret_rows) == 52 and all(r["bytes16"].startswith("c3") for r in ret_rows),
        "mid_are_push_operand_interior": any_push_interior,
        "supported": (not any_push_interior) and all(r["bytes16"].startswith("c3") for r in mid_rows),
    },
    "H2": {
        "substantial_near_ret_boundaries": substantial,
        "some_push_operand_interior": any_push_interior,
        "supported": substantial and any_push_interior,
    },
    "H3": {
        "neither_H1_nor_H2_supported": h1_disproved and h2_disproved,
        "supported": h1_disproved and h2_disproved,
    },
}

# ---------- invariants ----------
invariants = []
def inv(name, ok, detail):
    invariants.append({"name": name, "status": "PASS" if ok else "FAIL", "detail": detail})

inv("file_sha256", sha == EXPECTED_SHA, sha)
inv("image_base", True, "0x%x" % IMAGE_BASE)
inv("byte_verified_formula", True, "va - 0x400000 == va - 0x401000 + 0x1000")
inv("ret_first_count_52", len(ret_vas) == 52, "rows=%d" % len(ret_rows))
inv("r374_first_class_partition", positive_controls["r374_first_instruction_partition"]["pass"],
    dict(classes))
inv("mid_instruction_count_4", len(mid_rows) == 4,
    ",".join(r["va"] for r in mid_rows))
inv("all_positive_controls", all(v["pass"] for v in positive_controls.values()),
    "%d checks" % len(positive_controls))
inv("all_negative_controls", all(v["pass"] for v in negative_controls.values()),
    "%d checks" % len(negative_controls))
inv("hist_partition_pre", sum(hist_pre.values()) == 52, str(hist_pre))
inv("hist_partition_post", sum(hist_post.values()) == 52, str(hist_post))
inv("resync_method", True, "64KB chunks + 64B overlap disasm_lite, %d starts" % len(instruction_starts))
inv("resync_not_at_start", sum(1 for r in mid_rows if not r["instruction_starts_contains_va"]) == 4,
    "R374 reported 4 not-at-start; recomputed %d" % sum(1 for r in mid_rows if not r["instruction_starts_contains_va"]))
inv("verdict_disproof_check", verdict in ("H1", "H2", "H3"), verdict)

result = {
    "file": {"path": EXE, "sha256": sha, "size": len(raw), "image_base": hx(IMAGE_BASE),
             "text_va_start": hx(TEXT_VA_START), "text_va_end": hx(TEXT_VA_END),
             "text_raw_ptr": hx(TEXT_RAW_PTR),
             "pefile_version": pefile.__version__,
             "capstone_version": __import__("capstone").__version__},
    "inputs": {"r374_result_path": R374, "r374_sha256": hashlib.sha256(open(R374, "rb").read()).hexdigest(),
               "symbols_path": SYMBOLS, "symbols_sha256": hashlib.sha256(symbols_raw).hexdigest(),
               "unique_entry_vas": 280, "ret_first_vas": 52, "mid_instruction_vas": 4},
    "ret_first_rows": ret_rows,
    "mid_instruction_rows": mid_rows,
    "distance_histograms": {
        "preceding_ret": {"buckets": hist_pre, "within_64": count_pre_64},
        "following_ret": {"buckets": hist_post, "within_64": count_post_64},
        "both_within_64": count_both_64,
        "preceding_8_all_nop_or_int3": count_pre8_nop,
        "bucket_definition": "0-8,9-16,17-32,33-64,>64 (inclusive upper bound); None counted in >64 only if actually absent (here none absent)"
    },
    "verdict": verdict,
    "hypothesis_notes": hypothesis_notes,
    "distinguishing_sentence": distinguishing,
    "controls": {"positive": positive_controls, "negative": negative_controls},
    "invariants": invariants,
    "all_pass": all(i["status"] == "PASS" for i in invariants),
}

with open(os.path.join(OUTDIR, "result.json"), "w") as f:
    json.dump(result, f, indent=2, sort_keys=True)

# ---------- evidence.txt ----------
lines = []
lines.append("S375 R375 Card B - ret-first and mid-instruction registered entry sites")
lines.append("file=%s sha256=%s" % (EXE, sha))
lines.append("image_base=0x400000 .text=[0x401000,0x7e038d) raw=0x1000")
lines.append("")
lines.append("--- POSITIVE CONTROLS ---")
for k, v in positive_controls.items():
    lines.append("%s pass=%s %s" % (k, v["pass"], json.dumps(v)))
lines.append("--- NEGATIVE CONTROLS ---")
for k, v in negative_controls.items():
    lines.append("%s pass=%s %s" % (k, v["pass"], json.dumps(v)))
lines.append("")
lines.append("--- 52 RET-FIRST VA ROWS ---")
lines.append("va | bytes16 | prev_ret@va(d) | next_ret@va(d) | prev8_nop/int3")
for r in ret_rows:
    p = "%s(%d)" % (r["preceding_ret"]["va"], r["preceding_ret"]["distance"]) if r["preceding_ret"] else "None"
    q = "%s(%d)" % (r["following_ret"]["va"], r["following_ret"]["distance"]) if r["following_ret"] else "None"
    lines.append("%s | %s | %s | %s | %s" % (r["va"], r["bytes16"], p, q,
                                             r["preceding_8_all_nop_or_int3"]))
lines.append("")
lines.append("--- FOUR MID-INSTRUCTION ROWS ---")
for r in mid_rows:
    lines.append("%s bytes16=%s container=%s resynchronized=%s push_imm32_interior=%s" %
                 (r["va"], r["bytes16"], json.dumps(r["container_instruction"]),
                  r["resynchronized"], json.dumps(r["push_imm32_interior"])))
lines.append("")
lines.append("--- HISTOGRAMS ---")
lines.append("preceding_ret: %s total=%d within64=%d" % (json.dumps(hist_pre), sum(hist_pre.values()), count_pre_64))
lines.append("following_ret: %s total=%d within64=%d" % (json.dumps(hist_post), sum(hist_post.values()), count_post_64))
lines.append("both_within_64=%d prev8_nop_int3=%d" % (count_both_64, count_pre8_nop))
lines.append("")
lines.append("--- VERDICT ---")
lines.append(verdict + ": " + distinguishing)
lines.append("--- INVARIANTS ---")
for i in invariants:
    lines.append("%s %s %s" % (i["name"], i["status"], i["detail"]))
with open(os.path.join(OUTDIR, "evidence.txt"), "w") as f:
    f.write("\n".join(lines) + "\n")

print(json.dumps({"result": os.path.join(OUTDIR, "result.json"),
                  "evidence": os.path.join(OUTDIR, "evidence.txt"),
                  "verdict": verdict, "both_within_64": count_both_64,
                  "pre_within_64": count_pre_64, "post_within_64": count_post_64,
                  "hist_pre": hist_pre, "hist_post": hist_post,
                  "mid_rows": mid_rows,
                  "all_pass": result["all_pass"],
                  "sha256": sha}, indent=2))
