#!/usr/bin/env python3
# R323-S3-AUD independent static audit. One streaming TSV pass, bounded PE reads, one output write.
import hashlib
import bisect
import struct
from array import array
from collections import deque

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r323/s3/audit/result.txt"
BASE = 0x400000
ET = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EP = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

# Addresses whose exact decoded rows are required.
ADDRESSES = {
    0x7d13bf, 0x7d13f8, 0x7d13fc, 0x7d1403, 0x7d1385, 0x7d13d5, 0x7d13f7, 0x7d140a,
    0x410c70, 0x7e1278, 0x7c94b3, 0x7c9461, 0x7d06e8, 0x7d06ff,
    0x7c9442, 0x7c946d, 0x7c946e, 0x7c94bb,
    0xdeadbeef, 0xfeedface, 0x7d13c0, 0x410c6f, 0x410c71,
    0x7d1386, 0x7d13a0, 0x7d13be, 0x7d144a,
    0x7d140b, 0x7d4881, 0x7d4a6e, 0x7d58f6, 0x7d48a0, 0x7d4b26, 0x7d596b,
}
KNOWN = {0x7d140b, 0x7d4881, 0x7d4a6e, 0x7d58f6, 0x7d48a0, 0x7d4b26, 0x7d596b}
# Targets of whole-corpus direct-call census.
CALL_TARGETS = {0x7d13f8, 0x7d13bf, 0x410c70, 0x7d06e8}
# Physical row ranges to retain (small, bounded slices).
RANGES = [
    (0x7d1386, 0x7d13d5, "body_7d13bf"),
    (0x410c43, 0x410c8a, "around_410c70"),
    (0x7d1380, 0x7d145e, "owner_and_helper"),
    (0x7c9442, 0x7c94bb, "bodies_7c94"),
    (0x7d06e8, 0x7d06ff, "body_7d06e8"),
]

h = hashlib.sha256()
phys = 0
parse = 0
cr = 0
aa = array("I")
rets = array("I")
wanted = {}
calls = {t: [] for t in CALL_TARGETS}
slices = {n: [] for _, _, n in RANGES}
pre5 = deque(maxlen=5)
post5 = []
pre10 = deque(maxlen=10)
post10 = []

with open(TSV, "rb") as fh:
    for raw in fh:
        phys += 1
        h.update(raw)
        if b"\r" in raw:
            cr += 1
        parts = raw.rstrip(b"\n").split(b"\t")
        if len(parts) != 4:
            parse += 1
            continue
        try:
            addr = int(parts[0], 16)
            int(parts[1], 16)
        except ValueError:
            parse += 1
            continue
        mnem = parts[2].decode("ascii", "replace")
        ops = parts[3].decode("ascii", "replace")
        row = (addr, parts[1].decode("ascii", "replace"), mnem, ops)
        aa.append(addr)
        if mnem in ("ret", "retf"):
            rets.append(addr)
        if addr in ADDRESSES:
            wanted[addr] = row
        if mnem == "call":
            operand = ops.strip().lower()
            if operand.startswith("0x"):
                try:
                    target = int(operand, 16)
                except ValueError:
                    target = None
                if target in calls:
                    calls[target].append(row)
        if addr < 0x7d13bf:
            pre5.append(row)
        elif addr == 0x7d13bf:
            pass
        elif len(post5) < 5:
            post5.append(row)
        if addr < 0x410c70:
            pre10.append(row)
        elif addr == 0x410c70:
            pass
        elif len(post10) < 10:
            post10.append(row)
        for lo, hi, name in RANGES:
            if lo <= addr <= hi:
                slices[name].append(row)


def fmt(row):
    if row is None:
        return "(none)"
    return "%x\t%s\t%s\t%s" % row


def has(addr):
    i = bisect.bisect_left(aa, addr)
    return i < len(aa) and aa[i] == addr


def strict_body(q):
    """Strict ret-bounded body: nearest preceding ret < q <= q <= nearest following ret."""
    if not has(q):
        return None
    ri = bisect.bisect_left(rets, q)
    if ri == 0 or ri >= len(rets):
        return None
    pre = rets[ri - 1]
    post = rets[ri]
    si = bisect.bisect_right(aa, pre)
    ei = bisect.bisect_right(aa, post) - 1
    if ei < si:
        return None
    return {"pre": pre, "post": post, "first": si, "last": ei, "count": ei - si + 1}


pd = open(PE, "rb").read()
pe = pefile.PE(PE, fast_load=True)
ps = hashlib.sha256(pd).hexdigest()


def raw32(va):
    rva = va - BASE
    for section in pe.sections:
        start = section.VirtualAddress
        span = max(section.Misc_VirtualSize, section.SizeOfRawData)
        if start <= rva < start + span:
            delta = rva - start
            if delta >= section.SizeOfRawData:
                return rva, None, None, None, "no_raw_data"
            off = section.PointerToRawData + delta
            if off + 4 > len(pd):
                return rva, off, None, None, "short_read"
            chunk = pd[off:off + 4]
            return rva, off, chunk.hex(), struct.unpack("<I", chunk)[0], "mapped"
    return rva, None, None, None, "unmapped"


out = []


def w(s=""):
    out.append(str(s))


def anchor(label, va):
    rva, off, raw, dword, status = raw32(va)
    return "%s va=%08x rva=%08x off=%s raw32=%s dword0=%s tsv_row=%s mapping=%s" % (
        label, va, rva,
        "%08x" % off if off is not None else "none",
        raw if raw is not None else "none",
        "0x%08x" % dword if dword is not None else "none",
        "YES" if has(va) else "NO", status,
    )


# V1
w("V1 CORPUS PE HASHES COUNTS")
w("corpus_path=%s" % TSV)
w("corpus_sha256=%s" % h.hexdigest())
w("corpus_sha256_expected=%s" % ET)
w("corpus_sha256_match=%s" % ("AGREE" if h.hexdigest() == ET else "DISAGREE"))
w("physical_row_count=%d" % phys)
w("physical_row_count_expected=1392706")
w("parse_failures=%d" % parse)
w("cr_bytes=%d" % cr)
w("pe_path=%s" % PE)
w("pe_sha256=%s" % ps)
w("pe_sha256_expected=%s" % EP)
w("pe_sha256_match=%s" % ("AGREE" if ps == EP else "DISAGREE"))
w("image_base=0x%x" % BASE)

# V2
w()
w("V2 EXACT ROW AND FIVE NEIGHBOURS AT 0x7d13bf")
w("target_row=%s" % fmt(wanted.get(0x7d13bf)))
w("preceding_five:")
for r in pre5:
    w("  %s" % fmt(r))
w("following_five:")
for r in post5:
    w("  %s" % fmt(r))
w("positive_0x7d13bf=%s" % ("pass" if has(0x7d13bf) else "fail"))
w("negative_fake_0xdeadbeef_row=%s" % has(0xdeadbeef))
w("negative_fake_0xfeedface_row=%s" % has(0xfeedface))
w("negative_fake_0x7d13c0_row=%s" % has(0x7d13c0))

# V3
w()
w("V3 STRICT RET BOUNDED BODY OF 0x7d13bf")
b = strict_body(0x7d13bf)
first_body_row = None
if b is None:
    w("body=none")
else:
    w("preceding_ret=%x" % b["pre"])
    w("following_ret=%x" % b["post"])
    first_body_row = aa[b["first"]]
    w("first_decoded_row=%s" % fmt(wanted.get(first_body_row)))
    w("last_decoded_row=%s" % fmt(wanted.get(aa[b["last"]])))
    w("row_count=%d" % b["count"])
    w("row_count_le_120=%s" % (b["count"] <= 120))
    w("all_rows:")
    for r in slices["body_7d13bf"]:
        w("  %s" % fmt(r))

# V4
w()
w("V4 EXACT ROW AT 0x7d13f8 AND HELPER BODY")
w("helper_row=%s" % fmt(wanted.get(0x7d13f8)))
w("field_0x50_row=%s" % fmt(wanted.get(0x7d13fc)))
hb = strict_body(0x7d13f8)
if hb is None:
    w("helper_body=none")
else:
    si=bisect.bisect_right(aa, hb["pre"])
    ei=bisect.bisect_right(aa, hb["post"]) - 1
    w("helper_body_bounds=%x..%x row_count=%d" % (aa[si], aa[ei], hb["count"]))
    w("helper_body_rows:")
    for a in range(si, ei + 1):
        w("  %s" % fmt(wanted.get(aa[a], (aa[a], "(not_captured)", "", ""))))
w("field_0x50_in_strict_7d13bf_body=%s" % (
    any("0x50" in r[1].lower() or "0x50" in r[3].lower() for r in slices["body_7d13bf"])))
w("field_0x50_in_helper_body=%s" % (
    "0x50" in fmt(wanted.get(0x7d13fc)).lower()))

# V5 and V8
w()
w("V5 V8 WHOLE CORPUS DIRECT CALL CENSUS")
for t in (0x7d13f8, 0x7d13bf, 0x410c70, 0x7d06e8):
    w("calls_into_%x=%d" % (t, len(calls[t])))
    for r in calls[t]:
        w("  %s" % fmt(r))
w("call_0x7c9461_into_0x7d06e8_present=%s" % (
    any(r[0] == 0x7c9461 for r in calls[0x7d06e8])))

# V6
w()
w("V6 STRICT BODY 0x7d13bf CONTENT COUNTS")
if b is None:
    w("body=none")
else:
    body_rows = slices["body_7d13bf"]
    w("field_0x50_references=%d" % sum(1 for r in body_rows if "0x50" in r[1].lower() or "0x50" in r[3].lower()))
    w("vptr_like_immediate_writes=%d" % sum(
        1 for r in body_rows
        if r[2].startswith("mov") and "[" in r[3] and "0x87" in r[1].lower()))
    w("argument_setup_rows_before_helper_call=%d" % sum(
        1 for r in body_rows
        if r[0] < 0x7d13bf and r[2] in ("push", "mov", "lea")))
    w("direct_call_rows_in_body=%d" % sum(
        1 for r in body_rows if r[2] == "call" and r[3].strip().lower().startswith("0x")))
    w("indirect_call_rows_in_body=%d" % sum(
        1 for r in body_rows if r[2] == "call" and not r[3].strip().lower().startswith("0x")))
    w("direct_call_targets_in_body=%s" % ",".join(
        "0x%x" % int(r[3].strip()[2:], 16) for r in body_rows
        if r[2] == "call" and r[3].strip().lower().startswith("0x")))
w("push_before_call_row=%s" % fmt(
    [r for r in pre5 if r[0] == 0x7d13be][0] if any(r[0] == 0x7d13be for r in pre5) else None))
w("argument_setup_before_body_row=%s" % fmt(wanted.get(0x7d13be)))
w("argument_base_origin_call_row=%s" % fmt(wanted.get(0x7d13a0)) if 0x7d13a0 in wanted else "argument_base_origin_call_row=(not_captured)")
w("owner_entry_call_row=%s" % fmt(wanted.get(0x7d1386)) if 0x7d1386 in wanted else "owner_entry_call_row=(not_captured)")
w("direct_call_targets_in_body_census=%s" % ",".join(
    "0x%x" % int(r[3].strip()[2:], 16) for r in slices["body_7d13bf"]
    if r[2] == "call" and r[3].strip().lower().startswith("0x")))
w("direct_calls_into_known_owners_from_body=%d" % sum(
    1 for r in slices["body_7d13bf"]
    if r[2] == "call" and r[3].strip().lower().startswith("0x")
    and int(r[3].strip()[2:], 16) in KNOWN))
w("known_owner_rows_decoded=%s" % ",".join("%x" % k for k in sorted(KNOWN) if k in wanted))
w("first_body_row=%s" % fmt(wanted.get(first_body_row)) if first_body_row else "first_body_row=(none)")

# V7
w()
w("V7 EXACT ROW AND TEN NEIGHBOURS AT 0x00410c70")
w("target_row=%s" % fmt(wanted.get(0x410c70)))
w("preceding_ten:")
for r in pre10:
    w("  %s" % fmt(r))
w("following_ten:")
for r in post10:
    w("  %s" % fmt(r))
w("strict_body=%s" % ("none" if strict_body(0x410c70) is None else "present"))

# V9
w()
w("V9 STRICT BODIES CONTAINING 0x7c94b3 AND 0x7c9461")
for va in (0x7c9461, 0x7c94b3):
    w("row_%x=%s" % (va, fmt(wanted.get(va))))
    sb = strict_body(va)
    if sb is None:
        w("body_%x=none" % va)
    else:
        si=bisect.bisect_right(aa, sb["pre"])
        ei=bisect.bisect_right(aa, sb["post"]) - 1
        w("body_%x=%x..%x row_count=%d" % (va, aa[si], aa[ei], sb["count"]))
w("shared_body=%s" % (
    "yes" if strict_body(0x7c9461) and strict_body(0x7c94b3) and
    strict_body(0x7c9461)["pre"] == strict_body(0x7c94b3)["pre"] and
    strict_body(0x7c9461)["post"] == strict_body(0x7c94b3)["post"] else "no"))
w("separator_row=%s" % fmt(wanted.get(0x7c946d)))
w("all_body_rows:")
for r in slices["bodies_7c94"]:
    w("  %s" % fmt(r))
for call_va in (0x7c9461, 0x7c94b3):
    sb = strict_body(call_va)
    rows = [r for r in slices["bodies_7c94"] if sb and aa[bisect.bisect_right(aa, sb["pre"])] <= r[0] < call_va] if sb else []
    for target, literal in ((0x410c70, "0x410c70"), (0x7d06e8, "0x7d06e8")):
        hits = [r for r in rows if literal in r[1].lower() or literal in r[3].lower()]
        w("load_of_%x_before_%x=%d" % (target, call_va, len(hits)))
w("retry_body_rows:")
for r in slices["body_7d06e8"]:
    w("  %s" % fmt(r))

# V10
w()
w("V10 PE RAW32 ANCHORS")
for va in (0x7e1278, 0x410c70, 0x7c94b3, 0x7c9461, 0x7d06e8,
           0x7d13bf, 0x7d13f8, 0x7d13fc):
    w("  %s" % anchor("anchor", va))
for label, va in (
    ("body_7d13bf_pre_ret", 0x7d1385),
    ("body_7d13bf_post_ret", 0x7d13d5),
    ("body_7d06e8_first", 0x7d06e8),
    ("body_7d06e8_last", 0x7d06ff),
    ("body_7c9461_first", 0x7c9442),
    ("body_7c9461_last", 0x7c946d),
    ("body_7c94b3_first", 0x7c946e),
    ("body_7c94b3_last", 0x7c94bb),
):
    w("  %s" % anchor(label, va))
rva, off, raw, dword, status = raw32(0x7e1278)
if dword is not None:
    w("slot_0x7e1278_static_dword=0x%08x" % dword)
else:
    w("slot_0x7e1278_static_dword=none")
w("fake_negative_0x410c6f_row=%s" % has(0x410c6f))
w("fake_negative_0x410c71_row=%s" % has(0x410c71))

text = "\n".join(out) + "\n"
if "\r" in text:
    raise SystemExit("refusing to write CR bytes")
if chr(96) in text:
    raise SystemExit("refusing to write backtick bytes")
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print("wrote", OUT, "lines", len(out), "rows", phys)
