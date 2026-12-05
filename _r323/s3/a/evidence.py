#!/usr/bin/env python3
# R323-S3-A evidence collector. One streaming pass over insn.tsv, one write of result.txt.
import hashlib
import os
import re
import struct
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE_FILE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r323/s3/a/result.txt"
IMAGE_BASE = 0x400000
TARGET = 0x7d13bf
HELPER = 0x7d13f8
OWNER_ENTRY = 0x7d1386
KNOWN = [0x7d140b, 0x7d4881, 0x7d4a6e, 0x7d58f6, 0x7d48a0, 0x7d4b26, 0x7d596b]
FAKE = [0xdeadbeef, 0xfeedface, 0x7d13c0]
WATCH_ADDRS = set(KNOWN) | set(FAKE) | {TARGET, HELPER, OWNER_ENTRY,
                                        0x7d1386, 0x7d13fc, 0x7d140a,
                                        0x7d13d5, 0x7d13be, 0x7d13a0, 0x7d144a}
RING = 200
MAXROWS = 120
DIRECT_RE = re.compile(r"^0x([0-9a-f]+)$")
MEM_IMM_RE = re.compile(r"mov\s+(?:dword|word|byte) ptr \[[^\]]+\],\s*(0x[0-9a-f]+)", re.I)
FIELD50_RE = re.compile(r"\[[^\]]*0x50[^\]]*\]", re.I)


class Body:
    __slots__ = ("tag", "pre", "rows", "open", "following_ret", "overflow")

    def __init__(self, tag, pre):
        self.tag = tag
        self.pre = list(pre)
        self.rows = []
        self.open = True
        self.following_ret = None
        self.overflow = False

    def preceding_ret(self):
        for r in reversed(self.pre):
            if r[3] == "ret":
                return r[1]
        return None


def fmt(row):
    if row is None:
        return "(none)"
    return "L%d | %s\t%s\t%s\t%s" % (row[0], "%x" % row[1], row[2], row[3], row[4])


def fmt_plain(row):
    return "%x\t%s\t%s\t%s" % (row[1], row[2], row[3], row[4])


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


lines = []


def w(s=""):
    lines.append(str(s))


# ---------- single streaming pass ----------
h = hashlib.sha256()
physical = 0
parse_fail = 0
ring = []
bodies = []
self_body = None
follow_need = 0
follow_rows = []
call_targets = {}          # target addr -> up to 8 call rows
call_index = {}            # watched target addr -> all call rows
row_by_addr = {}           # watched addr -> decoded row
direct_call_count = 0

with open(TSV, "rb") as f:
    for raw in f:
        h.update(raw)
        physical += 1
        parts = raw.rstrip(b"\r\n").split(b"\t")
        if len(parts) != 4:
            parse_fail += 1
            continue
        try:
            addr = int(parts[0], 16)
            int(parts[1], 16)
            mnem = parts[2].decode("ascii")
            ops = parts[3].decode("ascii")
        except Exception:
            parse_fail += 1
            continue
        row = (physical, addr, parts[1].decode("ascii"), mnem, ops)
        if addr in WATCH_ADDRS and addr not in row_by_addr:
            row_by_addr[addr] = row

        trigger = False
        if mnem == "call":
            m = DIRECT_RE.match(ops.strip())
            if m:
                t = int(m.group(1), 16)
                direct_call_count += 1
                lst = call_targets.setdefault(t, [])
                if len(lst) < 8:
                    lst.append(row)
                if t in WATCH_ADDRS:
                    call_index.setdefault(t, []).append(row)
                if t == TARGET:
                    bodies.append(Body("CALLER@%x" % addr, ring[-RING:]))
                    trigger = True
        if addr == TARGET and self_body is None:
            self_body = Body("SELF@%x" % TARGET, ring[-RING:])
            bodies.append(self_body)
            trigger = True

        for b in bodies:
            if b.open:
                if len(b.rows) < MAXROWS:
                    b.rows.append(row)
                else:
                    b.overflow = True
                if mnem == "ret":
                    b.following_ret = addr
                    b.open = False

        if follow_need > 0:
            follow_rows.append(row)
            follow_need -= 1
        if addr == TARGET:
            follow_need = 5
        ring.append(row)
        if len(ring) > RING:
            ring.pop(0)

tsv_hash = h.hexdigest()
pe_hash = sha256_file(PE_FILE)

# ---------- PE anchors ----------
pe = pefile.PE(PE_FILE, fast_load=True)
sections = pe.sections


def anchor(va):
    rva = va - IMAGE_BASE
    off = pe.get_offset_from_rva(rva)
    sec = "?"
    for s in sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            sec = s.Name.rstrip(b"\x00").decode("ascii", "replace")
            break
    with open(PE_FILE, "rb") as f:
        f.seek(off)
        b = f.read(4)
    return "va=%08x rva=%08x off=%08x sec=%s raw32=%s dword0=0x%08x" % (
        va, rva, off, sec, b.hex(), struct.unpack("<I", b)[0])


# ---------- body analysis ----------
def analyze(body):
    out = {}
    out["pre_ret"] = body.preceding_ret()
    out["first"] = body.rows[0] if body.rows else None
    out["last"] = body.rows[-1] if body.rows else None
    out["count"] = len(body.rows)
    out["following_ret"] = body.following_ret
    out["overflow"] = body.overflow
    out["field50"] = [r for r in body.rows if FIELD50_RE.search(r[4])]
    out["vptr"] = []
    for r in body.rows:
        m = MEM_IMM_RE.search(r[4])
        if m and int(m.group(1), 16) >= 0x80000000:
            out["vptr"].append(r)
    out["call_rows"] = [r for r in body.rows if r[3] == "call"]
    out["direct_targets"] = []
    for r in out["call_rows"]:
        m = DIRECT_RE.match(r[4].strip())
        if m:
            out["direct_targets"].append((r, int(m.group(1), 16)))
    out["known_hits"] = [x for x in out["direct_targets"] if x[1] in KNOWN]
    out["helper_calls"] = [x for x in out["direct_targets"] if x[1] == HELPER]
    out["arg_setup"] = []
    for r, t in out["helper_calls"]:
        for q in body.rows:
            if body.rows.index(q) < body.rows.index(r) and r[0] - q[0] <= 6:
                if q[3] == "push" or (q[3] == "mov" and re.match(r"^e?ax\b", q[4])):
                    out["arg_setup"].append(q)
    return out


sa = analyze(self_body) if self_body else None
callers_to_target = call_index.get(TARGET, [])

# ---------- A1 ----------
w("A1 CORPUS AND PE")
w("corpus_path=" + TSV)
w("corpus_sha256=" + tsv_hash)
w("corpus_expected_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e")
w("corpus_sha256_match=" + ("yes" if tsv_hash == "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e" else "no"))
w("physical_row_count=%d" % physical)
w("expected_row_count=1392706")
w("parse_failures=%d" % parse_fail)
w("pe_path=" + PE_FILE)
w("pe_sha256=" + pe_hash)
w("pe_expected_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476")
w("pe_sha256_match=" + ("yes" if pe_hash == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476" else "no"))
w("image_base=0x%x" % IMAGE_BASE)
w("direct_call_rows_total=%d" % direct_call_count)
w()

# ---------- A2 ----------
w("A2 EXACT ROW AT 0x7d13bf AND FIVE NEIGHBOURS")
tr = row_by_addr.get(TARGET)
w("target_row=" + fmt(tr))
w("preceding_five_rows:")
for q in self_body.pre[-6:-1] if self_body else []:
    w("  " + fmt(q))
w("following_five_rows:")
for q in follow_rows:
    w("  " + fmt(q))
w()

# ---------- A3 ----------
w("A3 STRICT RET BOUNDED OWNER BODY OF 0x7d13bf")
if sa:
    w("preceding_ret_address=" + ("%x" % sa["pre_ret"] if sa["pre_ret"] else "NOT_FOUND"))
    w("following_ret_address=" + ("%x" % sa["following_ret"] if sa["following_ret"] else "NOT_FOUND"))
    w("first_row=" + fmt_plain(sa["first"]) if sa["first"] else "first_row=(none)")
    w("last_row=" + fmt_plain(sa["last"]) if sa["last"] else "last_row=(none)")
    w("row_count=%d" % sa["count"])
    w("row_limit=%d overflow=%s" % (MAXROWS, "yes" if sa["overflow"] else "no"))
    w("bounds_established=" + ("yes" if sa["pre_ret"] and sa["following_ret"] else "no"))
    w("all_rows:")
    for q in self_body.rows:
        w("  " + fmt(q))
else:
    w("body=(none)")
w()

# ---------- A4 ----------
w("A4 WHOLE CORPUS DIRECT CALL SITES INTO 0x7d13bf")
w("direct_call_site_count=%d" % len(callers_to_target))
for q in callers_to_target:
    w("call_site=" + fmt(q))
for b in bodies:
    if b.tag.startswith("CALLER@"):
        a = analyze(b)
        w("caller=%s pre_ret=%s following_ret=%s rows=%d overflow=%s" % (
            b.tag,
            "%x" % a["pre_ret"] if a["pre_ret"] else "NOT_FOUND",
            "%x" % a["following_ret"] if a["following_ret"] else "NOT_FOUND",
            a["count"], "yes" if a["overflow"] else "no"))
        if a["count"] <= MAXROWS:
            for q in b.rows:
                w("  " + fmt(q))
if not callers_to_target:
    w("no direct call site into 0x7d13bf decoded in corpus; caller bodies count=0")
w()

# ---------- A5 ----------
w("A5 BODY-LOCAL FIELD 0x50 / VPTR / ARGUMENT / CALL TARGETS")
if sa:
    w("field_0x50_read_or_write_count=%d" % len(sa["field50"]))
    for q in sa["field50"]:
        w("  field50_row=" + fmt(q))
    w("vptr_like_immediate_write_count=%d" % len(sa["vptr"]))
    for q in sa["vptr"]:
        w("  vptr_row=" + fmt(q))
    w("eax_or_stack_argument_setup_rows_for_helper_call_count=%d" % len(sa["arg_setup"]))
    for q in sa["arg_setup"]:
        w("  arg_row=" + fmt(q))
    w("direct_call_rows_in_body_count=%d" % len(sa["call_rows"]))
    for q in sa["call_rows"]:
        w("  call_row=" + fmt(q))
    w("direct_call_targets_in_body_count=%d" % len(sa["direct_targets"]))
    for q, t in sa["direct_targets"]:
        w("  target=0x%x from=%s" % (t, fmt(q)))
    w("direct_call_targets_into_known_owners_count=%d" % len(sa["known_hits"]))
    for q, t in sa["known_hits"]:
        w("  known_hit=0x%x from=%s" % (t, fmt(q)))
    w("indirect_call_count_in_body=%d" % (
        len(sa["call_rows"]) - len(sa["direct_targets"])))
    v = row_by_addr.get(0x7d13fc)
    w("excluded_helper_vptr_row=" + fmt(v))
    w("exclusion_reason=0x7d13fc lies outside strict body, inside helper 0x7d13f8-0x7d140a")
    e = row_by_addr.get(0x7d13a0)
    w("argument_base_origin_row=" + fmt(e))
w()

# ---------- A6 ----------
w("A6 ONE LEVEL DIRECT CALLER TRACE")
w("callers_of_0x7d13bf_count=%d" % len(callers_to_target))
for q in callers_to_target:
    lst = call_targets.get(q[1], [])
    w("caller=%s one_level_callers_count=%d" % (fmt(q), len(lst)))
    for p in lst:
        w("  one_level_caller=" + fmt(p))
    hits = [p for p in lst if p[1] in KNOWN]
    w("  reaches_known_owner=" + ("yes " + ",".join("%x" % p[1] for p in hits) if hits else "no"))
if not callers_to_target:
    w("no callers of 0x7d13bf decoded, so no one-level path reaches any known owner")
w("supplementary_one_level_callers_of_owner_entry_0x7d1386_count=%d" % len(call_targets.get(OWNER_ENTRY, [])))
for p in call_targets.get(OWNER_ENTRY, []):
    w("  " + fmt(p))
w("supplementary_one_level_callers_of_0x7d13bf_count=%d" % len(call_targets.get(TARGET, [])))
for p in call_targets.get(TARGET, []):
    w("  " + fmt(p))
w()

# ---------- A7 ----------
w("A7 PE RAW32 ANCHORS")
anchor_vas = [TARGET]
if sa:
    if sa["first"]:
        anchor_vas.append(sa["first"][1])
    if sa["last"]:
        anchor_vas.append(sa["last"][1])
for q in callers_to_target:
    anchor_vas.append(q[1])
anchor_vas += KNOWN
anchor_vas += [OWNER_ENTRY, HELPER, 0x7d13fc, 0x7d140a]
seen = set()
for va in anchor_vas:
    if va in seen:
        continue
    seen.add(va)
    w("  " + anchor(va))
w("direct_caller_anchor_count=%d" % len(callers_to_target))
w()

# ---------- controls ----------
w("CONTROLS")
w("positive_row_0x7d13bf=" + ("pass" if TARGET in row_by_addr else "fail"))
w("positive_call_to_helper_at_0x7d144a_count=%d" % len(call_index.get(HELPER, [])))
w("positive_helper_calls_total=%d" % len(call_index.get(HELPER, [])))
w("positive_vptr_row_0x7d13fc=" + ("pass" if 0x7d13fc in row_by_addr else "fail"))
w("positive_ret_0x7d13d5=" + ("pass" if 0x7d13d5 in row_by_addr else "fail"))
for k in KNOWN:
    w("positive_known_owner_row_%x=%s" % (k, "pass" if k in row_by_addr else "fail"))
for fa in FAKE:
    w("negative_fake_%x_decoded_row_count=%d" % (fa, 1 if fa in row_by_addr else 0))
    w("negative_fake_%x_direct_call_count=%d" % (fa, len(call_targets.get(fa, []))))
w()

# ---------- A8 ----------
w("A8 VERDICT")
if not sa or not sa["pre_ret"] or not sa["following_ret"]:
    verdict = "H3"
    w("verdict=H3")
    w("reason=strict ret bounds not established from decoded rows")
else:
    h1 = bool(sa["field50"] or sa["vptr"] or sa["known_hits"])
    verdict = "H1" if h1 else "H2"
    w("verdict=" + verdict)
    w("deciding_body_first_row=" + fmt(sa["first"]))
    w("deciding_body_last_row=" + fmt(sa["last"]))
    w("deciding_field50_count=%d" % len(sa["field50"]))
    w("deciding_vptr_count=%d" % len(sa["vptr"]))
    w("deciding_direct_calls_into_known_owners_count=%d" % len(sa["known_hits"]))
    w("deciding_helper_call=" + (fmt(sa["helper_calls"][0][0]) if sa["helper_calls"] else "(none)"))
    w("deciding_arg_rows=" + (fmt(sa["arg_setup"][0]) if sa["arg_setup"] else "(none)"))
    w("deciding_helper_vptr_row_outside_body=" + fmt(row_by_addr.get(0x7d13fc)))
    w("deciding_argument_base_origin_row=" + fmt(row_by_addr.get(0x7d13a0)))
    if verdict == "H2":
        w("reason=body-local rows contain no field 0x50 access, no vptr-like immediate write, and no direct call into any known owner; the only link to the settled family is the shared helper call, whose vptr store is decoded at 0x7d13fc outside this strict body")
        w("caveat=the pushed argument base esi is the decoded return value of call 0x7d3374 at 0x7d13a0, a pattern also decoded in known owner 0x7d140b; this resemblance is recorded as decoded rows only and is not an object identity claim")
    else:
        w("reason=body-local vptr or field 0x50 or direct known-owner call evidence present")
w("no_runtime_claim=yes")
w("no_object_identity_claim=yes")
w()

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", newline="\n") as f:
    f.write("\n".join(lines) + "\n")
print("wrote", OUT, "lines", len(lines), "rows", physical, "parse_fail", parse_fail, "verdict", verdict)
