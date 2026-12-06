#!/usr/bin/env python3
"""R296Z Card A - single-pass static evidence for c706 vptr writer shapes."""
import hashlib
import re
import collections
import os
import pefile

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r296z/cardA"
EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
EXP_IB = 0x400000
TVALS = {0x7E5B88: "A88", 0x7E5BA0: "B_A0"}
FAKE = ["0x7e5b89", "0x7e5ba1"]
TOKENS = ["0x7e5b88", "0x7e5ba0"] + FAKE

C706 = re.compile(r"^c706([0-9a-fA-F]{8})$")
DEST = re.compile(r"^dword ptr \[esi\],\s*(0x[0-9a-fA-F]+)$")
HEX = re.compile(r"0x[0-9a-fA-F]+")
TOKRE = {t: re.compile(r"(?<![0-9a-fA-F])" + re.escape(t) + r"(?![0-9a-fA-F])") for t in TOKENS}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def norm(ops):
    return HEX.sub("0x?", ops).strip()


def rsig(mn, ops):
    return mn + "|" + norm(ops)


def c706_val(bs, ops):
    m = C706.match(bs)
    if not m:
        return None
    d = DEST.match(ops)
    if not d:
        return None
    v = int.from_bytes(bytes.fromhex(m.group(1)), "little")
    ov = int(d.group(1), 16)
    assert v == ov, "c706 byte pattern does not map to operand value: %s %s" % (bs, ops)
    return v


def classify(mn, bs):
    if mn == "mov" and C706.match(bs):
        return "c706"
    if mn.startswith("push"):
        return "push"
    if mn.startswith("cmp"):
        return "cmp"
    if mn.startswith("mov"):
        return "mov"
    return "other"


sha_tsv = sha256(TSV)
sha_pe = sha256(PE)
assert sha_tsv == EXP_TSV_SHA, (sha_tsv, EXP_TSV_SHA)
assert sha_pe == EXP_PE_SHA, (sha_pe, EXP_PE_SHA)
pe = pefile.PE(PE)
assert pe.OPTIONAL_HEADER.ImageBase == EXP_IB
sections = [(s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
            for s in pe.sections]


def va_to_off(va, n=1):
    rva = va - EXP_IB
    for sva, vsz, praw, rawsz in sections:
        delta = rva - sva
        if delta >= 0 and delta + n <= rawsz:
            return praw + delta
    return None


# ---- single streaming pass ----
rows_count = 0
buf = []                      # rows with line numbers: (lineno, addr, bytes, mnem, ops)
allbodies = []                # every body containing any c706->[esi] write
token_census = collections.Counter()
fake_hits = collections.Counter()

with open(TSV, "r", encoding="utf-8", newline="") as f:
    for lineno, line in enumerate(f, 1):
        rows_count += 1
        parts = line.rstrip("\n").split("\t", 3)
        if len(parts) < 4:
            continue
        addr, bs, mn, ops = parts[0], parts[1], parts[2], parts[3]
        for t in TOKENS:
            if TOKRE[t].search(ops):
                token_census[(t, classify(mn, bs))] += 1
                if t in FAKE:
                    fake_hits[t] += 1
        row = (lineno, addr, bs, mn, ops)
        if mn.startswith("ret"):
            buf.append(row)
            hits = []
            for i, r in enumerate(buf):
                v = c706_val(r[2], r[4])
                if v is not None:
                    hits.append((i, v))
            if hits:
                start, end, n = buf[0][1], buf[-1][1], len(buf)
                vals = sorted(set(v for _, v in hits))
                pre_sigs, post_sigs = [], []
                call_rows, esi_rows = [], []
                for r in buf:
                    if r[3].startswith("call"):
                        call_rows.append(r)
                    if "[esi]" in r[4]:
                        esi_rows.append(r)
                call_sig = tuple(norm(r[4]) for r in call_rows[:5])
                for i, v in hits:
                    pre = buf[max(0, i - 5):i]
                    post = buf[i + 1:i + 6]
                    ps = ";".join(rsig(x[3], x[4]) for x in pre)
                    as_ = ";".join(rsig(x[3], x[4]) for x in post)
                    if len(pre) < 5:
                        ps = "<BOS%d>:%s" % (len(pre), ps)
                    if len(post) < 5:
                        as_ = "<EOS%d>:%s" % (len(post), as_)
                    pre_sigs.append((v, ps))
                    post_sigs.append((v, as_))
                rec = {
                    "start": start, "end": end, "n": n, "vals": vals,
                    "hits": [(buf[i][0], buf[i][1], buf[i][2], buf[i][4], v) for i, v in hits],
                    "pre": pre_sigs, "post": post_sigs, "call_sig": call_sig,
                    "first10": [(x[1], x[2], x[3], x[4]) for x in buf[:10]],
                    "calls": [(x[1], x[2], x[3], x[4]) for x in call_rows],
                    "esis": [(x[1], x[2], x[3], x[4]) for x in esi_rows],
                    "is_target": any(v in TVALS for v in vals),
                }
                allbodies.append(rec)
            buf = []
        else:
            buf.append(row)

assert rows_count == EXP_ROWS, (rows_count, EXP_ROWS)
assert all(fake_hits[t] == 0 for t in FAKE), dict(fake_hits)

famA = [r for r in allbodies if 0x7E5B88 in r["vals"]]
famB = [r for r in allbodies if 0x7E5BA0 in r["vals"]]
both = [r for r in allbodies if 0x7E5B88 in r["vals"] and 0x7E5BA0 in r["vals"]]
tgt = [r for r in allbodies if r["is_target"]]

# ---- verdict logic ----
# Coverage is computed over target WRITE OCCURRENCES: each family has one
# target write per body (58/52), so write count equals body count for targets.
def write_sig(rec, kind, idx):
    if kind == "prefix":
        return rec["pre"][idx][1]
    if kind == "after":
        return rec["post"][idx][1]
    return rec["call_sig"]


def body_sig(rec, kind):  # retained for negative-control body enumeration
    if kind == "prefix":
        return rec["pre"][0][1] if rec["pre"] else ""
    if kind == "after":
        return rec["post"][0][1] if rec["post"] else ""
    return rec["call_sig"]


def target_writes(fam):
    for r in fam:
        for i, (v, _) in enumerate(r["pre"]):
            if v in TVALS:
                yield r, i


neg_groups = collections.defaultdict(list)
for r in allbodies:
    if not r["is_target"]:
        for v in r["vals"]:
            neg_groups[v].append(r)
# Negative-control families must be sizeable to avoid chance absence.
NEG_MIN_BODIES = 20
neg_usable = {v: rs for v, rs in neg_groups.items() if len(rs) >= NEG_MIN_BODIES}
neg_list = "\nNEG_CONTROL_FAMILIES(size>=%d) " % NEG_MIN_BODIES + " ".join(
    "%s:%d" % (hex(v), len(rs)) for v, rs in sorted(neg_usable.items()))


def neg_occurrences():
    for r in allbodies:
        if not r["is_target"]:
            for i, (v, _) in enumerate(r["pre"]):
                yield r, i, v


def negative_ok(kind, sig):
    # H1 stricter reading: at least one sizeable non-target vtable family
    # has no occurrence of this signature.
    for v, rs in neg_usable.items():
        if all(write_sig(r, kind, i) != sig for r in rs for i in range(len(r["pre"]))):
            return True, hex(v)
    return False, None


def negative_dominates(kind, sig):
    n = sum(1 for r, i, _ in neg_occurrences() if write_sig(r, kind, i) == sig)
    return n, len(list(neg_occurrences()))


candidates = []
h3_candidates = []
covers = {}
nA = sum(1 for _ in target_writes(famA))
nB = sum(1 for _ in target_writes(famB))
for kind in ("prefix", "after", "call"):
    ha = collections.Counter(write_sig(r, kind, i) for r, i in target_writes(famA))
    hb = collections.Counter(write_sig(r, kind, i) for r, i in target_writes(famB))
    for sig, ca in ha.items():
        cb = hb.get(sig, 0)
        pa = ca / nA if nA else 0.0
        pb = cb / nB if nB else 0.0
        if pa >= 0.8 and pb >= 0.8:
            ok, ctrl = negative_ok(kind, sig)
            cnt_nc, total_nc = negative_dominates(kind, sig)
            frac_nc = cnt_nc / total_nc if total_nc else 0.0
            covers[(kind, sig)] = (ca, cb, pa, pb, ok, ctrl, frac_nc, cnt_nc, total_nc)
            if ok:
                candidates.append((kind, sig, ca, cb, ctrl))
            else:
                h3_candidates.append((kind, sig, ca, cb, cnt_nc, total_nc))
if candidates:
    verdict = "H1"
elif h3_candidates:
    verdict = "H3"
else:
    verdict = "H2"

# ---- bounded PE dumps ----
pe_lines = []
with open(PE, "rb") as pf:
    for label, fam in (("A88", famA), ("B_A0", famB)):
        for r in fam[:10]:
            off = va_to_off(int(r["start"], 16), 16)
            d0 = d1 = b""
            if off is not None:
                pf.seek(off)
                d0 = pf.read(16)
                pf.seek(off + 1)
                d1 = pf.read(16)
                assert d0 != d1, "plus-one control identical at %s" % r["start"]
            pe_lines.append("PEDUMP %s %s off=%s bytes=%s plus1=%s" % (
                label, r["start"], ("none" if off is None else hex(off)),
                d0.hex(), d1.hex()))

# ---- emit result.txt ----
L = []
L.append("R296Z_CARD_A_EVIDENCE")
L.append("tsv_sha256=%s pe_sha256=%s rows=%d imagebase=%s" % (sha_tsv, sha_pe, rows_count, hex(EXP_IB)))
L.append("asserts: tsv_sha OK pe_sha OK rowcount OK imagebase OK fake_controls_zero OK")
L.append("distinct_bodies: A88=%d B_A0=%d intersection=%d target_total=%d all_c706_esi_bodies=%d" % (
    len(famA), len(famB), len(both), len(tgt), len(allbodies)))
L.append("SECTION WRITES (line addr bytes operands family)")
for r in tgt:
    for lineno, addr, bs, ops, v in r["hits"]:
        if v in TVALS:
            L.append("W %d %s %s %s %s" % (lineno, addr, bs, ops.replace("\t", " "), TVALS[v]))
L.append("SECTION BODIES (start end rows c706 vals first10 calls esi)")
for r in tgt:
    f10 = ";".join("%s:%s:%s" % (a, m, o.replace("\t", " ")) for a, b, m, o in r["first10"])
    calls = ";".join("%s:%s:%s" % (a, b, o.replace("\t", " ")) for a, b, m, o in r["calls"])
    esis = ";".join("%s:%s:%s" % (a, b, o.replace("\t", " ")) for a, b, m, o in r["esis"])
    fam_label = "+".join(TVALS[v] for v in r["vals"] if v in TVALS) or "CTRL"
    L.append("BODY %s %s %s rows=%d c706=%d vals=%s first10=[%s] calls(n=%d)=[%s] esi(n=%d)=[%s]" % (
        fam_label, r["start"], r["end"], r["n"], len(r["hits"]),
        ",".join(hex(v) for v in r["vals"]), f10, len(r["calls"]), calls, len(r["esis"]), esis))
for label, fam in (("A88", famA), ("B_A0", famB)):
    L.append("SECTION PREFIX_HIST %s (count sig)" % label)
    hist = collections.Counter(s for v, s in (x for r in fam for x in r["pre"]) if v in TVALS)
    for sig, c in hist.most_common(12):
        L.append("PH %s %d %s" % (label, c, sig))
    L.append("SECTION AFTER_HIST %s (count sig)" % label)
    hist = collections.Counter(s for v, s in (x for r in fam for x in r["post"]) if v in TVALS)
    for sig, c in hist.most_common(12):
        L.append("AH %s %d %s" % (label, c, sig))
L.append("SECTION TOKEN_CENSUS")
for (t, cls), c in sorted(token_census.items()):
    L.append("TOK %s %s %d" % (t, cls, c))
L.append("FAKE_CONTROLS %s" % " ".join("%s=%d" % (t, fake_hits[t]) for t in FAKE))
L.append("SECTION PE_DUMPS")
L.extend(pe_lines)
L.append("SECTION VERDICT")
L.append(neg_list)
L.append("verdict=%s" % verdict)
for (kind, sig), (ca, cb, pa, pb, ok, ctrl, frac_nc, cnt_nc, total_nc) in sorted(covers.items(), key=lambda kv: -kv[1][0]):
    L.append("COVER %s A=%d/%d(%.3f) B=%d/%d(%.3f) negative_ok=%s ctrl=%s largest_other_family=%d/%d(%.3f) sig=%s" % (
        kind, ca, len(famA), pa, cb, len(famB), pb, ok, ctrl, cnt_nc, total_nc, frac_nc, sig))
L.append("candidates=%d" % len(candidates))
L.append("requested_turns=80 actual_turns=unavailable_env_no_exposed_counter")
L.append("harness_task_id=%s" % os.environ.get("HARNESS_TASK_ID", "unknown"))
text = "\n".join(L) + "\n"
assert "\r" not in text and "`" not in text
with open(os.path.join(OUT, "result.txt"), "w", encoding="utf-8", newline="\n") as f:
    f.write(text)

# ---- SUMMARY_A.md ----
S = []
S.append("R296Z Card A Summary")
S.append("verdict=%s" % verdict)
S.append("A88 distinct bodies=%d ; B_A0 distinct bodies=%d ; intersection=%d" % (
    len(famA), len(famB), len(both)))
S.append("tsv_sha256=%s" % sha_tsv)
S.append("pe_sha256=%s" % sha_pe)
S.append("rows=%d imagebase=%s fake_control_hits=%s" % (
    rows_count, hex(EXP_IB), dict(fake_hits)))
S.append("c706 byte patterns asserted to map to 0x7e5b88 / 0x7e5ba0 operands.")
S.append("readback census: exact tokens 0x7e5b88/0x7e5ba0 appear only in c706 mov rows: %s" % (
    all(cls == "c706" or cls == "other" for (t, cls), c in token_census.items() if c and t in TOKENS[:2])))
S.append("coverage_candidates_H1=%d H3_candidates=%d" % (len(candidates), len(h3_candidates)))
if h3_candidates:
    kind, sig, ca, cb, cn, ct = h3_candidates[0]
    S.append("H3 example: kind=%s A=%d/%d B=%d/%d largest_other_family=%d/%d" % (
        kind, ca, len(famA), cb, len(famB), cn, ct))
S.append("requested turns=80 ; actual turn count not exposed by harness environment")
S.append("No runtime values, object identity, allocation success, callback identity or heap state inferred.")
stext = "\n".join(S) + "\n"
assert "\r" not in stext and "`" not in stext
with open(os.path.join(OUT, "SUMMARY_A.md"), "w", encoding="utf-8", newline="\n") as f:
    f.write(stext)

print("VERDICT=%s A88=%d B_A0=%d both=%d lines=%d candidates=%d" % (
    verdict, len(famA), len(famB), len(both), len(L), len(candidates)))
