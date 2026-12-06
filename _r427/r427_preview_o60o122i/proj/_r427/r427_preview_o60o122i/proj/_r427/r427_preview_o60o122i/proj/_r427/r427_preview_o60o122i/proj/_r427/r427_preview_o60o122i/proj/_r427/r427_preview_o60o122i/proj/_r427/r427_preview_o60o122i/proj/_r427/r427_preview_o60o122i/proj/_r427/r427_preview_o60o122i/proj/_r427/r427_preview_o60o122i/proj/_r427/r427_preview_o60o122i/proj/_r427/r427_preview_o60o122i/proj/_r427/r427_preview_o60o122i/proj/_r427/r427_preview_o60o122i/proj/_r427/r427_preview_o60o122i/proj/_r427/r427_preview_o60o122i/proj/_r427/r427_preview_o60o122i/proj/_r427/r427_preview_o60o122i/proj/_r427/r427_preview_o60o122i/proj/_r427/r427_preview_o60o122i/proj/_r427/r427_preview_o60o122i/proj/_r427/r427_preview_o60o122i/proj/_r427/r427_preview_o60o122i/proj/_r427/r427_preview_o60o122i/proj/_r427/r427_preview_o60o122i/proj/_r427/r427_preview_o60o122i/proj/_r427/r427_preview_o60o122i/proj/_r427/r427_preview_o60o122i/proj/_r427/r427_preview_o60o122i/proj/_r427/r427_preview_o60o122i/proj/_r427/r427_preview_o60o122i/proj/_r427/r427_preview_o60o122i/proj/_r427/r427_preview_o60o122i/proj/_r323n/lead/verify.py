#!/usr/bin/env python3
# Lead independent recomputation (rule D) for R323N cards A and B.
# Recomputes all key numbers directly from the corpus with bounded memory.
import hashlib
import json
import re

ROOT = "/home/t628/projects/ra2-campaign-forge/"
TSV = ROOT + "_r281_lead/insn.tsv"
PE = ROOT + "ra2bench/gamemd.exe"
SYM = ROOT + "out/reverse/symbols.json"
EXP = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "sym": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
PASS = 0
FAIL = 0


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def chk(name, got, exp):
    global PASS, FAIL
    ok = got == exp
    if ok:
        PASS += 1
    else:
        FAIL += 1
    print("CHECK", name, "PASS" if ok else "FAIL", "got", repr(got), "expected", repr(exp))
    return ok


def chk_true(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
    print("CHECK", name, "PASS" if cond else "FAIL")


chk("tsv_sha", sha(TSV), EXP["tsv"])
chk("pe_sha", sha(PE), EXP["pe"])
chk("sym_sha", sha(SYM), EXP["sym"])

ONEONLY = [0x526420, 0x528E00, 0x734E60, 0x7C91D0, 0x7CA422, 0x7CA489]
FIVE = [0x5C10D0, 0x5C1090, 0x5C10B0, 0x5C1024, 0x5C1067]
WANTED = set(ONEONLY) | set(FIVE) | {0x5C10D3, 0x5C10D1, 0x599999, 0x526421, 0x500000}
WANTED |= {0x597760, 0x597A30, 0x597D60}
CHECK_ADDRS = {0x5C10D0, 0x5C1090, 0x5C10B0, 0x5C1024, 0x5C1067, 0x5C10D1, 0x599999}

rows = {}
nrows = 0
bad = 0
with open(TSV, encoding="utf-8") as f:
    for line in f:
        nrows += 1
        if nrows % 100000 == 0:
            pass
        p = line.rstrip("\n").split("\t")
        if len(p) != 4:
            bad += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            bad += 1
            continue
        if a in WANTED:
            rows[a] = p
chk("tsv_rows", nrows, 1392706)
chk("tsv_bad", bad, 0)

pe = open(PE, "rb").read()
sym = json.load(open(SYM, encoding="utf-8"))
classes = sym["classes"]
all_vfuncs = set()
name_by_vfunc = {}
for cname, cd in classes.items():
    for v in cd.get("vfuncs", []):
        if v and v != "None":
            try:
                va = int(v, 16)
                all_vfuncs.add(va)
                name_by_vfunc.setdefault(va, []).append(cname)
            except ValueError:
                pass


def get(a):
    return rows.get(a)


def entry_pe(a, n=32):
    off = a - 0x400000
    return pe[off:off + n].hex()


def first_ret(start, limit=256):
    # TSV is address sorted; bounded range via the corpus is not possible, so use a
    # targeted second pass for body ranges after collecting candidate addresses.
    return None


def direct_calls_in(body_start, body_end, mnemonics=("call",)):
    # body ranges need full row dumps in the interval; collected in interval pass below.
    return [], []


def first_stack_disp_seq(seq):
    for a, r in seq:
        for m in re.finditer(r"\[(?:esp|ebp)\s*(?:([+-])\s*)?(0x[0-9a-f]+|\d+)?\]", r[3]):
            sign = m.group(1) or "+"
            val = int(m.group(2), 0) if m.group(2) else 0
            return (a, sign, val, r[2], r[3])
    return None


# Second pass: collect all rows within the small target body ranges and around target call sites.
# Body ranges are bounded by PE entry inspection: first 256 bytes of each of the six starts and
# the three MapSeedClass bodies are enough for ret detection and inbound call-site scanning.
RANGES = []
for t in ONEONLY:
    RANGES.append((t, t + 256))
for t in (0x597760, 0x597A30, 0x597D60):
    RANGES.append((t, t + 0x600))
for t in (0x5C10D0, 0x5C1090, 0x5C10B0, 0x5C1024, 0x5C1067):
    RANGES.append((t, t + 32))
RANGES.sort()
merged = []
for lo, hi in RANGES:
    if merged and lo <= merged[-1][1]:
        merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
    else:
        merged.append((lo, hi))

seq = []
idx = 0
with open(TSV, encoding="utf-8") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) != 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        while idx < len(merged) and a > merged[idx][1]:
            idx += 1
        if idx >= len(merged):
            break
        if merged[idx][0] <= a <= merged[idx][1]:
            seq.append((a, p))
print("SEQ_ROWS", len(seq))
by_addr = {a: p for a, p in seq}


def rows_in(lo, hi):
    return [(a, p) for a, p in seq if lo <= a <= hi]


def find_ret(start, limit=256):
    for a, p in rows_in(start, min(start + limit, 0x800000)):
        if p[2] in ("ret", "retn"):
            return a, p
    return None, None


def calls_in(lo, hi, mnemonics=("call", "jmp")):
    out = []
    disagree = []
    for a, p in rows_in(lo, hi):
        if p[2] in mnemonics and p[1].startswith(("e8", "e9")) and len(p[1]) == 10:
            m = re.fullmatch(r"0x([0-9a-f]+)", p[3])
            if not m:
                continue
            operand = int(m.group(1), 16)
            rel = int.from_bytes(bytes.fromhex(p[1][2:]), "little", signed=True)
            derived = (a + 5 + rel) & 0xFFFFFFFF
            if derived == operand:
                out.append((a, operand, rel, p[1][:2], p[2], p[3]))
            else:
                disagree.append((a, operand, derived))
    return out, disagree


# ---------- Card A ----------
exp_prefix = {
    0x526420: "83ec148b54241833c0894104",
    0x528E00: "515355568b74241c32db894c",
    0x734E60: "53568bf28bd985f67406c706",
    0x7C91D0: "8b4c240c5785c9747a56538b",
    0x7CA422: "8b4c240c56578b7c240c85c9",
    0x7CA489: "8b4c24088b44240456668b11",
}
for t, p in exp_prefix.items():
    chk("A_entry_%x" % t, entry_pe(t, 12), p)

body_info = {}
for t in ONEONLY:
    ret, rr = find_ret(t)
    chk_true("A_has_ret_%x" % t, ret is not None)
    if ret is None:
        continue
    sub = rows_in(t, ret)
    calls, disagree = calls_in(t, ret, ("call",))
    disp = first_stack_disp_seq(sub)
    body_info[t] = (ret, len(sub), sorted({c[1] for c in calls}), disp)
    print("A_BODY", hex(t), "ret", hex(ret), "rows", len(sub),
          "callees", [hex(x) for x in sorted({c[1] for c in calls})],
          "first_disp", disp, "disagree", len(disagree))
    chk("A_rel32_disagree_%x" % t, len(disagree), 0)

profiles = set((cnt, tuple(calls), d[2] if d else None) for ret, cnt, calls, d in body_info.values())
chk_true("A_at_least_two_profiles", len(profiles) >= 2)
print("A_PROFILE_COUNT", len(profiles))

SEED_BODIES = [(0x597760, 0x5979F4), (0x597A30, 0x597CF1), (0x597D60, 0x597F31)]
inbound = {t: [] for t in ONEONLY}
for bs, be in SEED_BODIES:
    calls, _ = calls_in(bs, be, ("call",))
    for a, target, rel, opc, mn, op in calls:
        if target in inbound:
            inbound[target].append(a)
for t in ONEONLY:
    chk_true("A_has_inbound_%x" % t, len(inbound[t]) >= 1)
    print("A_INBOUND", hex(t), [hex(x) for x in inbound[t]])

setup_signatures = {}
for t in ONEONLY:
    if not inbound[t]:
        continue
    a = inbound[t][0]
    sig = tuple((p[2], p[3]) for ia, p in rows_in(max(0, a - 8), a - 1))
    setup_signatures[t] = sig
    print("A_SETUP", hex(t), "site", hex(a))
    for ia, p in rows_in(max(0, a - 8), a - 1):
        print("   ", hex(ia), p[2], p[3])
chk_true("A_setup_at_least_two_variants", len(set(setup_signatures.values())) >= 2)
print("A_SETUP_VARIANTS", len(set(setup_signatures.values())))

for t in ONEONLY:
    chk_true("A_named_vfunc_%x" % t, t not in all_vfuncs)

chk("A_pos1_bytes", get(0x526420)[1], "83ec14")
chk("A_pos1_mnem", get(0x526420)[2], "sub")
chk("A_pos2_pe", entry_pe(0x734E60, 8), "53568bf28bd985f6")
chk("A_pos3_synth", hex((0x500000 + 5 + 1) & 0xFFFFFFFF), "0x500006")
chk_true("A_neg1_no_ret_at_5c10d1", not (get(0x5C10D1) and get(0x5C10D1)[2].startswith("ret")))
chk_true("A_neg2_no_row_526421", 0x526421 not in rows and 0x526421 not in by_addr)

# ---------- Card B ----------
# Third pass: stream E8/E9 rows and raw operand matches for five targets only.
encoded_sources = {t: [] for t in FIVE}
raw_sources = {t: [] for t in FIVE}
mismatch = 0
neg1_count = 0
neg2_encoded = 0
with open(TSV, encoding="utf-8") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) != 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        is_e = p[2] in ("call", "jmp") and p[1].startswith(("e8", "e9")) and len(p[1]) == 10
        rel = None
        derived = None
        if is_e:
            rel = int.from_bytes(bytes.fromhex(p[1][2:]), "little", signed=True)
            derived = (a + 5 + rel) & 0xFFFFFFFF
            m = re.fullmatch(r"0x([0-9a-f]+)", p[3])
            operand = int(m.group(1), 16) if m else None
            if derived != operand:
                mismatch += 1
            if derived in encoded_sources:
                encoded_sources[derived].append((a, p[1], p[2], p[3], rel))
            if derived == 0x5C10D1:
                neg1_count += 1
            if derived == 0x599999:
                neg2_encoded += 1
        for m in re.finditer(r"0x([0-9a-f]+)", p[3]):
            try:
                v = int(m.group(1), 16)
            except ValueError:
                continue
            if v in raw_sources:
                raw_sources[v].append((a, p[1], p[2], p[3]))

chk("B_e8e9_decoder_mismatch", mismatch, 0)
for t in FIVE:
    print("B_TARGET", hex(t), "encoded", len(encoded_sources[t]),
          [hex(x[0]) for x in encoded_sources[t]],
          "raw", len(raw_sources[t]), [hex(x[0]) for x in raw_sources[t]])

pe_mismatch = 0
for t, srcs in encoded_sources.items():
    for a, bs, mn, op, rel in srcs:
        off = a - 0x400000
        raw = pe[off:off + 5]
        if len(raw) != 5:
            pe_mismatch += 1
            continue
        rel2 = int.from_bytes(raw[1:5], "little", signed=True)
        if (a + 5 + rel2) & 0xFFFFFFFF != t:
            pe_mismatch += 1
chk("B_pe_crosscheck_mismatch", pe_mismatch, 0)

b_profiles = set((tuple(x[0] for x in encoded_sources[t]), tuple(x[0] for x in raw_sources[t])) for t in FIVE)
chk("B_profiles_all_empty", len(b_profiles), 1)
for t in FIVE:
    chk("B_encoded_empty_%x" % t, len(encoded_sources[t]), 0)
    chk("B_raw_empty_%x" % t, len(raw_sources[t]), 0)
print("B_PROFILE_COUNT", len(b_profiles))

for t in FIVE:
    chk_true("B_target_vfunc_named_%x" % t, (t in all_vfuncs) == (t in FIVE[:3]))
for t, srcs in encoded_sources.items():
    print("B_SOURCE_NAMED", hex(t), sum(1 for s in srcs if s[0] in all_vfuncs), "of", len(srcs))

chk("B_pos1", (get(0x5C10D3)[1], get(0x5C10D3)[2], get(0x5C10D3)[3]),
    ("e8a87b0100", "call", "0x5d8c80"))
chk("B_pos2", (get(0x5C1024)[1], get(0x5C1024)[2]), ("c70658e27e00", "mov"))
chk("B_pos3", hex((0x500000 + 5 + 1) & 0xFFFFFFFF), "0x500006")
chk("B_neg1", neg1_count, 0)
chk_true("B_neg2_599999_real_row", 0x599999 in rows)
chk("B_neg2_599999_bytes", rows[0x599999][1], "e812ecf8ff")
chk("B_neg2_599999_encoded_inbound", neg2_encoded, 0)

print("TOTAL", PASS, "PASS", FAIL, "FAIL")
