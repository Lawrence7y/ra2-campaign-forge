#!/usr/bin/env python3
# R355 audit: read-only cross-family verification of the eight claim pairs in
# _r355/cardA/result.txt and _r355/cardB/result.txt.
# One bounded streaming TSV pass, one bounded PE read, no binary launch, no
# whole-text detail disassembly, no write outside _r355/audit/result.txt.
import hashlib
import os
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
CARD_A = ROOT + "/_r355/cardA/result.txt"
CARD_B = ROOT + "/_r355/cardB/result.txt"
OUT = ROOT + "/_r355/audit/result.txt"

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
EXP_BASE = 0x400000

FLAGS = (0x7CA1E8, 0x7CA1F0, 0x7CA1FC, 0x7CA210)
FLAG4 = (0x7CA1F0, 0x7CA1FC, 0x7CA210)
REL = (0x7CF7E8, 0x7C93E8, 0x7CD9F5, 0x7CDA56)
SITES = (0x4A4798, 0x52BBEE, 0x52BC60, 0x52BD08)
FAKE_SITES = (0x4A4799, 0x52BBEF, 0x52BC61, 0x52BD09)
FAKE_PLUS1 = (0x7CA1E9, 0x7CA1F1, 0x7CA1FD, 0x7CA211)
FAKE = FAKE_SITES + FAKE_PLUS1
TARGET = 0x7CA090
FAKE_TARGET = 0x7CA091
WIN_LO, WIN_HI = 0x7CA1D0, 0x7CA220
BAD_R354 = 0x68A

JCC = set((
    "je", "jne", "jz", "jnz", "jns", "js", "jo", "jno", "jp", "jnp",
    "jl", "jle", "jg", "jge", "jb", "jbe", "ja", "jae", "jc", "jnc",
    "jecxz", "loop",
))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_text(path):
    with open(path, "rb") as f:
        return f.read().decode("utf-8", "replace")


tsv_sha = sha256(TSV)
pe_sha = sha256(PE)
text_a = read_text(CARD_A)
text_b = read_text(CARD_B)
data = open(PE, "rb").read()

# ---- PE parse (bounded, header table only) ----
e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
opt = e_lfanew + 24
magic = struct.unpack_from("<H", data, opt)[0]
BASE = struct.unpack_from("<I", data, opt + 28)[0]
SOI = struct.unpack_from("<I", data, opt + 56)[0]
shoff = opt + struct.unpack_from("<H", data, e_lfanew + 20)[0]
SECS = []
for i in range(nsec):
    o = shoff + 40 * i
    nm = data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vs, va, rs, rp = struct.unpack_from("<IIII", data, o + 8)
    ch = struct.unpack_from("<I", data, o + 36)[0]
    SECS.append({"name": nm, "va": va, "vs": vs, "rs": rs, "rp": rp,
                 "ch": ch, "exe": bool(ch & 0x20000000)})


def rva2off(rva):
    for s in SECS:
        if s["va"] <= rva < s["va"] + max(s["vs"], s["rs"]):
            return s["rp"] + (rva - s["va"])
    return None


def pe_bytes(addr, n):
    off = rva2off(addr - BASE)
    if off is None or off < 0 or off + n > len(data):
        return None
    return data[off:off + n]


def in_exec(addr):
    rva = addr - BASE
    return any(s["exe"] and s["va"] <= rva < s["va"] + max(s["vs"], s["rs"])
               for s in SECS)


cand4 = {}
cand8 = {}
for a in FLAGS:
    raw = pe_bytes(a, 8)
    cand4[a] = int.from_bytes(raw[:4], "little")
    cand8[a] = int.from_bytes(raw[:8], "little")
true_cands = set(cand4.values()) | set(cand8.values())
CAND_SET = true_cands | {BAD_R354}

interest = set(FLAGS) | set(REL) | set(SITES) | set(FAKE)
interest |= {TARGET, FAKE_TARGET, 0x7CA0E4, 0x4A4772, 0x4A4825,
             0x52BB94, 0x52C409}

rows = 0
fails = 0
non4 = 0
cr_tsv = 0
desc = 0
prev = -1
rows_at = {}
win = {}
post = {s: {} for s in SITES}
last_ret = None
before = {s: None for s in SITES}
after = {s: None for s in SITES}
e8_target = 0
call_target = 0
call_fake = 0
e8_cand = 0
cand_hit_count = 0
cand_hit_addrs = []
release_hits = 0
lo_addr = None
hi_addr = 0

with open(TSV, "rb") as f:
    for raw in f:
        rows += 1
        line = raw[:-1] if raw.endswith(b"\n") else raw
        if line.endswith(b"\r"):
            cr_tsv += 1
            line = line[:-1]
        p = line.split(b"\t")
        if len(p) != 4:
            non4 += 1
        if len(p) < 3:
            fails += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            fails += 1
            continue
        b = p[1].decode("ascii", "replace")
        mn = p[2].decode("ascii", "replace")
        ops = p[3].decode("ascii", "replace") if len(p) > 3 else ""
        if prev >= 0 and a < prev:
            desc += 1
        prev = a
        if lo_addr is None:
            lo_addr = a
        hi_addr = a if a > hi_addr else hi_addr

        for s in SITES:
            if before[s] is None and a > s:
                before[s] = last_ret
        if mn == "ret":
            last_ret = a
            for s in SITES:
                if a > s and after[s] is None:
                    after[s] = a

        if a in interest:
            rows_at[a] = (b, mn, ops)
        if WIN_LO <= a <= WIN_HI:
            win[a] = b
        for s in SITES:
            if s < a <= s + 0x60:
                post[s][a] = (mn, ops, b)
        if b.startswith("e8"):
            if ops == "0x7ca090":
                e8_target += 1
            elif ops.startswith("0x"):
                try:
                    tgt = int(ops, 16)
                except ValueError:
                    tgt = None
                if tgt in CAND_SET:
                    e8_cand += 1
        if mn == "call" and ops == "0x7ca090":
            call_target += 1
        if ops == "0x7ca091":
            call_fake += 1
        if a in CAND_SET:
            cand_hit_count += 1
            if len(cand_hit_addrs) < 8:
                cand_hit_addrs.append(a)
        if a in REL:
            release_hits += 1

# ---- helpers for reading card text ----
def field(text, key, sep):
    for line in text.split("\n"):
        p = line.split(sep)
        if p[0] == key and len(p) > 1:
            return p[1]
    return None


def has(text, needle):
    return needle in text


# card A section 3 candidate table rows
a_rows = {}
for line in text_a.split("\n"):
    p = line.split("\t")
    if len(p) >= 13 and p[0].startswith("0x7ca"):
        try:
            a_rows[int(p[0], 16)] = p
        except ValueError:
            pass

# card B site blocks
b_blocks = {}
cur = None
for line in text_b.split("\n"):
    if line.startswith("=== SITE 0x"):
        cur = int(line.split()[2], 16)
        b_blocks[cur] = {}
        continue
    if cur is not None and line.startswith("==="):
        cur = None
        continue
    if cur is not None and line:
        kv = line.split(" ", 1)
        b_blocks[cur].setdefault(kv[0], kv[1] if len(kv) > 1 else "")


def bsite(site, key):
    return b_blocks.get(site, {}).get(key)


# ---- independent recomputation ----
# window row-start agreement
win_agree = 0
win_mismatch = 0
win_mismatch_addrs = []
for a, b in win.items():
    if b:
        pb = pe_bytes(a, 1)
        if pb is not None and int(b[:2], 16) == pb[0]:
            win_agree += 1
        else:
            win_mismatch += 1
            win_mismatch_addrs.append(a)
win_absent = (WIN_HI - WIN_LO + 1) - len(win)

# candidate facts
cand_in_exec = sorted(v for v in true_cands if in_exec(v))
cand_in_rel = sorted(v for v in true_cands if v in REL)

# site facts
site_pe = {}
site_corpus = {}
for s in SITES:
    pb = pe_bytes(s, 5)
    site_pe[s] = pb
    row = rows_at.get(s)
    site_corpus[s] = row

# region facts
region = {}
for s in SITES:
    region[s] = (before[s] + 1 if before[s] is not None else None, after[s])
regions = sorted(set(region.values()))


def shape_of(site):
    keys = sorted(post[site])[:20]
    tests = []
    branches = []
    for a in keys:
        mn, ops, b = post[site][a]
        if mn in ("test", "cmp"):
            tests.append(mn + " " + ops.split(",")[0].strip() + ", " + ops.split(",")[1].strip() if "," in ops else mn + " " + ops)
        elif mn in JCC:
            try:
                tgt = int(ops, 16)
                disp = tgt - site
                branches.append(mn + " " + ("+" if disp >= 0 else "-") + hex(abs(disp)))
            except ValueError:
                branches.append(mn + " ?")
    return " | ".join(tests + branches)


shapes = {s: shape_of(s) for s in SITES}
shape_set = sorted(set(shapes.values()))

# ---- claim evaluation ----
claim = {}
detail = {}

# CLAIM 1
files_ok = True
for p in (CARD_A, CARD_B):
    if not (os.path.isfile(p) and os.path.getsize(p) > 0):
        files_ok = False
a_cr = text_a.count("\r")
b_cr = text_b.count("\r")
a_bt = text_a.count("\x60")
b_bt = text_b.count("\x60")
claim[1] = files_ok and a_cr == 0 and b_cr == 0 and a_bt == 0 and b_bt == 0
detail[1] = ("A_exists_and_nonempty=%s B_exists_and_nonempty=%s A_cr=%d B_cr=%d "
             "A_backtick=%d B_backtick=%d") % (
    os.path.isfile(CARD_A) and os.path.getsize(CARD_A) > 0,
    os.path.isfile(CARD_B) and os.path.getsize(CARD_B) > 0,
    a_cr, b_cr, a_bt, b_bt)

# CLAIM 2
a_reported_tsv = field(text_a, "tsv_sha256", "\t")
a_reported_pe = field(text_a, "pe_sha256", "\t")
b_reported_tsv = field(text_b, "ACTUAL_TSV_SHA256", " ")
b_reported_pe = field(text_b, "ACTUAL_PE_SHA256", " ")
a_rows_rep = field(text_a, "tsv_physical_lines", "\t")
b_rows_rep = field(text_b, "TSV_PHYSICAL_LINE_COUNT", " ")
claim[2] = (tsv_sha == EXP_TSV_SHA and pe_sha == EXP_PE_SHA and rows == EXP_ROWS
            and fails == 0 and non4 == 0 and cr_tsv == 0
            and a_reported_tsv == EXP_TSV_SHA and a_reported_pe == EXP_PE_SHA
            and b_reported_tsv == EXP_TSV_SHA and b_reported_pe == EXP_PE_SHA
            and a_rows_rep == str(EXP_ROWS) and b_rows_rep == str(EXP_ROWS))
detail[2] = ("tsv_sha256=%s tsv_expected=%s tsv_match=%s pe_sha256=%s "
             "pe_expected=%s pe_match=%s physical_rows=%d expected=%d "
             "parse_failures=%d four_field_rows_anomalies=%d tsv_cr_bytes=%d "
             "sorted_descending_pairs=%d addr_range=0x%x..0x%x "
             "cardA_reports_tsv=%s cardA_reports_pe=%s cardA_reports_rows=%s "
             "cardB_reports_tsv=%s cardB_reports_pe=%s cardB_reports_rows=%s") % (
    tsv_sha, EXP_TSV_SHA, tsv_sha == EXP_TSV_SHA, pe_sha, EXP_PE_SHA,
    pe_sha == EXP_PE_SHA, rows, EXP_ROWS, fails, non4, cr_tsv, desc,
    lo_addr, hi_addr, a_reported_tsv, a_reported_pe, a_rows_rep,
    b_reported_tsv, b_reported_pe, b_rows_rep)

# CLAIM 3
pe4_ok = all(cand4[a] == 0x788068A for a in FLAG4)
card4_ok = True
card4_bits = []
for a in FLAG4:
    p = a_rows.get(a)
    raw = pe_bytes(a, 4).hex()
    good = (p is not None and p[1] == raw and p[3] == hex(0x788068A)
            and p[2] == str(0x788068A))
    card4_ok = card4_ok and good
    card4_bits.append("0x%x raw4=%s value4=%s report_ok=%s" % (
        a, raw, hex(cand4[a]), good))
reject_ok = (has(text_a, "r354_reported_candidate\t0x68a")
             and has(text_a, "0x68a_equals_any_true_candidate\tfalse")
             and has(text_a, "0x68a_exact_corpus_row\tfalse")
             and has(text_a, "R354 DEFECT CROSS-CHECK"))
bad_indep = (BAD_R354 not in true_cands and BAD_R354 not in rows_at
             and cand_hit_count == 0)
claim[3] = pe4_ok and card4_ok and reject_ok and bad_indep
detail[3] = ("pe4_at_flag4=%s cardA_flag4=%s r354_0x68a_rejected_lines=%s "
             "independent_0x68a_not_true_candidate=%s 0x68a_corpus_rows=%d "
             "any_candidate_corpus_rows=%d") % (
    pe4_ok, card4_ok, reject_ok, BAD_R354 not in true_cands,
    0 if BAD_R354 not in rows_at else 1, cand_hit_count)

# CLAIM 4
cand_clean = (not cand_in_exec and not cand_in_rel and cand_hit_count == 0
              and e8_cand == 0 and release_hits == len(REL))
cardA4 = (has(text_a, "in_section_candidates\tNONE")
          and has(text_a, "e8_call_row_count\t0")
          and has(text_a, "candidate_release_membership_count\t0")
          and has(text_a, "release_family_row_count\t4"))
sec3_bits = []
for a in FLAGS:
    p = a_rows.get(a)
    if p is None:
        sec3_bits.append("0x%x missing" % a)
        continue
    ok = (p[4] == "false" and p[5] == "false" and p[6] == "false"
          and p[10] == "false" and p[11] == "false" and p[12] == "false")
    sec3_bits.append("0x%x row_flags_clean=%s" % (a, ok))
card4_table = all("row_flags_clean=True" in x for x in sec3_bits)
claim[4] = cand_clean and cardA4 and card4_table
detail[4] = ("true_candidates=%s candidates_in_exec=%s candidates_in_release=%s "
             "candidate_corpus_rows=%d e8_calls_to_candidates=%d "
             "release_family_rows_verified=%d "
             "cardA_insection_NONE=%s cardA_e8_zero=%s cardA_rel_zero=%s "
             "cardA_table_clean=%s exec_sections=%s") % (
    ",".join(hex(v) for v in sorted(true_cands)),
    cand_in_exec or "NONE", cand_in_rel or "NONE", cand_hit_count, e8_cand,
    release_hits,
    has(text_a, "in_section_candidates\tNONE"),
    has(text_a, "e8_call_row_count\t0"),
    has(text_a, "candidate_release_membership_count\t0"), card4_table,
    ",".join(s["name"] for s in SECS if s["exe"]))

# CLAIM 5
a_lines = [x for x in text_a.split("\n") if x.strip()]
verdict_line = None
verdict_idx = -1
for i, x in enumerate(a_lines):
    if x.startswith("VERDICT H"):
        verdict_line = x
        verdict_idx = i
controls_ok = (has(text_a, "== SECTION 9: CONTROLS AND VERDICT ==")
               and has(text_a, "fake_controls_pass\ttrue")
               and has(text_a, "row_start_first_byte_mismatch_count\t0"))
h1 = field(text_a, "H1_value", "\t")
h2 = field(text_a, "H2_value", "\t")
h3 = field(text_a, "H3_value", "\t")
hcons = (verdict_line == "VERDICT H2" and h1 == "false" and h2 == "true"
         and h3 == "false")
last_two = a_lines[-2:]
claim[5] = (verdict_line in ("VERDICT H1", "VERDICT H2", "VERDICT H3")
            and controls_ok and hcons and verdict_idx >= 0
            and has(text_a, "controls\ttrue\ttrue\ttrue\ttrue\ttrue\ttrue\tPASS"))
detail[5] = ("verdict_line=%s position_from_end=%d trailing_lines=%s "
             "controls_section=%s controls_pass_row=%s H1=%s H2=%s H3=%s "
             "H_values_consistent=%s") % (
    verdict_line, len(a_lines) - verdict_idx,
    " / ".join(last_two), has(text_a, "== SECTION 9: CONTROLS AND VERDICT =="),
    has(text_a, "controls\ttrue\ttrue\ttrue\ttrue\ttrue\ttrue\tPASS"),
    h1, h2, h3, hcons)

# CLAIM 6
site_ok = True
site_bits = []
for s in SITES:
    pb = site_pe[s]
    row = site_corpus[s]
    e8 = pb is not None and pb[0] == 0xE8
    rel = int.from_bytes(pb[1:5], "little", signed=True) if pb else None
    tgt = s + 5 + rel if rel is not None else None
    corpus_ok = row is not None and row[0] == pb.hex()
    card_ok = (bsite(s, "SITE_FOUND") == "1"
               and bsite(s, "RAW_E8_BYTES") == pb.hex()
               and bsite(s, "PE_BYTES") == pb.hex()
               and bsite(s, "EXACT_OPERANDS") == hex(TARGET)
               and bsite(s, "PE_TSV_BYTES_AGREE") == "True")
    prev_ret = before[s]
    next_ret = after[s]
    card_ret_ok = (bsite(s, "PRECEDING_RET_ADDR") == hex(prev_ret)
                   and bsite(s, "FOLLOWING_RET_ADDR") == hex(next_ret))
    good = e8 and tgt == TARGET and corpus_ok and card_ok and card_ret_ok
    site_ok = site_ok and good
    site_bits.append("0x%x e8=%s target=0x%x bytes=%s corpus_match=%s "
                     "card_block_ok=%s region=0x%x-0x%x prev_ret=%s next_ret=%s" % (
                         s, e8, tgt, pb.hex(), corpus_ok, card_ok,
                         region[s][0], region[s][1], hex(prev_ret),
                         hex(next_ret)))
regions_ok = (len(regions) == 2
              and field(text_b, "DISTINCT_ENCLOSING_REGIONS", " ") == "2"
              and has(text_b, "REGION 0x4a4773 0x4a4825")
              and has(text_b, "REGION 0x52bb95 0x52c409"))
claim[6] = site_ok and regions_ok
detail[6] = "distinct_regions=%d regions=%s card_reports_2=%s sites=%s" % (
    len(regions), " ".join("0x%x-0x%x" % r for r in regions),
    field(text_b, "DISTINCT_ENCLOSING_REGIONS", " ") == "2",
    " ; ".join(site_bits))

# CLAIM 7
card_shape_classes = set()
for line in text_b.split("\n"):
    if line.startswith("SHAPE_CLASS_"):
        p = line.split(" ", 1)
        if not p[0][len("SHAPE_CLASS_"):].isdigit():
            continue
        card_shape_classes.add(p[1] if len(p) > 1 else "")
b_verdict = field(text_b, "VERDICT", " ")
claim[7] = (len(shape_set) == 2
            and set(shape_set) == card_shape_classes
            and field(text_b, "DISTINCT_POST_CALL_SHAPES", " ") == "2"
            and b_verdict in ("H1", "H2", "H3"))
detail[7] = ("computed_shapes=%d %s card_shape_classes=%s "
             "card_distinct=%s card_verdict=VERDICT %s") % (
    len(shape_set), " /// ".join(shape_set), " ".join(sorted(card_shape_classes)),
    field(text_b, "DISTINCT_POST_CALL_SHAPES", " "), b_verdict)

# CLAIM 8
fake_plus1_no_rows = all(a not in rows_at for a in FAKE_PLUS1)
fake_sites_no_rows = all(a not in rows_at for a in FAKE_SITES)
fake_sites_not_e8 = all(pe_bytes(a, 1)[0] != 0xE8 for a in FAKE_SITES)
fake_target_ok = (call_fake == 0 and pe_bytes(FAKE_TARGET, 1)[0] != 0xE8)
fake_target_row = rows_at.get(FAKE_TARGET)
fake_target_row_note = ("NO_ROW" if fake_target_row is None else
                        "%s %s %s not_an_e8_call" % (
                            pe_bytes(FAKE_TARGET, 1).hex(),
                            fake_target_row[1], fake_target_row[2]))
cardA8 = (has(text_a, "fake_control_pass_count\t4/4")
          and has(text_a, "fake_controls_pass\ttrue")
          and has(text_a, "row_start_byte_agreement_count\t34/34")
          and has(text_a, "row_start_first_byte_mismatch_count\t0"))
cardB8 = (field(text_b, "FAKE_SITE_CONTROL_PASS", " ") == "True"
          and field(text_b, "FAKE_TARGET_CONTROL_PASS", " ") == "True"
          and field(text_b, "POSITIVE_CONTROL_SITE_ROWS", " ") == "4"
          and field(text_b, "FAKE_SITE_ANY_E8_ROWS", " ") == "0"
          and field(text_b, "FAKE_TARGET_E8_CALL_ROWS", " ") == "0"
          and field(text_b, "CONTROL_ALL_PASS", " ") == "True")
posA = win_agree == 34 and win_mismatch == 0 and len(win) == 34
posB = all(site_corpus[s] is not None for s in SITES) and len(
    [s for s in SITES if bsite(s, "SITE_FOUND") == "1"]) == 4
claim[8] = (posA and posB and fake_plus1_no_rows and fake_sites_no_rows
            and fake_sites_not_e8 and fake_target_ok and cardA8 and cardB8)
detail[8] = ("posA_window_row_starts=%d agree=%d mismatch=%d absent=%d "
             "posB_site_rows_found=%d fake_plus1_corpus_rows=%s "
             "fake_site_corpus_rows=%s fake_site_first_byte_e8=%s "
             "fake_target_row=%s fake_target_call_rows=%d "
             "fake_target_first_byte=%s "
             "cardA_controls=%s cardB_controls=%s") % (
    len(win), win_agree, win_mismatch, win_absent,
    len([s for s in SITES if site_corpus[s] is not None]),
    "NONE" if fake_plus1_no_rows else "PRESENT",
    "NONE" if fake_sites_no_rows else "PRESENT",
    "PRESENT" if not fake_sites_not_e8 else "NONE",
    fake_target_row_note, call_fake, pe_bytes(FAKE_TARGET, 1).hex(),
    cardA8, cardB8)

# ---- emit ----
out = []
out.append("R355 AUDIT RESULT - read-only cross-family audit of cardA and cardB")
out.append("AUDITOR_FAMILY deepseek  ROLE auditor  MODE read-only  BINARY_LAUNCHED no")
out.append("CORPUS_PATH " + TSV)
out.append("CORPUS_SHA256_ACTUAL " + tsv_sha)
out.append("CORPUS_SHA256_EXPECTED " + EXP_TSV_SHA)
out.append("CORPUS_PHYSICAL_ROWS_ACTUAL %d" % rows)
out.append("CORPUS_PHYSICAL_ROWS_EXPECTED %d" % EXP_ROWS)
out.append("PE_PATH " + PE)
out.append("PE_SHA256_ACTUAL " + pe_sha)
out.append("PE_SHA256_EXPECTED " + EXP_PE_SHA)
out.append("PE_IMAGE_BASE 0x%x  SIZE_OF_IMAGE 0x%x  SECTIONS %d  EXEC_SECTIONS %s" % (
    BASE, SOI, len(SECS), ",".join(s["name"] for s in SECS if s["exe"])))
out.append("CARD_A_PATH " + CARD_A)
out.append("CARD_A_SHA256 " + sha256(CARD_A))
out.append("CARD_B_PATH " + CARD_B)
out.append("CARD_B_SHA256 " + sha256(CARD_B))
out.append("")
for i in range(1, 9):
    out.append("CLAIM %d %s %s" % (i, "PASS" if claim[i] else "FAIL", detail[i]))
out.append("")
all_pass = all(claim[i] for i in range(1, 9))
out.append("CLAIMS_PASS %d/8 CLAIMS_FAIL %d" % (
    sum(1 for i in range(1, 9) if claim[i]),
    sum(1 for i in range(1, 9) if not claim[i])))
out.append("FINAL VERDICT " + ("CONFIRM" if all_pass else "REJECT"))

text = "\n".join(out) + "\n"
if "\r" in text or "\x60" in text:
    raise SystemExit("refusing to write CR or backtick")
with open(OUT, "w", encoding="ascii", newline="\n") as f:
    f.write(text)
print(text)
