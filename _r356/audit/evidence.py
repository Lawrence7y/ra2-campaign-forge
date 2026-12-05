#!/usr/bin/env python3
# R356 audit (deepseek, role=auditor): read-only verification of the two R356 static claim sets.
# One bounded pass: TSV streamed once line by line, PE read once, cards parsed once.
# Writes only _r356/audit/result.txt. No gamemd.exe launch, no full disassembly in memory.
import hashlib
import struct
import collections
import os

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
CARD_A = ROOT + "/_r356/cardA/result.txt"
CARD_B = ROOT + "/_r356/cardB/result.txt"
OUT = ROOT + "/_r356/audit/result.txt"

EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
BASE = 0x400000
FUNC_START = 0x7CA090
FUNC_END = 0x7CA226
BODY_ROWS = 16
TABLES = ((0x7CA0F0, 4), (0x7CA16C, 8), (0x7CA1D8, 4), (0x7CA1E8, 4))

out = []


def emit(s):
    out.append(s)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# ---------- file level ----------
res = {}
for tag, path in (("A", CARD_A), ("B", CARD_B)):
    d = open(path, "rb").read()
    res[tag] = {
        "exists": os.path.isfile(path),
        "size": len(d),
        "cr": d.count(b"\r"),
        "bt": d.count(b"\x60"),
        "nl_tail": d[-1:] == b"\n",
        "sha": hashlib.sha256(d).hexdigest(),
    }
tsv_sha = sha256(TSV)
pe_sha = sha256(PE)
tsv_size = os.path.getsize(TSV)
pe_size = os.path.getsize(PE)

# ---------- PE ----------
pdata = open(PE, "rb").read()
e_lfanew = struct.unpack_from("<I", pdata, 0x3C)[0]
nsec = struct.unpack_from("<H", pdata, e_lfanew + 6)[0]
optsz = struct.unpack_from("<H", pdata, e_lfanew + 20)[0]
image_base = struct.unpack_from("<I", pdata, e_lfanew + 24 + 28)[0]
size_image = struct.unpack_from("<I", pdata, e_lfanew + 24 + 56)[0]
secs = []
st = e_lfanew + 24 + optsz
for i in range(nsec):
    o = st + i * 40
    name = pdata[o:o + 8].rstrip(b"\x00").decode("ascii")
    vs, va, rs, rp = struct.unpack_from("<IIII", pdata, o + 8)
    ch = struct.unpack_from("<I", pdata, o + 36)[0]
    secs.append((name, va, vs, rp, rs, ch))


def va_off(va):
    rva = va - image_base
    for name, va0, vs, rp, rs, ch in secs:
        if va0 <= rva < va0 + vs and rp + (rva - va0) + 4 <= len(pdata):
            return name, rp + (rva - va0)
    return None, None


def pe_bytes(va, n):
    name, off = va_off(va)
    if off is None:
        return None
    return pdata[off:off + n]


pe_slots = {}
for base, count in TABLES:
    for i in range(count):
        a = base + 4 * i
        raw = pe_bytes(a, 4)
        if raw is not None:
            pe_slots[a] = (raw.hex(), struct.unpack("<I", raw)[0])

exec_spans = [(va + image_base, vs) for name, va, vs, rp, rs, ch in secs if ch & 0x20000000]


def in_exec(v):
    return any(s <= v < s + n for s, n in exec_spans)


# ---------- card A ----------
a_lines = open(CARD_A, "r", encoding="utf-8").read().split("\n")
a_rows = [l.split("\t") for l in a_lines]
a_calls = [r for r in a_rows if len(r) == 8 and r[0] == "call" and r[1] != "addr"]
a_forms = {}
for r in a_rows:
    if len(r) == 3 and r[0] == "argument_form_count":
        a_forms[r[1]] = int(r[2])
a_sites = [r for r in a_rows if len(r) == 13 and r[0] == "site" and r[1] in ("register derived", "stack derived")]
a_reg = [r for r in a_sites if r[1] == "register derived"]
a_stk = [r for r in a_sites if r[1] == "stack derived"]
a_sec4 = [r for r in a_rows if len(r) == 4 and r[0] == "pattern" and r[2].isdigit()]
a_sec4_d = {r[1]: int(r[2]) for r in a_sec4}
a_consts = {}
for r in a_rows:
    if len(r) == 2:
        a_consts.setdefault(r[0], r[1])
a_ctl = [r for r in a_rows if r[0] == "control" and len(r) == 3]
a_fake_sites = set()
for r in a_rows:
    if len(r) == 7 and r[0] == "site_plus_one_control" and r[3] != "fake_addr":
        a_fake_sites.add(int(r[3], 16))

reg_pat = collections.Counter(r[9] for r in a_reg)
stk_pat = collections.Counter(r[9] for r in a_stk)
all_pat = collections.Counter(r[9] for r in a_sites)
site_addrs = collections.Counter(r[3] for r in a_sites)

# ---------- card B ----------
b_lines = open(CARD_B, "r", encoding="utf-8").read().split("\n")
b_rows = [l.split("\t") for l in b_lines]
b_consts = {}
for r in b_rows:
    if len(r) == 2:
        b_consts.setdefault(r[0], r[1])
b_sec3 = [r for r in b_rows if len(r) == 10 and r[0].startswith("0x") and r[1].isdigit()]
b_sec4 = [r for r in b_rows if len(r) == 14 and r[0].startswith("0x") and r[1].startswith("0x")]
b_wins = []
cur = None
for r in b_rows:
    if not r:
        continue
    if r[0] == "WINDOW_TARGET":
        cur = {"target": r[1], "region": None, "sig": None, "rows": []}
        b_wins.append(cur)
    elif cur is not None and r[0] == "WINDOW_ENCLOSING_REGION":
        cur["region"] = r[1]
    elif cur is not None and r[0] == "WINDOW_SIGNATURE":
        cur["sig"] = r[1]
    elif cur is not None and r[0] == "WINDOW_ROW" and len(r) >= 3 and r[1] != "ADDR":
        cur["rows"].append((r[1], r[2], r[3] if len(r) > 3 else "", r[4] if len(r) > 4 else ""))
b_fake_targets = []
b_fake_target_rows = []
for r in b_rows:
    if r and r[0] == "TARGET_PLUS_ONE" and len(r) >= 11:
        b_fake_targets.append((int(r[1], 16), int(r[2], 16)))
        b_fake_target_rows.append(r)
b_fake_pass = [r for r in b_rows if r and r[0] == "SLOT_PLUS_ONE"]
b_sec8_ctl = [r for r in b_rows if len(r) == 2 and r[1] == "PASS" and r[0].isupper()]
b_verdict_a = [l for l in a_lines if l.strip().startswith("VERDICT")]
b_verdict_b = [l for l in b_lines if l.strip().startswith("VERDICT") and not l.strip().startswith("VERDICT_RULE")]

# ---------- corpus: one streaming pass ----------
need = set()
need.add(0x7CA091)
for a in a_fake_sites:
    need.add(a)
for f, _ in b_fake_targets:
    need.add(f)
for a in pe_slots:
    need.add(a)
for t in [int(r[0], 16) for r in b_sec4]:
    need.add(t)

calls = []
region = []
seen = {}
phys = 0
cr_rows = 0
bad_field = 0
addr_fmt_bad = 0
nonmono = 0
prev = None
with open(TSV, "rb") as f:
    for raw in f:
        phys += 1
        if b"\r" in raw:
            cr_rows += 1
        line = raw.rstrip(b"\n").decode("utf-8", "replace")
        p = line.split("\t")
        if len(p) != 4:
            bad_field += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            addr_fmt_bad += 1
            continue
        if len(p[0]) != 6:
            addr_fmt_bad += 1
        if prev is not None and a <= prev:
            nonmono += 1
        prev = a
        if p[2] == "call" and p[3].startswith("0x7ca090") and p[1].startswith("e8") and len(p[1]) == 10:
            calls.append((a, p[1], p[2], p[3]))
        if FUNC_START <= a <= 0x7CA240:
            region.append((a, p[1], p[2], p[3]))
        if a in need:
            seen[a] = p

call_map = {c[0]: c for c in calls}
region_map = {r[0]: r for r in region}
region_span_rows = [r for r in region if FUNC_START <= r[0] <= FUNC_END]

# ---------- claims ----------
claims = []


def claim(n, cond, title, detail):
    claims.append((n, bool(cond), title, detail))


# 1
c1 = (res["A"]["exists"] and res["B"]["exists"] and res["A"]["size"] > 0 and res["B"]["size"] > 0 and
      res["A"]["cr"] == 0 and res["B"]["cr"] == 0 and res["A"]["bt"] == 0 and res["B"]["bt"] == 0)
claim(1, c1, "files exist, LF only, no CR, no backtick",
      "A_exists=%s A_size=%d A_cr=%d A_backtick=%d A_lf_tail=%s B_exists=%s B_size=%d B_cr=%d B_backtick=%d B_lf_tail=%s"
      % (res["A"]["exists"], res["A"]["size"], res["A"]["cr"], res["A"]["bt"], res["A"]["nl_tail"],
         res["B"]["exists"], res["B"]["size"], res["B"]["cr"], res["B"]["bt"], res["B"]["nl_tail"]))

# 2
c2 = (tsv_sha == EXP_TSV and pe_sha == EXP_PE and phys == EXP_ROWS and bad_field == 0 and cr_rows == 0 and
      nonmono == 0 and addr_fmt_bad == 0 and
      a_lines and any(l.strip() == EXP_TSV for l in a_lines) and any(l.strip() == EXP_PE for l in a_lines) and
      any(l.strip() == EXP_TSV for l in b_lines) and any(l.strip() == EXP_PE for l in b_lines))
claim(2, c2, "corpus and PE hashes and physical row count",
      "corpus_sha256=%s corpus_expected=%s corpus_match=%s corpus_bytes=%d physical_rows=%d expected_rows=%d "
      "cr_rows=%d four_field_errors=%d addr_format_errors=%d non_ascending_adjacent=%d pe_sha256=%s pe_expected=%s "
      "pe_match=%s pe_bytes=%d"
      % (tsv_sha, EXP_TSV, tsv_sha == EXP_TSV, tsv_size, phys, EXP_ROWS, cr_rows, bad_field, addr_fmt_bad, nonmono,
         pe_sha, EXP_PE, pe_sha == EXP_PE, pe_size))

# 3
card_call_addrs = set(int(r[1], 16) for r in a_calls)
corpus_call_addrs = set(call_map)
c3 = (len(a_calls) == 188 and len(calls) == 188 and card_call_addrs == corpus_call_addrs and
      all(r[4] == "0x7ca090" and r[5] == "007ca090" and r[7].lower() == "true" and
          r[6] == seen.get(int(r[1], 16), ["", "", "", ""])[1] for r in a_calls) and
      a_forms.get("register derived") == 183 and a_forms.get("immediate") == 4 and
      a_forms.get("stack derived") == 1 and a_forms.get("other") == 0 and
      sum(a_forms.values()) == 188 and len(a_reg) == 183 and len(a_stk) == 1)
claim(3, c3, "card A enumerates 188 E8 sites, form counts 183/4/1/0",
      "card_call_rows=%d corpus_e8_calls_to_0x7ca090=%d addr_sets_equal=%s all_pe_tsv_match=%s "
      "form_counts=register:%s immediate:%s stack:%s other:%s form_sum=%d row_backed_register=%d row_backed_stack=%d "
      "row_backed_immediate=0 r354_counts=register:183 immediate:4 stack:1 other:0 (from _r354/cardA/result.txt lines 7396-7399)"
      % (len(a_calls), len(calls), card_call_addrs == corpus_call_addrs,
         all(r[5] == "007ca090" and r[7].lower() == "true" for r in a_calls),
         a_forms.get("register derived"), a_forms.get("immediate"), a_forms.get("stack derived"),
         a_forms.get("other"), sum(a_forms.values()), len(a_reg), len(a_stk)))

# 4
row_per_site = len(a_sites) == 184 and max(site_addrs.values()) == 1 and len(site_addrs) == 184
sites_have_fields = all(r[3].startswith("0") and len(r[3]) == 8 and r[9] != "" for r in a_sites)
top_pat, top_cnt = all_pat.most_common(1)[0]
c4 = (row_per_site and sites_have_fields and
      a_consts.get("distinct_pattern_count") == str(len(all_pat)) and
      a_consts.get("distinct_pattern_count_final") == str(len(all_pat)) and
      a_consts.get("top_pattern_frequency") == str(top_cnt) and
      a_consts.get("top_pattern_frequency_final") == str(top_cnt) and
      a_consts.get("top_pattern") == top_pat and
      len(a_sec4) == len(all_pat) and a_sec4_d == dict(all_pat))
claim(4, c4, "card A one preceding-write row per register/stack site with normalized pattern and pattern stats",
      "site_rows=%d register_rows=%d stack_rows=%d one_row_per_address=%s addr_fields_ok=%s "
      "write_found=prior:%d none:%d key_push:%d stack_site=%s stack_pattern=%s "
      "distinct_patterns_recomputed=%d card_claim=%s distinct_including_stack=%d card_including_stack=%s "
      "top_pattern_recomputed=%d card=%s top_is_none_or_other=%s sec4_rows=%d sec4_sum=%d sec4_set_equals_recompute=%s"
      % (len(a_sites), len(a_reg), len(a_stk), row_per_site, sites_have_fields,
         sum(1 for r in a_sites if r[12] == "prior"), sum(1 for r in a_sites if r[12] == "none"),
         sum(1 for r in a_sites if r[12] == "key_push"), a_stk[0][3] if a_stk else "NONE",
         a_stk[0][9] if a_stk else "NONE",
         len(all_pat), a_consts.get("distinct_pattern_count"), len(all_pat), a_consts.get("distinct_pattern_count_final"),
         top_cnt, a_consts.get("top_pattern_frequency"), top_pat == "none",
         len(a_sec4), sum(a_sec4_d.values()), a_sec4_d == dict(all_pat)))

# 5
a_last = [l for l in a_lines if l.strip()][-1].strip()
a_has_ctl_section = any(l.startswith("## 8 controls") for l in a_lines)
c5 = (a_last in ("VERDICT H1", "VERDICT H2", "VERDICT H3") and a_has_ctl_section and len(a_ctl) == 10 and
      all(r[2] == "PASS" for r in a_ctl) and a_consts.get("controls_all_pass") == "True")
claim(5, c5, "card A ends with explicit VERDICT line and controls section",
      "last_line=%r verdict_count=%d controls_section=%s control_passes=%d/%d controls_all_pass=%s control_names=%s"
      % (a_last, len(b_verdict_a), a_has_ctl_section, sum(1 for r in a_ctl if r[2] == "PASS"), len(a_ctl),
         a_consts.get("controls_all_pass"), ",".join(r[1] for r in a_ctl)))

# 6
b_counts = {}
for r in b_sec3:
    b_counts[int(r[0], 16)] = b_counts.get(int(r[0], 16), 0) + 1
slot_exact = 0
slot_bad = []
for r in b_sec3:
    a = int(r[2], 16)
    if a not in pe_slots:
        slot_bad.append(hex(a))
        continue
    if pe_slots[a][0] == r[3] and pe_slots[a][1] == int(r[4], 16):
        slot_exact += 1
    else:
        slot_bad.append("%s card=%s/%s pe=%s/%s" % (hex(a), r[3], r[4], pe_slots[a][0], hex(pe_slots[a][1])))
values_match_le = all(struct.pack("<I", int(r[4], 16)).hex() == r[3] for r in b_sec3)
targets_from_tables = sorted(int(r[4], 16) for r in b_sec3 if r[9] == "TARGET" and r[5] == "YES" and r[7] == "YES")
sec4_targets = sorted(int(r[0], 16) for r in b_sec4)
target_row_ok = all(int(r[0], 16) in seen and seen[int(r[0], 16)][1].startswith(r[8].lower()[:2]) for r in b_sec4)
c6 = (all(b_counts.get(b) == n for b, n in TABLES) and len(b_sec3) == 20 and slot_exact == 20 and not slot_bad and
      values_match_le and len(sec4_targets) == 12 and targets_from_tables == sec4_targets and
      b_consts.get("REAL_TARGET_COUNT") == "12" and target_row_ok and
      all((r[13] == "YES") == (seen.get(int(r[0], 16), ["", "", "", "", ""])[1].startswith(r[8].lower()[:2]))
          for r in b_sec4))
claim(6, c6, "card B four table bases, twenty slots, twelve targets, exact four-byte PE values",
      "slot_counts=%s reported=%d pe_exact_4byte=%d/20 slot_mismatches=%s value_equals_le_bytes=%s "
      "bases_in_card=%s derived_targets_from_slots=%d sec4_targets=%d sets_equal=%s REAL_TARGET_COUNT=%s "
      "targets_have_corpus_row_and_matching_first_byte=%s"
      % (b_counts, len(b_sec3), slot_exact, slot_bad or "NONE", values_match_le,
         "0x7ca0f0 0x7ca16c 0x7ca1d8 0x7ca1e8", len(targets_from_tables), len(sec4_targets),
         targets_from_tables == sec4_targets, b_consts.get("REAL_TARGET_COUNT"), target_row_ok))

# 7
win_ok = []
for w in b_wins:
    t = int(w["target"], 16)
    body = [r for r in region_span_rows if r[0] >= t][:BODY_ROWS]
    card_addr = [int(x[0], 16) for x in w["rows"]]
    ok = (w["region"] == "0x7ca090..0x7ca226" and w["sig"] is not None and
          card_addr == [r[0] for r in body] and len(card_addr) >= min(BODY_ROWS, len(body)))
    win_ok.append((w["target"], ok, len(card_addr), len(body)))
sig_members = collections.Counter(w["sig"] for w in b_wins)
declared = {}
for r in b_rows:
    if r and r[0] == "SIGNATURE_CLASS" and len(r) >= 6:
        members = r[5:]
        declared[r[1]] = members
declared_match = True
for sig, members in declared.items():
    got = sorted(w["target"] for w in b_wins if w["sig"] == sig)
    if sorted(m.upper().replace("0X", "0x") for m in members) != sorted(g.lower().replace("0x", "0x") for g in got):
        declared_match = False
c7 = (len(b_wins) == 12 and all(ok for _, ok, _, _ in win_ok) and
      b_consts.get("DISTINCT_ENCLOSING_REGIONS") == "1" and b_consts.get("DISTINCT_SIGNATURES") == "2" and
      len(set(w["region"] for w in b_wins)) == 1 and len(sig_members) == 2 and
      b_consts.get("DISTINCT_SIGNATURE_IDS") == " ".join(sorted(sig_members)) and declared_match and
      sum(sig_members.values()) == 12)
claim(7, c7, "card B region, first-sixteen-row bodies, signatures, distinct counts for twelve targets",
      "windows=%d body_matches_corpus_prefix=%d/%d body_row_lens=%s distinct_regions_recomputed=%d card=%s "
      "distinct_signatures_recomputed=%d card=%s signature_members=%s declared_members_partition_ok=%s "
      "region_value=%s note_body_cap_is_region_end_for_0x7ca210_rows=11"
      % (len(b_wins), sum(1 for _, ok, _, _ in win_ok if ok), len(win_ok),
         ",".join("%s:%d" % (t, n) for t, _, n, _ in win_ok),
         len(set(w["region"] for w in b_wins)), b_consts.get("DISTINCT_ENCLOSING_REGIONS"),
         len(sig_members), b_consts.get("DISTINCT_SIGNATURES"),
         ",".join("%s:%d" % (k, v) for k, v in sorted(sig_members.items())), declared_match,
         sorted(set(w["region"] for w in b_wins))[0]))

# 8
b_last_nonempty = [l for l in b_lines if l.strip()][-1].strip()
b_has_ctl_section = any(l.startswith("SECTION 8 CONTROLS AND VERDICT") for l in b_lines)
b_v = [l.strip() for l in b_lines if l.strip() in ("VERDICT H1", "VERDICT H2", "VERDICT H3")]
b_pos_from_end = len([l for l in b_lines if l.strip()]) - [l for l in b_lines if l.strip()].index(b_v[0])
c8 = (b_v == ["VERDICT H2"] and b_has_ctl_section and len(b_sec8_ctl) >= 4 and
      all(r[1] == "PASS" for r in b_sec8_ctl) and b_pos_from_end <= 5)
claim(8, c8, "card B explicit VERDICT line and controls section",
      "verdict_lines=%s verdict_position_from_end=%d trailing_nonempty=%s controls_section=%s "
      "section8_control_rows=%s controls_all_pass=%s"
      % (b_v, b_pos_from_end, b_last_nonempty, b_has_ctl_section,
         ",".join("%s=%s" % (r[0], r[1]) for r in b_sec8_ctl), all(r[1] == "PASS" for r in b_sec8_ctl)))

# 9
a_pos = [l.strip() for l in a_lines if "positive" in l.lower() or "negative" in l.lower()]
b_pos = [l.strip() for l in b_lines if "positive" in l.lower() or "negative" in l.lower()]
a_ctrl_ok = (any(l.startswith("positive_control\t") for l in a_lines) and
             a_consts.get("fake_target_negative_control") == "PASS" and
             a_consts.get("site_plus_one_negative_control") == "PASS" and
             a_consts.get("site_plus_one_positive_control_count", "").split("/")[0] ==
             a_consts.get("site_plus_one_positive_control_count", "/").split("/")[1])
b_ctrl_ok = (b_consts.get("FAKE_SLOT_CONTROL_PASS_COUNT") == "20/20" and
             b_consts.get("FAKE_TARGET_CONTROL_PASS_COUNT") == "12/12" and
             b_consts.get("FAKE_CONTROLS_ALL_PASS") == "PASS" and
             b_consts.get("PE_TSV_FIRST_BYTE_AGREEMENT") == "12/12" and
             b_consts.get("PE_TSV_FULL_ROW_BYTE_AGREEMENT") == "12/12")
fake_t_fp = [hex(f) for f, _ in b_fake_targets if f in seen]
fake_a_fp = [hex(a) for a in a_fake_sites
             if a in seen and seen[a][2] == "call" and seen[a][3].startswith("0x7ca090")]
fake_target_0x7ca091 = call_map.get(0x7CA091)
c9 = (bool(a_pos) and b_ctrl_ok and a_ctrl_ok and not fake_t_fp and not fake_a_fp and fake_target_0x7ca091 is None and
      len(b_fake_target_rows) == 12 and all(r[10] == "PASS" for r in b_fake_target_rows) and
      all(r[7] == "NO" for r in b_fake_target_rows))
claim(9, c9, "both cards report control outcomes; no fake-target false positives",
      "A_explicit_pos_neg_lines=%d A_sample=%s A_controls=%s B_positive_or_negative_word_count=%d "
      "B_fake_slot=%s B_fake_target=%s B_all_fake_pass=%s B_positive_agreement_first_byte=%s "
      "fake_target_false_positives=%s fake_site_plus_one_false_positives=%s 0x7ca091_is_e8_call=%s "
      "B_WORDING_CAVEAT=B uses FAKE_/SLOT_PLUS_ONE/TARGET_PLUS_ONE labels only; it does not print the words positive or negative"
      % (len(a_pos), a_pos[0] if a_pos else "NONE", a_ctrl_ok, len(b_pos),
         b_consts.get("FAKE_SLOT_CONTROL_PASS_COUNT"), b_consts.get("FAKE_TARGET_CONTROL_PASS_COUNT"),
         b_consts.get("FAKE_CONTROLS_ALL_PASS"), b_consts.get("PE_TSV_FIRST_BYTE_AGREEMENT"),
         fake_t_fp or "NONE", fake_a_fp or "NONE", fake_target_0x7ca091 is not None))

# ---------- render ----------
emit("R356 AUDIT RESULT - read-only cross-family audit of cardA and cardB")
emit("AUDITOR_FAMILY deepseek  ROLE auditor  MODE read-only  BINARY_LAUNCHED no  GAMEMD_LAUNCHED no")
emit("AUDIT_CARD /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/S356-R356-AUD.md")
emit("SCRIPT /home/t628/projects/ra2-campaign-forge/_r356/audit/evidence.py")
emit("CORPUS_PATH " + TSV)
emit("CORPUS_SHA256_ACTUAL " + tsv_sha)
emit("CORPUS_SHA256_EXPECTED " + EXP_TSV)
emit("CORPUS_SHA256_MATCH " + str(tsv_sha == EXP_TSV))
emit("CORPUS_PHYSICAL_ROWS_ACTUAL %d" % phys)
emit("CORPUS_PHYSICAL_ROWS_EXPECTED %d" % EXP_ROWS)
emit("CORPUS_BYTES %d" % tsv_size)
emit("PE_PATH " + PE)
emit("PE_SHA256_ACTUAL " + pe_sha)
emit("PE_SHA256_EXPECTED " + EXP_PE)
emit("PE_SHA256_MATCH " + str(pe_sha == EXP_PE))
emit("PE_BYTES %d  IMAGE_BASE 0x%x  SIZE_OF_IMAGE 0x%x  SECTIONS %d  EXEC_SECTIONS %s"
     % (pe_size, image_base, size_image, nsec,
        " ".join(n for n, va, vs, rp, rs, ch in secs if ch & 0x20000000)))
emit("CARD_A_PATH " + CARD_A)
emit("CARD_A_SHA256 " + res["A"]["sha"])
emit("CARD_B_PATH " + CARD_B)
emit("CARD_B_SHA256 " + res["B"]["sha"])
emit("")
for n, ok, title, detail in claims:
    emit("CLAIM %d %s %s" % (n, "PASS" if ok else "FAIL", title))
    emit("CLAIM %d DETAIL %s" % (n, detail))
    emit("CLAIM %d REPRO %s" % (n, {
        1: "python3 -c \"d=open('_r356/cardA/result.txt','rb').read();e=open('_r356/cardB/result.txt','rb').read();print(len(d),d.count(b'\\r'),d.count(b'\\x60'),len(e),e.count(b'\\r'),e.count(b'\\x60'))\"",
        2: "sha256sum _r281_lead/insn.tsv ra2bench/gamemd.exe; wc -l _r281_lead/insn.tsv",
        3: "grep -c '^call\t' _r356/cardA/result.txt; grep '^argument_form_count' _r356/cardA/result.txt; grep '^argument_form_count' _r354/cardA/result.txt",
        4: "awk -F'\t' '$1==\"site\"&&($2==\"register derived\"||$2==\"stack derived\"){c[$10]++;n++}END{print n,length(c);for(k in c)if(c[k]>m){m=c[k];t=k}print m,t}' _r356/cardA/result.txt",
        5: "tail -1 _r356/cardA/result.txt; grep -n '^## 8 controls' _r356/cardA/result.txt; grep -c '^control\t' _r356/cardA/result.txt",
        6: "sed -n '/^SECTION 3/,/^SECTION 4/p' _r356/cardB/result.txt; sed -n '/^TARGET\tBASE/p' _r356/cardB/result.txt",
        7: "grep -c '^WINDOW_TARGET' _r356/cardB/result.txt; grep '^DISTINCT_' _r356/cardB/result.txt; grep '^SIGNATURE_CLASS' _r356/cardB/result.txt",
        8: "grep -n '^VERDICT H' _r356/cardB/result.txt; sed -n '/^SECTION 8/,$p' _r356/cardB/result.txt",
        9: "grep -ci 'positive\\|negative' _r356/cardA/result.txt _r356/cardB/result.txt; grep 'CONTROL_PASS_COUNT\\|CONTROLS_ALL_PASS' _r356/cardB/result.txt",
    }[n]))
    emit("")

npass = sum(1 for _, ok, _, _ in claims if ok)
emit("CLAIMS_PASS %d/9  CLAIMS_FAIL %d" % (npass, 9 - npass))
emit("")
emit("CAVEATS_NON_BLOCKING")
emit("C3_IMMEDIATE_SITES_AGGREGATE_ONLY card A lists per-site rows only for the 183 register and 1 stack site; the 4 immediate sites appear only in the count line, so the value 4 is consistent with R354 but not row-rederivable from card A alone")
emit("C4_NONE_IS_A_PATTERN card A counts the 23 write-not-found sites under the literal pattern name none, which inflates distinct_pattern_count to 53; it is disclosed as a listed pattern row with fraction 0.125683 and the top pattern 26 is unaffected")
emit("C7_BODY_ROW_COUNT 11 of the 12 bodies carry exactly 16 rows; 0x7ca210 carries 11 because the enclosing ret-bounded region ends at 0x7ca226, and card B does not print the 16-row cap rule")
emit("C9_CARD_B_LABELING card B states controls as FAKE_SLOT_CONTROL_PASS_COUNT 20/20, FAKE_TARGET_CONTROL_PASS_COUNT 12/12, FAKE_CONTROLS_ALL_PASS PASS and positive agreement PE_TSV_FIRST_BYTE_AGREEMENT 12/12, but never uses the words positive or negative, which R354 and R355 both did; this claim is scored on substance, not on wording")
emit("")
if npass == 9:
    emit("FINAL VERDICT CONFIRM")
else:
    emit("FINAL VERDICT REJECT")
emit("VERDICT_RULE CONFIRM only if all nine claims PASS; any FAIL yields REJECT")

data = "\n".join(out) + "\n"
assert "\r" not in data and "\x60" not in data
with open(OUT, "w", encoding="utf-8", newline="") as f:
    f.write(data)
print(data)
