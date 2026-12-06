import hashlib
import os
import re
import sys

ROOT = os.getcwd()
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUTDIR = os.path.join(ROOT, "_r323r", "cardA")
os.makedirs(OUTDIR, exist_ok=True)
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

LO = 0x7c91d0
HI = 0x7c92d0
FIRST_RET_EXPECT = 0x7c9229
RET_A = 0x7c9258
RET_B = 0x7c92cd
IMAGE_BASE = 0x400000

EXPECT = {
    "TSV": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "PE": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "SYMBOLS": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

lines = []


def emit(text=""):
    lines.append(str(text))


def hx(v):
    return "0x%x" % v


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


script_sha = sha256_file(os.path.abspath(__file__))

emit("R323R CARD A EVIDENCE REPORT")
emit("script=" + os.path.abspath(__file__))
emit("script_sha256=" + script_sha)
emit("")

# --- hash asserts -----------------------------------------------------------
actual_hash = {}
for label, path in (("TSV", TSV), ("PE", PE), ("SYMBOLS", SYM)):
    actual_hash[label] = sha256_file(path)
    ok = actual_hash[label] == EXPECT[label]
    emit("HASH_CHECK label=" + label + " actual=" + actual_hash[label] + " expected=" + EXPECT[label] + " status=" + ("PASS" if ok else "FAIL"))
emit("tsv_sha256=" + actual_hash["TSV"])
emit("pe_sha256=" + actual_hash["PE"])
emit("symbols_sha256=" + actual_hash["SYMBOLS"])
emit("")

# --- single streaming parse of TSV, with TSV hash computed in the same pass -
h = hashlib.sha256()
rows = {}
total_rows = 0
malformed = 0
dupes = 0
with open(TSV, "rb") as f:
    for raw in f:
        h.update(raw)
        total_rows += 1
        try:
            text = raw.decode("utf-8").rstrip("\n").rstrip("\r")
        except UnicodeDecodeError:
            malformed += 1
            continue
        parts = text.split("\t")
        if len(parts) != 4:
            malformed += 1
            continue
        try:
            addr = int(parts[0], 16)
            bytes.fromhex(parts[1])
        except ValueError:
            malformed += 1
            continue
        if addr in rows:
            dupes += 1
        rows[addr] = (parts[0], parts[1].lower(), parts[2], parts[3])

emit("TSV_STREAM total_rows=%d stored_rows=%d malformed_rows=%d duplicate_addresses=%d" % (total_rows, len(rows), malformed, dupes))
emit("TSV_HASH_FROM_STREAM sha256=" + h.hexdigest() + " status=" + ("PASS" if h.hexdigest() == EXPECT["TSV"] else "FAIL"))
all_addrs = list(rows.keys())
sorted_ok = all_addrs == sorted(all_addrs)
emit("TSV_SORTED_BY_ADDRESS status=" + ("PASS" if sorted_ok else "FAIL"))
emit("")

# --- window and rets --------------------------------------------------------
win_addrs = [a for a in sorted(rows) if LO <= a <= HI]
win = {a: rows[a] for a in win_addrs}
ret_addrs = [a for a in win_addrs if win[a][2] in ("ret", "retn")]
first_ret = ret_addrs[0] if ret_addrs else None
later_rets = [a for a in ret_addrs if first_ret is not None and a > first_ret]
emit("WINDOW lo=%s hi=%s rows=%d" % (hx(LO), hx(HI), len(win_addrs)))
emit("RET_ROWS_IN_WINDOW count=%d addrs=%s" % (len(ret_addrs), ",".join(hx(a) for a in ret_addrs)))
emit("FIRST_RET actual=%s expected=%s status=%s" % (hx(first_ret) if first_ret is not None else "NONE", hx(FIRST_RET_EXPECT), "PASS" if first_ret == FIRST_RET_EXPECT else "FAIL"))
emit("LATER_RETS count=%d addrs=%s" % (len(later_rets), ",".join(hx(a) for a in later_rets)))
emit("LATER_RET_A_PRESENT status=" + ("PASS" if RET_A in ret_addrs else "FAIL"))
emit("LATER_RET_B_PRESENT status=" + ("PASS" if RET_B in ret_addrs else "FAIL"))
emit("")

# --- jump rows --------------------------------------------------------------
bare_hex = re.compile(r"^0x[0-9a-fA-F]+$")
jumps = []
for a in win_addrs:
    rec = win[a]
    mnem = rec[2]
    operand = rec[3].strip()
    if not mnem.startswith("j"):
        continue
    if not bare_hex.fullmatch(operand):
        continue
    target = int(operand, 16)
    if LO <= target <= HI:
        jumps.append((a, rec[1], mnem, operand, target))

post_jumps = [j for j in jumps if first_ret is not None and j[0] > first_ret]
post_targets = sorted(set(j[4] for j in post_jumps))
emit("JUMP_ROWS_ALL_IN_WINDOW count=%d" % len(jumps))
for site, b, mnem, operand, target in jumps:
    emit("JUMP_ALL site=%s bytes=%s mnemonic=%s operand=%s target=%s target_decoded=%s" % (hx(site), b, mnem, operand, hx(target), "yes" if target in win else "no"))
emit("JUMP_ROWS_AFTER_FIRST_RET count=%d expected=17 status=%s" % (len(post_jumps), "PASS" if len(post_jumps) == 17 else "FAIL"))
emit("DISTINCT_POST_RET_TARGETS count=%d expected=13 status=%s" % (len(post_targets), "PASS" if len(post_targets) == 13 else "FAIL"))
for site, b, mnem, operand, target in post_jumps:
    emit("JUMP_POST site=%s bytes=%s mnemonic=%s operand=%s target=%s target_decoded=%s" % (hx(site), b, mnem, operand, hx(target), "yes" if target in win else "no"))
emit("POST_RET_TARGET_LIST addrs=%s" % ",".join(hx(t) for t in post_targets))
undecoded_targets = sorted(set(j[4] for j in jumps if j[4] not in win))
emit("JUMP_TARGETS_NOT_DECODED count=%d addrs=%s" % (len(undecoded_targets), ",".join(hx(t) for t in undecoded_targets)))
emit("")

# --- undirected weak components ---------------------------------------------
parent = {a: a for a in win_addrs}


def find(x):
    while parent[x] != x:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x


def union(x, y):
    rx, ry = find(x), find(y)
    if rx != ry:
        parent[ry] = rx


edges = []
for site, b, mnem, operand, target in jumps:
    if target in win:
        edges.append((site, target))
        union(site, target)

groups = {}
for a in win_addrs:
    groups.setdefault(find(a), []).append(a)
components = [sorted(v) for v in groups.values()]
components.sort(key=lambda c: c[0])
all_targets = sorted(set(j[4] for j in jumps))
emit("GRAPH nodes=%d edges=%d components=%d" % (len(win_addrs), len(edges), len(components)))
selected_components = []
for idx, comp in enumerate(components):
    cset = set(comp)
    contained_targets = sorted(cset & set(all_targets))
    contained_post = sorted(cset & set(post_targets))
    contained_rets = sorted(cset & set(ret_addrs))
    if contained_rets or contained_targets:
        selected_components.append((idx, comp, contained_targets, contained_post, contained_rets))
        emit("COMPONENT index=%d members=%d member_addrs=%s" % (idx, len(comp), ",".join(hx(a) for a in comp)))
        emit("COMPONENT_DETAIL index=%d jump_targets=%s post_ret_targets=%s rets=%s" % (idx, ",".join(hx(a) for a in contained_targets), ",".join(hx(a) for a in contained_post), ",".join(hx(a) for a in contained_rets)))

candidate = None
for idx, comp, contained_targets, contained_post, contained_rets in selected_components:
    cset = set(comp)
    if RET_A in cset and RET_B in cset and (cset & set(post_targets)):
        candidate = (idx, comp, contained_post, contained_rets)
        break
emit("CANDIDATE_COMPONENT status=" + ("FOUND" if candidate else "NONE"))
if candidate:
    emit("CANDIDATE index=%d post_ret_targets=%s rets=%s" % (candidate[0], ",".join(hx(a) for a in candidate[2]), ",".join(hx(a) for a in candidate[3])))
emit("")

# --- forward walks from post-ret destinations -------------------------------
pos = {a: i for i, a in enumerate(win_addrs)}
emit("FORWARD_WALKS bound_rows=64")
for t in post_targets:
    if t not in win:
        emit("WALK target=%s status=NO_EXACT_DECODED_ROW" % hx(t))
        continue
    start_i = pos[t]
    end = None
    count = 0
    for j in range(start_i, min(start_i + 64, len(win_addrs))):
        a = win_addrs[j]
        count += 1
        if win[a][2] in ("ret", "retn"):
            end = a
            break
    if end is None:
        emit("WALK target=%s status=UNBOUNDED rows_scanned=%d" % (hx(t), count))
    else:
        emit("WALK target=%s status=BOUNDED end_ret=%s rows=%d" % (hx(t), hx(end), count))
unbounded_walks = [t for t in post_targets if t in win and all(win[a][2] not in ("ret", "retn") for a in win_addrs[pos[t]:min(pos[t] + 64, len(win_addrs))])]
emit("UNBOUNDED_WALK_COUNT count=%d addrs=%s" % (len(unbounded_walks), ",".join(hx(t) for t in unbounded_walks)))
emit("")

# --- PE byte cross-check -----------------------------------------------------
check_addresses = sorted(set([j[0] for j in jumps] + ret_addrs))
mismatches = []
with open(PE, "rb") as pf:
    for a in check_addresses:
        pf.seek(a - IMAGE_BASE)
        disk = pf.read(5)
        tsv_b = bytes.fromhex(win[a][1])
        n = min(len(tsv_b), 5)
        if tsv_b[:n] != disk[:n]:
            mismatches.append(a)
            emit("PE_MISMATCH addr=%s tsv=%s disk=%s" % (hx(a), tsv_b[:n].hex(), disk[:n].hex()))
emit("PE_CROSSCHECK addresses=%d mismatches=%d status=%s" % (len(check_addresses), len(mismatches), "PASS" if not mismatches else "FAIL"))
emit("")

# --- controls ---------------------------------------------------------------
control_results = []
row_7c91d0 = rows.get(0x7c91d0)
pos_a = False
if row_7c91d0:
    prefix = bytearray()
    a = 0x7c91d0
    while a in rows and len(prefix) < 12:
        insn_bytes = bytes.fromhex(rows[a][1])
        prefix.extend(insn_bytes)
        a += len(insn_bytes)
    pos_a = bytes(prefix[:12]).hex() == "8b4c240c5785c9747a56538b"
control_results.append(("POSITIVE_A", pos_a, "row_0x7c91d0_bytes_prefix_8b4c240c5785c9747a56538b"))

p = {1: 1, 2: 2, 3: 3}


def ffind(x):
    while p[x] != x:
        p[x] = p[p[x]]
        x = p[x]
    return x


def uunion(x, y):
    rx, ry = ffind(x), ffind(y)
    if rx != ry:
        p[ry] = rx


uunion(1, 2)
uunion(2, 3)
pos_b = len({ffind(1), ffind(2), ffind(3)}) == 1
control_results.append(("POSITIVE_B", pos_b, "synthetic_edges_1_2_2_3_one_component"))

neg_a = 0x7c91d1 not in rows
control_results.append(("NEGATIVE_A", neg_a, "fake_addr_0x7c91d1_no_exact_row"))

call_edges = [e for e in edges if win[e[0]][2].startswith("call") or win[e[0]][1].startswith("e8")]
neg_b = len(call_edges) == 0
control_results.append(("NEGATIVE_B", neg_b, "call_edges_count=%d" % len(call_edges)))

for name, ok, detail in control_results:
    emit("CONTROL name=%s status=%s detail=%s" % (name, "PASS" if ok else "FAIL", detail))
emit("CONTROL_TOTAL count=%d passed=%d failed=%d status=%s" % (len(control_results), sum(1 for _, ok, _ in control_results if ok), sum(1 for _, ok, _ in control_results if not ok), "PASS" if all(ok for _, ok, _ in control_results) else "FAIL"))
emit("")

# --- verdict ----------------------------------------------------------------
verdict = "H1" if candidate else "H2"
emit("VERDICT " + verdict)
if verdict == "H1":
    emit("VERDICT_GROUND component_index=%d contains_rets=%s contains_post_ret_targets=%s" % (candidate[0], ",".join(hx(a) for a in candidate[3]), ",".join(hx(a) for a in candidate[2])))
else:
    emit("VERDICT_GROUND no_component_contains_both_%s_and_%s_with_any_post_ret_destination" % (hx(RET_A), hx(RET_B)))
emit("SCOPE_NOTE static_decoded_rows_only_no_runtime_values_no_dynamic_dispatch_no_field_semantics_no_object_identity")
emit("")

pre_text = "\n".join(lines) + "\n"
cr_count = pre_text.count("\r")
bt_count = pre_text.count(chr(96))
emit("REPORT_CR_COUNT=%d REPORT_BACKTICK_COUNT=%d" % (cr_count, bt_count))
final_text = "\n".join(lines) + "\n"

with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write(final_text)

summary_lines = [
    "R323R Card A summary",
    "",
    "Task id: R323R-CARD-A",
    "TSV rows: %d; malformed: %d; window rows: %d" % (total_rows, malformed, len(win_addrs)),
    "First ret: %s; later rets: %s" % (hx(first_ret) if first_ret else "NONE", ",".join(hx(a) for a in later_rets)),
    "Post-first-ret jump rows: %d; distinct destinations: %d" % (len(post_jumps), len(post_targets)),
    "Window graph nodes: %d; edges: %d; components: %d" % (len(win_addrs), len(edges), len(components)),
    "Components with ret or jump target: %d" % len(selected_components),
    "Candidate component containing both later rets and a post-ret destination: %s" % ("index %d" % candidate[0] if candidate else "none"),
    "Controls: %d total, %d passed, %d failed" % (len(control_results), sum(1 for _, ok, _ in control_results if ok), sum(1 for _, ok, _ in control_results if not ok)),
    "Verdict: " + verdict,
    "Report: " + RESULT,
    "Script sha256: " + script_sha,
    "TSV sha256: " + actual_hash["TSV"],
    "PE sha256: " + actual_hash["PE"],
    "Symbols sha256: " + actual_hash["SYMBOLS"],
    "",
]
summary_text = "\n".join(summary_lines)
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write(summary_text)

sys.stdout.write(final_text)
