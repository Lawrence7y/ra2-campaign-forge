#!/usr/bin/env python3
# R323AC Card B evidence generator: one streaming pass, bounded body list.
# No backtick character is used anywhere in this file or its output.
import hashlib
import os
import re
import struct
from collections import Counter

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEP = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r323/ac/cardB/result.txt")
START, END = 0x66D527, 0x671E8B
WRITER = 0x66D547
TAILS = (0x66FE06, 0x66FE0C, 0x66FE26)
FAKES = (0x66D548, 0x66FE07, 0x66FE27)
EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
WRITE_MNEMONICS = {"mov", "lea", "xor", "add", "sub", "and", "or", "pop",
                   "inc", "dec", "neg", "not", "imul"}
BT = chr(96)


def hx(x):
    return "0x%x" % x


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def first_operand(ops):
    depth = 0
    for i, ch in enumerate(ops):
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        elif ch == "," and depth == 0:
            return ops[:i].strip()
    return ops.strip()


def direct_target(ops):
    s = ops.strip()
    m = re.fullmatch(r"(0[xX])?([0-9a-fA-F]+)", s)
    if not m:
        return None
    try:
        return int(m.group(2), 16)
    except ValueError:
        return None


def kind_of(m):
    ml = m.lower()
    if ml.startswith("ret"):
        return "ret"
    if ml == "jmp":
        return "jmp"
    if ml.startswith("j") or ml.startswith("loop"):
        return "jcc"
    if ml.startswith("call"):
        return "call"
    if ml in ("ud2", "hlt", "int3"):
        return "trap"
    return "seq"


lines = []


def emit(s=""):
    lines.append(str(s))


def row_str(r):
    if r is None:
        return "MISSING"
    return "addr=%s bytes=%s mnemonic=%s operands=%s tsv_index=%d body_index=%d" % (
        hx(r[0]), r[1], r[2], r[3], r[4], pos.get(r[0], -1))


tsv_sha = sha256(TSV)
pe_sha = sha256(PEP)

# Single streaming pass over the whole corpus.
body = []
total_rows = 0
fake_counts = dict((a, 0) for a in FAKES)
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for idx, line in enumerate(f):
        total_rows += 1
        s = line.rstrip("\n").rstrip("\r")
        if not s:
            continue
        p = s.split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0].strip(), 16)
        except ValueError:
            continue
        if a in fake_counts:
            fake_counts[a] += 1
        if START <= a <= END:
            body.append((a, p[1].strip(), p[2].strip(), p[3].strip(), idx))

by_addr = {}
dups = []
for r in body:
    if r[0] in by_addr:
        dups.append(r[0])
    else:
        by_addr[r[0]] = r
pos = dict((r[0], i) for i, r in enumerate(body))

emit("=== R323AC CARDB EVIDENCE ===")
emit("SECTION 1 BOUNDARIES AND ROW INDICES")
emit("body_start_requested=%s body_end_requested=%s" % (hx(START), hx(END)))
emit("body_start_row: " + row_str(by_addr.get(START)))
emit("body_end_row: " + row_str(by_addr.get(END)))
emit("first_8_rows_after_start:")
for r in body[pos[START] + 1: pos[START] + 9]:
    emit("  " + row_str(r))
emit("last_8_rows_before_end:")
for r in body[pos[END] - 8: pos[END]]:
    emit("  " + row_str(r))
emit("total_tsv_rows_streamed=%d expected=%d match=%s" % (
    total_rows, EXPECT_ROWS, total_rows == EXPECT_ROWS))
emit("strict_body_rows_inclusive=%d" % len(body))
emit("duplicate_body_addresses=%d" % len(dups))
for a in (WRITER,) + TAILS:
    emit("row_index_%s: " % hx(a) + row_str(by_addr.get(a)))

emit("")
emit("SECTION 2 ESI WRITES IN BODY")
esi_writes = [r for r in body
              if first_operand(r[3]) == "esi" and r[2].lower() in WRITE_MNEMONICS]
emit("esi_write_rows_count=%d" % len(esi_writes))
for r in esi_writes:
    emit("  " + row_str(r))
other_first_esi = [r for r in body
                   if first_operand(r[3]) == "esi" and r[2].lower() not in WRITE_MNEMONICS]
emit("other_rows_with_first_operand_esi_count=%d" % len(other_first_esi))
for r in other_first_esi[:100]:
    emit("  " + row_str(r))
if len(other_first_esi) > 100:
    emit("  truncated after 100 rows")
esi_mentions = [r for r in body if re.search(r"\besi\b", r[3])]
mc = Counter(r[2].lower() for r in esi_mentions)
emit("esi_mention_rows_total=%d" % len(esi_mentions))
emit("esi_mention_mnemonic_counts=%s" % ", ".join(
    "%s:%d" % (k, v) for k, v in sorted(mc.items())))
implicit = [r for r in body if r[2].lower() in
            ("lodsb", "lodsw", "lodsd", "lodsq", "movsd")]
emit("implicit_esi_writer_candidates_count=%d" % len(implicit))
for r in implicit[:50]:
    emit("  " + row_str(r))
if len(implicit) > 50:
    emit("  truncated after 50 rows")

emit("")
emit("SECTION 3 BASIC BLOCK CFG AND DOMINANCE")
start_kind = kind_of(by_addr[START][2])
if start_kind == "ret":
    entry_addr = body[pos[START] + 1][0]
    entry_note = "leading boundary row is ret, entry is next decoded row"
else:
    entry_addr = START
    entry_note = "entry is body start row"
emit("entry_addr=%s note=%s" % (hx(entry_addr), entry_note))

leaders = set([entry_addr])
for i, r in enumerate(body):
    k = kind_of(r[2])
    if k in ("jmp", "jcc", "call", "ret"):
        if i + 1 < len(body):
            leaders.add(body[i + 1][0])
    if k in ("jmp", "jcc"):
        t = direct_target(r[3])
        if t is not None and t in pos:
            leaders.add(t)

call_in_targets = []
for r in body:
    if kind_of(r[2]) == "call":
        t = direct_target(r[3])
        if t is not None and START <= t <= END and t in pos:
            call_in_targets.append((r[0], t))
emit("direct_calls_with_target_inside_body_count=%d" % len(call_in_targets))
for a, t in call_in_targets[:50]:
    emit("  call_at=%s target=%s" % (hx(a), hx(t)))
if len(call_in_targets) > 50:
    emit("  truncated after 50 rows")

leader_pos = sorted(pos[a] for a in leaders if a in pos)
blocks = []
for j, lp in enumerate(leader_pos):
    ep = leader_pos[j + 1] - 1 if j + 1 < len(leader_pos) else len(body) - 1
    blocks.append((lp, ep))
block_of_pos = {}
for bi, (lp, ep) in enumerate(blocks):
    for p in range(lp, ep + 1):
        block_of_pos[p] = bi
block_start = [body[lp][0] for lp, ep in blocks]
block_end = [body[ep][0] for lp, ep in blocks]

edges = set()
exit_edges = []
for bi, (lp, ep) in enumerate(blocks):
    r = body[ep]
    k = kind_of(r[2])
    a = r[0]
    if k in ("ret", "trap"):
        continue
    if k == "jmp":
        t = direct_target(r[3])
        if t is None:
            continue
        if t in pos:
            edges.add((bi, block_of_pos[pos[t]], "jmp_direct"))
        else:
            exit_edges.append((a, t, "jmp_exit"))
    elif k == "jcc":
        t = direct_target(r[3])
        if t is None:
            pass
        elif t in pos:
            edges.add((bi, block_of_pos[pos[t]], "jcc_taken"))
        else:
            exit_edges.append((a, t, "jcc_exit_out"))
        if ep + 1 < len(body):
            edges.add((bi, block_of_pos[ep + 1], "jcc_fallthrough"))
        else:
            exit_edges.append((a, None, "jcc_fallthrough_out"))
    elif k == "call":
        if ep + 1 < len(body):
            edges.add((bi, block_of_pos[ep + 1], "call_return_fallthrough"))
        else:
            exit_edges.append((a, None, "call_fallthrough_out"))
    else:
        if ep + 1 < len(body):
            edges.add((bi, block_of_pos[ep + 1], "fallthrough"))
        else:
            exit_edges.append((a, None, "fallthrough_out"))

adj = {}
for s, d, k in edges:
    adj.setdefault(s, set()).add(d)
entry_bi = block_of_pos[pos[entry_addr]]
reach = set()
stack = [entry_bi]
while stack:
    b = stack.pop()
    if b in reach:
        continue
    reach.add(b)
    for d in adj.get(b, ()):
        if d not in reach:
            stack.append(d)

dom = dict((b, set(reach)) for b in reach)
dom[entry_bi] = set([entry_bi])
changed = True
while changed:
    changed = False
    for b in sorted(reach):
        if b == entry_bi:
            continue
        preds = [s for s, d, k in edges if d == b and s in reach]
        if preds:
            inter = set(reach)
            for p in preds:
                inter &= dom[p]
            new = inter | set([b])
        else:
            new = set([b])
        if new != dom[b]:
            dom[b] = new
            changed = True

emit("block_count=%d" % len(blocks))
emit("edge_count=%d" % len(edges))
emit("reachable_block_count=%d" % len(reach))
emit("exit_edge_count=%d" % len(exit_edges))
writer_bi = block_of_pos[pos[WRITER]]
emit("writer_block_index=%d start=%s end=%s reachable=%s" % (
    writer_bi, hx(block_start[writer_bi]), hx(block_end[writer_bi]),
    writer_bi in reach))
for a in TAILS:
    bi = block_of_pos[pos[a]]
    preds = sorted(set(s for s, d, k in edges if d == bi))
    dset = dom.get(bi, set())
    emit("TAIL %s block_index=%d block_start=%s block_end=%s reachable=%s" % (
        hx(a), bi, hx(block_start[bi]), hx(block_end[bi]), bi in reach))
    emit("  incoming_edges_total=%d" % len(preds))
    for p in preds:
        emit("  incoming_from_block_index=%d start=%s reachable=%s writer_dominates_pred=%s" % (
            p, hx(block_start[p]), p in reach,
            writer_bi in dom.get(p, set())))
    emit("  dominator_set_size=%d" % len(dset))
    emit("  dominator_set=%s" % ",".join(hx(x) for x in sorted(dset)))
    emit("  writer_in_dominator_set=%s" % (writer_bi in dset))
emit("all_three_tail_blocks_dominated_by_writer=%s" % all(
    writer_bi in dom.get(block_of_pos[pos[a]], set()) for a in TAILS))

emit("")
emit("SECTION 4 INDIRECT BRANCHES")
all_indirect = [r for r in body
                if kind_of(r[2]) in ("jmp", "call") and direct_target(r[3]) is None]
emit("indirect_call_jmp_rows_total=%d" % len(all_indirect))
for r in all_indirect:
    emit("  " + row_str(r))
n_jmp = sum(1 for r in all_indirect if kind_of(r[2]) == "jmp")
n_call = sum(1 for r in all_indirect if kind_of(r[2]) == "call")
emit("indirect_jmp_count=%d indirect_call_count=%d" % (n_jmp, n_call))
if n_jmp == 0:
    emit("unresolved_indirect_edge_bypass_possible=NO: no indirect jmp rows; indirect calls are modeled as returning to fallthrough")
else:
    emit("unresolved_indirect_edge_bypass_possible=UNDECIDABLE_FROM_DECODED_ROWS: indirect jmp rows present")

emit("")
emit("SECTION 5 PE ANCHORS")
pe = pefile.PE(PEP, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
emit("image_base=%s" % hx(base))
with open(PEP, "rb") as pf:
    for a in (WRITER,) + TAILS:
        rva = a - base
        off = pe.get_offset_from_rva(rva)
        pf.seek(off)
        data = pf.read(64)
        d0 = struct.unpack_from("<I", data, 0)[0]
        r = by_addr.get(a)
        tsv_b = r[1].lower().replace(" ", "") if r else ""
        pe_pref = data[:len(tsv_b) // 2].hex()
        emit("anchor_%s rva=%s file_offset=%s bytes64=%s dword0=0x%08x tsv_bytes=%s pe_prefix=%s match=%s" % (
            hx(a), hx(rva), hx(off), data.hex(), d0, tsv_b, pe_pref,
            r is not None and tsv_b == pe_pref))
pe.close()

emit("")
emit("SECTION 6 CONTROLS")
r = by_addr.get(WRITER)
p1 = (r is not None and r[1].lower() == "8bf1" and r[2].lower() == "mov"
      and first_operand(r[3]) == "esi")
emit("POSITIVE_P1_writer_8bf1=%s row=%s" % ("PASS" if p1 else "FAIL", row_str(r)))
r6 = by_addr.get(0x66FE06)
p2lit = r6 is not None and "[esi + 0x13e8]" in r6[3].lower()
p2obs = (r6 is not None and "dword ptr [esi + 0x13ec]" in r6[3].lower()
         and r6[2].lower() == "mov")
emit("POSITIVE_P2_literal_66fe06_read_esi_13e8=%s row=%s" % (
    "PASS" if p2lit else "FAIL", row_str(r6)))
emit("POSITIVE_P2b_exact_row_66fe06_reads_esi_13ec=%s" % ("PASS" if p2obs else "FAIL"))
r26 = by_addr.get(0x66FE26)
p3 = (r26 is not None and "[esi + 0x13e8]" in r26[3].lower()
      and r26[2].lower().startswith("fstp"))
emit("POSITIVE_P3_66fe26_writes_esi_13e8=%s row=%s" % ("PASS" if p3 else "FAIL", row_str(r26)))
for a in FAKES:
    c = fake_counts[a]
    emit("NEGATIVE_%s_exact_rows=%d %s" % (hx(a), c, "PASS" if c == 0 else "FAIL"))
emit("CARD_CONTROL_NOTE: card states 66fe06 reads [esi+0x13e8]; decoded row reads [esi+0x13ec]; 66fe0c and 66fe26 use [esi+0x13e8]. Literal P2 fails, exact-row P2b passes.")

emit("")
emit("SECTION 7 HASHES AND FILE INTEGRITY")
emit("corpus_sha256=%s expected=%s match=%s" % (
    tsv_sha, EXPECT_TSV_SHA, tsv_sha == EXPECT_TSV_SHA))
emit("corpus_row_count=%d expected=%d match=%s" % (
    total_rows, EXPECT_ROWS, total_rows == EXPECT_ROWS))
emit("pe_sha256=%s expected=%s match=%s" % (
    pe_sha, EXPECT_PE_SHA, pe_sha == EXPECT_PE_SHA))
base_text = "\n".join(lines) + "\n"
cr_count = base_text.count("\r")
bt_count = base_text.count(BT)
emit("output_cr_bytes=%d" % cr_count)
emit("output_backtick_bytes=%d" % bt_count)
emit("controls_zero_cr_zero_backtick=%s" % (cr_count == 0 and bt_count == 0))
final_text = "\n".join(lines) + "\n"
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(final_text)
raw = open(OUT, "rb").read()
assert b"\r" not in raw and BT.encode() not in raw
print("wrote %s bytes=%d lines=%d" % (OUT, len(raw), len(lines)))
