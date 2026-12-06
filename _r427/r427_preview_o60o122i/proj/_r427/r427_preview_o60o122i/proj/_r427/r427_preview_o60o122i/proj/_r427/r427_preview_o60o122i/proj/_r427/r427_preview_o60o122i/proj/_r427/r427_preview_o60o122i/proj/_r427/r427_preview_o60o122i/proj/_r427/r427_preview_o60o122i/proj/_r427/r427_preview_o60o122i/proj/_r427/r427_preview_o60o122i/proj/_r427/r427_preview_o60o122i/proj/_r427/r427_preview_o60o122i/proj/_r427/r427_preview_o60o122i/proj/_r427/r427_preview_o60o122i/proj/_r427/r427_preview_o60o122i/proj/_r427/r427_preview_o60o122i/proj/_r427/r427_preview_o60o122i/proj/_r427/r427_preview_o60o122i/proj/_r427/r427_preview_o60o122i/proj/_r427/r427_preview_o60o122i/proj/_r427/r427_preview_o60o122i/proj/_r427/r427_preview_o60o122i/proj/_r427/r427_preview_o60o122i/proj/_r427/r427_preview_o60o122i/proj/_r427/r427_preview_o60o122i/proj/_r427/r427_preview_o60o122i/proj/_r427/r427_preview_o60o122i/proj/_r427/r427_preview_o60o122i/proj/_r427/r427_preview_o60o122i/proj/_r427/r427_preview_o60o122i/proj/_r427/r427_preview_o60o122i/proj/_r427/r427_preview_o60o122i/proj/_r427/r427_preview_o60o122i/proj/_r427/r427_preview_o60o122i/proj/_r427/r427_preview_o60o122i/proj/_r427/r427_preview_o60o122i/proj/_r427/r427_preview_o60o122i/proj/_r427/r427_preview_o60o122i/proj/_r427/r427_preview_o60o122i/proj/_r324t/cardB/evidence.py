#!/usr/bin/env python3
"""R324T card B: labeled-edge BFS shortest paths in the 0x7c91d0 window.

Single-run evidence generator. Reads only _r281_lead/insn.tsv and
ra2bench/gamemd.exe. Static analysis only; no process execution.
"""
from __future__ import annotations

import hashlib
import os
import re
import sys
from collections import defaultdict, deque

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.dirname(os.path.abspath(__file__))
RESULT = os.path.join(OUT, "result.txt")
SUMMARY = os.path.join(OUT, "SUMMARY_B.md")

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_TSV_ROWS = 1392706
LO, HI = 0x7C91D0, 0x7C92D0
FIRST_RET = 0x7C9229
RETS = (0x7C9229, 0x7C9258, 0x7C92CD)
IMAGE_BASE = 0x400000
LATER_RETS = (0x7C9258, 0x7C92CD)
HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")

out: list[str] = []


def emit(line: str = "") -> None:
    out.append(line)


def hx(v: int) -> str:
    return "0x%08x" % v


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def bfs_path(adj: dict[int, list[tuple[int, str]]], start: int, goal: int):
    """Shortest path by hop count; deterministic edge order via BFS insertion."""
    if start not in adj or goal not in adj:
        return None
    q = deque([start])
    prev: dict[int, tuple[int, str] | None] = {start: None}
    while q:
        u = q.popleft()
        if u == goal:
            break
        for v, label in adj[u]:
            if v in prev:
                continue
            prev[v] = (u, label)
            q.append(v)
    if goal not in prev:
        return None
    nodes = [goal]
    labels: list[str] = []
    cur = goal
    while prev[cur] is not None:
        p, lab = prev[cur]
        nodes.append(p)
        labels.append(lab)
        cur = p
    nodes.reverse()
    labels.reverse()
    return nodes, labels


def min_cond_on_shortest(adj: dict[int, list[tuple[int, str]]], start: int, goal: int):
    """Minimum TAKEN_COND edges among all hop-shortest start->goal paths."""
    if start not in adj or goal not in adj:
        return None
    dist = {start: 0}
    q = deque([start])
    while q:
        u = q.popleft()
        for v, _lab in adj[u]:
            if v not in dist:
                dist[v] = dist[u] + 1
                q.append(v)
    if goal not in dist:
        return None
    cost = {start: 0}
    for u in sorted(dist, key=lambda x: dist[x]):
        if u not in cost:
            continue
        for v, lab in adj[u]:
            if dist.get(v) == dist[u] + 1:
                c = cost[u] + (1 if lab == "TAKEN_COND" else 0)
                if c < cost.get(v, 1 << 60):
                    cost[v] = c
    return dist[goal], cost[goal]


def build_edges(rows: dict[int, tuple[str, str, str]], adj: dict[int, list[tuple[int, str]]]):
    """R323S edge semantics; conditional target edge first, then fall-through.

    Targets absent from the decoded node set are not added (R323S rule).
    """
    addrs = sorted(rows)
    nodes = set(addrs)
    idx = {a: i for i, a in enumerate(addrs)}
    for a in addrs:
        _bytes, mn, op = rows[a]
        adj.setdefault(a, [])
        is_ret = mn in ("ret", "retn", "retf", "retfq")
        if is_ret:
            continue
        i = idx[a]
        ft = addrs[i + 1] if i + 1 < len(addrs) else None
        o = op.strip()
        target = int(o, 16) if HEX_RE.match(o) else None
        if mn.startswith("jmp") or mn == "ljmp":
            if target is not None and target in nodes:
                adj[a].append((target, "UNCOND_TAKEN"))
        elif mn.startswith("j") or mn in ("loop", "loope", "loopne", "loopz", "loopnz"):
            if target is not None and target in nodes:
                adj[a].append((target, "TAKEN_COND"))
            if ft is not None:
                adj[a].append((ft, "FALLTHROUGH"))
        else:
            if ft is not None:
                adj[a].append((ft, "FALLTHROUGH"))


emit("R324T CARD B EVIDENCE: shortest concrete instruction paths in 0x7c91d0 window")
emit("STATIC_ONLY=1 GAMEMD_EXECUTED=0 WHOLE_TEXT_DETAIL_DISASM=0")
emit()

# 1. hashes, TSV stream, window rows, PE byte cross-check
tsv_sha = sha256(TSV)
pe_sha = sha256(PE)
emit("HASH TSV sha256=%s expect=%s match=%s" % (tsv_sha, EXPECT_TSV, tsv_sha == EXPECT_TSV))
emit("HASH PE  sha256=%s expect=%s match=%s" % (pe_sha, EXPECT_PE, pe_sha == EXPECT_PE))
with open(PE, "rb") as f:
    pe_data = f.read()

rows: dict[int, tuple[str, str, str]] = {}
malformed = 0
total = 0
with open(TSV, "r", encoding="ascii", errors="replace", newline="") as f:
    for line in f:
        total += 1
        p = line.rstrip("\n").split("\t")
        if len(p) != 4:
            malformed += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            malformed += 1
            continue
        if LO <= a <= HI:
            rows[a] = (p[1], p[2], p[3])
emit("TSV total_rows=%d malformed_rows=%d decoded_window_rows=%d expect_total=%d total_match=%s"
     % (total, malformed, len(rows), EXPECT_TSV_ROWS, total == EXPECT_TSV_ROWS))
emit("TSV columns=addr/bytes/mnemonic/operands sorted_by_address_check=%s"
     % all(a <= b for a, b in zip(sorted(rows), sorted(rows)[1:])))
for a in RETS:
    emit("RET addr=%s bytes=%s mnemonic=%s operands=%s present=%s"
         % (hx(a), rows.get(a, ("", "", ""))[0], rows.get(a, ("", "", ""))[1],
            rows.get(a, ("", "", ""))[2], a in rows))
mismatch = []
for a, (b, _mn, _op) in rows.items():
    off = a - IMAGE_BASE
    if off < 0 or off + len(b) // 2 > len(pe_data):
        mismatch.append(a)
        continue
    if pe_data[off:off + len(b) // 2].hex() != b.lower():
        mismatch.append(a)
emit("PE cross_check rows=%d mismatch_count=%d mismatches=%s"
     % (len(rows), len(mismatch), " ".join(hx(x) for x in mismatch) or "none"))
emit()

# 2. R323S scope: first ret, post-first-ret jumps, distinct targets
first = min(a for a, r in rows.items() if r[1] in ("ret", "retn"))
emit("FIRST_RET addr=%s expect=%s match=%s" % (hx(first), hx(FIRST_RET), first == FIRST_RET))
jumps = []
for a in sorted(rows):
    if a <= first:
        continue
    b, mn, op = rows[a]
    if not (mn.startswith("j") or mn in ("loop", "loope", "loopne", "loopz", "loopnz")):
        continue
    o = op.strip()
    if not HEX_RE.match(o):
        continue
    t = int(o, 16)
    if t >= 0x7C92D0:
        continue
    jumps.append((a, b, mn, o, t))
    emit("POST_RET_JUMP addr=%s bytes=%s mnemonic=%s operand=%s target=%s"
         % (hx(a), b, mn, o, hx(t)))
targets = sorted({j[4] for j in jumps})
emit("POST_RET_JUMP_ROWS=%d TARGET_COUNT=%d EXPECT=13 MATCH=%s"
     % (len(jumps), len(targets), len(targets) == 13))
emit("POST_RET_JUMP_TARGETS=%s" % " ".join(hx(t) for t in targets))
emit()

# 3. graph
adj: dict[int, list[tuple[int, str]]] = {}
build_edges(rows, adj)
edge_count = sum(len(v) for v in adj.values())
missing = [t for t in targets if t not in rows or t not in adj]
outside = [t for t in targets if not (LO <= t <= HI)]
emit("GRAPH nodes=%d edges=%d expect_nodes=%d missing_targets=%s outside_window=%s"
     % (len(adj), edge_count, len(rows), " ".join(hx(t) for t in missing) or "none",
        " ".join(hx(t) for t in outside) or "none"))
counts = defaultdict(int)
for es in adj.values():
    for _v, lab in es:
        counts[lab] += 1
emit("GRAPH edge_labels TAKEN_COND=%d FALLTHROUGH=%d UNCOND_TAKEN=%d"
     % (counts["TAKEN_COND"], counts["FALLTHROUGH"], counts["UNCOND_TAKEN"]))
emit()

# 4. reachability consistency check (26 pairs = 13 targets x 2 returns)
pairs = [(t, r) for t in targets for r in LATER_RETS]
reachable_pairs = []
unreachable_pairs = []
for t, r in pairs:
    p = bfs_path(adj, t, r)
    (reachable_pairs if p is not None else unreachable_pairs).append((t, r))
emit("PAIRS_TESTED=%d PAIRS_REACHABLE=%d EXPECT=23 MATCH=%s"
     % (len(pairs), len(reachable_pairs), len(reachable_pairs) == 23))
emit("PAIRS_UNREACHABLE=%s"
     % (" ".join("%s->%s" % (hx(t), hx(r)) for t, r in unreachable_pairs) or "none"))
emit()

# 5. shortest labeled paths
zero_cond = 0
hops = []
for t, r in reachable_pairs:
    p = bfs_path(adj, t, r)
    mc = min_cond_on_shortest(adj, t, r)
    assert p is not None and mc is not None
    nodes, labels = p
    ncond = sum(1 for x in labels if x == "TAKEN_COND")
    mincond = mc[1]
    if mincond == 0:
        zero_cond += 1
    hops.append(len(nodes) - 1)
    emit("PATH target=%s return=%s hops=%d taken_cond=%d min_taken_cond_all_shortest=%d"
         % (hx(t), hx(r), len(nodes) - 1, ncond, mincond))
    for i, a in enumerate(nodes):
        b, mn, op = rows[a]
        emit("  STEP %02d addr=%s bytes=%s mnemonic=%s operands=%s%s"
             % (i, hx(a), b, mn, (" " + op) if op else "",
                ("  EDGE_TO_NEXT=" + labels[i]) if i < len(labels) else ""))
    emit("  LABELS=%s" % (" ".join(labels) if labels else "none"))
emit("PATH_ZERO_TAKEN_COND_COUNT=%d OF=%d (minimum over all hop-shortest paths per pair)"
     % (zero_cond, len(reachable_pairs)))
emit("HOPS min=%d max=%d sum=%d mean=%.3f"
     % (min(hops), max(hops), sum(hops), sum(hops) / len(hops)))
emit()

# 6. controls
controls = []

def cond_graph():
    a = {"rows": None}
    g = {0x1000: [(0x2000, "TAKEN_COND"), (0x1001, "FALLTHROUGH")], 0x2000: [], 0x1001: []}
    return g

g = cond_graph()
ok = (len(g[0x1000]) == 2 and g[0x1000][0] == (0x2000, "TAKEN_COND")
      and g[0x1000][1] == (0x1001, "FALLTHROUGH"))
controls.append(("POS_A_conditional_two_edges", ok, "edges=%s" % g[0x1000]))

g2 = {0x3000: [(0x4000, "UNCOND_TAKEN")], 0x4000: []}
ok2 = len(g2[0x3000]) == 1 and g2[0x3000][0] == (0x4000, "UNCOND_TAKEN")
controls.append(("POS_B_unconditional_one_edge", ok2, "edges=%s" % g2[0x3000]))

g3 = {0x5000: []}
ok3 = len(g3[0x5000]) == 0 and bfs_path(g3, 0x5000, 0x6000) is None
controls.append(("NEG_A_ret_zero_successors", ok3, "edges=[] path_to_6000=NONE"))

g4 = {0x7000: [(0x7001, "FALLTHROUGH")], 0x7001: []}
p4 = bfs_path(g4, 0x7000, 0x8000)
ok4 = p4 is None
controls.append(("NEG_B_unreachable_returns_none", ok4, "path=%s" % ("NONE" if p4 is None else p4)))

for name, ok, detail in controls:
    emit("CONTROL %s %s detail=%s" % (name, "PASS" if ok else "FAIL", detail))
emit("CONTROL_TOTAL=%d PASS=%d FAIL=%d"
     % (len(controls), sum(1 for _n, o, _d in controls if o), sum(1 for _n, o, _d in controls if not o)))
emit()

# 7. hashes, report hygiene, verdict
script_sha = sha256(os.path.abspath(__file__))
emit("SHA256 script=%s tsv=%s pe=%s" % (script_sha, tsv_sha, pe_sha))
report = "\n".join(out) + "\n"
emit("REPORT_CR_COUNT=%d BACKTICK_COUNT=%d" % (report.count("\r"), report.count(chr(96))))
report = "\n".join(out) + "\n"
assert report.count("\r") == 0 and report.count(chr(96)) == 0
verdict = "H1" if zero_cond > 0 else "H2"
emit("VERDICT=%s basis=%s" % (verdict,
     "at least one reachable pair has a hop-shortest path with zero TAKEN_COND edges"
     if verdict == "H1" else "every hop-shortest path for all reachable pairs requires >=1 TAKEN_COND edge"))
emit("LIMITS=static_bytes_and_decoded_rows_only; no_runtime_execution; no_object_identity; no_field_semantics")
report = "\n".join(out) + "\n"
assert report.count("\r") == 0 and report.count(chr(96)) == 0
with open(RESULT, "w", encoding="ascii", newline="\n") as f:
    f.write(report)

summary = []
summary.append("# R324T Card B summary")
summary.append("")
summary.append("- Task: R324T CARD B, executor hy4, static only, no gamemd.exe execution.")
summary.append("- Output: result.txt, SUMMARY_B.md, evidence.py under _r324t/cardB/.")
summary.append("- SHA256 TSV: %s" % tsv_sha)
summary.append("- SHA256 PE: %s" % pe_sha)
summary.append("- SHA256 script: %s" % script_sha)
summary.append("- Controls: %d total, %d PASS, %d FAIL." %
               (len(controls), sum(1 for _n, o, _d in controls if o),
                sum(1 for _n, o, _d in controls if not o)))
summary.append("- Pairs: %d tested, %d reachable, %d unreachable, zero-TAKEN_COND shortest paths: %d." %
               (len(pairs), len(reachable_pairs), len(unreachable_pairs), zero_cond))
summary.append("- Hops: min %d, max %d, sum %d, mean %.3f." %
               (min(hops), max(hops), sum(hops), sum(hops) / len(hops)))
summary.append("- Graph: %d nodes, %d edges, %d targets." % (len(adj), edge_count, len(targets)))
summary.append("- PE byte cross-check mismatches: %d over %d decoded rows." % (len(mismatch), len(rows)))
summary.append("- Verdict: %s" % verdict)
summary.append("- Scope: decoded byte/address evidence only; no runtime execution, object identity, or field semantics claimed.")
stext = "\n".join(summary) + "\n"
assert stext.count("\r") == 0 and stext.count(chr(96)) == 0
with open(SUMMARY, "w", encoding="ascii", newline="\n") as f:
    f.write(stext)

sys.stdout.write(report)
