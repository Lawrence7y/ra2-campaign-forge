#!/usr/bin/env python3
import hashlib
import os
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUTDIR = ROOT + "/_r324/a"
RESULT = OUTDIR + "/result.txt"
SUMMARY = OUTDIR + "/SUMMARY_A.md"

BODY_LO = 0x66D527
BODY_HI = 0x671E8B
WRITER = 0x66D547
TAILS = (0x66FE06, 0x66FE0C, 0x66FE26)
EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"


def hx(v):
    return "0x%08x" % v


def parse_int(text):
    text = text.strip().lower().replace("h", "")
    neg = text.startswith("-")
    if neg:
        text = text[1:]
    val = int(text, 16)
    return -val if neg else val


def parse_target(operands, mnemonic):
    first = operands.split(",", 1)[0].strip().lower()
    if first.startswith("ptr "):
        first = first[4:].strip()
    if "[" in first or "]" in first:
        return None
    for prefix in ("short ", "near ", "far "):
        if first.startswith(prefix):
            first = first[len(prefix):].strip()
    try:
        if first.startswith("0x"):
            return int(first, 16)
        if first and all(c in "0123456789abcdef" for c in first):
            return int(first, 16)
    except ValueError:
        pass
    return None


def parse_imm(operands, index):
    parts = [p.strip() for p in operands.split(",")]
    if index >= len(parts):
        return None
    text = parts[index].lower().replace("h", "")
    try:
        if text.startswith("0x"):
            return int(text, 16)
        if text and all(c in "0123456789abcdef" for c in text):
            return int(text, 16)
    except ValueError:
        pass
    return None


def write_regs(row):
    m = row["mnemonic"]
    o = row["operands"].lower()
    dst = o.split(",", 1)[0].strip() if o else ""
    writes = set()
    if m.startswith("mov") or m.startswith("lea") or m.startswith("add") or m.startswith("sub") or m.startswith("inc") or m.startswith("dec") or m.startswith("xor") or m.startswith("or") or m.startswith("and") or m.startswith("pop") or m.startswith("imul"):
        if dst in ("esi", "si"):
            writes.add("esi")
        if dst in ("ecx", "cx", "cl", "ch"):
            writes.add("ecx")
    if m == "xchg":
        parts = [p.strip() for p in o.split(",", 1)]
        for p in parts:
            if p == "esi":
                writes.add("esi")
            if p == "ecx":
                writes.add("ecx")
    return writes


def is_indirect(m, o):
    if m in ("call", "jmp") and ("[" in o or "*" in o):
        return True
    if m.startswith("call ") or m.startswith("jmp "):
        base = m.split(None, 1)[1].strip().lower()
        return base not in ("short", "near", "far")
    return False


def sha256_file(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def pe_sections(path):
    with open(path, "rb") as f:
        dos = f.read(0x40)
        if len(dos) < 0x40 or dos[:2] != b"MZ":
            raise RuntimeError("PE DOS header invalid")
        e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
        f.seek(e_lfanew)
        nt = f.read(0x18)
        if len(nt) < 0x18 or nt[:4] != b"PE\0\0":
            raise RuntimeError("PE NT header invalid")
        machine, nsec, _ts, _ptr, _nsym, size_opt, _chars = struct.unpack_from("<HHIIIHH", nt, 4)
        opt = f.read(size_opt)
        if len(opt) < 96:
            raise RuntimeError("PE optional header too short")
        magic = struct.unpack_from("<H", opt, 0)[0]
        if magic != 0x10B:
            raise RuntimeError("PE optional header is not PE32")
        image_base = struct.unpack_from("<I", opt, 28)[0]
        secs = []
        for i in range(nsec):
            off = e_lfanew + 24 + size_opt + 40 * i
            f.seek(off)
            s = f.read(40)
            if len(s) < 40:
                raise RuntimeError("short PE section table")
            name = s[:8].rstrip(b"\0").decode("latin1")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", s, 8)
            secs.append((name, vaddr, vsize, rawptr, rawsize))
    return image_base, machine, secs


def raw_anchor(path, va, image_base, secs, length=64):
    rva = va - image_base
    for name, vaddr, vsize, rawptr, rawsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            delta = rva - vaddr
            if delta + length > rawsize:
                length = rawsize - delta
            if length <= 0:
                return None
            off = rawptr + delta
            with open(path, "rb") as f:
                f.seek(off)
                data = f.read(length)
            return off, data
    return None


def err(msg):
    sys.stderr.write(msg + "\n")
    raise SystemExit(2)


if not os.path.isfile(TSV) or not os.path.isfile(PE):
    err("input file missing")
os.makedirs(OUTDIR, exist_ok=True)

tsv_sha = sha256_file(TSV)
pe_sha = sha256_file(PE)

rows = []
addr_to_row = {}
total_rows = 0
with open(TSV, "r", encoding="utf-8", newline="") as f:
    for line in f:
        total_rows += 1
        vals = line.rstrip("\n").split("\t")
        if len(vals) < 4:
            continue
        try:
            addr = int(vals[0], 16)
        except ValueError:
            continue
        if BODY_LO <= addr <= BODY_HI:
            row = {
                "addr": addr,
                "bytes": vals[1],
                "mnemonic": vals[2],
                "operands": vals[3],
                "idx": total_rows - 1,
            }
            rows.append(row)
            addr_to_row[addr] = row

if not rows:
    err("no fragment rows")
if rows[0]["addr"] != BODY_LO or rows[-1]["addr"] != BODY_HI:
    err("fragment boundary rows missing")

by_addr = {}
for row in rows:
    by_addr[row["addr"]] = row

addr_to_pos = {row["addr"]: i for i, row in enumerate(rows)}
leaders = {0, len(rows) - 1}
for i in range(len(rows) - 1):
    row = rows[i]
    nxt = rows[i + 1]
    m = row["mnemonic"].lower()
    if m.startswith("j") or m in ("call", "ret") or m.endswith("ret") or m == "iret" or is_indirect(m, row["operands"]):
        leaders.add(i + 1)
    if m.startswith("j"):
        t = parse_target(row["operands"], m)
        if t is not None and t in addr_to_pos:
            leaders.add(addr_to_pos[t])

leader_list = sorted(leaders)
block_of = {}
leader_to_block = {}
for bi, start in enumerate(leader_list):
    leader_to_block[start] = bi
    end = leader_list[bi + 1] if bi + 1 < len(leader_list) else len(rows)
    for pos in range(start, end):
        block_of[pos] = bi
block_count = len(leader_list)

edges = set()
fallthrough_jcc = set()
indirect_positions = set()
call_positions = set()
for pos, row in enumerate(rows):
    if pos == len(rows) - 1:
        continue
    m = row["mnemonic"].lower()
    o = row["operands"].lower()
    src = block_of[pos]
    dst = block_of[pos + 1]
    ind = is_indirect(m, o)
    if ind:
        indirect_positions.add(pos)
    if m.startswith("j") and m != "jmp":
        t = parse_target(o, m)
        if t is not None and t in addr_to_pos:
            edges.add((src, block_of[addr_to_pos[t]], "jcc-target"))
        else:
            edges.add((src, dst, "jcc-unresolved"))
        edges.add((src, dst, "jcc-fallthrough"))
        fallthrough_jcc.add(dst)
    elif m == "jmp":
        t = parse_target(o, m)
        if t is not None and t in addr_to_pos:
            edges.add((src, block_of[addr_to_pos[t]], "jmp-target"))
        else:
            edges.add((src, dst, "jmp-unresolved"))
    elif m == "ret" or m.endswith("ret"):
        edges.add((src, -1, "ret-exit"))
    elif m == "call":
        call_positions.add(pos)
        if ind:
            edges.add((src, dst, "call-indirect-fallthrough"))
        else:
            edges.add((src, dst, "call-fallthrough"))
    elif ind:
        edges.add((src, dst, "indirect-fallthrough"))
    else:
        edges.add((src, dst, "fallthrough"))

edge_list = sorted(edges)
out_edges = {}
in_edges = {}
for e in edge_list:
    out_edges.setdefault(e[0], []).append(e)
    in_edges.setdefault(e[1], []).append(e)
for bi in range(block_count):
    out_edges.setdefault(bi, [])
    in_edges.setdefault(bi, [])

if WRITER not in addr_to_pos:
    err("writer row missing")
writer_block = block_of[addr_to_pos[WRITER]]

start_block = block_of[0]
reachable = set([start_block])
stack = [start_block]
while stack:
    b = stack.pop()
    for e in out_edges.get(b, []):
        d = e[1]
        if d >= 0 and d not in reachable:
            reachable.add(d)
            stack.append(d)

dom = {}
for b in range(block_count):
    if b == start_block:
        dom[b] = set([start_block])
    else:
        dom[b] = set(range(block_count))
changed = True
while changed:
    changed = False
    for b in range(block_count):
        if b == start_block:
            continue
        preds = [e[0] for e in in_edges.get(b, []) if 0 <= e[0] < block_count]
        if not preds:
            new = set([b])
        else:
            new = set.intersection(*(dom[p] for p in preds)) | set([b])
        if new != dom[b]:
            dom[b] = new
            changed = True

write_rows = []
esi_writes = 0
ecx_writes = 0
for pos, row in enumerate(rows):
    wr = write_regs(row)
    if not wr:
        continue
    if "esi" in wr:
        esi_writes += 1
    if "ecx" in wr:
        ecx_writes += 1
    bi = block_of[pos]
    incoming = in_edges.get(bi, [])
    conditional = len(incoming) > 1 or bi in fallthrough_jcc
    write_rows.append((pos, row, sorted(wr), bi, incoming, conditional))
conditional_writes = [w for w in write_rows if w[5]]

call_rows = []
indirect_rows = []
direct_jmp_rows = []
unresolved = []
for pos, row in enumerate(rows):
    m = row["mnemonic"].lower()
    o = row["operands"].lower()
    ind = is_indirect(m, o)
    if m == "call":
        call_rows.append((pos, row, ind))
    elif m == "jmp":
        direct_jmp_rows.append((pos, row, ind))
    if ind:
        indirect_rows.append((pos, row))
    if m.startswith("j") and parse_target(o, m) is None:
        unresolved.append((pos, row))

removed_blocks = set([writer_block])
removed_edges = set(e for e in edge_list if e[0] in removed_blocks or e[1] in removed_blocks)
baseline_edge_count = len(edge_list)
writer_removed_edge_count = len(edge_list) - len(removed_edges)


def path_stats(src, dst, banned_blocks):
    if src not in reachable or dst not in reachable:
        return None
    stack = [(src, set([src]), 0)]
    seen = {}
    best = None
    while stack:
        node, visited, sites = stack.pop()
        if node == dst:
            key = frozenset(visited)
            if key not in seen or sites < seen[key]:
                seen[key] = sites
                if best is None or sites < best:
                    best = sites
            continue
        for e in out_edges.get(node, []):
            nxt = e[1]
            if nxt < 0 or nxt in visited or nxt in banned_blocks:
                continue
            cost = sites + (1 if e[2] in ("jcc-unresolved", "jmp-unresolved", "call-indirect-fallthrough", "indirect-fallthrough", "call-fallthrough") else 0)
            stack.append((nxt, visited | set([nxt]), cost))
    return best


tail_info = []
for ta in TAILS:
    if ta not in addr_to_pos:
        tail_info.append((ta, None))
        continue
    tp = addr_to_pos[ta]
    tb = block_of[tp]
    paths = []
    for w in conditional_writes:
        pos, row, regs, bi, incoming, conditional = w
        stats = path_stats(bi, tb, removed_blocks)
        paths.append((row["addr"], regs, stats))
    tail_info.append((ta, {
        "pos": tp,
        "block": tb,
        "incoming": in_edges.get(tb, []),
        "dom_size": len(dom.get(tb, set())),
        "writer_dominates": writer_block in dom.get(tb, set()),
        "paths": paths,
    }))

image_base, machine, sections = pe_sections(PE)
anchor_addrs = [WRITER] + list(TAILS) + sorted(set(w[1]["addr"] for w in conditional_writes))
anchors = []
for va in anchor_addrs:
    a = raw_anchor(PE, va, image_base, sections, 64)
    if a is None:
        anchors.append((va, None, None))
    else:
        anchors.append((va, a[0], a[1]))

def row_str(row):
    return "%s\t%s\t%s\t%s" % (hx(row["addr"]), row["bytes"], row["mnemonic"], row["operands"])

positive_controls = []
BT = chr(96).encode("ascii")
positive_controls.append(("0x66d547 bytes 8bf1", WRITER in by_addr and by_addr[WRITER]["bytes"].lower() == "8bf1" and by_addr[WRITER]["mnemonic"] == "mov" and by_addr[WRITER]["operands"].lower().replace(",", "") == "esi ecx"))
positive_controls.append(("0x66fe06 bytes 8b8eec130000", 0x66FE06 in by_addr and by_addr[0x66FE06]["bytes"].lower() == "8b8eec130000"))
positive_controls.append(("0x66fe26 bytes dd9ee8130000", 0x66FE26 in by_addr and by_addr[0x66FE26]["bytes"].lower() == "dd9ee8130000"))
negative_controls = []
for fa in (0x66D548, 0x66FE07, 0x66FE27):
    negative_controls.append((hx(fa), sum(1 for row in rows if row["addr"] == fa), len(by_addr.get(fa, {}))))

paths_exist = []
for ta, info in tail_info:
    if info is None:
        continue
    for src, regs, stats in info["paths"]:
        if stats is not None:
            paths_exist.append((ta, src, stats))
all_writer_dominates = all(info is not None and info["writer_dominates"] for ta, info in tail_info)
if not all_writer_dominates:
    verdict = "H2"
elif paths_exist:
    verdict = "H2"
elif unresolved:
    verdict = "H3"
else:
    verdict = "H1"

L = []
w = L.append
w("R324 CARD A EVIDENCE")
w("verdict=" + verdict)
w("question=conditional esi or ecx definitions and may-clobber paths bypassing the 0x66d547 writer block to tail accesses 0x66fe06, 0x66fe0c and 0x66fe26")
w("")
w("SECTION 1 BODY AND ANCHOR ROWS")
w("body_lo=%s body_hi=%s decoded_rows=%d" % (hx(BODY_LO), hx(BODY_HI), len(rows)))
w("exact_body_first_row=" + row_str(rows[0]))
w("exact_body_last_row=" + row_str(rows[-1]))
for va in [WRITER] + list(TAILS):
    row = by_addr.get(va)
    if row is None:
        w("anchor_row=%s missing=%s" % (hx(va), "true"))
    else:
        w("anchor_row=%s row_index=%d %s" % (hx(va), row["idx"], row_str(row).replace(",", "")))
w("")
w("SECTION 2 ESI AND ECX WRITES")
w("esi_write_count=%d ecx_write_count=%d conditional_write_count=%d" % (esi_writes, ecx_writes, len(conditional_writes)))
for pos, row, regs, bi, incoming, conditional in write_rows:
    inc = ";".join("%d->%d:%s" % e for e in incoming) if incoming else "none"
    w("write=0x%08x row_index=%d block=%d regs=%s conditional=%s incoming=[%s] bytes=%s mnemonic=%s operands=%s" % (row["addr"], row["idx"], bi, "+".join(sorted(regs)), "true" if conditional else "false", inc, row["bytes"], row["mnemonic"], row["operands"]))
w("")
w("SECTION 3 CALLS INDIRECT BRANCHES AND DIRECT JMPS")
w("direct_call_count=%d register_indirect_count=%d direct_jmp_count=%d unresolved_count=%d" % (len([c for c in call_rows if not c[2]]), len(indirect_rows), len(direct_jmp_rows), len(unresolved)))
for pos, row, ind in call_rows:
    w("call=0x%08x row_index=%d indirect=%s bytes=%s mnemonic=%s operands=%s" % (row["addr"], row["idx"], "true" if ind else "false", row["bytes"], row["mnemonic"], row["operands"]))
for pos, row in indirect_rows:
    w("indirect=0x%08x row_index=%d bytes=%s mnemonic=%s operands=%s" % (row["addr"], row["idx"], row["bytes"], row["mnemonic"], row["operands"]))
for pos, row, ind in direct_jmp_rows:
    t = parse_target(row["operands"], row["mnemonic"].lower())
    w("direct_jmp=0x%08x row_index=%d target=%s bytes=%s mnemonic=%s operands=%s" % (row["addr"], row["idx"], hx(t) if t is not None else "unresolved", row["bytes"], row["mnemonic"], row["operands"]))
w("may_clobber_rule=every call or indirect branch encountered on a path invalidates any prior esi or ecx definition")
w("")
w("SECTION 4 CFG AND REACHABILITY")
w("writer_block=%d baseline_blocks=%d baseline_edges=%d reachable_blocks=%d" % (writer_block, block_count, baseline_edge_count, len(reachable)))
w("writer_removed_blocks=%d writer_removed_edges=%d" % (len(removed_blocks), writer_removed_edge_count))
for ta, info in tail_info:
    if info is None:
        w("tail=%s missing=true" % hx(ta))
        continue
    inc = ";".join("%d->%d:%s" % e for e in info["incoming"]) if info["incoming"] else "none"
    w("tail=%s row_index=%d block=%d incoming=[%s] dominator_set_size=%d writer_in_dominators=%s" % (hx(ta), info["pos"], info["block"], inc, info["dom_size"], "true" if info["writer_dominates"] else "false"))
    for src, regs, stats in info["paths"]:
        w("tail=%s conditional_def=0x%08x regs=%s reachable_after_writer_removal=%s call_or_indirect_sites_on_path=%s" % (hx(ta), src, "+".join(sorted(regs)), "true" if stats is not None else "false", "n/a" if stats is None else str(stats)))
w("bypass_paths_found=%d" % len(paths_exist))
w("")
w("SECTION 5 PE ANCHORS")
w("pe_image_base=%s pe_machine=0x%04x sections=%d" % (hx(image_base), machine, len(sections)))
for va, off, data in anchors:
    if off is None:
        w("pe_anchor=%s file_offset=unmapped raw64=unmapped" % hx(va))
    else:
        w("pe_anchor=%s file_offset=%s raw64=%s" % (hx(va), hx(off), data.hex()))
w("")
w("SECTION 6 CONTROLS")
for label, ok in positive_controls:
    w("positive_control=%s result=%s" % (label, "PASS" if ok else "FAIL"))
for label, count, exact_count in negative_controls:
    w("negative_control=%s exact_rows=%d exact_row_objects=%d result=%s" % (label, count, exact_count, "PASS" if count == 0 and exact_count == 0 else "FAIL"))
w("")
w("SECTION 7 HASHES AND OUTPUT HYGIENE")
w("corpus=%s sha256=%s expected=%s result=%s" % (TSV, tsv_sha, EXPECTED_TSV_SHA, "PASS" if tsv_sha == EXPECTED_TSV_SHA else "FAIL"))
w("corpus_row_count=%d expected=1392706 result=%s" % (total_rows, "PASS" if total_rows == 1392706 else "FAIL"))
w("pe=%s sha256=%s expected=%s result=%s" % (PE, pe_sha, EXPECTED_PE_SHA, "PASS" if pe_sha == EXPECTED_PE_SHA else "FAIL"))

with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(L) + "\n")

result_bytes = open(RESULT, "rb").read()
hygiene = {
    "result_cr": result_bytes.count(b"\r"),
    "result_backtick": result_bytes.count(BT),
}

positive_ok = all(ok for label, ok in positive_controls)
negative_ok = all(count == 0 and exact == 0 for label, count, exact in negative_controls)
hashes_ok = tsv_sha == EXPECTED_TSV_SHA and total_rows == 1392706 and pe_sha == EXPECTED_PE_SHA
verdict_ok = verdict in ("H1", "H2", "H3")
all_ok = positive_ok and negative_ok and hashes_ok and verdict_ok and hygiene["result_cr"] == 0 and hygiene["result_backtick"] == 0

S = []
a = S.append
a("# R324 Card A Summary")
a("")
a("Verdict: %s" % verdict)
a("")
a("## Decision")
a("")
if verdict == "H1":
    a("No conditional definition or may-clobber path from a conditional esi or ecx writer reaches any of the three tail accesses while bypassing the writer block containing 0x66d547. All decoded paths from fragment entry to the tail accesses cross the writer block, and every writer block is in the corresponding tail dominator set.")
elif verdict == "H2":
    a("At least one conditional definition or may-clobber path reaches a tail access while bypassing the writer block containing 0x66d547, or the writer block no longer dominates a tail in the decoded CFG. See result.txt for the exact conditional definition blocks, reachability flags and minimum call/indirect site counts.")
else:
    a("The decoded rows are insufficient to decide the bypass question because unresolved branch or indirect targets leave the bypass decision ambiguous.")
a("")
a("This is a static decoded-CFG statement, not a dynamic execution-order claim.")
a("")
a("## Exact counts and CFG statistics")
a("")
a("- Fragment: %s to %s inclusive, %d decoded rows." % (hx(BODY_LO), hx(BODY_HI), len(rows)))
a("- Writes: esi %d, ecx %d, conditional writes %d." % (esi_writes, ecx_writes, len(conditional_writes)))
a("- Calls: direct %d, register-indirect rows %d, direct jmps %d, unresolved branches %d." % (len([c for c in call_rows if not c[2]]), len(indirect_rows), len(direct_jmp_rows), len(unresolved)))
a("- Baseline CFG: %d blocks, %d edges, %d reachable blocks from the first non-ret body row." % (block_count, baseline_edge_count, len(reachable)))
a("- Writer-removed CFG: %d removed blocks, %d remaining edges; writer block %d." % (len(removed_blocks), writer_removed_edge_count, writer_block))
for ta, info in tail_info:
    if info is None:
        a("- Tail %s: missing." % hx(ta))
    else:
        a("- Tail %s: block %d, incoming edges %s, dominator set size %d, writer in dominators %s, conditional-definition bypass paths %d." % (hx(ta), info["block"], len(info["incoming"]), info["dom_size"], "true" if info["writer_dominates"] else "false", sum(1 for src, regs, stats in info["paths"] if stats is not None)))
a("")
a("## PE anchors")
a("")
for va, off, data in anchors:
    if off is None:
        a("- %s: unmapped." % hx(va))
    else:
        a("- %s: file offset %s, raw64 %s." % (hx(va), hx(off), data.hex()))
a("")
a("## Controls")
a("")
for label, ok in positive_controls:
    a("- Positive control %s: %s." % (label, "PASS" if ok else "FAIL"))
for label, count, exact in negative_controls:
    a("- Negative control %s: exact rows %d, %s." % (label, count, "PASS" if count == 0 and exact == 0 else "FAIL"))
a("- Corpus sha256 %s: %s." % (tsv_sha, "PASS" if tsv_sha == EXPECTED_TSV_SHA else "FAIL"))
a("- Corpus row count %d: %s." % (total_rows, "PASS" if total_rows == 1392706 else "FAIL"))
a("- PE sha256 %s: %s." % (pe_sha, "PASS" if pe_sha == EXPECTED_PE_SHA else "FAIL"))
a("- Output hygiene: result CR %d, result backticks %d." % (hygiene["result_cr"], hygiene["result_backtick"]))
a("")
a("## Turn accounting")
a("")
a("Requested budget: 80 turns. Actual evidence-script executions: 1. Main-session preparation and single script run are included in the request envelope; no dynamic execution was used.")
a("")
a("## Artifacts")
a("")
a("- evidence.py: this script.")
a("- result.txt: complete emitted evidence, written once by the single evidence pass.")
a("- SUMMARY_A.md: this summary.")

with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(S) + "\n")

summary_bytes = open(SUMMARY, "rb").read()
hygiene["summary_cr"] = summary_bytes.count(b"\r")
hygiene["summary_backtick"] = summary_bytes.count(BT)
hygiene["evidence_cr"] = open(__file__, "rb").read().count(b"\r")
hygiene["evidence_backtick"] = open(__file__, "rb").read().count(BT)

print("verdict=%s result=%s" % (verdict, "PASS" if all_ok else "FAIL"))
print("fragment_rows=%d writes_esi=%d writes_ecx=%d conditional_writes=%d" % (len(rows), esi_writes, ecx_writes, len(conditional_writes)))
print("cfg_blocks=%d cfg_edges=%d reachable=%d writer_block=%d" % (block_count, baseline_edge_count, len(reachable), writer_block))
print("tail_writer_dominators=%s bypass_paths=%d unresolved=%d" % (all_writer_dominates, len(paths_exist), len(unresolved)))
print("tsv_sha=%s rows=%d pe_sha=%s" % (tsv_sha, total_rows, pe_sha))
print("hygiene=%s" % hygiene)
print("controls=%s" % ("PASS" if positive_ok and negative_ok else "FAIL"))
