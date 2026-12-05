#!/usr/bin/env python3
import hashlib
import os
import re
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUTDIR = ROOT + "/_r324"
NEGATIVE = "--negative" in sys.argv

TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
ROW_COUNT = 1392706
BODY_LO = 0x66D527
BODY_HI = 0x671E8B
WRITER = 0x66D547
TAILS = (0x66FE06, 0x66FE0C, 0x66FE26)
TARGETS = (0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4)
FAKE_GLOBALS = (0x87CB99, 0x87CB9D, 0x87CBA1, 0x87CBA3, 0x87CBA5)
FAKE_ADDRS = (0x66D548, 0x66FE07, 0x66FE27)
POS_EXACT = (0x7D4992, 0x7D49B9, 0x7D49E6)
POS_ALT = (0x7D4892, 0x7D48A9, 0x7D48DE)
HEXRE = re.compile(r"0x([0-9a-fA-F]+)")
RET_MN = {"ret", "retn", "retf"}
WRITE_MN = {
    "mov", "movzx", "movsx", "movsxd", "add", "sub", "adc", "sbb", "and",
    "or", "xor", "inc", "dec", "neg", "not", "shl", "shr", "sar", "sal",
    "rol", "ror", "xchg", "pop", "imul", "bts", "btr", "btc", "lea"
}

EXPECTED = {
    "fragment_rows": 5069,
    "esi_writes": 3,
    "ecx_writes": 982,
    "conditional_writes": 983,
    "direct_calls": 719,
    "indirect_rows": 0,
    "direct_jmps": 65,
    "unresolved_rows": 0,
    "cfg_blocks": 1012,
    "cfg_edges": 2042,
    "tail_block_06": 661,
    "tail_block_26": 662,
    "ref_total": 13,
    "ref_owners": 5,
    "g98_total": 4,
    "g98_owners": 2,
    "g98_reads": 4,
    "g9c_total": 4,
    "g9c_owners": 2,
    "g9c_reads": 4,
    "gA0_total": 2,
    "gA0_owners": 1,
    "gA0_reads": 2,
    "gA4_total": 3,
    "gA4_owners": 3,
    "gA4_reads": 3,
    "gA4_writes": 0,
    "base_loads": 4,
    "audit_agree": 10,
}
if NEGATIVE:
    EXPECTED["esi_writes"] = 4
    EXPECTED["gA4_writes"] = 1

RESULTS = []


def check(name, condition, detail=""):
    ok = bool(condition)
    RESULTS.append((name, ok, detail))
    print(("PASS" if ok else "FAIL"), name, detail)


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


def parse_target(ops, mnemonic="jmp"):
    first = (ops or "").split(",", 1)[0].strip().lower()
    if first.startswith("ptr "):
        first = first[4:].strip()
    if "[" in first or "]" in first or "*" in first:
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


def token_set(ops):
    return set(int(x, 16) for x in HEXRE.findall(ops or ""))


def is_jcc(m):
    return m.startswith("j") and m != "jmp"


def is_indirect(m, ops):
    return m in ("call", "jmp") and ("[" in ops or "*" in ops)


def writes_reg(row, reg):
    m = row["mnem"].lower()
    dst = (row["operands"] or "").split(",", 1)[0].strip().lower()
    aliases = {"esi": ("esi", "si"), "ecx": ("ecx", "cx", "cl", "ch")}[reg]
    if any(m.startswith(p) for p in ("mov", "lea", "add", "sub", "inc", "dec", "xor", "or", "and", "pop", "imul")):
        return dst in aliases
    return m == "xchg" and dst in aliases


def pe_sections(data):
    peoff = struct.unpack_from("<I", data, 0x3C)[0]
    coff = peoff + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    optsz = struct.unpack_from("<H", data, coff + 16)[0]
    sec = coff + 20 + optsz
    out = []
    for i in range(nsec):
        p = sec + i * 40
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, p + 8)
        name = data[p:p + 8].rstrip(b"\0").decode("latin1")
        out.append((vaddr, vsize, rsize, raddr, name))
    return out


def rva_to_off(rva, secs):
    for vaddr, vsize, rsize, raddr, name in secs:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return raddr + (rva - vaddr), name
    return None, ""


def build_cfg(rows):
    sub = list(rows)
    if sub and sub[0]["mnem"].lower() in RET_MN:
        sub = sub[1:]
    addr_pos = {r["addr"]: i for i, r in enumerate(sub)}
    leaders = {0}
    for i, row in enumerate(sub[:-1]):
        m = row["mnem"].lower()
        if m.startswith("j") or m in ("call", "ret") or m.endswith("ret") or m == "iret" or is_indirect(m, row["operands"]):
            leaders.add(i + 1)
        if is_jcc(m) or m == "jmp":
            t = parse_target(row["operands"], m)
            if t in addr_pos:
                leaders.add(addr_pos[t])
    leader_list = sorted(leaders)
    block_of = {}
    for bi, start in enumerate(leader_list):
        end = leader_list[bi + 1] if bi + 1 < len(leader_list) else len(sub)
        for i in range(start, end):
            block_of[i] = bi
    edges = set()
    for i, row in enumerate(sub):
        m = row["mnem"].lower()
        src = block_of[i]
        if m in RET_MN:
            edges.add((src, -1, "ret-exit"))
            continue
        nxt = block_of.get(i + 1)
        if nxt is None:
            continue
        if is_jcc(m):
            t = parse_target(row["operands"], m)
            if t in addr_pos:
                edges.add((src, block_of[addr_pos[t]], "jcc-target"))
            edges.add((src, nxt, "jcc-fallthrough"))
        elif m == "jmp":
            t = parse_target(row["operands"], m)
            if t in addr_pos:
                edges.add((src, block_of[addr_pos[t]], "jmp-target"))
            else:
                edges.add((src, nxt, "jmp-unresolved"))
        else:
            edges.add((src, nxt, "call-fallthrough" if m == "call" else "fallthrough"))
    edge_list = sorted(edges)
    out_edges = {}
    in_edges = {}
    for a, b, kind in edge_list:
        out_edges.setdefault(a, []).append((a, b, kind))
        if b >= 0:
            in_edges.setdefault(b, []).append((a, b, kind))
    nblocks = len(leader_list)
    for b in range(nblocks):
        out_edges.setdefault(b, [])
        in_edges.setdefault(b, [])
    return sub, block_of, edge_list, out_edges, in_edges, nblocks


def reachable_from(out_edges, start, banned):
    if start in banned:
        return set()
    seen = {start}
    stack = [start]
    while stack:
        b = stack.pop()
        for _, d, _ in out_edges.get(b, []):
            if d >= 0 and d not in banned and d not in seen:
                seen.add(d)
                stack.append(d)
    return seen


def dominators(in_edges, reachable, nblocks, start):
    dom = {}
    for b in reachable:
        dom[b] = {b} if b == start else set(reachable)
    changed = True
    while changed:
        changed = False
        for b in reachable:
            if b == start:
                continue
            preds = [a for a, _, _ in in_edges.get(b, []) if a in reachable]
            new = {b}
            if preds:
                new |= set.intersection(*(dom[p] for p in preds))
            if new != dom[b]:
                dom[b] = new
                changed = True
    return dom


def can_reach(out_edges, src, dst, banned):
    if src in banned or dst in banned:
        return False
    seen = {src}
    stack = [src]
    while stack:
        b = stack.pop()
        for _, d, _ in out_edges.get(b, []):
            if d < 0 or d in banned:
                continue
            if d == dst:
                return True
            if d not in seen:
                seen.add(d)
                stack.append(d)
    return False


corpus_hasher = hashlib.sha256()
fragment = []
addr_pos_all = {}
refs = []
owner_id = 0
owner_start = None
owner_rows = 0
owners = {}
prev_rows = []
pending = []
fake_addr_hits = {a: 0 for a in FAKE_ADDRS}
fake_global_hits = {g: 0 for g in FAKE_GLOBALS}
pos_rows = {}
row_count = 0

with open(TSV, "rb") as f:
    for raw in f:
        corpus_hasher.update(raw)
        row_count += 1
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        parts = line.split("\t")
        while len(parts) < 4:
            parts.append("")
        addr_s, byts, mnem, ops = parts[0], parts[1], parts[2], parts[3]
        try:
            addr = int(addr_s, 16)
        except ValueError:
            addr = -1
        row = {"addr": addr, "bytes": byts, "mnem": mnem, "operands": ops, "line": row_count}
        tokens = token_set(ops)

        if addr in fake_addr_hits:
            fake_addr_hits[addr] += 1
        for g in FAKE_GLOBALS:
            if g in tokens:
                fake_global_hits[g] += 1
        if addr in POS_EXACT or addr in POS_ALT:
            pos_rows[addr] = (byts, mnem, ops)

        if BODY_LO <= addr <= BODY_HI:
            fragment.append(row)
            addr_pos_all[addr] = len(fragment) - 1

        for rec in pending:
            if len(rec["follow"]) < 64:
                rec["follow"].append(row)
        if tokens & set(TARGETS):
            if owner_start is None:
                owner_start = addr_s
            rec = {
                "row": row, "tokens": sorted(tokens & set(TARGETS)),
                "owner_id": owner_id, "owner_start": owner_start,
                "before": list(prev_rows[-3:]), "follow": []
            }
            refs.append(rec)
            pending.append(rec)

        if mnem.strip().lower() in RET_MN:
            owners[owner_id] = {"start": owner_start, "end": addr_s, "count": owner_rows}
            pending = [r for r in pending if r["owner_id"] != owner_id]
            owner_id += 1
            owner_start = None
            owner_rows = 0
        else:
            if owner_start is None:
                owner_start = addr_s
            owner_rows += 1

        prev_rows.append(row)
        if len(prev_rows) > 3:
            del prev_rows[0]

if owner_start is not None:
    owners[owner_id] = {"start": owner_start, "end": "EOF", "count": owner_rows}

corpus_sha = corpus_hasher.hexdigest()
with open(PE, "rb") as f:
    pe_data = f.read()
pe_sha = sha_bytes(pe_data)
secs = pe_sections(pe_data)

check("corpus_sha256", corpus_sha == TSV_SHA, corpus_sha)
check("corpus_row_count", row_count == ROW_COUNT, str(row_count))
check("pe_sha256", pe_sha == PE_SHA, pe_sha)
check("fragment_boundaries", bool(fragment) and fragment[0]["addr"] == BODY_LO and fragment[-1]["addr"] == BODY_HI,
      (hex(fragment[0]["addr"]), hex(fragment[-1]["addr"])) if fragment else "empty")
check("fragment_rows", len(fragment) == EXPECTED["fragment_rows"], str(len(fragment)))

anchor_rows = {}
for a in (WRITER,) + TAILS:
    anchor_rows[a] = fragment[addr_pos_all[a]] if a in addr_pos_all else None
check("anchor_rows_present", all(anchor_rows.values() != [None] * 5 for a in anchor_rows.values()))
check("writer_row_bytes", anchor_rows[WRITER] and anchor_rows[WRITER]["bytes"].lower() == "8bf1",
      anchor_rows[WRITER]["bytes"] if anchor_rows[WRITER] else "missing")
check("tail_06_row_bytes", anchor_rows[0x66FE06] and anchor_rows[0x66FE06]["bytes"].lower().startswith("8b8eec130000"),
      anchor_rows[0x66FE06]["bytes"] if anchor_rows[0x66FE06] else "missing")
check("tail_0c_row_bytes", anchor_rows[0x66FE0C] and anchor_rows[0x66FE0C]["bytes"].lower().startswith("8b96e8130000"),
      anchor_rows[0x66FE0C]["bytes"] if anchor_rows[0x66FE0C] else "missing")
check("tail_26_row_bytes", anchor_rows[0x66FE26] and anchor_rows[0x66FE26]["bytes"].lower().startswith("dd9ee8130000"),
      anchor_rows[0x66FE26]["bytes"] if anchor_rows[0x66FE26] else "missing")

esi_writes = [r for r in fragment if writes_reg(r, "esi")]
ecx_writes = [r for r in fragment if writes_reg(r, "ecx")]
check("esi_writes", len(esi_writes) == EXPECTED["esi_writes"],
      str([(hex(r["addr"]), r["bytes"], r["mnem"], r["operands"]) for r in esi_writes]))
check("ecx_writes", len(ecx_writes) == EXPECTED["ecx_writes"], str(len(ecx_writes)))

sub, block_of, edges, out_edges, in_edges, nblocks = build_cfg(fragment)
start_block = 0
reachable = reachable_from(out_edges, start_block, set())
dom = dominators(in_edges, reachable, nblocks, start_block)
writer_block = block_of[addr_pos_all[WRITER]]
writer_addrs = [r["addr"] for r in sub if block_of[sub.index(r)] == writer_block] if writer_block < nblocks else []
conditional = []
for i, row in enumerate(sub):
    if writes_reg(row, "esi") or writes_reg(row, "ecx"):
        b = block_of[i]
        cond = len(in_edges.get(b, [])) > 1
        if cond:
            conditional.append((row["addr"], b))
check("conditional_writes", len(conditional) == EXPECTED["conditional_writes"], str(len(conditional)))
check("cfg_blocks", nblocks == EXPECTED["cfg_blocks"], str(nblocks))
check("cfg_edges", len(edges) == EXPECTED["cfg_edges"], str(len(edges)))
check("cfg_reachable", len(reachable) == nblocks, str(len(reachable)))
check("writer_in_reachable", writer_block in reachable, str(writer_block))

dominance_ok = True
tail_info = []
for ta in TAILS:
    if ta not in addr_pos_all:
        dominance_ok = False
        continue
    tb = block_of[addr_pos_all[ta]]
    writer_dominates = tb in dom and writer_block in dom[tb]
    dominance_ok = dominance_ok and writer_dominates
    tail_info.append((hex(ta), tb, len(dom.get(tb, set())), writer_dominates))
check("writer_dominates_all_tails", dominance_ok, str(tail_info))
check("tail_06_block", tail_info[0][1] == EXPECTED["tail_block_06"], str(tail_info[0]))
check("tail_26_block", tail_info[2][1] == EXPECTED["tail_block_26"], str(tail_info[2]))

banned = {writer_block}
reach_after = reachable_from(out_edges, start_block, banned)
bypass_sources = []
for addr, b in conditional:
    if b in reach_after and b != writer_block:
        for ta in TAILS:
            if ta in addr_pos_all and can_reach(out_edges, b, block_of[addr_pos_all[ta]], banned):
                bypass_sources.append((hex(addr), b, hex(ta)))
                break
check("conditional_bypass_after_writer_removal", len(bypass_sources) == 0,
      "reachable_after=" + str(len(reach_after)) + " bypass=" + str(bypass_sources[:8]))

direct_calls = sum(1 for r in fragment if r["mnem"].lower() == "call")
direct_jmps = sum(1 for r in fragment if r["mnem"].lower() == "jmp")
indirect_rows = sum(1 for r in fragment if r["mnem"].lower() in ("call", "jmp") and
                    ("[" in r["operands"] or "*" in r["operands"]))
unresolved = sum(1 for r in fragment if is_jcc(r["mnem"].lower()) and
                 parse_target(r["operands"], r["mnem"].lower()) is None)
check("direct_calls", direct_calls == EXPECTED["direct_calls"], str(direct_calls))
check("indirect_call_jmp_rows", indirect_rows == EXPECTED["indirect_rows"], str(indirect_rows))
check("direct_jmps", direct_jmps == EXPECTED["direct_jmps"], str(direct_jmps))
check("unresolved_jcc_rows", unresolved == EXPECTED["unresolved_rows"], str(unresolved))


def classify(row, target):
    m = row["mnem"].strip().lower()
    parts = [p.strip() for p in row["operands"].split(",")] if row["operands"].strip() else [""]
    pos = [i for i, p in enumerate(parts) if target in token_set(p)]
    if not pos:
        return "address-only"
    p = parts[pos[0]]
    if m == "lea" or "[" not in p or "]" not in p:
        return "address-only"
    if pos[0] == 0 and m in WRITE_MN:
        return "write"
    return "read"


per = {}
for g in TARGETS:
    rr = [r for r in refs if g in r["tokens"]]
    classes = [classify(r["row"], g) for r in rr]
    per[g] = {
        "total": len(rr),
        "owners": len(set(r["owner_id"] for r in rr)),
        "read": classes.count("read"),
        "write": classes.count("write"),
        "address-only": classes.count("address-only"),
    }
check("ref_total", sum(per[g]["total"] for g in TARGETS) == EXPECTED["ref_total"], str(per))
check("ref_owner_count", len(set(r["owner_id"] for r in refs)) == EXPECTED["ref_owners"], str(sorted(set(r["owner_id"] for r in refs))))
check("g98_counts", (per[0x87CB98]["total"], per[0x87CB98]["owners"], per[0x87CB98]["read"]) ==
      (EXPECTED["g98_total"], EXPECTED["g98_owners"], EXPECTED["g98_reads"]), str(per[0x87CB98]))
check("g9c_counts", (per[0x87CB9C]["total"], per[0x87CB9C]["owners"], per[0x87CB9C]["read"]) ==
      (EXPECTED["g9c_total"], EXPECTED["g9c_owners"], EXPECTED["g9c_reads"]), str(per[0x87CB9C]))
check("gA0_counts", (per[0x87CBA0]["total"], per[0x87CBA0]["owners"], per[0x87CBA0]["read"]) ==
      (EXPECTED["gA0_total"], EXPECTED["gA0_owners"], EXPECTED["gA0_reads"]), str(per[0x87CBA0]))
check("gA4_counts", (per[0x87CBA4]["total"], per[0x87CBA4]["owners"], per[0x87CBA4]["read"], per[0x87CBA4]["write"]) ==
      (EXPECTED["gA4_total"], EXPECTED["gA4_owners"], EXPECTED["gA4_reads"], EXPECTED["gA4_writes"]), str(per[0x87CBA4]))

base_loads = []
for r in refs:
    if r["row"]["mnem"].strip().lower() != "mov":
        continue
    tg = [g for g in (0x87CB98, 0x87CB9C) if g in r["tokens"]]
    if not tg:
        continue
    parts = [p.strip() for p in r["row"]["operands"].split(",")]
    if len(parts) < 2:
        continue
    mm = re.match(r"^([a-z][a-z0-9]*)$", parts[0], re.I)
    if not mm:
        continue
    reg = mm.group(1)
    pat = re.compile(r"\[\s*" + re.escape(reg) + r"\s*(?:\+|\])", re.I)
    if any(pat.search(fr["operands"]) for fr in r["follow"]):
        base_loads.append((r["row"]["addr"], reg, r["owner_id"]))
check("base_register_loads", len(base_loads) == EXPECTED["base_loads"], str(base_loads))

check("owner_windows_present", all(oid in owners for oid in set(r["owner_id"] for r in refs)),
      str({oid: owners.get(oid) for oid in sorted(set(r["owner_id"] for r in refs))}))
check("fake_global_tokens_zero", all(v == 0 for v in fake_global_hits.values()), str(fake_global_hits))
check("fake_instruction_rows_zero", all(v == 0 for v in fake_addr_hits.values()), str(fake_addr_hits))
check("positive_exact_absent", all(a not in pos_rows for a in POS_EXACT), str([hex(a) for a in POS_EXACT if a in pos_rows]))
alt_ok = True
alt_detail = []
expected_alt_ops = {
    0x7D4892: "dword ptr [0x87cba0]",
    0x7D48A9: "dword ptr [0x87cba0]",
    0x7D48DE: "ecx, dword ptr [0x87cba4]",
}
for a in POS_ALT:
    ok = a in pos_rows and expected_alt_ops[a] in pos_rows[a][2]
    alt_ok = alt_ok and ok
    alt_detail.append((hex(a), ok))
check("positive_minus_0x100_present", alt_ok, str(alt_detail))


def anchor(va, length=64):
    off, name = rva_to_off(va - 0x400000, secs)
    if off is None or off + length > len(pe_data):
        return None, name, b""
    return off, name, pe_data[off:off + length]


a_details = []
a_ok = True
for va, prefix in [
    (WRITER, bytes.fromhex("8bf1")),
    (0x66FE06, bytes.fromhex("8b8eec130000")),
    (0x66FE0C, bytes.fromhex("8b96e8130000")),
    (0x66FE26, bytes.fromhex("dd9ee8130000")),
]:
    off, name, data = anchor(va)
    ok = data.startswith(prefix)
    a_ok = a_ok and ok
    a_details.append((hex(va), hex(off) if off is not None else None, data[:8].hex(), ok))
check("pe_anchor_bytes_card_a", a_ok, str(a_details))

off90, sec90, blob90 = anchor(0x87CB90)
vals6 = list(struct.unpack_from("<IIIIII", blob90, 0)) if len(blob90) >= 24 else []
check("pe_anchor_87cb90", off90 == 0x47CB90 and vals6 == [8, 0, 3, 7, 120, 10],
      (hex(off90) if off90 is not None else None, sec90, vals6, blob90[:24].hex()))
dwords = []
for g in TARGETS:
    off, sn, db = anchor(g, 4)
    dwords.append(struct.unpack("<I", db)[0] if len(db) == 4 else None)
check("pe_target_dwords", dwords == [3, 7, 120, 10], str(dwords))

hygiene_paths = [
    ROOT + "/_r324/a/evidence.py",
    ROOT + "/_r324/a/result.txt",
    ROOT + "/_r324/a/SUMMARY_A.md",
    ROOT + "/_r324/b/evidence.py",
    ROOT + "/_r324/b/result.txt",
    ROOT + "/_r324/b/SUMMARY_B.md",
    ROOT + "/_r324/audit/AUDIT.md",
]
hygiene = []
for p in hygiene_paths:
    raw = open(p, "rb").read()
    hygiene.append((os.path.relpath(p, ROOT), raw.count(b"\r"), raw.count(b"`")))
check("output_hygiene", all(cr == 0 and bt == 0 for _, cr, bt in hygiene), str(hygiene))

audit_text = open(ROOT + "/_r324/audit/AUDIT.md", encoding="utf-8", errors="replace").read()
agree_match = re.search(r"AGREE\s+(\d+)", audit_text)
check("audit_claim_count", bool(agree_match) and int(agree_match.group(1)) == EXPECTED["audit_agree"],
      agree_match.group(0) if agree_match else "missing")

passed = sum(1 for _, ok, _ in RESULTS if ok)
failed = len(RESULTS) - passed
print("TOTAL", len(RESULTS), "PASS", passed, "FAIL", failed, "NEGATIVE", NEGATIVE)
sys.exit(1 if failed else 0)
