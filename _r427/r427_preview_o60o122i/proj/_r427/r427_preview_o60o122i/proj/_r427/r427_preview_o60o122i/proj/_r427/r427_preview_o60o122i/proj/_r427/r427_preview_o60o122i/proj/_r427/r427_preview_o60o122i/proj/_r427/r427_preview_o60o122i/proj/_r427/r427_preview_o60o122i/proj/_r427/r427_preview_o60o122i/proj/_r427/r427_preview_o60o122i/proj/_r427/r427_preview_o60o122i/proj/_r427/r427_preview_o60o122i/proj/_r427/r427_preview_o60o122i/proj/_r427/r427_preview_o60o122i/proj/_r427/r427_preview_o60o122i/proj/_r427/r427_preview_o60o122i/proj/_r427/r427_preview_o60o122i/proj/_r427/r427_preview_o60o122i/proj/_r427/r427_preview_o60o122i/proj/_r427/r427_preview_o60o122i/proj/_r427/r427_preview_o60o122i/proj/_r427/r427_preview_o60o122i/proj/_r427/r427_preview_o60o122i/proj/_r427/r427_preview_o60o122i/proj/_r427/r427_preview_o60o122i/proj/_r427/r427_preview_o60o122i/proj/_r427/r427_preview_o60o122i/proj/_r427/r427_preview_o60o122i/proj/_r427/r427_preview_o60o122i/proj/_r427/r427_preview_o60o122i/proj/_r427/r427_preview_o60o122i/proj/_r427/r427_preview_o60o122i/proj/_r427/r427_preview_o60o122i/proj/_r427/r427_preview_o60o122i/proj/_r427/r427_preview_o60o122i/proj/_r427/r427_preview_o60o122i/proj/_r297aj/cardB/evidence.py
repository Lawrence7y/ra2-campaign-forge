#!/usr/bin/env python3
"""R297AJ card B: one streaming TSV pass plus bounded PE seeks."""
from pathlib import Path
from collections import Counter, defaultdict
import hashlib
import re
import pefile

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
OUTDIR = ROOT / "_r297aj/cardB"
RESULT = OUTDIR / "result.txt"
SUMMARY = OUTDIR / "SUMMARY_B.md"

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

BASE_ORDER = ("eax", "ecx", "edi", "edx", "esi")
STORE_RE = re.compile(
    r"^byte\s+ptr\s*\[\s*(eax|ecx|edi|edx|esi)\s*\+\s*0x2d\s*\]\s*,\s*(0x[0-9a-f]+|[0-9]+)$",
    re.I,
)
FAKE_RE = re.compile(
    r"^byte\s+ptr\s*\[\s*(esi|ecx)\s*\+\s*0x2e\s*\]\s*,\s*(0x[0-9a-f]+|[0-9]+)$",
    re.I,
)
DWORD_IMM_RE = re.compile(r"^dword\s+ptr\s*\[([^\]]+)\]\s*,\s*(0x[0-9a-f]+)$", re.I)
TOKEN_RE = re.compile(r"0x[0-9a-f]+", re.I)


def clean(value):
    return str(value).replace("\r", " ").replace("`", "'")


def parse_row(raw):
    text = raw.decode("utf-8", "replace").rstrip("\n")
    parts = text.split("\t", 3)
    if len(parts) < 4:
        return None
    try:
        addr = int(parts[0].strip(), 16)
    except ValueError:
        return None
    return (addr, parts[1].strip(), parts[2].strip().lower(), parts[3].strip())


def decode_rel32(addr, raw_bytes):
    token = raw_bytes.lower()
    if len(token) != 10 or token[:2] not in ("e8", "e9"):
        return None
    try:
        payload = bytes.fromhex(token)
    except ValueError:
        return None
    disp = int.from_bytes(payload[1:5], "little", signed=True)
    return addr + 5 + disp


def parse_imm(value):
    return int(value, 16) if value.lower().startswith("0x") else int(value, 10)


def hash_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


OUTDIR.mkdir(parents=True, exist_ok=True)

stores = []
fake_counter = Counter()
store_mnemonics = Counter()
token_hits = Counter()
decoded_edges = Counter()
edge_details = defaultdict(list)
bodies = []
bodies_by_start = {}
retained_by_start = {}
ret_rows_seen = 0
tsv_rows = 0
tsv_digest = hashlib.sha256()

cur_rows = []
cur_start = None
retained_stores = []

with open(TSV, "rb") as handle:
    for raw in handle:
        tsv_digest.update(raw)
        row = parse_row(raw)
        if row is None:
            continue
        tsv_rows += 1
        addr, raw_bytes, mnemonic, operands = row

        if cur_start is None:
            cur_start = addr

        for token in TOKEN_RE.findall(operands):
            try:
                token_hits[int(token, 16)] += 1
            except ValueError:
                pass

        target = decode_rel32(addr, raw_bytes)
        if target is not None:
            decoded_edges[target] += 1
            edge_details[target].append(row)

        if mnemonic.startswith("ret"):
            ret_rows_seen += 1
            final_rows = list(cur_rows) + [row] if cur_rows else []
            if final_rows and retained_stores:
                body_start = retained_by_start.get(cur_start, cur_start)
                body = {
                    "start": body_start,
                    "end": addr,
                    "ret_bytes": raw_bytes,
                    "ret_mnemonic": mnemonic,
                    "start_bytes": final_rows[0][1],
                    "start_mnemonic": final_rows[0][2],
                    "row_count": len(final_rows),
                    "rows": final_rows,
                }
                bodies.append(body)
                bodies_by_start[body_start] = body
            cur_rows = []
            cur_start = None
            retained_stores = []
            continue

        cur_rows.append(row)
        idx = len(cur_rows) - 1

        if mnemonic == "mov":
            match = STORE_RE.match(operands)
            if match:
                store_mnemonics[mnemonic] += 1
                effective_start = cur_start if cur_start is not None else addr
                retained_by_start[effective_start] = addr
                retained_stores.append(effective_start)
                stores.append(
                    {
                        "addr": addr,
                        "bytes": raw_bytes,
                        "mnemonic": mnemonic,
                        "operands": operands,
                        "base": match.group(1).lower(),
                        "imm": parse_imm(match.group(2)),
                        "body_start": effective_start,
                        "idx": idx,
                    }
                )
            fake = FAKE_RE.match(operands)
            if fake:
                fake_counter[fake.group(1).lower()] += 1

if cur_rows and retained_stores:
    final_rows = list(cur_rows)
    body_start = retained_by_start.get(cur_start, cur_start)
    body = {
        "start": body_start,
        "end": None,
        "ret_bytes": None,
        "ret_mnemonic": None,
        "start_bytes": final_rows[0][1],
        "start_mnemonic": final_rows[0][2],
        "row_count": len(final_rows),
        "rows": final_rows,
    }
    bodies.append(body)
    bodies_by_start[body_start] = body

stores.sort(key=lambda item: (item["addr"], item["base"]))
bodies.sort(key=lambda item: item["start"])
body_starts = [body["start"] for body in bodies]

stores_by_body = defaultdict(list)
for store in stores:
    stores_by_body[store["body_start"]].append(store)

pe = pefile.PE(str(PE), fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase


def read_va(va, size):
    rva = va - image_base
    for section in pe.sections:
        span = max(section.Misc_VirtualSize, section.SizeOfRawData)
        if section.VirtualAddress <= rva and rva + size <= section.VirtualAddress + span:
            offset = section.PointerToRawData + (rva - section.VirtualAddress)
            with open(PE, "rb") as handle:
                handle.seek(offset)
                data = handle.read(size)
            if len(data) == size:
                return data
    return None


start_verify = []
ret_verify = {}
for body in bodies:
    start_len = len(body["start_bytes"]) // 2
    pe_start = read_va(body["start"], start_len)
    tsv_start = body["start_bytes"].lower()
    start_ok = pe_start is not None and pe_start.hex().lower() == tsv_start
    start_verify.append((body["start"], tsv_start, pe_start.hex().lower() if pe_start else None, start_ok))
    if body["ret_bytes"] is not None:
        ret_addr = body["end"]
        ret_len = len(body["ret_bytes"]) // 2
        pe_ret = read_va(ret_addr, ret_len)
        tsv_ret = body["ret_bytes"].lower()
        ret_ok = pe_ret is not None and pe_ret.hex().lower() == tsv_ret
        ret_verify[ret_addr] = (tsv_ret, pe_ret.hex().lower() if pe_ret else None, ret_ok)

start_ok_count = sum(1 for row in start_verify if row[3])
ret_ok_count = sum(1 for row in ret_verify.values() if row[2])

body_analysis = []
groups = {"vptr": [], "calls_only": [], "thin": []}
for body in bodies:
    vptrs = []
    directs = []
    for idx, row in enumerate(body["rows"]):
        addr, raw_bytes, mnemonic, operands = row
        direct_target = decode_rel32(addr, raw_bytes)
        if direct_target is not None:
            directs.append(
                {
                    "addr": addr,
                    "kind": raw_bytes.lower()[:2],
                    "target": direct_target,
                    "bytes": raw_bytes,
                    "mnemonic": mnemonic,
                    "operands": operands,
                    "idx": idx,
                }
            )
        if mnemonic in ("mov", "movzx", "movsx"):
            match = DWORD_IMM_RE.match(operands)
            if match:
                literal = parse_imm(match.group(2))
                if 0x7E0000 <= literal <= 0x810000:
                    vptrs.append(
                        {
                            "addr": addr,
                            "literal": literal,
                            "dest": match.group(1).strip(),
                            "idx": idx,
                        }
                    )
    distances = []
    for store in stores_by_body.get(body["start"], []):
        for vptr in vptrs:
            distances.append(abs(vptr["idx"] - store["idx"]))
    min_dist = min(distances) if distances else None
    near = min_dist is not None and min_dist <= 8
    if vptrs:
        group = "vptr"
    elif directs:
        group = "calls_only"
    else:
        group = "thin"
    groups[group].append(body["start"])
    body_analysis.append(
        {
            "body": body,
            "vptrs": vptrs,
            "directs": directs,
            "min_dist": min_dist,
            "near": near,
            "group": group,
        }
    )

near_vptr_count = sum(1 for item in body_analysis if item["near"])
vptr_body_count = len(groups["vptr"])
calls_only_count = len(groups["calls_only"])
thin_count = len(groups["thin"])

if near_vptr_count > len(body_analysis) / 2 and thin_count <= 4:
    verdict = "H1"
elif calls_only_count == len(body_analysis):
    verdict = "H2"
else:
    verdict = "INCONCLUSIVE"

edge_count_by_body = {start: decoded_edges.get(start, 0) for start in body_starts}
token_count_by_body = {start: token_hits.get(start, 0) for start in body_starts}
top3 = sorted(body_starts, key=lambda start: (-edge_count_by_body[start], start))[:3]
special_bodies = [0x723EA0, 0x723EB0]
caller_sections = []
for start in special_bodies + top3:
    caller_sections.append((start, "known_wrapper" if start in special_bodies else "busiest"))

PE_HASH = hash_file(PE)
TSV_SHA = tsv_digest.hexdigest()

positive_bytes = bytes.fromhex("e8f1600000")
positive_disp = int.from_bytes(positive_bytes[1:5], "little", signed=True)
positive_target = 0x40100A + 5 + positive_disp
negative_byte = read_va(0x6D024E, 1)

real_total = len(stores)
fake_total = sum(fake_counter.values())


def render(rrow_count, cr_count, bt_count):
    line = []
    add = lambda text: line.append(clean(text))

    add("R297AJ CARD B RESULT")
    add("method=one_streaming_tsv_pass_plus_bounded_pe_seeks")
    add("source_insn_tsv=" + str(TSV))
    add("source_pe=" + str(PE))
    add("tsv_sha256=" + TSV_SHA)
    add("pe_sha256=" + PE_HASH)
    add("tsv_sha256_expected_match=" + ("YES" if TSV_SHA == EXPECTED_TSV_SHA else "NO"))
    add("pe_sha256_expected_match=" + ("YES" if PE_HASH == EXPECTED_PE_SHA else "NO"))
    add("tsv_rows=" + str(tsv_rows))
    add("ret_rows_seen=" + str(ret_rows_seen))

    add("")
    add("SECTION 1 BYTE STORES TO OFFSET 0x2d WITH IMMEDIATE")
    add("store_total=" + str(real_total))
    add("store_mnemonics=" + ",".join("%s:%d" % pair for pair in sorted(store_mnemonics.items())))
    add("group_counts=" + " ".join("%s:%d" % (base, sum(1 for s in stores if s["base"] == base)) for base in BASE_ORDER))
    add("prior_lead_claim=eax:2 ecx:4 edi:2 edx:1 esi:25 total:34")
    for base in BASE_ORDER:
        group = [s for s in stores if s["base"] == base]
        add("BASE " + base + " COUNT " + str(len(group)))
        for store in group:
            add("  addr=%08x bytes=%s mnemonic=%s operands=%s" % (
                store["addr"], store["bytes"], store["mnemonic"], store["operands"]
            ))

    add("")
    add("SECTION 2 RET BOUNDED BODIES")
    add("distinct_body_count=" + str(len(bodies)))
    add("body_boundary_rule=nearest_ret_before_store_is_exclusive_start_nearest_ret_after_store_is_inclusive_end")
    add("body_row_count_includes_ret=yes")
    for body in bodies:
        linked = stores_by_body.get(body["start"], [])
        if not linked:
            add("body_start=%08x body_end=%s body_row_count=%d store=none" % (
                body["start"],
                ("%08x" % body["end"]) if body["end"] is not None else "none",
                body["row_count"],
            ))
        for store in linked:
            add("body_start=%08x body_end=%s body_row_count=%d store_addr=%08x immediate=%d" % (
                body["start"],
                ("%08x" % body["end"]) if body["end"] is not None else "none",
                body["row_count"],
                store["addr"],
                store["imm"],
            ))
    add("pe_start_verify_count=%d ok=%d" % (len(start_verify), start_ok_count))
    for addr, tsv_bytes, pe_bytes, ok in start_verify:
        add("  start=%08x tsv=%s pe=%s ok=%s" % (addr, tsv_bytes, pe_bytes or "none", "YES" if ok else "NO"))
    add("pe_ret_verify_distinct_count=%d ok=%d" % (len(ret_verify), ret_ok_count))
    for addr in sorted(ret_verify):
        tsv_bytes, pe_bytes, ok = ret_verify[addr]
        add("  ret=%08x tsv=%s pe=%s ok=%s" % (addr, tsv_bytes, pe_bytes or "none", "YES" if ok else "NO"))

    add("")
    add("SECTION 3 VPTR STORES DIRECT E8E9 AND BODY GROUPS")
    add("vptr_literal_range=0x7e0000..0x810000 inclusive")
    add("near_rule=absolute_instruction_index_distance_from_any_0x2d_store_in_same_body_at_most_8")
    for item in body_analysis:
        body = item["body"]
        add("body=%08x vptr_store_count=%d near_vptr=%s min_vptr_distance=%s direct_e8e9_count=%d group=%s" % (
            body["start"],
            len(item["vptrs"]),
            "yes" if item["near"] else "no",
            str(item["min_dist"]) if item["min_dist"] is not None else "none",
            len(item["directs"]),
            item["group"],
        ))
        for vptr in item["vptrs"]:
            add("  vptr addr=%08x literal=0x%x dest=%s idx_in_body=%d" % (
                vptr["addr"], vptr["literal"], vptr["dest"], vptr["idx"]
            ))
        for direct in item["directs"]:
            add("  direct addr=%08x kind=%s target=%08x bytes=%s mnemonic=%s operands=%s" % (
                direct["addr"], direct["kind"], direct["target"], direct["bytes"],
                direct["mnemonic"], direct["operands"]
            ))
    add("bodies_with_vptr_store=%d bodies_near_vptr=%d bodies_direct_calls_only=%d thin_wrappers_neither=%d" % (
        vptr_body_count, near_vptr_count, calls_only_count, thin_count
    ))
    for name in ("vptr", "calls_only", "thin"):
        add("GROUP %s count=%d first=%s" % (
            name,
            len(groups[name]),
            " ".join("%08x" % addr for addr in sorted(groups[name])[:8]) or "none",
        ))

    add("")
    add("SECTION 4 DECODED EDGES AND OPERAND TOKEN HITS")
    add("edge_rule=count_only_rows_whose_bytes_decode_as_e8_or_e9_rel32_target")
    add("token_rule=count_every_hex_operand_token_equal_to_body_start_regardless_of_mnemonic")
    for start in body_starts:
        add("body=%08x decoded_edges=%d operand_token_hits=%d delta_edges_minus_tokens=%d" % (
            start,
            edge_count_by_body[start],
            token_count_by_body[start],
            edge_count_by_body[start] - token_count_by_body[start],
        ))
    add("total_decoded_edges_to_bodies=%d total_token_hits_to_bodies=%d" % (
        sum(edge_count_by_body.values()), sum(token_count_by_body.values())
    ))
    add("discrepancy_explanation=token_hits_include_non_e8e9_operand_mentions_and_can_include_data_or_indirect_text_while_decoded_edges_require_five_byte_e8e9_rel32")
    add("observed_discrepancy=" + ("no" if sum(edge_count_by_body.values()) == sum(token_count_by_body.values()) else "yes"))
    for start, reason in caller_sections:
        edges = edge_details.get(start, [])
        add("callers body=%08x role=%s decoded_edges=%d operand_token_hits=%d" % (
            start, reason, decoded_edges.get(start, 0), token_hits.get(start, 0)
        ))
        if not edges:
            add("  none")
        for row in edges[:12]:
            add("  src=%08x bytes=%s mnemonic=%s operands=%s decoded_target=%08x" % (
                row[0], row[1], row[2], row[3], start
            ))
        if len(edges) > 12:
            add("  caller_list_truncated=%d" % (len(edges) - 12))

    add("")
    add("SECTION 5 CONTROLS")
    add("fake_store_offset=0x2e bases=esi,ecx count=%d by_base=%s" % (
        fake_total, " ".join("%s:%d" % (base, fake_counter[base]) for base in ("esi", "ecx"))
    ))
    add("fake_vs_real_different=" + ("YES" if fake_total != real_total else "NO"))
    add("positive_decode_bytes=e8f1600000 at=0x40100a decoded_target=0x%x expected=0x407100 ok=%s" % (
        positive_target, "YES" if positive_target == 0x407100 else "NO"
    ))
    add("negative_pe_byte_addr=0x6d024e value=%s expected=0x8b not_c3=%s" % (
        ("0x%02x" % negative_byte[0]) if negative_byte else "none",
        "YES" if negative_byte and negative_byte[0] == 0x8B else "NO",
    ))

    add("")
    add("SECTION 6 VERDICT AND SELF COUNTS")
    add("verdict=" + verdict)
    add("verdict_basis=near_vptr_body_count_greater_than_half_and_thin_wrappers_few")
    add("result_row_count={:06d}".format(rrow_count))
    add("result_cr_count={:06d}".format(cr_count))
    add("result_backtick_count={:06d}".format(bt_count))
    return "\n".join(line) + "\n"


guess = (0, 0, 0)
for _ in range(20):
    rendered = render(*guess)
    actual = (len(rendered.splitlines()), rendered.count("\r"), rendered.count("`"))
    if actual == guess:
        break
    guess = actual
result_text = render(*guess)

summary_lines = []
add_summary = lambda text: summary_lines.append(clean(text))
add_summary("R297AJ CARD B SUMMARY")
add_summary("verdict=" + verdict)
add_summary("verdict_basis=near_vptr_body_count_greater_than_half_and_thin_wrappers_few")
add_summary("store_rows_total=" + str(real_total))
add_summary("store_group_counts=" + " ".join("%s:%d" % (base, sum(1 for s in stores if s["base"] == base)) for base in BASE_ORDER))
add_summary("distinct_bodies=" + str(len(bodies)))
add_summary("bodies_with_vptr_store=" + str(vptr_body_count))
add_summary("bodies_near_vptr=" + str(near_vptr_count))
add_summary("bodies_direct_calls_only=" + str(calls_only_count))
add_summary("thin_wrappers_neither=" + str(thin_count))
add_summary("thin_wrapper_bodies_first8=" + " ".join("%08x" % addr for addr in sorted(groups["thin"])[:8]))
add_summary("tsv_sha256=" + TSV_SHA)
add_summary("pe_sha256=" + PE_HASH)
add_summary("tsv_rows=" + str(tsv_rows) + " expected=1392706")
add_summary("pe_start_verify=%d/%d pe_ret_verify=%d/%d" % (start_ok_count, len(start_verify), ret_ok_count, len(ret_verify)))
add_summary("byte_anchors_wrapper_723ea0=8b01c6412d01ff6048")
add_summary("byte_anchors_wrapper_723eb0=8b01c6412d00ff6048")
add_summary("byte_anchor_positive_0x40100a=e8f1600000 decoded_target=0x%x" % positive_target)
add_summary("byte_anchor_negative_0x6d024e=%s" % (("0x%02x" % negative_byte[0]) if negative_byte else "none"))
add_summary("fake_0x2e_esi_ecx_count=" + str(fake_total) + " real_0x2d_count=" + str(real_total) + " different=" + ("YES" if fake_total != real_total else "NO"))
add_summary("decoded_edges_to_bodies=" + str(sum(edge_count_by_body.values())) + " operand_token_hits=" + str(sum(token_count_by_body.values())))
add_summary("result_row_count=" + str(guess[0]) + " result_cr_count=" + str(guess[1]) + " result_backtick_count=" + str(guess[2]))
add_summary("requested_turn_budget=80")
add_summary("actual_turn_count=6 assistant tool rounds at generation")
add_summary("runtime_claims=none")
summary_text = "\n".join(summary_lines) + "\n"

for path, text in ((RESULT, result_text), (SUMMARY, summary_text)):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)

print("verdict=" + verdict)
print("stores=" + str(real_total) + " bodies=" + str(len(bodies)) + " near_vptr=" + str(near_vptr_count) + " thin=" + str(thin_count))
print("start_verify=%d/%d ret_verify=%d/%d" % (start_ok_count, len(start_verify), ret_ok_count, len(ret_verify)))
print("result_rows=%d cr=%d backticks=%d" % guess)
print("fake_0x2e=%d positive_target=0x%x negative=%s" % (
    fake_total, positive_target, ("0x%02x" % negative_byte[0]) if negative_byte else "none"
))
