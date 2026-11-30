#!/usr/bin/env python3
import collections
import hashlib
import itertools
import random
import re
import sys

ASM = "/home/t628/projects/ra2-campaign-forge/_r265/work_A/full_text.asm"

OBJECTS = [
    0x87e1b8, 0x87e2c0, 0x87e340, 0x87e3c0, 0x87e450,
    0x87e4e0, 0x87e578, 0x87e5f8, 0x87e6a0,
]
TABLE_OBJECTS = [
    0x87e2c0, 0x87e4e0, 0x87e578, 0x87e450,
    0x87e340, 0x87e6a0, 0x87e5f8, 0x87e3c0,
]
SLOTS = [0x87e73c + 4 * i for i in range(8)]
EXPECTED_WRITES = [
    0x406b2e, 0x406b42, 0x406b56, 0x406b6a,
    0x406b7e, 0x406b92, 0x406ba6, 0x406bb7,
]
STRUCT_TARGETS = [0x407100, 0x4071a0, 0x4071c0, 0x401170]
LIST_TARGETS = [0x401000] + STRUCT_TARGETS

INSN_RE = re.compile(r"^\s*([0-9a-f]{6,8}):\s+([0-9a-f]{2}(?: [0-9a-f]{2})*)(?:\s+(.*))?$", re.I)
CALL_RE = re.compile(r"^call\s+0x([0-9a-f]+)\b", re.I)
MOV_ECX_IMM_RE = re.compile(r"^mov\s+ecx,0x([0-9a-f]+)\b", re.I)
MOV_REG_ABS_RE = re.compile(r"^mov\s+(eax|ebx|ecx|edx|esi|edi),DWORD PTR ds:0x([0-9a-f]+)\b", re.I)
MOV_MEM_IMM_ABS_RE = re.compile(r"^mov\s+DWORD PTR ds:0x([0-9a-f]+),0x([0-9a-f]+)\b", re.I)
MOV_MEM_REG_ABS_RE = re.compile(r"^mov\s+DWORD PTR ds:0x([0-9a-f]+),([a-z]+)\b", re.I)
MOV_REG_IMM_RE = re.compile(r"^mov\s+(eax|ebx|ecx|edx|esi|edi),0x([0-9a-f]+)\b", re.I)
HEX_RE = re.compile(r"0x[0-9a-f]+", re.I)
SIZE_RE = re.compile(r"\b(byte|word|dword|qword)\b", re.I)


def hx(value):
    return "0x%x" % value


def section(title):
    print()
    print("=== " + title + " ===")


def iter_insns(path):
    cur = None
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\n")
            match = INSN_RE.match(line)
            if not match:
                continue
            addr_s = match.group(1)
            byte_s = match.group(2)
            mnemonic = (match.group(3) or "").strip()
            if not mnemonic:
                if cur is not None:
                    cur["bytes"] += " " + byte_s
                continue
            if cur is not None:
                yield cur
            cur = {
                "addr": int(addr_s, 16),
                "addr_s": addr_s,
                "bytes": byte_s,
                "mnem": mnemonic,
            }
    if cur is not None:
        yield cur


def is_padding(ins):
    bs = [b.lower() for b in ins["bytes"].split()]
    if bs and all(b in ("90", "cc") for b in bs):
        return True
    return bool(re.match(r"^(nop|int3|data16 nop|nopw)\b", ins["mnem"], re.I))


def iter_with_funcs(path):
    start = None
    for ins in iter_insns(path):
        if is_padding(ins):
            start = None
            continue
        if start is None:
            start = ins["addr"]
        yield ins, start
        op = ins["mnem"].split(None, 1)[0].lower()
        if op.startswith("ret"):
            start = None


def split_mnem(mnemonic):
    parts = mnemonic.strip().split(None, 1)
    if len(parts) == 1:
        return parts[0].lower(), ""
    return parts[0].lower(), parts[1].strip()


def hex_tokens(text):
    return [int(tok, 16) for tok in HEX_RE.findall(text)]


def classify_op_operand(op, operand_index, operand_count):
    if op.startswith("mov") or op.startswith("lea") or op.startswith("movz") or op.startswith("movs"):
        if operand_index == 0:
            return "A" if op.startswith("lea") else "W"
        return "R"
    if op in ("cmp", "test", "push", "call", "jmp"):
        return "R"
    if op in ("add", "sub", "and", "or", "xor", "inc", "dec", "shl", "shr", "sal", "sar", "rol", "ror"):
        if operand_index == 0:
            return "RW"
        return "R"
    if op == "pop" and operand_index == 0:
        return "W"
    return "R"


def classify_refs(mnemonic, addr_set):
    op, operands = split_mnem(mnemonic)
    if not operands:
        return []
    parts = [p.strip() for p in operands.split(",")]
    result = []
    mem_imm = MOV_MEM_IMM_ABS_RE.match(mnemonic)
    mem_reg = MOV_MEM_REG_ABS_RE.match(mnemonic)
    if mem_imm:
        dst = int(mem_imm.group(1), 16)
        if dst in addr_set:
            result.append((dst, "W", False, 0, parts[0], int(mem_imm.group(2), 16)))
        return result
    if mem_reg:
        dst = int(mem_reg.group(1), 16)
        if dst in addr_set:
            result.append((dst, "W", False, 0, parts[0], None))
        return result
    for index, part in enumerate(parts):
        found = [v for v in hex_tokens(part) if v in addr_set]
        if not found:
            continue
        mode = classify_op_operand(op, index, len(parts))
        load_ecx_edx = False
        if op == "mov" and index == 1 and len(parts) >= 2 and parts[0].strip().lower() in ("ecx", "edx"):
            load_ecx_edx = True
        src_abs = MOV_REG_ABS_RE.match(mnemonic)
        src_imm = int(src_abs.group(2), 16) if src_abs else None
        for value in found:
            result.append((value, mode, load_ecx_edx, index, part, src_imm))
    return result


def source_immediate(mnemonic, imm_by_reg, parsed_src=None):
    if parsed_src is not None:
        return parsed_src
    op, operands = split_mnem(mnemonic)
    if not operands:
        return None
    parts = [p.strip() for p in operands.split(",")]
    src = parts[-1]
    if "PTR" in src.upper() or "[" in src:
        return None
    tokens = hex_tokens(src)
    if tokens and re.fullmatch(r"0x[0-9a-f]+", src, re.I):
        return tokens[-1]
    if src.lower() in imm_by_reg:
        return imm_by_reg[src.lower()]
    return None


def mnemonic_is_continuation(mnemonic):
    return not mnemonic.strip()


def ctor_scan(path, addr_set, allow_interleaved=False):
    stats = {addr: {"ctor": [], "call_target": 0, "mov_ecx": 0} for addr in addr_set}
    first = None
    last = None
    prev = None
    prev_prev = None
    for ins in iter_insns(path):
        if first is None:
            first = ins["addr"]
        last = ins["addr"]
        call_match = CALL_RE.match(ins["mnem"])
        reg_match = MOV_REG_IMM_RE.match(ins["mnem"])
        if reg_match:
            imm_by_key = int(reg_match.group(2), 16)
            if imm_by_key in stats:
                stats[imm_by_key]["mov_ecx"] += 1
        if call_match:
            target = int(call_match.group(1), 16)
            if target in stats:
                stats[target]["call_target"] += 1
            if target == 0x401000:
                for candidate in (prev, prev_prev if allow_interleaved else None):
                    if candidate is None:
                        continue
                    prev_match = MOV_ECX_IMM_RE.match(candidate["mnem"])
                    if prev_match:
                        value = int(prev_match.group(1), 16)
                        if value in stats:
                            stats[value]["ctor"].append((candidate, ins))
                        break
        prev_prev = prev
        prev = ins
    return stats, first, last


def print_ctor_stats(title, addr_list, stats):
    section(title)
    for addr in addr_list:
        info = stats[addr]
        sites = info["ctor"]
        print("%s ctor_sites=%d unique=%s call_target_hits=%d mov_ecx_hits=%d" % (
            hx(addr), len(sites), "yes" if len(sites) == 1 else "no",
            info["call_target"], info["mov_ecx"]))
        for mov_ins, call_ins in sites:
            print("    mov %08x  %s  %s" % (mov_ins["addr"], mov_ins["bytes"], mov_ins["mnem"]))
            print("    cal %08x  %s  %s" % (call_ins["addr"], call_ins["bytes"], call_ins["mnem"]))


def slot_scan(path, slot_set, ctrl_slot_set, pair_ctrl_set):
    slot_records = []
    ctrl_slot_records = []
    func_slots = collections.defaultdict(set)
    func_pair_ctrl = collections.defaultdict(set)
    pair_ctrl_mentions = 0
    imm_by_reg = {}
    for ins, start in iter_with_funcs(path):
        reg_match = MOV_REG_IMM_RE.match(ins["mnem"])
        if reg_match:
            imm_by_reg[reg_match.group(1).lower()] = int(reg_match.group(2), 16)
        src_imm = source_immediate(ins["mnem"], imm_by_reg)
        for value, mode, load, index, part, parsed_src in classify_refs(ins["mnem"], slot_set):
            record = {
                "addr": ins["addr"], "bytes": ins["bytes"], "mnem": ins["mnem"],
                "func": start, "slot": value, "mode": mode, "load": load,
                "operand_index": index, "operand": part,
                "src_imm": source_immediate(ins["mnem"], imm_by_reg, parsed_src),
            }
            slot_records.append(record)
            if "R" in mode:
                func_slots[start].add((value - SLOTS[0]) // 4)
        for value, mode, load, index, part, parsed_src in classify_refs(ins["mnem"], ctrl_slot_set):
            ctrl_slot_records.append({
                "addr": ins["addr"], "bytes": ins["bytes"], "mnem": ins["mnem"],
                "slot": value, "mode": mode, "load": load,
                "src_imm": source_immediate(ins["mnem"], imm_by_reg, parsed_src),
            })
        for value, mode, load, index, part, parsed_src in classify_refs(ins["mnem"], pair_ctrl_set):
            pair_ctrl_mentions += 1
            if "R" in mode:
                func_pair_ctrl[start].add(value)
    return slot_records, ctrl_slot_records, func_slots, func_pair_ctrl, pair_ctrl_mentions


def print_slot_records(title, records, slot_list):
    section(title)
    by_slot = collections.defaultdict(list)
    for rec in records:
        by_slot[rec["slot"]].append(rec)
    for slot in slot_list:
        idx = (slot - SLOTS[0]) // 4
        subset = by_slot.get(slot, [])
        reads = sum(1 for r in subset if "R" in r["mode"])
        writes = sum(1 for r in subset if "W" in r["mode"])
        loads = sum(1 for r in subset if r["load"])
        print("slot %d %s total=%d read=%d write=%d ecx_edx_ds_load=%d" % (
            idx, hx(slot), len(subset), reads, writes, loads))
        for rec in sorted(subset, key=lambda r: r["addr"]):
            print("    %08x  bytes=%s  func=%s  mode=%s  load=%s  src_imm=%s  %s" % (
                rec["addr"], rec["bytes"], hx(rec["func"]), rec["mode"],
                "yes" if rec["load"] else "no",
                hx(rec["src_imm"]) if rec["src_imm"] is not None else "none",
                rec["mnem"]))


def pair_stats(func_map):
    pair_counter = collections.Counter()
    pair_funcs = collections.defaultdict(list)
    functions_with_pairs = []
    hit_functions = []
    hit_pair_count = 0
    for func in sorted(func_map):
        slots = sorted(func_map[func])
        if len(slots) < 2:
            continue
        pairs = list(itertools.combinations(slots, 2))
        functions_with_pairs.append((func, slots, pairs))
        pair_here = False
        for pair in pairs:
            pair_counter[pair] += 1
            pair_funcs[pair].append(func)
            if pair[1] - pair[0] == 4:
                hit_pair_count += 1
                pair_here = True
        if pair_here:
            hit_functions.append(func)
    return {
        "functions_with_pairs": functions_with_pairs,
        "pair_counter": pair_counter,
        "pair_funcs": pair_funcs,
        "hit_functions": hit_functions,
        "hit_pair_count": hit_pair_count,
        "other_pair_count": sum(pair_counter.values()) - hit_pair_count,
    }


def build_func_ranges(path, targets):
    ranges = {}
    last_start = None
    last_ins = None
    target_set = set(targets)
    for ins, start in iter_with_funcs(path):
        if last_start is not None and start != last_start:
            if last_start in target_set and last_start not in ranges:
                ranges[last_start] = (last_start, ins["addr"])
        last_start = start
        last_ins = ins
    if last_start is not None and last_ins is not None:
        if last_start in target_set and last_start not in ranges:
            width = len(last_ins["bytes"].split())
            ranges[last_start] = (last_start, last_ins["addr"] + width)
    return ranges


def collect_ranged_insns(path, ranges):
    ordered = sorted(ranges.items(), key=lambda kv: kv[1][0])
    result = {start: [] for start in ranges}
    cursor = 0
    for ins in iter_insns(path):
        while cursor < len(ordered) and ins["addr"] >= ordered[cursor][1][1]:
            cursor += 1
        if cursor >= len(ordered):
            break
        start, (_, end) = ordered[cursor]
        if start <= ins["addr"] < end:
            result[start].append(ins)
    return result


def bracket_displacements(operand):
    out = []
    for inside in re.findall(r"\[([^\]]+)\]", operand):
        tokens = re.findall(r"0x[0-9a-f]+", inside, re.I)
        if not tokens:
            continue
        value = int(tokens[-1], 16)
        if re.search(r"-\s*0x[0-9a-f]+", inside, re.I):
            value = -value
        out.append(value)
    return out


def field_accesses(mnemonic):
    op, operands = split_mnem(mnemonic)
    if not operands:
        return []
    parts = [p.strip() for p in operands.split(",")]
    result = []
    for index, part in enumerate(parts):
        disps = bracket_displacements(part)
        if not disps:
            continue
        mode = classify_op_operand(op, index, len(parts))
        size_match = SIZE_RE.search(part)
        size = {"byte": 1, "word": 2, "dword": 4, "qword": 8}.get(size_match.group(1).lower()) if size_match else None
        for disp in disps:
            result.append((disp, mode, size, part))
    return result


def print_structures(path):
    section("6 structure windows raw listing")
    ranges = build_func_ranges(path, LIST_TARGETS)
    ranged = collect_ranged_insns(path, ranges)
    for target in LIST_TARGETS:
        print("--- function %s ---" % hx(target))
        if target not in ranges:
            print("unavailable: function start not observed")
            continue
        start, end = ranges[target]
        print("range %s..%s" % (hx(start), hx(end)))
        for ins in ranged.get(target, []):
            print("    %08x  %s  %s" % (ins["addr"], ins["bytes"], ins["mnem"]))

    section("6 structure field displacement sets")
    accesses = {}
    for target in STRUCT_TARGETS:
        acc = []
        for ins in ranged.get(target, []):
            for disp, mode, size, part in field_accesses(ins["mnem"]):
                acc.append((ins["addr"], disp, mode, size, part, ins["mnem"]))
        accesses[target] = acc
        print("--- %s ---" % hx(target))
        for item in acc:
            print("    %08x disp=%s mode=%s size=%s operand=%s  %s" % (
                item[0], hx(item[1]) if item[1] >= 0 else "-" + hx(-item[1]),
                item[2], str(item[3]) if item[3] is not None else "none",
                item[4], item[5]))
        write_disp = sorted(set(item[1] for item in acc if "W" in item[2]))
        read_disp = sorted(set(item[1] for item in acc if "R" in item[2]))
        print("  write_disp=%s" % ",".join(hx(v) if v >= 0 else "-" + hx(-v) for v in write_disp))
        print("  read_disp=%s" % ",".join(hx(v) if v >= 0 else "-" + hx(-v) for v in read_disp))

    section("6 structure size lower bound")
    positive = [item for target in STRUCT_TARGETS for item in accesses[target] if item[1] >= 0]
    if not positive:
        print("max_nonnegative_disp=unavailable")
        print("endpoint_lower_bound=unavailable")
        print("0x78_supported=unavailable")
    else:
        max_disp = max(item[1] for item in positive)
        endpoints = [(item[1] + (item[3] or 4)) for item in positive]
        max_end = max(endpoints)
        print("max_nonnegative_disp=%s" % hx(max_disp))
        print("endpoint_lower_bound=%s" % hx(max_end))
        print("0x78_supported=%s" % ("yes" if max_end <= 0x78 else "no"))


def main():
    digest = hashlib.sha256()
    line_count = 0
    byte_count = 0
    with open(ASM, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            line_count += chunk.count(b"\n")
            byte_count += len(chunk)
    section("input identity")
    print("path=%s" % ASM)
    print("bytes=%d" % byte_count)
    print("sha256=%s" % digest.hexdigest())
    print("line_count=%d" % line_count)

    object_set = set(OBJECTS)
    stats, text_first, text_last = ctor_scan(ASM, object_set, allow_interleaved=True)
    print("scan_mode=mov_ecx_imm followed within two instructions by call_0x401000")
    print_ctor_stats("1 nine-object ctor census", OBJECTS, stats)

    section("7 control object addresses plus 0x1000")
    shifted_objects = [addr + 0x1000 for addr in TABLE_OBJECTS]
    shifted_stats, _, _ = ctor_scan(ASM, set(shifted_objects))
    print_ctor_stats("7 shifted object ctor census", shifted_objects, shifted_stats)

    section("7 random text-aligned ctor addresses")
    text_lo = ((text_first + 3) // 4) * 4
    text_hi = text_last
    candidates = list(range(text_lo, text_hi + 1, 4))
    random_text = random.Random(266).sample(candidates, 8)
    random_stats, _, _ = ctor_scan(ASM, set(random_text))
    print_ctor_stats("7 random text-aligned ctor census", sorted(random_text), random_stats)

    section("5 random non-slot control addresses for pair test")
    pair_candidates = [addr for addr in range(0x87e600, 0x87e900, 4) if addr not in set(SLOTS)]
    pair_ctrl = sorted(random.Random(2662).sample(pair_candidates, 8))
    pair_ctrl_set = set(pair_ctrl)
    pair_ctrl_index = {addr: i for i, addr in enumerate(pair_ctrl)}
    print("seed=2662 range=%s..%s count=%d" % (hx(pair_candidates[0]), hx(pair_candidates[-1]), len(pair_candidates)))
    for addr in pair_ctrl:
        print("    ctrl_index=%d addr=%s" % (pair_ctrl_index[addr], hx(addr)))

    ctrl_slot_set = set(addr + 0x1000 for addr in SLOTS)
    slot_records, ctrl_slot_records, func_slots, func_pair_ctrl, pair_ctrl_mentions = slot_scan(
        ASM, set(SLOTS), ctrl_slot_set, pair_ctrl_set)

    print_slot_records("2 all slot reference points", slot_records, SLOTS)

    section("2 write-point verification")
    writes = [rec for rec in slot_records if "W" in rec["mode"]]
    expected_writes = set(EXPECTED_WRITES)
    unexpected = [rec for rec in writes if rec["addr"] not in expected_writes]
    missing = sorted(addr for addr in EXPECTED_WRITES if not any(rec["addr"] == addr for rec in writes))
    print("total_write_points=%d" % len(writes))
    print("unexpected_write_points=%d" % len(unexpected))
    for rec in sorted(unexpected, key=lambda r: r["addr"]):
        print("    unexpected %08x slot=%s src_imm=%s %s" % (
            rec["addr"], hx(rec["slot"]),
            hx(rec["src_imm"]) if rec["src_imm"] is not None else "none", rec["mnem"]))
    print("missing_expected_writes=%s" % (",".join(hx(v) for v in missing) if missing else "none"))
    for addr in EXPECTED_WRITES:
        subset = [rec for rec in writes if rec["addr"] == addr]
        if not subset:
            print("    %08x absent" % addr)
            continue
        rec = subset[0]
        print("    %08x slot=%d dst=%s src_imm=%s %s" % (
            addr, (rec["slot"] - SLOTS[0]) // 4, hx(rec["slot"]),
            hx(rec["src_imm"]) if rec["src_imm"] is not None else "none", rec["mnem"]))

    section("3 permutation table")
    addr_to_slot = {}
    slot_to_addr = {}
    conflicts = []
    for rec in writes:
        if rec["src_imm"] is None or rec["src_imm"] not in set(TABLE_OBJECTS):
            continue
        idx = (rec["slot"] - SLOTS[0]) // 4
        if idx in slot_to_addr and slot_to_addr[idx] != rec["src_imm"]:
            conflicts.append((idx, slot_to_addr[idx], rec["src_imm"], rec["addr"]))
        slot_to_addr[idx] = rec["src_imm"]
        addr_to_slot[rec["src_imm"]] = idx
    print("write_value_conflicts=%d" % len(conflicts))
    for conflict in conflicts:
        print("    slot=%d old=%s new=%s at=%08x" % (
            conflict[0], hx(conflict[1]), hx(conflict[2]), conflict[3]))
    print("address_to_slot_index")
    for addr in sorted(addr_to_slot):
        if addr in set(TABLE_OBJECTS):
            print("    %s -> %d" % (hx(addr), addr_to_slot[addr]))
    print("slot_index_to_address")
    for idx in sorted(slot_to_addr):
        print("    %d -> %s" % (idx, hx(slot_to_addr[idx])))
    seq = [addr_to_slot[addr] for addr in sorted(addr_to_slot) if addr in set(TABLE_OBJECTS)]
    print("address_ascending_slot_sequence=%s" % ",".join(str(v) for v in seq))
    identity = all(value == index for index, value in enumerate(seq))
    print("identity=%s" % ("yes" if identity else "no"))
    print("listed_table_object_order=%s" % ",".join(hx(v) for v in TABLE_OBJECTS))

    section("4 reader function aggregation")
    print("function_entry_rule=first non-padding instruction after previous ret or 90/cc padding; padding bytes reset the entry state")
    for slot in SLOTS:
        idx = (slot - SLOTS[0]) // 4
        readers = sorted(func for func, slots in func_slots.items() if idx in slots)
        print("slot %d %s reader_functions=%d entries=%s" % (
            idx, hx(slot), len(readers), ",".join(hx(v) for v in readers) if readers else "none"))
    for func in sorted(func_slots):
        print("function %s reads_slots=%s" % (
            hx(func), ",".join(str(v) for v in sorted(func_slots[func]))))

    section("5 pair hypothesis on slot readers")
    stats_pair = pair_stats(func_slots)
    print("functions_with_two_or_more_distinct_slots=%d" % len(stats_pair["functions_with_pairs"]))
    for func, slots, pairs in stats_pair["functions_with_pairs"]:
        print("    %s slots=%s pairs=%s" % (
            hx(func), ",".join(str(v) for v in slots),
            ";".join("%d,%d" % p for p in pairs)))
    print("hit_pair_count_i_i_plus_4=%d" % stats_pair["hit_pair_count"])
    print("hit_functions_i_i_plus_4=%d" % len(stats_pair["hit_functions"]))
    print("hit_function_entries=%s" % (",".join(hx(v) for v in stats_pair["hit_functions"]) if stats_pair["hit_functions"] else "none"))
    print("other_pair_count=%d" % stats_pair["other_pair_count"])
    print("all_pair_histogram")
    for pair in sorted(stats_pair["pair_counter"]):
        tag = "HIT" if pair[1] - pair[0] == 4 else "OTHER"
        print("    %d,%d count=%d class=%s" % (pair[0], pair[1], stats_pair["pair_counter"][pair], tag))

    section("5 random-address pair control")
    batch_funcs = set(func_slots)
    restricted = {func: vals for func, vals in func_pair_ctrl.items() if func in batch_funcs}
    remapped = {func: set(pair_ctrl_index[addr] for addr in vals) for func, vals in restricted.items()}
    ctrl_stats = pair_stats(remapped)
    print("pair_ctrl_mentions_all_text=%d" % pair_ctrl_mentions)
    print("pair_ctrl_functions_in_slot_reader_batch=%d" % len(restricted))
    print("pair_ctrl_functions_with_two_or_more=%d" % len(ctrl_stats["functions_with_pairs"]))
    print("pair_ctrl_i_i_plus_4_hits=%d" % ctrl_stats["hit_pair_count"])
    print("pair_ctrl_other_pair_hits=%d" % ctrl_stats["other_pair_count"])
    for pair in sorted(ctrl_stats["pair_counter"]):
        print("    ctrl_pair %d,%d count=%d" % (pair[0], pair[1], ctrl_stats["pair_counter"][pair]))

    section("7 shifted slot write control")
    print("shifted_slot_mentions=%d" % len(ctrl_slot_records))
    shifted_writes = [rec for rec in ctrl_slot_records if "W" in rec["mode"]]
    print("shifted_slot_write_points=%d" % len(shifted_writes))
    for rec in shifted_writes:
        print("    %08x slot=%s %s" % (rec["addr"], hx(rec["slot"]), rec["mnem"]))

    print_structures(ASM)


if __name__ == "__main__":
    main()
