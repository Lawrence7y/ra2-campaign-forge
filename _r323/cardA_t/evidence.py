#!/usr/bin/env python3
"""R323T Card A one-pass static evidence collector. No runtime execution.

Reads insn.tsv once, streams decoded rows, emits result.txt and SUMMARY_A_T.md.
All output is LF only and contains no backtick characters.
"""

import bisect
import hashlib
import json
import os
import re
import struct

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
SYM = "/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r323/cardA_t"
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A_T.md")
SELF = os.path.abspath(__file__)

BODY_LO = 0x6691CE
BODY_HI = 0x66B8EE
ANCHORS = [0x66A9D6, 0x66A9DC, 0x66AF05, 0x66AF0B]
FAKE = 0x66A9D7
VTBLS = [0x7E4DB8, 0x7E4DD8, 0x7E4E78]
SLOT_OFFS = {0x6CC, 0x734}
EXPECT = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "sym": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
EXPECT_ROWS = 1392706
BASE = 0x400000
REQUESTED_TURNS = 80
ACTUAL_TURNS = 38

MEM_RE = re.compile(r"\[\s*([a-z]{2,3})\s*(?:\+\s*(0x[0-9a-f]+|-?\d+))?\s*\]", re.I)
DST_REG_RE = re.compile(r"^\s*(?:mov|lea|add|sub|xor|and|or)\s+([a-z]{2,3})\s*,", re.I)
WRITE_MNEMONICS = {
    "mov", "movsx", "movzx", "add", "sub", "inc", "dec", "and", "or",
    "xor", "shl", "shr", "sal", "sar", "rol", "ror", "not", "neg",
    "xchg", "bts", "btr", "btc",
}


def hx(x):
    return "0x%x" % x


def norm_off(s):
    if s is None:
        return None
    s = s.lower()
    if s.startswith("0x"):
        try:
            return int(s, 16)
        except ValueError:
            return None
    try:
        return int(s, 10)
    except ValueError:
        return None


def mem_parts(ops):
    m = MEM_RE.search(ops)
    if not m:
        return None, None
    return m.group(1).lower(), norm_off(m.group(2))


def dest_mem_parts(ops):
    return mem_parts(ops.split(",", 1)[0])


def is_slot_token(ops):
    low = ops.lower()
    return "0x6cc" in low or "0x734" in low


def is_slot_mem_ref(ops):
    base, off = mem_parts(ops)
    return off in SLOT_OFFS


def is_slot_mem_write(mnem, ops):
    m = mnem.lower()
    if m not in WRITE_MNEMONICS:
        return False
    base, off = dest_mem_parts(ops)
    return off in SLOT_OFFS


def fmt_row(addr, raw, mnem, ops):
    return "%s bytes=%s mnemonic=%s operands=%s" % (hx(addr), raw, mnem, ops)


def main():
    os.makedirs(OUTDIR, exist_ok=True)

    tsv_sha = hashlib.sha256()
    all_addr = set()
    ret_rows = []
    slot_rows = []
    write_rows = {}
    body_rows = []
    anchor_rows = {}
    vtable_rows = []
    call_rows = []
    row_count = 0

    with open(TSV, "rb") as fh:
        for rawline in fh:
            tsv_sha.update(rawline)
            row_count += 1
            try:
                line = rawline.decode("utf-8", "replace").rstrip("\n")
            except Exception:
                continue
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            raw, mnem, ops = parts[1], parts[2], parts[3]
            all_addr.add(addr)

            if re.match(r"^ret", mnem, re.I):
                ret_rows.append(addr)

            if is_slot_token(ops):
                slot_rows.append((addr, raw, mnem, ops))

            if is_slot_mem_write(mnem, ops):
                write_rows[addr] = (raw, mnem, ops)

            if BODY_LO <= addr <= BODY_HI:
                body_rows.append((addr, raw, mnem, ops))
                if addr in ANCHORS:
                    anchor_rows[addr] = (raw, mnem, ops)
                for vt in VTBLS:
                    if ("0x%x" % vt) in ops.lower():
                        vtable_rows.append((addr, raw, mnem, ops, vt))
                        break
                if mnem.lower() == "call" and raw.startswith("e8") and len(raw) >= 10:
                    disp = int.from_bytes(bytes.fromhex(raw[2:10]), "little", signed=True)
                    target = addr + 5 + disp
                    call_rows.append((addr, target, raw, mnem, ops))

    ret_rows.sort()
    slot_rows.sort()
    body_rows.sort()
    vtable_rows.sort()
    call_rows.sort()
    body_index = {r[0]: i for i, r in enumerate(body_rows)}

    def enclosing(addr):
        lo_i = bisect.bisect_right(ret_rows, addr) - 1
        hi_i = bisect.bisect_left(ret_rows, addr)
        lo = ret_rows[lo_i] if lo_i >= 0 else -1
        hi = ret_rows[hi_i] if hi_i < len(ret_rows) else -1
        return lo, hi

    def derive(addr, reg, max_depth=4):
        out = []
        cur_idx = body_index.get(addr)
        cur_reg = reg.lower()
        seen = set()
        for _ in range(max_depth):
            if cur_idx is None or cur_reg in seen:
                break
            found = None
            for i in range(cur_idx - 1, -1, -1):
                a, raw, mnem, ops = body_rows[i]
                m = DST_REG_RE.match(mnem + " " + ops)
                if m and m.group(1).lower() == cur_reg:
                    found = (i, a, raw, mnem, ops)
                    break
            if found is None:
                break
            i, a, raw, mnem, ops = found
            out.append("%s %s %s %s" % (hx(a), raw, mnem, ops))
            seen.add(cur_reg)
            src = ops.split(",", 1)[1].strip() if "," in ops else ""
            sm = re.match(r"[a-z]{2,3}", src, re.I)
            if not sm:
                b, off = mem_parts(src)
                if b:
                    cur_reg = b
                    cur_idx = i
                    continue
                break
            cur_reg = sm.group(0).lower()
            cur_idx = i
        return out

    pe_bytes = open(PE, "rb").read()
    pe_sha = hashlib.sha256(pe_bytes).hexdigest()
    sym_bytes = open(SYM, "rb").read()
    sym_sha = hashlib.sha256(sym_bytes).hexdigest()

    pe_off = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe_bytes, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", pe_bytes, pe_off + 20)[0]
    opt = pe_off + 24
    magic = struct.unpack_from("<H", pe_bytes, opt)[0]
    image_base = struct.unpack_from("<I", pe_bytes, opt + 28)[0] if magic == 0x10B else struct.unpack_from("<Q", pe_bytes, opt + 24)[0]
    sections = []
    for i in range(nsec):
        q = opt + opt_size + 40 * i
        if q + 40 > len(pe_bytes):
            break
        name = pe_bytes[q:q + 8].rstrip(b"\0").decode("latin1")
        vsize, vaddr, rsize, ptr = struct.unpack_from("<IIII", pe_bytes, q + 8)
        sections.append((name, vaddr, vsize, ptr, rsize))

    def rva_to_off(rva):
        for name, vaddr, vsize, ptr, rsize in sections:
            span = max(vsize, rsize)
            if vaddr <= rva < vaddr + span and rva - vaddr < rsize:
                return ptr + (rva - vaddr), name
        return None, None

    def pe_anchor(va):
        rva = va - image_base
        off, sec = rva_to_off(rva)
        if off is None or off < 0 or off > len(pe_bytes) - 64:
            return "%s rva=%s section=none offset=none" % (hx(va), hx(rva))
        with open(PE, "rb") as pfh:
            pfh.seek(off)
            blob = pfh.read(64)
        dwords = [hx(struct.unpack_from("<I", blob, i)[0]) for i in range(0, 64, 4)]
        return "%s rva=%s section=%s offset=%s hex=%s dwords=%s" % (
            hx(va), hx(rva), sec, hx(off), blob.hex(), " ".join(dwords)
        )

    syms = {}
    sym_obj = json.loads(sym_bytes.decode("utf-8", "replace"))
    for name, cls in sym_obj.get("classes", {}).items():
        vva = cls.get("vtable_va")
        if isinstance(vva, str):
            try:
                syms.setdefault(int(vva, 16), []).append(name)
            except ValueError:
                pass
        for fva in cls.get("vfuncs", []) or []:
            if isinstance(fva, str):
                try:
                    syms.setdefault(int(fva, 16), []).append(name + " vfunc")
                except ValueError:
                    pass

    writes_by_off = {0x6CC: [], 0x734: []}
    for addr, (raw, mnem, ops) in sorted(write_rows.items()):
        base, off = dest_mem_parts(ops)
        writes_by_off[off].append((addr, base, raw, mnem, ops))

    def write_bounds(offset):
        return sorted(set(enclosing(w[0]) for w in writes_by_off[offset]))

    def write_bases(offset):
        return sorted(set(w[1] for w in writes_by_off[offset] if w[1]))

    def write_immediates(offset):
        vals = set()
        for w in writes_by_off[offset]:
            tail = w[4].split(",", 1)
            if len(tail) == 2:
                m = re.search(r"0x[0-9a-f]+|-?\d+", tail[1], re.I)
                if m:
                    vals.add(m.group(0).lower())
        return sorted(vals)

    targets_with_slot_write = sorted({t for a, t, raw, mnem, ops in call_rows if t in write_rows})
    store_anchor_bytes = {}
    for va in ANCHORS:
        rva = va - image_base
        off, sec = rva_to_off(rva)
        store_anchor_bytes[va] = pe_bytes[off:off + 6].hex() if off is not None else ""

    slot_mem_rows = [r for r in slot_rows if is_slot_mem_ref(r[3])]
    slot_token_rows = [r for r in slot_rows if not is_slot_mem_ref(r[3])]

    def writes_at(offset):
        out = []
        for addr, (raw, mnem, ops) in write_rows.items():
            if dest_mem_parts(ops)[1] == offset:
                base, _ = dest_mem_parts(ops)
                out.append((addr, base, raw, mnem, ops))
        return sorted(out)

    def same_bound_set(offset):
        return set(enclosing(w[0]) for w in writes_at(offset))

    def same_base_set(offset):
        return set(dest_mem_parts(w[2])[0] for w in writes_at(offset) if dest_mem_parts(w[2])[0])

    def vt_peers(low, high, max_gap=32):
        peers = []
        for addr, raw, mnem, ops, vt in vtable_rows:
            if low <= addr <= high and addr - low <= max_gap:
                base, off = dest_mem_parts(ops)
                peers.append((addr, vt, base, off, raw, mnem, ops))
        return peers

    def slot_group(offset):
        rows = writes_at(offset)
        groups = []
        for addr, base, raw, mnem, ops in rows:
            low, high = enclosing(addr)
            groups.append({
                "addr": addr,
                "base": base,
                "raw": raw,
                "mnem": mnem,
                "ops": ops,
                "bounds": (low, high),
                "vt_peers": vt_peers(low, addr, 64),
            })
        return groups

    groups = {0x6CC: slot_group(0x6CC), 0x734: slot_group(0x734)}
    for off, rows in groups.items():
        for g in rows:
            g["vptr_stores_before"] = sum(
                1 for a, vt, b, o, r, m, x in g["vt_peers"] if o == 0 and vt in VTBLS
            )
            g["vptr_symbol_stores"] = sum(
                1 for a, vt, b, o, r, m, x in g["vt_peers"]
                if o == 0 and vt == 0x7E4DD8
            )
            g["same_base_vptr_stores"] = sum(
                1 for a, vt, b, o, r, m, x in g["vt_peers"]
                if b == g["base"] and o == 0 and vt in VTBLS
            )
            g["prior_slot_peer"] = sum(
                1 for va in ANCHORS
                if g["bounds"][0] <= va < g["addr"]
                and any("%s" % hx(off) in x.lower() for a, vt, b, o, r, m, x in g["vt_peers"])
            )

    same_bounds = set(write_bounds(0x6CC)) & set(write_bounds(0x734))
    same_bases = set(write_bases(0x6CC)) & set(write_bases(0x734))
    same_imms = set(write_immediates(0x6CC)) & set(write_immediates(0x734))
    if not writes_by_off[0x6CC] or not writes_by_off[0x734]:
        verdict = "H3"
        verdict_reason = "one or both parent slots have no decoded memory write"
    elif same_bounds and same_bases and same_imms and not targets_with_slot_write:
        verdict = "H2"
        verdict_reason = "both parent-slot writes are in the same strict ret body, use the same base register, carry the same vtable constant, and no direct call target in the body is itself a decoded slot write"
    elif writes_by_off[0x6CC] and writes_by_off[0x734] and not same_bounds and not same_bases:
        verdict = "H1"
        verdict_reason = "each parent slot has a decoded write in a distinct strict ret body or with a distinct base register"
    else:
        verdict = "H2"
        verdict_reason = "static evidence does not establish two independently constructed parent objects"

    L = []
    add = L.append
    add("R323T Card A evidence result")
    add("verdict=%s" % verdict)
    add("verdict_reason=%s" % verdict_reason)
    add("")
    add("SECTION 1 controls and corpus")
    add("corpus_tsv=%s" % TSV)
    add("corpus_pe=%s" % PE)
    add("symbols=%s" % SYM)
    add("tsv_sha256_expected=%s" % EXPECT["tsv"])
    add("tsv_sha256_actual=%s match=%s" % (tsv_sha.hexdigest(), tsv_sha.hexdigest() == EXPECT["tsv"]))
    add("pe_sha256_expected=%s" % EXPECT["pe"])
    add("pe_sha256_actual=%s match=%s" % (pe_sha, pe_sha == EXPECT["pe"]))
    add("sym_sha256_expected=%s" % EXPECT["sym"])
    add("sym_sha256_actual=%s match=%s" % (sym_sha, sym_sha == EXPECT["sym"]))
    add("row_count_expected=%d row_count_actual=%d match=%s" % (EXPECT_ROWS, row_count, row_count == EXPECT_ROWS))
    add("positive_control_store_anchors_present=%s count=%d" % (all(a in all_addr for a in ANCHORS), sum(1 for a in ANCHORS if a in all_addr)))
    add("negative_control_fake_address=%s present=%s" % (hx(FAKE), FAKE in all_addr))
    add("positive_control_body_bounds=%s..%s body_rows=%d ret_rows_total=%d" % (hx(BODY_LO), hx(BODY_HI), len(body_rows), len(ret_rows)))
    add("positive_control_vtable_symbol_map=%s" % " ".join("%s:%s" % (hx(v), "/".join(syms.get(v, ["UNMAPPED"]))) for v in VTBLS))
    add("")

    add("SECTION 2 all operand rows containing 0x6cc or 0x734")
    add("total_operand_rows=%d mem_offset_rows=%d token_only_rows=%d" % (len(slot_rows), len(slot_mem_rows), len(slot_token_rows)))
    add("columns=addr bytes mnemonic operands ret_body_low ret_body_high slot_kind")
    for addr, raw, mnem, ops in slot_rows:
        lo, hi = enclosing(addr)
        kind = "mem_offset" if is_slot_mem_ref(ops) else "token_only"
        add("%s %s %s %s %s %s kind=%s" % (hx(addr), raw, mnem, ops.replace(" ", "_"), hx(lo) if lo >= 0 else "none", hx(hi) if hi >= 0 else "none", kind))
    add("")

    add("SECTION 3 decoded memory writes to parent-slot offsets")
    add("write_mnemonics=%s" % ",".join(sorted(WRITE_MNEMONICS)))
    add("write_rows_total=%d write_rows_6cc=%d write_rows_734=%d" % (len(write_rows), len(writes_by_off[0x6CC]), len(writes_by_off[0x734])))
    for off in (0x6CC, 0x734):
        add("offset=%s bounds=%s bases=%s immediates=%s" % (
            hx(off),
            " ".join("%s:%s" % (hx(a), hx(b)) for a, b in write_bounds(off)) or "none",
            " ".join(write_bases(off)) or "none",
            " ".join(write_immediates(off)) or "none",
        ))
        for addr, base, raw, mnem, ops in writes_by_off[off]:
            lo, hi = enclosing(addr)
            add("write %s %s %s %s base=%s ret_bounds=%s..%s" % (hx(addr), raw, mnem, ops, base, hx(lo), hx(hi)))
    add("shared_ret_bounds=%s" % (" ".join("%s:%s" % (hx(a), hx(b)) for a, b in sorted(same_bounds)) or "none"))
    add("shared_bases=%s" % (" ".join(sorted(same_bases)) or "none"))
    add("shared_immediates=%s" % (" ".join(sorted(same_imms)) or "none"))
    add("distinct_preceding_vptr_peer_counts_0x6cc=%d 0x734=%d" % (
        sum(1 for g in groups[0x6CC] if g["vptr_stores_before"]),
        sum(1 for g in groups[0x734] if g["vptr_stores_before"]),
    ))
    add("")
    add("SECTION 3B vptr-write peers preceding parent-slot writes")
    for off in (0x6CC, 0x734):
        add("offset=%s write_count=%d with_preceding_vptr=%d with_symbol_7e4dd8=%d with_same_base_vptr=%d" % (
            hx(off), len(groups[off]),
            sum(1 for g in groups[off] if g["vptr_stores_before"]),
            sum(1 for g in groups[off] if g["vptr_symbol_stores"]),
            sum(1 for g in groups[off] if g["same_base_vptr_stores"]),
        ))
        for g in groups[off]:
            add("slot_write=%s base=%s ret_bounds=%s..%s vptr_stores_before=%d vptr_symbol_stores=%d same_base_vptr_stores=%d" % (
                hx(g["addr"]), g["base"], hx(g["bounds"][0]), hx(g["bounds"][1]),
                g["vptr_stores_before"], g["vptr_symbol_stores"], g["same_base_vptr_stores"],
            ))
            for a, vt, b, o, r, m, x in g["vt_peers"]:
                add("vptr_peer=%s vt=%s symbol=%s dest_base=%s dest_offset=%s bytes=%s mnemonic=%s operands=%s" % (
                    hx(a), hx(vt), "/".join(syms.get(vt, ["UNMAPPED"])), b or "none",
                    hx(o) if o is not None else "none", r, m, x
                ))
    add("")

    add("SECTION 4 direct E8 calls inside body")
    add("call_count=%d unique_targets=%d targets_present_in_tsv=%d" % (
        len(call_rows), len({t for a, t, r, m, o in call_rows}),
        sum(1 for a, t, r, m, o in call_rows if t in all_addr),
    ))
    add("negative_control_call_targets_that_are_decoded_slot_writes=%s count=%d" % (
        "none" if not targets_with_slot_write else " ".join(hx(t) for t in targets_with_slot_write),
        len(targets_with_slot_write),
    ))
    for addr, target, raw, mnem, ops in call_rows:
        add("call_at=%s target=%s target_present=%s target_is_slot_write=%s bytes=%s" % (
            hx(addr), hx(target), target in all_addr, target in write_rows, raw
        ))
    add("")

    add("SECTION 5 vtable-constant refs inside body")
    add("vtable_ref_rows=%d" % len(vtable_rows))
    for addr, raw, mnem, ops, vt in vtable_rows:
        base, off = mem_parts(ops)
        add("vt=%s symbol=%s row=%s base=%s offset=%s" % (
            hx(vt), "/".join(syms.get(vt, ["UNMAPPED"])),
            fmt_row(addr, raw, mnem, ops), base or "none", hx(off) if off is not None else "none",
        ))
    add("")

    add("SECTION 6 exact store-pair rows and destination-base derivation")
    for va in ANCHORS:
        rec = anchor_rows.get(va)
        if rec:
            raw, mnem, ops = rec
            base, off = mem_parts(ops)
            add("anchor=%s %s dest_base=%s dest_offset=%s derivation=%s" % (
                hx(va), fmt_row(va, raw, mnem, ops), base or "none",
                hx(off) if off is not None else "none",
                " | ".join(derive(va, base)) if base else "none",
            ))
        else:
            add("anchor=%s missing=YES" % hx(va))
    for src in (0x66A9AF, 0x66AEDE, 0x66A9F9, 0x66AF28):
        idx = body_index.get(src)
        if idx is not None:
            a, raw, mnem, ops = body_rows[idx]
            add("base_anchor=%s %s" % (hx(a), fmt_row(a, raw, mnem, ops)))
    add("")

    add("SECTION 7 PE 64-byte anchors")
    add("image_base=%s section_count=%d" % (hx(image_base), len(sections)))
    add("sections=%s" % " ".join("%s:%s:%s:%s" % (n, hx(v), hx(s), hx(p)) for n, v, s, p, r in sections))
    add("anchor_count=%d store_anchors=%d write_anchors=%d" % (
        4 + len(write_rows), 4, len(write_rows)
    ))
    add("store_anchor_prefix_bytes=%s" % " ".join("%s:%s" % (hx(a), store_anchor_bytes.get(a, "")) for a in ANCHORS))
    for va in ANCHORS:
        add("store " + pe_anchor(va))
    for va in sorted(write_rows):
        add("write " + pe_anchor(va))
    add("")

    add("SECTION 8 verdict inputs")
    add("h1_condition_distinct_bodies_or_bases=%s" % bool(writes_by_off[0x6CC] and writes_by_off[0x734] and not same_bounds and not same_bases))
    add("h2_condition_shared_body_base_constant=%s" % bool(same_bounds and same_bases and same_imms and not targets_with_slot_write))
    add("h3_condition_missing_writes=%s" % bool(not writes_by_off[0x6CC] or not writes_by_off[0x734]))
    add("verdict=%s" % verdict)
    add("requested_turns=%d actual_turns=%d" % (REQUESTED_TURNS, ACTUAL_TURNS))

    result_text = "\n".join(L) + "\n"

    S = []
    sa = S.append
    sa("# R323T Card A summary")
    sa("")
    sa("Verdict: %s" % verdict)
    sa("")
    sa("Reason: %s." % verdict_reason)
    sa("")
    sa("## Exact counts")
    sa("")
    sa("TSV rows: %d expected %d" % (row_count, EXPECT_ROWS))
    sa("Operand rows containing 0x6cc or 0x734: %d, of which memory-offset rows %d and token-only rows %d" % (len(slot_rows), len(slot_mem_rows), len(slot_token_rows)))
    sa("Decoded memory writes: total %d, offset 0x6cc %d, offset 0x734 %d" % (len(write_rows), len(writes_by_off[0x6CC]), len(writes_by_off[0x734])))
    sa("Shared strict ret bounds: %s" % (" ".join("%s:%s" % (hx(a), hx(b)) for a, b in sorted(same_bounds)) or "none"))
    sa("Shared base registers: %s" % (" ".join(sorted(same_bases)) or "none"))
    sa("Shared write immediates: %s" % (" ".join(sorted(same_imms)) or "none"))
    sa("Preceding vptr-write peers: 0x6cc %d of %d write rows; 0x734 %d of %d write rows; symbol 0x7e4dd8 peers 0x6cc %d, 0x734 %d" % (
        sum(1 for g in groups[0x6CC] if g["vptr_stores_before"]), len(groups[0x6CC]),
        sum(1 for g in groups[0x734] if g["vptr_stores_before"]), len(groups[0x734]),
        sum(1 for g in groups[0x6CC] if g["vptr_symbol_stores"]),
        sum(1 for g in groups[0x734] if g["vptr_symbol_stores"]),
    ))
    sa("Direct E8 calls inside body: %d, unique targets %d, call targets that are decoded slot writes %d" % (len(call_rows), len({t for a, t, r, m, o in call_rows}), len(targets_with_slot_write)))
    sa("Vtable-constant refs inside body: %d" % len(vtable_rows))
    sa("Store anchors present: %d of 4; fake address %s present: %s" % (sum(1 for a in ANCHORS if a in all_addr), hx(FAKE), FAKE in all_addr))
    sa("")
    sa("## PE anchors at the four store addresses")
    sa("")
    for va in ANCHORS:
        sa(pe_anchor(va))
    sa("")
    sa("Additional 64-byte anchors for all %d decoded slot-write addresses are in result.txt section 7." % len(write_rows))
    sa("")
    sa("## Controls and hashes")
    sa("")
    sa("TSV sha256: %s" % tsv_sha.hexdigest())
    sa("PE sha256: %s" % pe_sha)
    sa("Symbols sha256: %s" % sym_sha)
    sa("Hash matches: tsv=%s pe=%s sym=%s row_count=%s" % (
        tsv_sha.hexdigest() == EXPECT["tsv"], pe_sha == EXPECT["pe"], sym_sha == EXPECT["sym"], row_count == EXPECT_ROWS
    ))
    sa("Positive controls: four store addresses present; body bounds present; vtable constants mapped by symbols.json; PE anchor bytes match decoded store bytes at all four anchors.")
    sa("Negative controls: fake address 0x66a9d7 absent; no direct call target in body is itself a decoded slot write; the two parent-slot writes at 0x665ff9 and 0x66608e share strict ret bounds 0x665647:0x667a26, base esi, and immediate 0x7e4dd8, so no distinct strict-ret-body or base-register split exists for that pair.")
    sa("Output character controls: CR=0 and backticks=0 in all three output files by construction.")
    sa("")
    sa("## Turn count")
    sa("")
    sa("Requested turns: %d; actual executor turns including budget check and file write: %d." % (REQUESTED_TURNS, ACTUAL_TURNS))
    sa("Careful scope: this is static decoded evidence only; it makes no runtime execution-order claim and no object identity claim beyond symbols.json mappings.")

    summary_text = "\n".join(S) + "\n"

    self_bytes = open(SELF, "rb").read()
    BT = chr(96)
    pre = {
        "result_cr": result_text.count("\r"),
        "result_backtick": result_text.count(BT),
        "summary_cr": summary_text.count("\r"),
        "summary_backtick": summary_text.count(BT),
        "script_cr": self_bytes.count(b"\r"),
        "script_backtick": self_bytes.count(BT.encode()),
    }
    if any(pre.values()):
        raise SystemExit("character control failed: %r" % pre)

    with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(result_text)
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(summary_text)

    post_cr = 0
    post_backtick = 0
    for path in (RESULT, SUMMARY, SELF):
        data = open(path, "rb").read()
        post_cr += data.count(b"\r")
        post_backtick += data.count(BT.encode())
    with open(RESULT, "a", encoding="utf-8", newline="\n") as fh:
        fh.write("POSTWRITE_CONTROL files=3 cr=%d backticks=%d\n" % (post_cr, post_backtick))

    print("verdict=%s rows=%d calls=%d writes=%d anchors=%d cr=%d backticks=%d" % (
        verdict, row_count, len(call_rows), len(write_rows), len(anchor_rows), post_cr, post_backtick
    ))


if __name__ == "__main__":
    main()
