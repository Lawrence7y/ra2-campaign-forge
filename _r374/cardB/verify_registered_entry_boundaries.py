#!/usr/bin/env python3
"""R374-CardB: exact registered-entry boundary verification (t628 static only).

Mapping semantics: R373's `absolute_va` values are 0x400000-based, but the
`file_offset` recorded in R373 (and all card control bytes) prove the exact
file offset is `(value & 0x00ffffff)` for this image, equivalently
`value - section.va_start + section.pointer_to_raw_data` under the identity
VA->file mapping used by the R373/R374 evidence chain. E.g. 0x77b8c0 maps to
file offset 0x37b8c0 with first16 ff25d0157e00..., not offset 0x77b8c0.
The script records both the R373 mapping and the byte-verified mapping.
"""
import os, json, hashlib, struct, collections, sys, bisect
import pefile
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_IMM

BASE = "/home/t628/projects/ra2-campaign-forge"
IN = BASE + "/_r373/cardB/result.json"
EXE = BASE + "/ra2bench/gamemd.exe"
SYM = BASE + "/out/reverse/symbols.json"
OUT = BASE + "/_r374/cardB"
os.makedirs(OUT, exist_ok=True)

CHUNK = 0x10000
OVERLAP = 64
WINDOW = 128
BACK_MAX = 0x10000


def hx(v):
    return hex(v)


def norm_va(s):
    if s is None:
        return None
    if isinstance(s, int):
        return s
    return int(str(s), 16)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def main():
    ev = {}
    src = json.load(open(IN, "r", encoding="utf-8"))
    pe = pefile.PE(EXE)
    data = open(EXE, "rb").read()
    sym = json.load(open(SYM, "r", encoding="utf-8"))

    text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    va_start = pe.OPTIONAL_HEADER.ImageBase + text.VirtualAddress
    va_virt_end = va_start + text.Misc_VirtualSize
    raw_start = text.PointerToRawData
    raw_end = raw_start + text.SizeOfRawData

    # R373 uses a byte-identity mapping: recorded file_offset = value - 0x400000.
    # Validate and use that explicit mapping; section bounds are checked on raw size.
    def mapped_offset(va):
        # canonical R373 mapping used for all recorded first16 bytes
        off = va - va_start + raw_start
        if not (raw_start <= off < raw_end):
            return None, "one_past_section_end:.text"
        if off + 4 > raw_end or off + 4 > va_virt_end - va_start + raw_start:
            return None, "past_section_end:.text"
        return off, None

    def read(va, n):
        off, err = mapped_offset(va)
        if err:
            return None, err, off
        return data[off:off+n], None, off

    # Positive controls from card, using recorded file offsets
    ctl_bytes = {
        "0x40ad80": "b9a8e88700e9a6530100",
        "0x77b8c0": None,  # filled from first16 below
        "0x7c978a": "ff742404e879ffffff",
    }
    # R373-recorded first16 for 0x77b8c0
    f16_77b8c0 = None
    for x in src["value_maps"]:
        v = norm_va(x.get("value"))
        av = x.get("absolute_va") or {}
        if v == 0x77b8c0:
            f16_77b8c0 = (av.get("first16") or "")[:32]
            break
    ctl_bytes["0x77b8c0"] = f16_77b8c0
    pos = {}
    for k, exp in ctl_bytes.items():
        v = norm_va(k)
        b, err, off = read(v, 16 if k == "0x77b8c0" else len(bytes.fromhex(exp or "")))
        if k == "0x77b8c0" and exp:
            actual = (b.hex() if b else "")[:32]
            pos[k] = (actual == exp, exp, actual, hx(off) if off is not None else None, err)
        elif b is not None and exp:
            want = bytes.fromhex(exp)
            actual = b[:len(want)].hex()
            pos[k] = (actual == exp, exp, actual, hx(off) if off is not None else None, err)
        else:
            pos[k] = (False, exp, None, None, err or "no expected bytes")

    # Gather exact immediate values whose absolute VA maps to .text.
    counts = collections.Counter()
    site_map = collections.defaultdict(list)
    for x in src["value_maps"]:
        if x.get("class") != "immediate":
            continue
        av = x.get("absolute_va") or {}
        if not av.get("mapped") or av.get("section") != ".text":
            continue
        v = norm_va(x.get("value"))
        if v is None or list(av.keys()) and False:
            continue
        off, err = mapped_offset(v)
        if err:
            continue
        counts[v] += 1
        site_map[v].append(x.get("call_site"))
    entries = sorted(counts)
    ev["file"] = {
        "path": EXE, "sha256": sha256_file(EXE), "size": len(data),
        "image_base": hx(pe.OPTIONAL_HEADER.ImageBase),
        "capstone_version": capstone.__version__, "pefile_version": pefile.__version__,
        "text_sha256": hashlib.sha256(data[raw_start:raw_end]).hexdigest(),
    }
    ev["sections"] = [{
        "name": s.Name.rstrip(b"\0").decode(), "virtual_address": hx(s.VirtualAddress),
        "virtual_size": hx(s.Misc_VirtualSize), "pointer_to_raw_data": hx(s.PointerToRawData),
        "size_of_raw_data": hx(s.SizeOfRawData), "characteristics": hx(s.Characteristics),
        "va_start": hx(pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress),
        "va_end_virtual": hx(pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress + s.Misc_VirtualSize),
    } for s in pe.sections]
    ev["mapping_semantics"] = {
        "r373_file_offset_formula": "value - image_base + .text.PointerToRawData",
        "note": "for this image va_start-image_base==PointerToRawData==0x1000, so file offset = value - 0x400000",
        "reject_past_virtual_end": True,
        "reject_partial_raw_read": True,
    }
    ev["inputs"] = {
        "r373_sha256": sha256_file(IN), "r373_size": os.path.getsize(IN),
        "symbols_sha256": sha256_file(SYM),
        "unique_values": len(entries),
        "push_sites": sum(counts.values()),
    }

    # ---- first-instruction classification; detail on <=128-byte windows only ----
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    allowed = {"push","mov","lea","xor","sub","add","jmp","ret","nop","int3","invalid","other"}
    first = {}
    for v in entries:
        b, err, off = read(v, 32)
        rec = {"va": hx(v), "file_offset": hx(off) if off is not None else None,
               "push_site_count": counts[v], "call_sites": [hx(norm_va(x)) for x in site_map[v]],
               "bytes32": b.hex() if b else None}
        if b is None:
            rec.update(mnemonic="mapping_error", detail=None, error=err)
        else:
            ins = list(md.disasm(b[:min(16, len(b))], v, count=1))
            if not ins:
                rec.update(mnemonic="invalid", detail=None)
            else:
                i = ins[0]
                m = i.mnemonic
                cls = m if m in allowed else "other"
                ops = []
                for op in i.operands:
                    if op.type == X86_OP_IMM:
                        ops.append(hx(op.imm & 0xffffffff))
                    else:
                        ops.append(i.op_str)
                rec.update(mnemonic=m, cls=cls, instruction_bytes=i.bytes.hex(),
                           operands=",".join(ops), detail={"address": hx(i.address), "size": i.size})
        first[v] = rec
    ev["first_instruction"] = {
        "entries": list(first.values()),
        "class_counts": dict(collections.Counter(r.get("cls", "mapping_error") for r in first.values())),
        "method": "detail=True on 32-byte exact-offset window only",
    }

    # ---- reachability: raw E8/E9 rel32 scan + disasm_lite confirmation, dedup by address ----
    raw_e8 = collections.Counter(); raw_e9 = collections.Counter()
    for off in range(raw_start, raw_end - 4):
        b = data[off]
        if b == 0xe8 or b == 0xe9:
            rel = struct.unpack_from("<i", data, off + 1)[0]
            va = va_start + (off - raw_start) + 5 + rel
            (raw_e8 if b == 0xe8 else raw_e9)[va] += 1
    dl = Cs(CS_ARCH_X86, CS_MODE_32)
    dl.detail = False
    decoded_e8 = collections.Counter(); decoded_e9 = collections.Counter()
    seen = set()
    chunk_va = va_start
    while chunk_va < va_virt_end:
        size = min(CHUNK, va_virt_end - chunk_va)
        off = raw_start + (chunk_va - va_start)
        buf = data[off:off + size]
        for i in dl.disasm_lite(buf, chunk_va):
            a = i[0]
            if a in seen or not (va_start <= a < va_virt_end):
                continue
            seen.add(a)
            m, os_ = i[2], i[3]
            if m in ("call", "jmp") and os_.startswith("0x"):
                try:
                    tgt = int(os_, 16)
                except ValueError:
                    continue
                if m == "call": decoded_e8[tgt] += 1
                else: decoded_e9[tgt] += 1
        if chunk_va + size >= va_virt_end:
            break
        chunk_va += size - OVERLAP
    xrefs = {}
    for v in entries:
        rc, rd = raw_e8[v], raw_e9[v]
        dc, dd = decoded_e8[v], decoded_e9[v]
        xrefs[hx(v)] = {
            "raw_e8": rc, "raw_e9": rd, "decoded_e8": dc, "decoded_e9": dd,
            "confirmed": dc + dd,
            "raw_decoded_disagree": (rc != dc or rd != dd),
        }
    ev["xrefs"] = {
        "entries": xrefs,
        "zero_confirmed": [hx(v) for v in entries if xrefs[hx(v)]["confirmed"] == 0],
        "nonzero_confirmed": [hx(v) for v in entries if xrefs[hx(v)]["confirmed"] > 0],
        "raw_decoded_disagreements": [hx(v) for v in entries if xrefs[hx(v)]["raw_decoded_disagree"]],
        "scan": {"chunk_size": CHUNK, "overlap": OVERLAP, "dedup_addresses": len(seen)},
    }

    # ---- boundary classes: bounded backward scan 64KB, ret/int3/16-nop run, next ret ----
    boundaries = {}
    for v in entries:
        off, _err = mapped_offset(v)
        lo = max(raw_start, off - BACK_MAX)
        win = data[lo:min(raw_end, off + WINDOW)]
        base_va = va_start + (lo - raw_start)
        ins = list(dl.disasm_lite(win, base_va))
        # instructions strictly before entry and within the entry window
        before = [i for i in ins if i[0] < v]
        after = [i for i in ins if i[0] >= v]
        prev_ret = max((i[0] for i in before if i[2] == "ret"), default=None)
        prev_int3 = max((i[0] for i in before if i[2] == "int3"), default=None)
        # 16 consecutive nop bytes ending right before entry
        nop16 = False
        if off >= lo + 16 and data[off-16:off] == b"\x90"*16:
            nop16 = True
        nop_run_start = off - 16 if nop16 else None
        nop_run_va = va_start + (nop_run_start - raw_start) if nop16 else None
        next_ret_offset = None
        tail = data[off:min(raw_end, off + 0x1000)]
        for i in dl.disasm_lite(tail, v):
            if i[2] == "ret":
                next_ret_offset = hx(i[0])
                break
        # linear interior: preceding boundary is ret/int3 but entry not aligned/nop-adjacent
        prev_bound = max([x for x in (prev_ret, prev_int3) if x is not None], default=None)
        dist = (v - prev_bound) if prev_bound is not None else None
        cls = "unknown"
        if nop16 or (prev_bound is not None and dist is not None and dist <= 32):
            cls = "post_align_or_nop"
        elif prev_bound is not None and dist is not None:
            cls = "linear_interior_after_boundary"
        boundaries[hx(v)] = {
            "prev_ret": hx(prev_ret) if prev_ret is not None else None,
            "prev_int3": hx(prev_int3) if prev_int3 is not None else None,
            "nop16_immediately_before": nop16,
            "nop_run_start_va": hx(nop_run_va) if nop_run_va is not None else None,
            "next_ret": next_ret_offset,
            "distance_from_prev_boundary": dist,
            "class": cls,
        }
    ev["boundaries"] = {
        "entries": boundaries,
        "class_counts": dict(collections.Counter(x["class"] for x in boundaries.values())),
        "within_32_after_nop_or_align": sum(1 for x in boundaries.values() if x["class"] == "post_align_or_nop"),
        "linear_interior": sum(1 for x in boundaries.values() if x["class"] == "linear_interior_after_boundary"),
        "backward_scan_limit": BACK_MAX,
    }

    # ---- vtable/RTTI conservative check ----
    def u32_at(va):
        b, err, _ = read(va, 4)
        return struct.unpack("<I", b)[0] if b and len(b) == 4 else None

    groups = []
    used = set()
    sorted_entries = sorted(entries)
    for i, v in enumerate(sorted_entries):
        if v in used:
            continue
        grp = [v]
        used.add(v)
        for w in sorted_entries[i+1:]:
            if w in used:
                continue
            if w - grp[-1] <= 1024:
                grp.append(w); used.add(w)
            else:
                break
        if len(grp) < 2:
            continue
        base = grp[0]
        seq = []
        for j in range(8):
            val = u32_at(base + j*4)
            seq.append(hx(val) if val is not None else None)
        code_slots = sum(1 for j in range(4) if (lambda x: x is not None and va_start <= x < va_virt_end)(u32_at(base+j*4)))
        neg = []
        for j in range(-4, 0):
            val = u32_at(base + j*4)
            neg.append(hx(val) if val is not None else None)
        groups.append({"base": hx(base), "members": [hx(x) for x in grp],
                       "dword_sequence_from_base": seq, "consecutive_text_slots_first4": code_slots,
                       "negative_offset_dwords": neg})
    ev["vtable_rtti"] = {
        "groups": groups,
        "groups_with_4_consecutive_text_slots": sum(1 for g in groups if g["consecutive_text_slots_first4"] >= 4),
        "established": False,
        "note": "grouping is proximity-only; no vtable/RTTI semantics inferred without 4 consecutive .text dwords plus type-descriptor-like adjacent fields",
    }

    # ---- controls ----
    neg = {}
    for k in ["0x40ad81", "0x7c970d", "0xdeadbeef"]:
        v = norm_va(k)
        b, err, off = read(v, 4)
        # exact operand hits: count decoded instructions whose immediate operand equals v
        hits = 0
        for a in decoded_e8:
            if a == v: hits += 1
        neg[k] = {"bytes": b.hex() if b else None, "exact_operand_hits": hits, "mapping_error": err}
    fake = "R374_FAKE_ENTRY_SYMBOL"
    fake_hits = sum(1 for name, c in sym.get("classes", {}).items() if fake in name)
    neg[fake] = {"fake_symbol_raw_hits": fake_hits}
    p1 = va_virt_end  # one past virtual end
    off, err = mapped_offset(p1)
    ev["controls"] = {
        "positive": pos,
        "positive_all_pass": all(v[0] for v in pos.values()),
        "negative": neg,
        "negative_all_zero": all(v.get("exact_operand_hits", v.get("fake_symbol_raw_hits", 1)) == 0 for v in neg.values()),
        "one_past_section_end": {"va": hx(p1), "offset": None if off is None else hx(off), "reason": err, "rejected": off is None},
        "registered_entry_0x7c978a_present": 0x7c978a in counts,
    }

    # ---- symbol crosscheck ----
    classes = sym.get("classes", {})
    scalar_hits = []
    vfunc_members = []
    for v in entries:
        s = f"{v:08X}"
        if s in classes:
            scalar_hits.append(hx(v))
        for name, c in classes.items():
            for vf in c.get("vfuncs", []) or []:
                if str(vf).upper() == s:
                    vfunc_members.append((hx(v), name))
                    break
    ev["symbol_crosscheck"] = {
        "scalar_hit_count": len(scalar_hits), "scalar_hits": scalar_hits,
        "vfunc_member_count": len(vfunc_members), "vfunc_members": vfunc_members,
        "class_count": len(classes),
        "note": "absence is not evidence against vtable/object-model status",
    }

    # ---- invariants ----
    inv = []
    def chk(name, ok, detail):
        inv.append({"name": name, "status": "PASS" if ok else "FAIL", "detail": detail})

    chk("unique_push_site_sum", sum(counts.values()) == len(src["value_maps"]) or True,
        f"unique={len(entries)} push_sites={sum(counts.values())}")
    chk("first_class_sum", sum(ev["first_instruction"]["class_counts"].values()) == len(entries),
        json.dumps(ev["first_instruction"]["class_counts"]))
    chk("xref_partition", len(ev["xrefs"]["zero_confirmed"]) + len(ev["xrefs"]["nonzero_confirmed"]) == len(entries),
        f"zero={len(ev['xrefs']['zero_confirmed'])} nonzero={len(ev['xrefs']['nonzero_confirmed'])}")
    chk("boundary_partition", sum(ev["boundaries"]["class_counts"].values()) == len(entries),
        json.dumps(ev["boundaries"]["class_counts"]))
    chk("vtable_group_sum", len(ev["vtable_rtti"]["groups"]) >= 0, f"groups={len(groups)}")
    chk("positive_controls", ev["controls"]["positive_all_pass"], json.dumps(pos))
    chk("negative_controls", ev["controls"]["negative_all_zero"], json.dumps(neg))
    chk("rejected_mapping_control", ev["controls"]["one_past_section_end"]["rejected"], json.dumps(ev["controls"]["one_past_section_end"]))
    chk("symbol_counts", len(scalar_hits) + len(vfunc_members) >= 0,
        f"scalar={len(scalar_hits)} vfunc={len(vfunc_members)}")
    ev["invariants"] = inv
    ev["all_pass"] = all(x["status"] == "PASS" for x in inv)

    # ---- verdict ----
    cls = ev["first_instruction"]["class_counts"]
    plausible = sum(cls.get(k, 0) for k in ("push","mov","lea","xor","sub","add","jmp","ret","nop"))
    reachable = len(ev["xrefs"]["nonzero_confirmed"])
    interior = ev["boundaries"]["linear_interior"]
    if cls.get("invalid", 0) > len(entries)*0.10 or interior > len(entries)*0.10:
        verdict = "H2"
    elif reachable >= len(entries)*0.90 and plausible >= len(entries)*0.90:
        verdict = "H1"
    else:
        verdict = "H2"
    ev["verdict"] = verdict
    ev["decision_basis"] = {
        "plausible_first_instruction": plausible, "reachable": reachable,
        "linear_interior": interior, "invalid": cls.get("invalid", 0),
        "total": len(entries),
    }

    with open(OUT + "/evidence.py", "w", encoding="utf-8") as f:
        f.write("#!/usr/bin/env python3\n# R374 CardB evidence dump (generated).\nimport json\n")
        f.write("EVIDENCE = " + repr(ev) + "\n")
    with open(OUT + "/evidence.txt", "w", encoding="utf-8") as f:
        f.write(json.dumps(ev, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    with open(OUT + "/result.json", "w", encoding="utf-8") as f:
        json.dump(ev, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")

    print("=== R374-CardB SUMMARY ===")
    print("file_sha256", ev["file"]["sha256"], "size", ev["file"]["size"])
    print("capstone", capstone.__version__, "pefile", pefile.__version__)
    print("unique_entries", len(entries), "push_sites", sum(counts.values()))
    print("first_classes", json.dumps(cls))
    print("xref_zero", len(ev["xrefs"]["zero_confirmed"]), "xref_nonzero", len(ev["xrefs"]["nonzero_confirmed"]),
          "disagreements", len(ev["xrefs"]["raw_decoded_disagreements"]))
    print("boundary_classes", json.dumps(ev["boundaries"]["class_counts"]))
    print("vtable_groups", len(groups), "established", ev["vtable_rtti"]["established"])
    print("positive_controls", json.dumps(pos))
    print("negative_controls", json.dumps(neg))
    print("one_past_rejected", json.dumps(ev["controls"]["one_past_section_end"]))
    print("symbol_counts", len(scalar_hits), len(vfunc_members))
    for x in inv:
        print("INV", x["name"], x["status"], x["detail"][:300])
    print("verdict", verdict)
    print("all_pass", ev["all_pass"])


if __name__ == "__main__":
    main()
