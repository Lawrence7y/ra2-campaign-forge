#!/usr/bin/env python3
# S502-R502-B forensic collector: 0x822cf2 write hosts and six RMW groups
# clustered by E8 call chains. Static-only: no gamemd.exe launch, no injection.
# Full .text sweep uses 64KB chunked disasm_lite with skipdata=True.
# Detail decoding is restricted to literal-hit sites and individual host functions.
# No backticks are used anywhere in this file or its outputs.
import hashlib
import json
import os
import re
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(BASE, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(BASE, "_r502/cardB")
os.makedirs(OUTDIR, exist_ok=True)

TARGET = 0x822CF2
CHUNK = 0x10000
MAX_SEARCH = 400
END_SEARCH = 800

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_lite.skipdata = True
md_det = Cs(CS_ARCH_X86, CS_MODE_32)
md_det.detail = True
md_det.skipdata = True


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def is_prologue(mnemonic, op_str):
    o = op_str.strip()
    return ((mnemonic == "push" and o == "ebp") or
            (mnemonic == "mov" and o == "ebp, esp") or
            (mnemonic == "sub" and o.startswith("esp,")))


def hexlist(vals):
    return [hex(v) for v in vals]


def main():
    report = {}
    data = open(EXE, "rb").read()
    size = len(data)
    sha = sha256_file(EXE)
    pe = pefile.PE(EXE, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = [{
        "name": s.Name.rstrip(b"\x00").decode("latin1"),
        "rva": s.VirtualAddress,
        "va": ib + s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "raw_off": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
        "characteristics": hex(s.Characteristics),
    } for s in pe.sections]
    report["file"] = {"sha256": sha, "size": size,
                      "image_base": hex(ib), "sections": secs}

    tsec = [s for s in secs if s["name"] == ".text"][0]
    text_va = tsec["va"]
    raw_start = tsec["raw_off"]
    code_size = min(tsec["vsize"], tsec["raw_size"])

    def text_fo(va):
        return raw_start + (va - text_va)

    def va2fo(va):
        try:
            return pe.get_offset_from_rva(va - ib)
        except Exception:
            return None

    def byte_at_va(va):
        fo = va2fo(va)
        return data[fo] if fo is not None and 0 <= fo < len(data) else None

    def raw_of(va, insn_size):
        fo = text_fo(va)
        return data[fo:fo + insn_size] if 0 <= fo < len(data) else b""

    def detail_at(va):
        fo = text_fo(va)
        insn = next(md_det.disasm(data[fo:fo + 16], va, count=1))
        return insn, data[fo:fo + insn.size]

    # Work item 1: anchors.
    anchors = {}
    for va in (TARGET, TARGET + 1, TARGET + 2):
        fo = va2fo(va)
        anchors[hex(va)] = {
            "rva": hex(va - ib),
            "file_offset": hex(fo) if fo is not None else None,
            "byte": hex(byte_at_va(va)) if byte_at_va(va) is not None else None,
        }
    anchors["raw_0x422cf2"] = hex(data[0x422CF2])
    report["anchors"] = anchors

    # Work item 2: 64KB chunked lite sweep of the entire .text section.
    sweep = []
    cur = text_va
    end = text_va + code_size
    while cur < end:
        ce = min(cur + CHUNK, end)
        fo = va2fo(cur)
        buf = data[fo:fo + (ce - cur)]
        last = None
        for (a, s, m, o) in md_lite.disasm_lite(buf, cur):
            if a + s > ce:
                break
            sweep.append((a, s, m, o))
            last = (a, s)
        cur = (last[0] + last[1]) if last else ce
    sweep.sort(key=lambda x: x[0])
    addr_index = {x[0]: i for i, x in enumerate(sweep)}
    report["sweep"] = {
        "region": [hex(text_va), hex(text_va + code_size)],
        "chunk_size": CHUNK,
        "skipdata": True,
        "instruction_count": len(sweep),
    }

    # Full-sweep E8 call targets and inbound source map, computed once from lite data.
    call_targets = set()
    e8_inbound = {}
    for (a, s, m, o) in sweep:
        raw = raw_of(a, s)
        if raw and raw[0] == 0xE8 and len(raw) >= 5:
            tgt = a + s + struct.unpack("<i", raw[1:5])[0]
            if text_va <= tgt < text_va + code_size:
                call_targets.add(tgt)
                e8_inbound.setdefault(tgt, []).append(a)

    def literal_refs(target):
        tok = "0x%x" % target
        pat = re.compile(r"(?<![0-9a-f])" + re.escape(tok) + r"(?![0-9a-f])")
        out = []
        for (a, s, m, o) in sweep:
            if pat.search(o):
                insn, raw = detail_at(a)
                out.append((a, insn, raw))
        return out

    def classify(raw):
        op = raw[0]
        if op == 0xA0:
            return "A0_read_al", "read", None
        if op == 0xA2:
            return "A2_write_al", "write", "reg:al"
        if op == 0x8A:
            return "8A_read_rm8", "read", None
        if op == 0x88:
            return "88_write_rm8", "write", None
        if op == 0xC6:
            return "C6_write_imm8", "write", None
        return "other", "unknown", None

    # Literal references to 0x822cf2 and detail classification.
    t2 = literal_refs(TARGET)
    sites = []
    for a, insn, raw in t2:
        cat, rw, val = classify(raw)
        if cat == "C6_write_imm8":
            from capstone.x86 import X86_OP_IMM
            val = next((op.imm for op in insn.operands if op.type == X86_OP_IMM), None)
        elif cat == "88_write_rm8":
            val = insn.op_str.split(",")[-1].strip()
        sites.append({
            "addr": hex(a), "bytes": raw.hex(), "mnemonic": insn.mnemonic,
            "op_str": insn.op_str, "category": cat, "rw": rw,
            "write_value": val,
        })
    reads = [d for d in sites if d["rw"] == "read"]
    writes = [d for d in sites if d["rw"] == "write"]
    write_addrs = [int(d["addr"], 16) for d in writes]
    read_addrs = [int(d["addr"], 16) for d in reads]

    write_values = {}
    write_registers = {}
    for d in writes:
        v = d["write_value"]
        k = ("imm:" + str(v)) if isinstance(v, int) else str(v)
        write_values[k] = write_values.get(k, 0) + 1
        if isinstance(v, str) and ":" in v:
            write_registers[v] = write_registers.get(v, 0) + 1
        elif isinstance(v, str):
            write_registers["reg:" + v] = write_registers.get("reg:" + v, 0) + 1

    pat = struct.pack("<I", TARGET)
    byte_pattern_count = 0
    p = raw_start
    while True:
        i = data.find(pat, p, raw_start + code_size)
        if i < 0:
            break
        byte_pattern_count += 1
        p = i + 1

    report["target_0x822cf2"] = {
        "byte_pattern_count": byte_pattern_count,
        "literal_ref_count": len(t2),
        "read_count": len(reads),
        "write_count": len(writes),
        "write_value_distribution": write_values,
        "write_register_distribution": write_registers,
        "r501_recompute": {
            "expected_total": 41, "expected_reads": 8, "expected_writes": 33,
            "total_match": len(t2) == 41,
            "reads_match": len(reads) == 8,
            "writes_match": len(writes) == 33,
        },
        "sites": sites,
    }

    # Work item 3: host function boundary heuristics.
    def host_interval_r501(a):
        idx = addr_index.get(a)
        if idx is None:
            return None
        st = None
        for j in range(idx - 1, max(-1, idx - MAX_SEARCH), -1):
            m, o = sweep[j][2], sweep[j][3]
            if is_prologue(m, o):
                st = sweep[j][0]
                break
        e = None
        for j in range(idx + 1, min(len(sweep), idx + END_SEARCH)):
            if sweep[j][2].startswith("ret"):
                e = sweep[j][0]
                break
        if st is None or e is None or st > a or e < a:
            return None
        cnt = sum(1 for j in range(idx, len(sweep)) if sweep[j][0] <= e)
        return {"entry": hex(st), "end": hex(e), "site": hex(a),
                "func_insn_count": cnt, "heuristic": "r501_prologue_400"}

    def host_interval_ct(a):
        idx = addr_index.get(a)
        if idx is None:
            return None
        prev_ret_idx = -1
        for j in range(idx - 1, max(-1, idx - END_SEARCH), -1):
            if sweep[j][2].startswith("ret"):
                prev_ret_idx = j
                break
        st = None
        for j in range(idx - 1, prev_ret_idx, -1):
            va = sweep[j][0]
            m, o = sweep[j][2], sweep[j][3]
            if is_prologue(m, o) or va in call_targets:
                st = va
                break
        if st is None:
            return host_interval_r501(a)
        e = None
        for j in range(idx + 1, min(len(sweep), idx + END_SEARCH)):
            if sweep[j][2].startswith("ret"):
                e = sweep[j][0]
                break
        if e is None or e < a:
            return host_interval_r501(a)
        cnt = sum(1 for j in range(idx, len(sweep)) if sweep[j][0] <= e)
        return {"entry": hex(st), "end": hex(e), "site": hex(a),
                "func_insn_count": cnt, "heuristic": "call_target_or_prologue_bounded"}

    write_hosts_r501 = [host_interval_r501(a) for a in write_addrs]
    write_hosts_ct = [host_interval_ct(a) for a in write_addrs]
    read_hosts_r501 = [host_interval_r501(a) for a in read_addrs]
    read_hosts_ct = [host_interval_ct(a) for a in read_addrs]

    def host_distribution(hosts):
        dist = {}
        for h in hosts:
            if h is None:
                continue
            k = h["entry"]
            d = dist.setdefault(k, {"site_addrs": [], "count": 0, "ends": []})
            d["site_addrs"].append(h["site"])
            d["ends"].append(h["end"])
            d["count"] += 1
        for k, d in dist.items():
            d["max_end"] = max(d["ends"], key=lambda x: int(x, 16))
            d["func_insn_count"] = sum(1 for x in sweep if int(k, 16) <= x[0] <= int(d["max_end"], 16))
        return dist

    dist_r501 = host_distribution(write_hosts_r501)
    dist_ct = host_distribution(write_hosts_ct)
    report["host_functions"] = {
        "primary_heuristic": "r501_prologue_400",
        "supplementary_heuristic": "call_target_or_prologue_bounded",
        "write_hosts_primary": write_hosts_r501,
        "write_hosts_supplementary": write_hosts_ct,
        "read_hosts_primary": read_hosts_r501,
        "read_hosts_supplementary": read_hosts_ct,
        "distinct_write_hosts_primary": len(dist_r501),
        "distinct_write_hosts_supplementary": len(dist_ct),
        "resolved_write_sites_primary": sum(1 for h in write_hosts_r501 if h is not None),
        "resolved_write_sites_supplementary": sum(1 for h in write_hosts_ct if h is not None),
        "write_host_distribution_primary": dist_r501,
        "write_host_distribution_supplementary": dist_ct,
        "r501_host_count_recompute": {
            "expected": 12, "actual": len(dist_r501), "match": len(dist_r501) == 12,
        },
    }

    # Work item 4: per-host detail decode, E8 call targets, E8 inbound sources, graph.
    def func_range_for_entry(entry, dist):
        d = dist[entry]
        return int(entry, 16), int(d["max_end"], 16)

    def decode_function(entry, dist):
        lo, hi = func_range_for_entry(entry, dist)
        fo = text_fo(lo)
        length = text_fo(hi) + 16 - fo
        out = []
        for insn in md_det.disasm(data[fo:fo + length], lo):
            if insn.address > hi:
                break
            out.append(insn)
        return out

    host_entries = sorted(dist_r501.keys(), key=lambda x: int(x, 16))
    host_ranges = {e: func_range_for_entry(e, dist_r501) for e in host_entries}
    host_insns = {}
    host_e8_targets = {}
    host_e8_inbound_exact = {}
    host_e8_inbound_range = {}
    for entry in host_entries:
        insns = decode_function(entry, dist_r501)
        host_insns[entry] = len(insns)
        tgts = set()
        for insn in insns:
            raw = insn.bytes
            if raw and raw[0] == 0xE8 and len(raw) >= 5:
                t = insn.address + insn.size + struct.unpack("<i", raw[1:5])[0]
                if text_va <= t < text_va + code_size:
                    tgts.add(t)
        host_e8_targets[entry] = tgts
        lo, hi = host_ranges[entry]
        exact = e8_inbound.get(int(entry, 16), [])
        host_e8_inbound_exact[entry] = exact
        rng = []
        for src in sorted(e8_inbound):
            for s in e8_inbound[src]:
                if lo <= src <= hi:
                    rng.append(s)
                    break
        host_e8_inbound_range[entry] = rng

    def owner_of_target(t):
        best = None
        for entry in host_entries:
            lo, hi = host_ranges[entry]
            if lo <= t <= hi:
                span = hi - lo
                if best is None or span < best[0]:
                    best = (span, entry)
        return best[1] if best else None

    adjacency = {e: [] for e in host_entries}
    edges = []
    for src in host_entries:
        for t in sorted(host_e8_targets[src]):
            dst = owner_of_target(t)
            if dst is not None and dst != src:
                adjacency[src].append({"target_host": dst, "call_target": hex(t),
                                       "exact_entry": t == int(dst, 16)})
                edges.append({"src": src, "dst": dst, "call_target": hex(t),
                              "exact_entry": t == int(dst, 16)})

    parent = {e: e for e in host_entries}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for e in edges:
        ra, rb = find(e["src"]), find(e["dst"])
        if ra != rb:
            parent[ra] = rb
    comps = {}
    for e in host_entries:
        comps.setdefault(find(e), []).append(e)
    components = [sorted(v, key=lambda x: int(x, 16)) for v in comps.values()]
    components.sort(key=lambda v: int(v[0], 16))

    comp_index = {}
    for i, comp in enumerate(components):
        for e in comp:
            comp_index[e] = i

    common_callee = []
    for i in range(len(host_entries)):
        for j in range(i + 1, len(host_entries)):
            a, b = host_entries[i], host_entries[j]
            if comp_index[a] == comp_index[b]:
                continue
            inter = sorted(host_e8_targets[a] & host_e8_targets[b])
            if inter:
                common_callee.append({
                    "host_a": a, "host_b": b,
                    "component_a": comp_index[a], "component_b": comp_index[b],
                    "intersection_size": len(inter),
                    "representative_targets": hexlist(inter[:5]),
                })

    report["call_graph"] = {
        "node_count": len(host_entries),
        "host_entries": host_entries,
        "host_function_ranges": {e: [hex(host_ranges[e][0]), hex(host_ranges[e][1])]
                                 for e in host_entries},
        "host_insn_counts": host_insns,
        "host_e8_targets": {e: hexlist(sorted(host_e8_targets[e])) for e in host_entries},
        "host_e8_inbound_exact": {e: hexlist(host_e8_inbound_exact[e]) for e in host_entries},
        "host_e8_inbound_range": {e: hexlist(host_e8_inbound_range[e]) for e in host_entries},
        "adjacency": adjacency,
        "edge_count": len(edges),
        "edges": edges,
        "weak_component_count": len(components),
        "components": components,
        "cross_component_common_callee_pairs": common_callee,
        "cross_component_common_callee_pair_count": len(common_callee),
    }

    # Work item 5: read-modify-write attribution.
    read_set = set(read_addrs)
    rmw = []
    for a in write_addrs:
        idx = addr_index.get(a)
        if idx is None:
            continue
        prev = [sweep[j][0] for j in range(max(0, idx - 12), idx)]
        hits = [x for x in prev if x in read_set]
        for r in hits:
            wh = host_interval_r501(a)
            rh = host_interval_r501(r)
            wc = host_interval_ct(a)
            rc = host_interval_ct(r)
            same = (wh is not None and rh is not None and wh["entry"] == rh["entry"])
            same_ct = (wc is not None and rc is not None and wc["entry"] == rc["entry"])
            insn, raw = detail_at(a)
            rmw.append({
                "read_site": hex(r), "write_site": hex(a),
                "write_bytes": raw.hex(),
                "read_host_primary": rh["entry"] if rh else None,
                "write_host_primary": wh["entry"] if wh else None,
                "same_host_primary": same,
                "read_host_supplementary": rc["entry"] if rc else None,
                "write_host_supplementary": wc["entry"] if wc else None,
                "same_host_supplementary": same_ct,
                "host_entry": (wh or wc or {}).get("entry"),
            })
    same_host_count = sum(1 for x in rmw if x["same_host_primary"])
    cross_host_count = sum(1 for x in rmw if not x["same_host_primary"])
    report["rmw_groups"] = {
        "group_count": len(rmw),
        "r501_pair_count_recompute": {"expected": 6, "actual": len(rmw),
                                      "match": len(rmw) == 6},
        "same_host_group_count_primary": same_host_count,
        "cross_host_group_count_primary": cross_host_count,
        "same_host_group_count_supplementary": sum(1 for x in rmw if x["same_host_supplementary"]),
        "groups": rmw,
    }

    # Work items 1 and 6: negative controls and positive controls.
    neg = {}
    for t in (TARGET + 1, TARGET + 2, 0xDEADBEEF):
        nb = literal_refs(t)
        px = struct.pack("<I", t)
        bc = 0
        pp = raw_start
        while True:
            k = data.find(px, pp, raw_start + code_size)
            if k < 0:
                break
            bc += 1
            pp = k + 1
        neg[hex(t)] = {
            "literal_ref_count": len(nb),
            "byte_pattern_count": bc,
            "e8_inbound_count": len(e8_inbound.get(t, [])),
        }
    pos = {
        "distinct_write_host_count": len(dist_r501),
        "weak_component_count": len(components),
        "same_host_rmw_group_count": same_host_count,
    }
    report["controls"] = {
        "positive": pos,
        "positive_nonzero_count": sum(1 for v in pos.values() if v > 0),
        "negative": neg,
        "negative_literal_all_zero": all(v["literal_ref_count"] == 0 for v in neg.values()),
        "negative_byte_pattern_all_zero": all(v["byte_pattern_count"] == 0 for v in neg.values()),
        "negative_deadbeef_inbound_zero": neg[hex(0xDEADBEEF)]["e8_inbound_count"] == 0,
        "anchor_target_byte01": byte_at_va(TARGET) == 0x01,
        "anchor_file_offset_0x422cf2": hex(0x422CF2),
    }

    outpath = os.path.join(OUTDIR, "evidence.json")
    with open(outpath, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    L = []
    L.append("=== S502-R502-B FORENSIC SUMMARY ===")
    L.append("file sha256 %s size %d imagebase %s" % (sha, size, hex(ib)))
    L.append("sections %s" % json.dumps(secs))
    L.append("anchors %s" % json.dumps(anchors))
    L.append("sweep instructions %d region %s-%s chunk %d skipdata True" %
             (len(sweep), hex(text_va), hex(text_va + code_size), CHUNK))
    L.append("TARGET 0x822cf2 byte_pattern %d literal_refs %d reads %d writes %d" %
             (byte_pattern_count, len(t2), len(reads), len(writes)))
    L.append("R501 recompute %s" % json.dumps(report["target_0x822cf2"]["r501_recompute"]))
    L.append("write_value_distribution %s" % json.dumps(write_values))
    L.append("write_register_distribution %s" % json.dumps(write_registers))
    L.append("write_hosts primary %d resolved %d supplementary %d resolved %d" %
             (len(dist_r501), sum(1 for h in write_hosts_r501 if h is not None),
              len(dist_ct), sum(1 for h in write_hosts_ct if h is not None)))
    L.append("r501_host_count_recompute %s" % json.dumps(report["host_functions"]["r501_host_count_recompute"]))
    for e in host_entries:
        d = dist_r501[e]
        L.append("HOST %s range %s insn_count %d writes %d sites %s e8_targets %d inbound_exact %d inbound_range %d" %
                 (e, json.dumps(host_ranges[e] and [hex(host_ranges[e][0]), hex(host_ranges[e][1])]),
                  host_insns[e], d["count"], d["site_addrs"],
                  len(host_e8_targets[e]), len(host_e8_inbound_exact[e]),
                  len(host_e8_inbound_range[e])))
    L.append("CALL_GRAPH nodes %d edges %d weak_components %d" %
             (len(host_entries), len(edges), len(components)))
    for e in host_entries:
        L.append("  ADJ %s -> %s" % (e, json.dumps(adjacency[e])))
    for i, comp in enumerate(components):
        L.append("  COMPONENT %d %s" % (i, comp))
    L.append("cross_component_common_callee_pair_count %d" % len(common_callee))
    for c in common_callee:
        L.append("  COMMON %s" % json.dumps(c))
    L.append("RMW group_count %d same_host_primary %d cross_host_primary %d same_host_supplementary %d" %
             (len(rmw), same_host_count, cross_host_count,
              sum(1 for x in rmw if x["same_host_supplementary"])))
    for g in rmw:
        L.append("  RMW %s" % json.dumps(g))
    L.append("controls %s" % json.dumps(report["controls"]))
    L.append("evidence_written %s" % outpath)
    txt = "\n".join(L)
    with open(os.path.join(OUTDIR, "run_output.txt"), "w", encoding="utf-8") as f:
        f.write(txt + "\n")
    print(txt)


if __name__ == "__main__":
    main()
