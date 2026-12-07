#!/usr/bin/env python3
# S501-R501-B forensic collector for 0x822cf2 host functions and read/write pairing.
# Static-only: no gamemd.exe launch, no injection.
# Full .text sweep uses 64KB chunked disasm_lite with skipdata=True (preserves
# x86 alignment across invalid bytes). Detail decode is per-hit / per-window only.
import hashlib
import json
import os
import re
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(BASE, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(BASE, "_r501/cardB")
os.makedirs(OUTDIR, exist_ok=True)

TARGET = 0x822CF2
TARGET2 = 0x822CF1
CHUNK = 0x10000

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_lite.skipdata = True
md_det = Cs(CS_ARCH_X86, CS_MODE_32)
md_det.detail = True


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def is_prologue(m, o):
    o = o.strip()
    return (m == "push" and o == "ebp") or (m == "mov" and o == "ebp, esp") or \
           (m == "sub" and o.startswith("esp,"))


def main():
    report = {}
    data = open(EXE, "rb").read()
    size = len(data)
    sha = sha256_file(EXE)
    pe = pefile.PE(EXE, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = [{
        "name": s.Name.rstrip(b"\x00").decode("latin1"),
        "rva": s.VirtualAddress, "va": ib + s.VirtualAddress,
        "vsize": s.Misc_VirtualSize, "raw_off": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
    } for s in pe.sections]
    report["file"] = {"sha256": sha, "size": size, "image_base": hex(ib), "sections": secs}

    tsec = [s for s in secs if s["name"] == ".text"][0]
    text_va = tsec["va"]
    raw_start = tsec["raw_off"]
    code_size = min(tsec["vsize"], tsec["raw_size"])

    def va2fo(va):
        try:
            return pe.get_offset_from_rva(va - ib)
        except Exception:
            return None

    def text_fo(va):
        return raw_start + (va - text_va)

    def byte_at_va(va):
        fo = va2fo(va)
        return data[fo] if fo is not None and 0 <= fo < len(data) else None

    def raw_of(a, s):
        return data[text_fo(a):text_fo(a) + s]

    def detail_at(a):
        fo = text_fo(a)
        ins = next(md_det.disasm(data[fo:fo + 16], a, count=1))
        return ins, data[fo:fo + ins.size]

    # --- Anchor checks ---
    anchors = {}
    for va in (TARGET, TARGET2, TARGET + 1, TARGET + 2):
        fo = va2fo(va)
        anchors[hex(va)] = {"rva": hex(va - ib),
                            "file_offset": hex(fo) if fo is not None else None,
                            "byte": hex(byte_at_va(va)) if byte_at_va(va) is not None else None}
    raw_anchor = {"0x422cf2": hex(data[0x422cf2]), "0x422cf1": hex(data[0x422cf1])}
    report["anchors"] = {"by_va": anchors, "raw_offset_bytes": raw_anchor}

    # --- 64KB chunked disasm_lite full .text sweep (skipdata=True keeps alignment) ---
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
    report["sweep"] = {"region": [hex(text_va), hex(text_va + code_size)],
                       "chunk_size": CHUNK, "skipdata": True,
                       "instruction_count": len(sweep)}

    def literal_refs(target):
        """Sweep instructions whose lite op_str mentions the literal absolute target."""
        tok = "0x%x" % target
        out = []
        for (a, s, m, o) in sweep:
            if re.search(r"(?<![0-9a-f])" + re.escape(tok) + r"(?![0-9a-f])", o):
                ins, raw = detail_at(a)
                out.append((a, ins, raw))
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
            return "88_write_rm8", "write", "reg"
        if op == 0xC6:
            return "C6_write_imm8", "write", None
        return "other", "unknown", None

    # --- Target 0x822cf2 ---
    t2 = literal_refs(TARGET)
    t2_detail = []
    for a, ins, raw in t2:
        cat, rw, val = classify(raw)
        if cat == "C6_write_imm8":
            from capstone.x86 import X86_OP_IMM
            val = next((op.imm for op in ins.operands if op.type == X86_OP_IMM), None)
        if cat == "88_write_rm8":
            val = ins.op_str.split(",")[-1].strip()
        t2_detail.append({"addr": hex(a), "bytes": raw.hex(), "mnemonic": ins.mnemonic,
                          "op_str": ins.op_str, "category": cat, "rw": rw,
                          "write_value": val})
    reads = [d for d in t2_detail if d["rw"] == "read"]
    writes = [d for d in t2_detail if d["rw"] == "write"]
    write_addrs = [int(d["addr"], 16) for d in writes]
    read_addrs = [int(d["addr"], 16) for d in reads]
    wv = {}
    for d in writes:
        v = d["write_value"]
        k = ("imm:" + str(v)) if isinstance(v, int) else str(v)
        wv[k] = wv.get(k, 0) + 1
    pat = struct.pack("<I", TARGET)
    bp = 0
    p = raw_start
    while True:
        i = data.find(pat, p, raw_start + code_size)
        if i < 0:
            break
        bp += 1
        p = i + 1
    report["target_0x822cf2"] = {
        "byte_pattern_count": bp, "literal_ref_count": len(t2),
        "read_count": len(reads), "write_count": len(writes),
        "write_value_distribution": wv,
        "r500_recompute": {"expected_total": 41, "expected_reads": 8, "expected_writes": 33,
                           "total_match": len(t2) == 41,
                           "reads_match": len(reads) == 8,
                           "writes_match": len(writes) == 33},
        "sites": t2_detail,
    }

    # --- Host function intervals (nearest preceding prologue before ret, first ret after) ---
    def host_interval(a):
        idx = addr_index.get(a)
        if idx is None:
            return None
        st = None
        # nearest preceding prologue within 400 insns; do not break on interior ret
        for j in range(idx - 1, max(-1, idx - 400), -1):
            m, o = sweep[j][2], sweep[j][3]
            if is_prologue(m, o):
                st = sweep[j][0]
                break
        e = None
        for j in range(idx + 1, min(len(sweep), idx + 800)):
            if sweep[j][2].startswith("ret"):
                e = sweep[j][0]
                break
        if st is None or e is None or st > a or e < a:
            return None
        cnt = sum(1 for j in range(idx, len(sweep)) if sweep[j][0] <= e)
        return {"entry": hex(st), "end": hex(e), "site": hex(a), "func_insn_count": cnt}

    write_hosts = [host_interval(a) for a in write_addrs]
    read_hosts = [host_interval(a) for a in read_addrs]
    func_dist = {}
    for h in write_hosts:
        if h is None:
            continue
        k = h["entry"]
        func_dist.setdefault(k, {"site_addrs": [], "count": 0})
        func_dist[k]["site_addrs"].append(h["site"])
        func_dist[k]["count"] += 1
    read_func_dist = {}
    for h in read_hosts:
        if h is None:
            continue
        k = h["entry"]
        read_func_dist.setdefault(k, {"site_addrs": [], "count": 0})
        read_func_dist[k]["site_addrs"].append(h["site"])
        read_func_dist[k]["count"] += 1
    report["host_functions"] = {
        "write_hosts": write_hosts, "read_hosts": read_hosts,
        "distinct_write_host_count": len(func_dist),
        "write_host_distribution": func_dist,
        "read_host_distribution": read_func_dist,
        "resolved_write_host_count": sum(1 for h in write_hosts if h is not None),
    }

    # --- Read-modify-write pairing (12 instruction lookback; read sites include
    #     A0/8A mov and displaced-operand reads captured by literal_refs) ---
    read_set = set(read_addrs)
    pairs = []
    for a in write_addrs:
        idx = addr_index.get(a)
        if idx is None:
            continue
        prev = [sweep[j][0] for j in range(max(0, idx - 12), idx)]
        hit = [x for x in prev if x in read_set]
        if hit:
            ins, raw = detail_at(a)
            pairs.append({"write_addr": hex(a), "prior_reads": [hex(x) for x in hit],
                          "bytes": raw.hex()})
    non_binary = [d for d in writes if not (isinstance(d["write_value"], int) and d["write_value"] in (0, 1))]
    report["rmw_pairs"] = {"pair_count": len(pairs), "pairs": pairs,
                           "non_binary_write_count": len(non_binary), "non_binary_writes": non_binary}

    # --- 0x822cf1 refs and cross-function E8/Jcc edges ---
    t1 = literal_refs(TARGET2)
    t1_detail = []
    for a, ins, raw in t1:
        cat = "A0_read_al" if raw[0] == 0xA0 else "other"
        t1_detail.append({"addr": hex(a), "bytes": raw.hex(), "category": cat,
                          "mnemonic": ins.mnemonic, "op_str": ins.op_str})
    t1_a0 = [d for d in t1_detail if d["category"] == "A0_read_al"]
    report["target_0x822cf1"] = {
        "literal_ref_count": len(t1), "a0_count": len(t1_a0), "sites": t1_detail,
    }

    def func_ranges(site_addrs):
        rs = {}
        for a in site_addrs:
            h = host_interval(a)
            if h:
                e, en = int(h["entry"], 16), int(h["end"], 16)
                if e not in rs or en > rs[e]:
                    rs[e] = en
        return rs

    rangesA = func_ranges([int(d["addr"], 16) for d in t1_a0])
    rangesB = func_ranges(write_addrs + read_addrs)
    report["func_ranges"] = {
        "setA_0x822cf1": [[hex(a), hex(b)] for a, b in sorted(rangesA.items())],
        "setB_0x822cf2": [[hex(a), hex(b)] for a, b in sorted(rangesB.items())],
    }

    def in_ranges(va, ranges):
        return any(a <= va <= b for a, b in ranges.items())

    def owner(va, ranges):
        for a, b in sorted(ranges.items()):
            if a <= va <= b:
                return hex(a)
        return None

    edges = []
    for src_ranges, dst_ranges, label in ((rangesA, rangesB, "A_to_B"), (rangesB, rangesA, "B_to_A")):
        for (a, b) in sorted(src_ranges.items()):
            for (ia, s, m, o) in sweep:
                if ia < a or ia > b:
                    continue
                raw = raw_of(ia, s)
                if not raw:
                    continue
                tgt = kind = None
                if raw[0] == 0xE8 and len(raw) >= 5:
                    tgt = ia + s + struct.unpack("<i", raw[1:5])[0]; kind = "E8"
                elif 0x70 <= raw[0] <= 0x7F and len(raw) >= 2:
                    tgt = ia + 2 + struct.unpack("<b", raw[1:2])[0]; kind = "Jcc_short"
                elif raw[0] == 0x0F and len(raw) >= 6 and 0x80 <= raw[1] <= 0x8F:
                    tgt = ia + 6 + struct.unpack("<i", raw[2:6])[0]; kind = "Jcc_near"
                if tgt is not None and in_ranges(tgt, dst_ranges):
                    edges.append({"direction": label, "kind": kind, "src_insn": hex(ia),
                                  "src_func": hex(a), "target": hex(tgt),
                                  "dst_func": owner(tgt, dst_ranges)})
    report["cross_edges"] = {"edge_count": len(edges), "edges": edges,
                             "e8_count": sum(1 for e in edges if e["kind"] == "E8"),
                             "jcc_count": sum(1 for e in edges if e["kind"].startswith("Jcc"))}

    # --- Controls ---
    neg = {}
    for t in (TARGET + 1, TARGET + 2, 0xDEADBEEF):
        nb = literal_refs(t)
        patx = struct.pack("<I", t)
        pc = 0; pp = raw_start
        while True:
            k = data.find(patx, pp, raw_start + code_size)
            if k < 0:
                break
            pc += 1; pp = k + 1
        neg[hex(t)] = {"literal_ref_count": len(nb), "byte_pattern_count": pc}
    pos = {"write_site_count": len(writes),
           "distinct_write_host_count": len(func_dist),
           "rmw_pair_count": len(pairs)}
    report["controls"] = {
        "positive": pos,
        "positive_nonzero_count": sum(1 for v in pos.values() if v > 0),
        "negative": neg,
        "negative_literal_all_zero": all(v["literal_ref_count"] == 0 for v in neg.values()),
        "anchor_target_byte01": byte_at_va(TARGET) == 0x01,
        "anchor_target2_byte01": byte_at_va(TARGET2) == 0x01,
    }

    outpath = os.path.join(OUTDIR, "evidence.json")
    with open(outpath, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    L = []
    L.append("=== S501-R501-B FORENSIC SUMMARY ===")
    L.append("sha256 %s size %d imagebase %s" % (sha, size, hex(ib)))
    L.append("sections " + json.dumps(secs))
    L.append("anchors " + json.dumps(anchors))
    L.append("raw_offset_bytes " + json.dumps(raw_anchor))
    L.append("sweep_instructions %d region %s-%s chunk %d skipdata True" %
             (len(sweep), hex(text_va), hex(text_va + code_size), CHUNK))
    L.append("TARGET 0x822cf2: byte_pattern %d literal_refs %d reads %d writes %d" %
             (bp, len(t2), len(reads), len(writes)))
    L.append("R500 recompute 41/8/33 -> %d/%d/%d match=%s" %
             (len(t2), len(reads), len(writes),
              report["target_0x822cf2"]["r500_recompute"]))
    L.append("write_value_distribution " + json.dumps(wv))
    L.append("distinct_write_hosts %d resolved %d" %
             (len(func_dist), report["host_functions"]["resolved_write_host_count"]))
    for k in sorted(func_dist):
        L.append("  WRITE_HOST %s writes=%d sites=%s" % (k, func_dist[k]["count"], func_dist[k]["site_addrs"]))
    for k in sorted(read_func_dist):
        L.append("  READ_HOST %s reads=%d sites=%s" % (k, read_func_dist[k]["count"], read_func_dist[k]["site_addrs"]))
    L.append("RMW pair_count %d non_binary_writes %d" % (len(pairs), len(non_binary)))
    for p in pairs:
        L.append("  PAIR %s prior=%s bytes=%s" % (p["write_addr"], p["prior_reads"], p["bytes"]))
    for d in non_binary:
        L.append("  NONBIN %s %s %s" % (d["addr"], d["category"], d["write_value"]))
    L.append("0x822cf1 literal_refs %d A0 %d detail=%s" %
             (len(t1), len(t1_a0), json.dumps(t1_detail)))
    L.append("func_ranges A=%s B=%s" % (json.dumps(report["func_ranges"]["setA_0x822cf1"]),
                                        json.dumps(report["func_ranges"]["setB_0x822cf2"])))
    L.append("cross_edges count %d E8 %d Jcc %d detail=%s" %
             (len(edges), report["cross_edges"]["e8_count"],
              report["cross_edges"]["jcc_count"], json.dumps(edges)))
    L.append("controls " + json.dumps(report["controls"]))
    L.append("evidence_written " + outpath)
    print("\n".join(L))


if __name__ == "__main__":
    main()
