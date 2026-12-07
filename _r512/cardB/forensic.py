#!/usr/bin/env python3
# R512 card B - single-pass static forensic, t628 local only
# No dynamic launch, no md.detail=True over whole .text.
import os, sys, json, hashlib, struct, re, bisect, traceback

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = BASE + "/ra2bench/gamemd.exe"
OUT = BASE + "/_r512/cardB"
os.makedirs(OUT, exist_ok=True)

R = {}
ERRORS = []

try:
    import pefile
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
    from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_ESP
except Exception as e:
    print("IMPORT ERROR: " + repr(e))
    sys.exit(2)

JCC = set("je jz jne jnz ja jae jb jbe jg jge jl jle js jns jo jno jp jnp jcxz jecxz jmp loop loope loopne".split())
GLOB = {0x88731c: "0x88731c", 0x8872fc: "0x8872fc",
        0x887314: "0x887314", 0x887324: "0x887324"}
KEY_VAS = [0x4f4480, 0x6d3d10, 0x88731c, 0x8872fc, 0x887314, 0x887324]


def jt(ins):
    m = re.match(r"^(0x[0-9a-fA-F]+)", ins.op_str)
    return int(m.group(1), 16) if m else None


def rname(ins, rid, md):
    try:
        return ins.reg_name(rid)
    except Exception:
        return md.reg_name(rid)


def operand_regs(ins, md):
    out = []
    for op in ins.operands:
        if op.type == X86_OP_REG:
            out.append(rname(ins, op.reg, md))
        elif op.type == X86_OP_MEM:
            for rr in (op.mem.base, op.mem.index):
                if rr:
                    out.append(rname(ins, rr, md))
    return out


def mem_rw(ins, base_reg, disp):
    r = w = 0
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == base_reg and op.mem.disp == disp:
            acc = getattr(op, "access", 0)
            if acc & CS_AC_READ:
                r += 1
            if acc & CS_AC_WRITE:
                w += 1
            if acc == 0:
                w += 1
    return r, w


def last_writer(insns, idx, reg, md):
    for j in range(idx - 1, -1, -1):
        wr = []
        try:
            wr = [rname(insns[j], x, md) for x in insns[j].regs_write]
        except Exception:
            wr = []
        if reg in wr:
            return insns[j]
    return None


def collect_addrs(o, out):
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(k, str):
                s = k.strip()
                try:
                    a = int(s, 16) if s.lower().startswith("0x") else (int(s) if s.isdigit() else None)
                except Exception:
                    a = None
                if a is not None:
                    out.add(a)
            if isinstance(v, (dict, list)):
                collect_addrs(v, out)
            elif isinstance(v, str):
                try:
                    a = int(v, 16) if v.lower().startswith("0x") else None
                except Exception:
                    a = None
                if a is not None:
                    out.add(a)
    elif isinstance(o, list):
        for it in o:
            if isinstance(it, (dict, list)):
                collect_addrs(it, out)
    return out


NOWRITE = {"cmp", "test", "push", "call", "jmp", "je", "jne", "jz", "jnz",
           "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle", "ret", "nop"}


def explicit_writer(insns, idx, reg, md):
    # Reliable destination detection: first operand text equals target register
    # and mnemonic is not a flags-only / push / branch instruction.
    for j in range(idx - 1, -1, -1):
        x = insns[j]
        if x.mnemonic in NOWRITE or x.mnemonic.startswith("j"):
            continue
        ops = [o.strip() for o in x.op_str.split(",")]
        if ops and ops[0] == reg:
            return x
        # cdq/cwde style implicit writes
        if reg == "edx" and x.mnemonic == "cdq":
            return x
    return None


def run():
    data = open(EXE, "rb").read()
    R["file"] = {"path": EXE, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    pe = pefile.PE(EXE, fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    R["pe"] = {"image_base": hex(ib), "image_base_int": ib,
               "section_count": len(pe.sections), "sections": []}
    for s in pe.sections:
        nm = s.Name.rstrip(b"\0").decode("latin1")
        d = {"name": nm, "virtual_address": hex(s.VirtualAddress),
             "virtual_size": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData,
             "raw_ptr": hex(s.PointerToRawData), "characteristics": hex(s.Characteristics),
             "va_start": hex(ib + s.VirtualAddress),
             "va_end": hex(ib + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData))}
        R["pe"]["sections"].append(d)
        secs.append((nm, s))

    def find_sec(va):
        rva = va - ib
        for nm, s in secs:
            span = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if s.VirtualAddress <= rva < s.VirtualAddress + span:
                delta = rva - s.VirtualAddress
                off = s.PointerToRawData + delta if delta < s.SizeOfRawData else None
                return {"name": nm, "delta": delta, "raw_size": s.SizeOfRawData,
                        "virtual_size": s.Misc_VirtualSize, "off": off,
                        "in_uninit_tail": off is None, "section_va": ib + s.VirtualAddress}
        return None

    def readva(va, n):
        f = find_sec(va)
        if not f or f["off"] is None:
            return None
        return data[f["off"]:f["off"] + n]

    # work item 1: key address mapping, entry bytes, negative controls
    amap = {}
    for va in KEY_VAS:
        f = find_sec(va)
        b = readva(va, 16)
        amap[hex(va)] = {"section": f["name"] if f else None,
                         "delta": f["delta"] if f else None,
                         "in_uninit_tail": f["in_uninit_tail"] if f else None,
                         "bytes16": b.hex() if b else None}
    amap["deadbeef"] = {"section": None, "bytes16": None}
    R["addr_map"] = amap
    data_sec = [d for d in R["pe"]["sections"] if d["name"].startswith(".data")]
    R["data_section"] = data_sec

    # work item 2/3: detail disassembly of callee, linear from real entry
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    fs = find_sec(0x6d3d10)
    foff = fs["off"]
    # work item 2/3: detail disassembly of callee, linear from real entry.
    # Search up to 64KB for ret, never md.detail=True on whole .text.
    WMAX = 0x10000
    raw_code = data[foff:foff + WMAX]
    all_insns = []
    for st in range(0, len(raw_code), 0x8000):
        all_insns.extend(md.disasm(raw_code[st:st + 0x8000], 0x6d3d10 + st))
    ret_addr = None
    stop = len(all_insns)
    for i, ins in enumerate(all_insns):
        if ins.mnemonic.startswith("ret") or ins.mnemonic in ("jmp", "ljmp"):
            # first unconditional terminator; ret preferred
            if ins.mnemonic.startswith("ret"):
                ret_addr = ins.address
                stop = i + 1
                break
    insns = all_insns[:stop]
    R["callee"] = {"entry": "0x6d3d10", "ret": hex(ret_addr) if ret_addr else None,
                   "byte_span": (ret_addr + 1 - 0x6d3d10) if ret_addr else None,
                   "insn_count": len(insns),
                   "window_max": hex(WMAX),
                   "terminator": all_insns[stop - 1].mnemonic if stop else None}
    R["callee_insns"] = [{"addr": hex(i.address), "mn": i.mnemonic, "op": i.op_str,
                          "bytes": i.bytes.hex()} for i in insns]

    interval = [i for i in insns if 0x6d3f30 <= i.address < 0x6d4140]
    R["interval"] = {"start": "0x6d3f30", "end": "0x6d4140", "count": len(interval)}

    # prologue: map stack slots written at entry (push regs + sub esp) to
    # establish esp+0x10c / esp+0x110 / esp+0x108 as inbound args.
    prologue = []
    for ins in insns[:40]:
        prologue.append({"addr": hex(ins.address), "text": ins.mnemonic + " " + ins.op_str,
                         "bytes": ins.bytes.hex()})
    R["prologue"] = prologue

    # the swap sequence itself, 0x6d4050..0x6d4080
    swap = [{"addr": hex(i.address), "text": i.mnemonic + " " + i.op_str,
             "bytes": i.bytes.hex()}
            for i in insns if 0x6d4050 <= i.address < 0x6d4080]
    R["swap_seq"] = swap

    # je 0x6d407e predecessors and flag-source backtrace
    preds = []
    for idx, ins in enumerate(insns):
        if ins.mnemonic in JCC and jt(ins) == 0x6d407e:
            fsi = None
            for j in range(idx - 1, -1, -1):
                if insns[j].mnemonic in ("cmp", "test"):
                    fsi = j
                    break
            rec = {"addr": hex(ins.address), "mn": ins.mnemonic, "op": ins.op_str,
                   "bytes": ins.bytes.hex(), "flags_source": None, "operand_writers": [],
                   "fs_mem_110": False, "fs_mem_108": False, "fs_global": None}
            if fsi is not None:
                f = insns[fsi]
                rec["flags_source"] = {"addr": hex(f.address),
                                       "text": f.mnemonic + " " + f.op_str}
                rec["fs_mem_110"] = mem_rw(f, X86_REG_ESP, 0x110)[0] > 0
                rec["fs_mem_108"] = mem_rw(f, X86_REG_ESP, 0x108)[0] > 0
                for op in f.operands:
                    if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp in GLOB:
                        rec["fs_global"] = GLOB[op.mem.disp]
                for rn in operand_regs(f, md):
                    w = explicit_writer(insns, fsi, rn, md)
                    rec["operand_writers"].append(
                        {"reg": rn,
                         "writer": (hex(w.address) + " " + w.mnemonic + " " + w.op_str) if w else None})
            preds.append(rec)
    R["je_407e"] = {"target": "0x6d407e",
                    "pred_count": len(preds),
                    "je_pred_count": sum(1 for p in preds if p["mn"] in ("je", "jz")),
                    "predecessors": preds}

    # six group branch detection + cluster around 0x6d3f75
    cmp_list = []
    for ins in interval:
        if ins.mnemonic == "cmp":
            imms = [op.imm for op in ins.operands if op.type == X86_OP_IMM]
            cmp_list.append({"addr": hex(ins.address),
                             "text": ins.mnemonic + " " + ins.op_str,
                             "imms": imms,
                             "mem110": mem_rw(ins, X86_REG_ESP, 0x110)[0] > 0})
    six = [c for c in cmp_list if any(0 <= x <= 5 for x in c["imms"])]
    R["six_groups"] = {"cmp_count_in_interval": len(cmp_list),
                       "six_hits": len(six), "hits": six,
                       "cluster_0x6d3f75": [{"addr": hex(i.address),
                                             "text": i.mnemonic + " " + i.op_str,
                                             "bytes": i.bytes.hex()}
                                            for i in interval
                                            if 0x6d3f60 <= i.address <= 0x6d3fa0]}

    # esp+0x110 read/write count over whole callee
    rr = ww = 0
    refs110 = []
    for ins in insns:
        r, w = mem_rw(ins, X86_REG_ESP, 0x110)
        rr += r
        ww += w
        if r or w:
            refs110.append({"addr": hex(ins.address), "text": ins.mnemonic + " " + ins.op_str,
                            "r": r, "w": w})
    R["esp110"] = {"reads": rr, "writes": ww, "refs": refs110}

    # work item 3: post-swap reads/writes of tracked fields
    post = []
    for ins in insns:
        if ins.address < 0x6d4080:
            continue
        for op in ins.operands:
            tag = None
            kind = None
            if op.type == X86_OP_MEM:
                if op.mem.base == 0 and op.mem.index == 0 and op.mem.disp in GLOB:
                    tag = GLOB[op.mem.disp]
                    kind = "global_mem"
                elif op.mem.base == X86_REG_ESP and op.mem.disp == 0x108:
                    tag = "esp+0x108"
                    kind = "stack"
                elif op.mem.base == X86_REG_ESP and op.mem.disp == 0x110:
                    tag = "esp+0x110"
                    kind = "stack"
            elif op.type == X86_OP_IMM and op.imm in GLOB:
                tag = GLOB[op.imm]
                kind = "imm_addr"
            if tag:
                acc = getattr(op, "access", 0)
                rw = "RW" if (acc & CS_AC_READ and acc & CS_AC_WRITE) else (
                    "R" if acc & CS_AC_READ else ("W" if acc & CS_AC_WRITE else "?"))
                post.append({"addr": hex(ins.address), "text": ins.mnemonic + " " + ins.op_str,
                             "bytes": ins.bytes.hex(), "tag": tag, "kind": kind, "rw": rw})
    # for each post-swap access, capture the next 3 instructions as follow-on use
    by_addr = {i.address: k for k, i in enumerate(insns)}
    for p in post:
        pa = int(p["addr"], 16)
        k = by_addr.get(pa)
        follow = []
        if k is not None:
            for x in insns[k + 1:k + 4]:
                follow.append(hex(x.address) + " " + x.mnemonic + " " + x.op_str)
        p["follow_on"] = follow
    direct_read = [p for p in post if p["rw"] in ("R", "RW") and
                   p["tag"] in ("0x887314", "esp+0x108")]
    # classify which direct reads feed cmp / addr-calc / call
    use_class = []
    for p in direct_read:
        cls = "reg_load_only"
        blob = " ".join(p["follow_on"]).lower()
        if "cmp " in blob:
            cls = "feeds_cmp"
        elif "call " in blob or " add " in blob or " lea " in blob:
            cls = "feeds_addr_or_call"
        use_class.append({"addr": p["addr"], "text": p["text"], "tag": p["tag"],
                          "class": cls, "follow_on": p["follow_on"]})
    R["post_swap_use"] = use_class
    R["post_swap"] = {"start": "0x6d4080", "end": R["callee"]["ret"],
                      "record_count": len(post), "distinct_addr": len(set(p["addr"] for p in post)),
                      "direct_read_314_or_108": len(direct_read),
                      "records": post}

    # work item 4: full .text disasm_lite 64KB chunks, global refs + negative controls
    ts = None
    for nm, s in secs:
        if nm.startswith(".text"):
            ts = s
            break
    if ts is None:
        ts = find_sec(0x6d3d10)[1] if False else None
        for nm, s in secs:
            if s.VirtualAddress <= (0x6d3d10 - ib) < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                ts = s
                break
    tcode = data[ts.PointerToRawData:ts.PointerToRawData + ts.SizeOfRawData]
    tva = ib + ts.VirtualAddress
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False
    md_lite.skipdata = True
    pos_set = set(GLOB)
    neg1 = {g + 1 for g in GLOB}
    neg2 = {g + 2 for g in GLOB}
    dead = {0xdeadbeef}
    hits = {}
    nh1 = {}
    nh2 = {}
    nhd = {}
    CH = 0x10000
    starts = sorted(set(list(range(0, len(tcode), CH)) +
                        [max(0, k - 32) for k in range(0, len(tcode), CH)]))
    for st in starts:
        chunk = tcode[st:st + CH + 32]
        for (addr, size, mn, op) in md_lite.disasm_lite(chunk, tva + st):
            if "0x887" not in op and "0xdeadbeef" not in op:
                continue
            nums = re.findall(r"0x[0-9a-fA-F]+", op)
            ns = set()
            for x in nums:
                try:
                    ns.add(int(x, 16))
                except Exception:
                    pass
            fp = ns & pos_set
            if fp:
                hits.setdefault(addr, {"mn": mn, "op": op, "globals": sorted(hex(x) for x in fp)})
            f1 = ns & neg1
            if f1:
                nh1.setdefault(addr, {"mn": mn, "op": op, "targets": sorted(hex(x) for x in f1)})
            f2 = ns & neg2
            if f2:
                nh2.setdefault(addr, {"mn": mn, "op": op, "targets": sorted(hex(x) for x in f2)})
            fd = ns & dead
            if fd:
                nhd.setdefault(addr, {"mn": mn, "op": op, "targets": sorted(hex(x) for x in fd)})
    R["text_scan"] = {"section": ts.Name.rstrip(b"\0").decode("latin1"),
                      "raw_size": ts.SizeOfRawData, "chunk": CH,
                      "starts": len(starts), "global_ref_count": len(hits),
                      "refs": [dict(addr=hex(a), **v) for a, v in sorted(hits.items())],
                      "neg_plus1_count": len(nh1), "neg_plus2_count": len(nh2),
                      "neg_deadbeef_count": len(nhd)}

    # raw E8 rel32 byte scan, single pass; build target -> sites
    calls = {}
    n = len(tcode)
    for i in range(n - 4):
        if tcode[i] == 0xE8:
            rel = struct.unpack_from("<i", tcode, i + 1)[0]
            tgt = tva + i + 5 + rel
            calls.setdefault(tgt, []).append(tva + i)

    def sites(t):
        return [hex(x) for x in calls.get(t, [])]

    l1_4f = sites(0x4f4480)
    l1_6d = sites(0x6d3d10)
    neg_calls = {
        "0x4f4481": len(calls.get(0x4f4481, [])),
        "0x4f4482": len(calls.get(0x4f4482, [])),
        "0x6d3d11": len(calls.get(0x6d3d11, [])),
        "0x6d3d12": len(calls.get(0x6d3d12, [])),
        "0xdeadbeef": len(calls.get(0xdeadbeef, [])),
    }

    # function entry set: call targets + symbols inside .text
    sym = {}
    sym_path = BASE + "/out/reverse/symbols.json"
    sym_struct = None
    try:
        sym = json.load(open(sym_path))
        sym_struct = type(sym).__name__
    except Exception as e:
        sym_struct = "unavailable: " + repr(e)
    symaddrs = collect_addrs(sym, set())
    lo, hi = tva, tva + ts.SizeOfRawData
    symaddrs = {a for a in symaddrs if lo <= a < hi and a % 2 == 0}
    entries = sorted(set(calls.keys()) | symaddrs)
    R["symbols"] = {"path": sym_path, "structure": sym_struct,
                    "addresses_in_text": len(symaddrs),
                    "function_entries_total": len(entries)}

    def containing(addr):
        i = bisect.bisect_right(entries, addr) - 1
        return entries[i] if i >= 0 else None

    l2 = []
    seen_func = set()
    for s in l1_4f:
        sa = int(s, 16)
        fe = containing(sa)
        fe_hex = hex(fe) if fe is not None else None
        if fe is not None and fe not in seen_func:
            seen_func.add(fe)
            callers = sites(fe)
            l2.append({"caller_function_entry": fe_hex, "site_in_func": s,
                       "level2_inbound_sites": callers,
                       "level2_count": len(callers)})
        elif fe is None:
            l2.append({"caller_function_entry": None, "site_in_func": s,
                       "level2_inbound_sites": [], "level2_count": 0})
    # classify global refs by containing function entry (work item 4)
    ref_by_func = {}
    for a in sorted(hits):
        fe = containing(a)
        key = hex(fe) if fe is not None else "unknown"
        d = ref_by_func.setdefault(key, {"count": 0, "by_global": {}})
        d["count"] += 1
        for g in hits[a]["globals"]:
            d["by_global"][g] = d["by_global"].get(g, 0) + 1
    R["text_scan"]["refs_by_function"] = ref_by_func
    R["text_scan"]["refs_by_global"] = {
        GLOB[g]: sum(1 for a in hits if GLOB[g] in hits[a]["globals"]) for g in GLOB}

    R["calls"] = {
        "target_0x4f4480": {"level1_count": len(l1_4f), "level1_sites": l1_4f},
        "target_0x6d3d10": {"inbound_count": len(l1_6d), "inbound_sites": l1_6d},
        "level2_uptrace": l2,
        "level2_total": sum(x["level2_count"] for x in l2),
        "negative_controls": neg_calls,
    }

    # positive / negative control tally
    pos_ctrl = {
        "interval_insn_count": len(interval),
        "je_pred_count": len(preds),
        "six_group_hits": len(six),
        "post_swap_consumption_count": len(set(p["addr"] for p in post)),
        "two_level_inbound_total": len(l1_4f) + len(l1_6d) + R["calls"]["level2_total"],
        "global_ref_count": len(hits),
    }
    neg_ctrl = {
        "global_ref_plus1": len(nh1),
        "global_ref_plus2": len(nh2),
        "global_ref_deadbeef": len(nhd),
    }
    neg_ctrl.update(neg_calls)
    R["controls"] = {"positive": pos_ctrl, "negative": neg_ctrl,
                     "positive_nonzero_count": sum(1 for v in pos_ctrl.values() if v > 0),
                     "negative_all_zero": all(v == 0 for v in neg_ctrl.values())}

    # preliminary hypothesis mapping from measured data
    je_sources_external = all((not p["fs_mem_110"]) and (p["fs_global"] is None) for p in preds)
    R["hypothesis_inputs"] = {
        "je_flag_source_from_110": any(p["fs_mem_110"] for p in preds),
        "je_flag_source_from_global": any(p["fs_global"] for p in preds),
        "je_flag_source_external": je_sources_external,
        "direct_read_314_or_108": len(direct_read),
        "post_swap_records": len(post),
    }

    with open(OUT + "/raw_results.json", "w") as f:
        json.dump(R, f, indent=2, ensure_ascii=False)

    # ---- compact but complete stdout summary ----
    print("=== FILE ===")
    print(R["file"])
    print("=== PE ===")
    print("image_base", R["pe"]["image_base"], "sections", R["pe"]["section_count"])
    for d in R["pe"]["sections"]:
        print("  ", d["name"], d["va_start"], d["va_end"], "raw", d["raw_size"], "vsz", d["virtual_size"])
    print("=== ADDR MAP ===")
    for k, v in R["addr_map"].items():
        print("  ", k, v)
    print("=== CALLEE ===")
    print(R["callee"], "interval", R["interval"])
    print("=== PROLOGUE ===")
    for x in prologue:
        print("  ", x["addr"], x["text"])
    print("=== SWAP SEQ 0x6d4050..0x6d4080 ===")
    for x in swap:
        print("  ", x["addr"], x["text"], x["bytes"])
    print("=== JE 0x6d407e ===")
    print("pred_count", len(preds), "je_count", R["je_407e"]["je_pred_count"])
    for p in preds:
        print("  ", p["addr"], p["mn"], p["op"], "| fs", p["flags_source"],
              "| fs110", p["fs_mem_110"], "fs108", p["fs_mem_108"], "fglob", p["fs_global"],
              "| writers", p["operand_writers"])
    print("=== SIX GROUPS ===")
    print("cmp_count", len(cmp_list), "six_hits", len(six))
    for c in six:
        print("  ", c)
    print("cluster 0x6d3f75:")
    for c in R["six_groups"]["cluster_0x6d3f75"]:
        print("  ", c["addr"], c["text"], c["bytes"])
    print("=== ESP+0x110 ===")
    print("reads", rr, "writes", ww, "ref_lines", len(refs110))
    for x in refs110:
        print("  ", x)
    print("=== POST SWAP ===")
    print("records", len(post), "distinct", len(set(p["addr"] for p in post)),
          "direct_read_314_or_108", len(direct_read))
    for x in post:
        print("  ", x)
    print("=== TEXT GLOBAL REFS ===")
    print("refs", len(hits), "by_global", R["text_scan"]["refs_by_global"])
    print("functions_with_refs", len(R["text_scan"]["refs_by_function"]))
    for fe, d in sorted(R["text_scan"]["refs_by_function"].items()):
        print("  func", fe, "count", d["count"], "by_global", d["by_global"])
    print("=== POST SWAP USE CLASS ===")
    for x in use_class:
        print("  ", x)
    print("=== CALLS ===")
    print("0x4f4480 L1", len(l1_4f), l1_4f)
    print("0x6d3d10 inbound", len(l1_6d), l1_6d)
    for x in l2:
        print("  L2", x)
    print("L2 total", R["calls"]["level2_total"])
    print("neg_calls", neg_calls)
    print("=== SYMBOLS ===")
    print(R["symbols"])
    print("=== CONTROLS ===")
    print("positive", pos_ctrl, "nonzero", R["controls"]["positive_nonzero_count"])
    print("negative", neg_ctrl, "all_zero", R["controls"]["negative_all_zero"])
    print("=== HYP INPUTS ===")
    print(R["hypothesis_inputs"])
    print("=== DONE ===")


try:
    run()
except Exception:
    ERRORS.append(traceback.format_exc())
    print("RUN ERROR:\n" + traceback.format_exc())
    try:
        R["errors"] = ERRORS
        with open(OUT + "/raw_results.json", "w") as f:
            json.dump(R, f, indent=2, ensure_ascii=False)
    except Exception:
        pass
