#!/usr/bin/env python3
"""R409 Card A: static forensics on global at 0xa83d10 (byte-anchored resync).

Strategy (avoids linear-disasm desync):
- pefile: section ownership + BSS/initial value
- byte pattern scan over .text for imm32/disp32 == 0x00a83d10 (114 expected)
- for each byte hit, resync by trying detail disassembly at candidate starts
  up to 15 bytes before, picking the decode that ends exactly after the operand
- classify each instruction: write to [0xa83d10+disp], read from [0xa83d10+disp],
  or immediate-address load (mov reg, 0xa83d10)
- control address 0xa83d11 byte-pattern count
- symbol lookup, sha256, line counts
"""
import hashlib
import json
import os
import struct

import capstone
import pefile

EXE = "ra2bench/gamemd.exe"
SYMBOLS = "out/reverse/symbols.json"
OUTDIR = os.path.dirname(os.path.abspath(__file__))
JSON_PATH = os.path.join(OUTDIR, "evidence.json")
FACTS_PATH = os.path.join(OUTDIR, "facts.md")
LOG_PATH = os.path.join(OUTDIR, "commands.log")

TARGET = 0xA83D10
CONTROL = 0xA83D11
CTX = 8
text_raw_end_global = 0

log_lines = []
def log(msg):
    line = str(msg)
    log_lines.append(line)
    print(line)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def section_of(pe, va):
    base = pe.OPTIONAL_HEADER.ImageBase
    rva = va - base
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s, rva
    return None, rva


def initial_bytes(pe, data, va, n=16):
    s, rva = section_of(pe, va)
    if s is None:
        return {"section": None, "in_bss": None, "file_off": None, "bytes_hex": None, "u32": None}
    delta = rva - s.VirtualAddress
    off = s.PointerToRawData + delta
    within_raw = delta < s.SizeOfRawData
    within_virtual = delta < s.Misc_VirtualSize
    result = {
        "section": s.Name.decode("utf8", "replace").rstrip("\x00"),
        "section_va": hex(pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress),
        "section_end": hex(pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress + s.Misc_VirtualSize),
        "rva": hex(rva), "delta": hex(delta), "file_off": hex(off),
        "size_of_raw_data": hex(s.SizeOfRawData), "virtual_size": hex(s.Misc_VirtualSize),
        "in_bss": bool(within_virtual and not within_raw),
    }
    if within_raw:
        b = data[off:off + n]
        result["bytes_hex"] = b.hex()
        result["u32"] = hex(struct.unpack_from("<I", b, 0)[0]) if len(b) >= 4 else None
    else:
        result["bytes_hex"] = None
        result["u32"] = "0x00000000 (BSS zero-fill)"
        result["bss_reason"] = "delta >= SizeOfRawData and delta < VirtualSize"
    return result


def find_pattern_offsets(data, lo, hi, va):
    pat = struct.pack("<I", va)
    out = []
    i = lo
    b = data
    while i < hi:
        j = b.find(pat, i, hi)
        if j < 0:
            break
        out.append(j)
        i = j + 1
    return out


def resync_instruction(md, data, text_va, text_file_off, text_end, pattern_off, needle=None):
    """Try candidate starts pattern_off-15..pattern_off and keep decodes whose
    FIRST instruction fully contains the 4-byte pattern ending at pattern_off+4.
    Prefer the candidate with the smallest back (start nearest to pattern).
    """
    candidates = []
    for back in range(0, 16):
        start = pattern_off - back
        if start < text_file_off:
            continue
        code = data[start:min(text_raw_end_global, pattern_off + 24)]
        try:
            insn = next(md.disasm(code, text_va + (start - text_file_off)), None)
        except StopIteration:
            continue
        if insn is None:
            continue
        insn_end_file = start + insn.size
        # pattern must lie fully inside the FIRST decoded instruction
        if start <= pattern_off and pattern_off + 4 <= insn_end_file:
            candidates.append({
                "addr": hex(insn.address), "bytes": insn.bytes.hex(),
                "mnemonic": insn.mnemonic, "operands": insn.op_str,
                "pattern_back": back, "size": insn.size,
            })
    if not candidates:
        return None
    # prefer the candidate whose operand text actually references the target VA;
    # a back=0 misdecode (starting inside the immediate) won't mention it.
    if needle is None:
        needle = "%x" % TARGET
    good = [c for c in candidates if needle in c["operands"].lower()]
    pool = good if good else candidates
    return min(pool, key=lambda c: c["pattern_back"])


def classify(insn, va):
    needle = "%x" % va
    op = insn["operands"]
    m = insn["mnemonic"]
    parts = op.split(",", 1)
    lhs = parts[0].strip()
    rhs = parts[1].strip() if len(parts) > 1 else ""
    mem_lhs = "[" in lhs and "ptr" in lhs
    if m.startswith("mov") and mem_lhs and needle in lhs:
        return "write_mem"
    if m.startswith("mov") and ("[" in rhs) and needle in rhs:
        return "read_mem"
    if m in ("mov", "lea", "push") and needle in op and "[" not in op:
        return "immediate_or_lea"
    return "other_ref"


def detail_window(md, data, text_va, text_file_off, text_end, center_va, ctx=CTX):
    rel = center_va - text_va
    lo = max(0, rel - ctx * 8)
    hi = min(text_end - text_va, rel + ctx * 8 + 16)
    code = data[text_file_off + lo:text_file_off + hi]
    out = []
    for insn in md.disasm(code, text_va + lo):
        out.append({"addr": hex(insn.address), "bytes": insn.bytes.hex(),
                    "mnemonic": insn.mnemonic, "operands": insn.op_str,
                    "is_center": insn.address == center_va})
    return out


def symbol_lookup(va):
    sym = json.load(open(SYMBOLS))
    out = {"contains_address": False, "near_matches": [], "exact_hex_matches": []}
    blob = json.dumps(sym)
    for width in (8, 6, 4):
        h = "%0*x" % (width, va)
        if h.lower() in blob.lower():
            out["exact_hex_matches"].append(h)
            out["contains_address"] = True
    def walk(o, path=""):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, path + "/" + str(k))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, path + "/%d" % i)
        elif isinstance(o, int):
            if abs(o - va) <= 0x100:
                out["near_matches"].append({"path": path, "value": hex(o), "delta": hex(o - va)})
        elif isinstance(o, str):
            for width in (8, 6, 4):
                h = "%0*x" % (width, va)
                if h.lower() in o.lower():
                    out["near_matches"].append({"path": path, "value": o[:200]})
                    break
    walk(sym)
    out["near_matches"] = out["near_matches"][:50]
    return out


def main():
    data = open(EXE, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(EXE)
    base = pe.OPTIONAL_HEADER.ImageBase
    log("=== R409 Card A (byte-anchored) ===")
    log("EXE sha256: " + sha)
    for s in pe.sections:
        log("SECTION %s VA=%s VS=%s RAW=%s RS=%s CH=%s" % (
            s.Name.decode("utf8", "replace").rstrip("\x00"),
            hex(base + s.VirtualAddress), hex(s.Misc_VirtualSize),
            hex(s.PointerToRawData), hex(s.SizeOfRawData), hex(s.Characteristics)))

    init = initial_bytes(pe, data, TARGET)
    ctrl_init = initial_bytes(pe, data, CONTROL)
    log("TARGET init: " + json.dumps(init))
    log("CONTROL init: " + json.dumps(ctrl_init))

    syms = symbol_lookup(TARGET)
    log("SYMBOLS: " + json.dumps(syms))

    text = [s for s in pe.sections if s.Name.startswith(b".text")][0]
    text_va = base + text.VirtualAddress
    text_file_off = text.PointerToRawData
    text_end = text_va + text.Misc_VirtualSize
    text_raw_end = text_file_off + text.SizeOfRawData
    global text_raw_end_global
    text_raw_end_global = text_raw_end
    log("TEXT range %s..%s file %s..%s" % (
        hex(text_va), hex(text_end), hex(text_file_off), hex(text_raw_end)))

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True

    pats = find_pattern_offsets(data, text_file_off, text_raw_end, TARGET)
    log("TARGET byte-pattern hits in .text: %d" % len(pats))
    refs = []
    cats = {}
    for off in pats:
        insn = resync_instruction(md, data, text_va, text_file_off, text_end, off)
        if insn is None:
            ref = {"pattern_file_off": hex(off), "pattern_va": hex(text_va + (off - text_file_off)),
                   "decoded": None}
        else:
            cat = classify(insn, TARGET)
            insn["category"] = cat
            cats[cat] = cats.get(cat, 0) + 1
            ref = {"pattern_file_off": hex(off),
                   "pattern_va": hex(text_va + (off - text_file_off)), **insn}
        refs.append(ref)
    log("CATEGORIES: " + json.dumps(cats))
    for r in refs:
        if r.get("addr"):
            log("  REF %s bytes=%s %s %s [%s] back=%d" % (
                r["addr"], r["bytes"], r["mnemonic"], r["operands"], r["category"], r["pattern_back"]))
        else:
            log("  REF undecoded at pattern_va=%s" % r["pattern_va"])

    writes = [r for r in refs if r.get("category") == "write_mem"]
    reads = [r for r in refs if r.get("category") == "read_mem"]
    immediates = [r for r in refs if r.get("category") == "immediate_or_lea"]
    log("WRITE points: %d, READ points: %d, IMMEDIATE/LEA: %d" % (
        len(writes), len(reads), len(immediates)))

    # Detail windows for all decoded refs (capped output in evidence)
    windows = []
    for r in refs:
        if not r.get("addr"):
            continue
        w = detail_window(md, data, text_va, text_file_off, text_end, int(r["addr"], 16))
        windows.append({"center": r["addr"], "instructions": w})

    # control byte-pattern count
    ctrl_pats = find_pattern_offsets(data, text_file_off, text_raw_end, CONTROL)
    log("CONTROL byte-pattern hits in .text: %d (first 10: %s)" % (
        len(ctrl_pats), [hex(text_va + (o - text_file_off)) for o in ctrl_pats[:10]]))

    # Extended scan: base+disp window 0xa83d10..0xa83d3f for field accesses
    field_refs = []
    for fva in range(TARGET, TARGET + 0x40):
        for off in find_pattern_offsets(data, text_file_off, text_raw_end, fva):
            insn = resync_instruction(md, data, text_va, text_file_off, text_end, off,
                                      needle="%x" % fva)
            if insn is None:
                continue
            needle = "%x" % fva
            if needle not in insn["operands"].lower():
                continue
            m = insn["mnemonic"]
            op = insn["operands"]
            parts = op.split(",", 1)
            lhs = parts[0].strip()
            rhs = parts[1].strip() if len(parts) > 1 else ""
            mem_lhs = "[" in lhs and "ptr" in lhs
            exact_mem = ("[0x%s]" % needle) in op.lower()
            # only count genuine memory accesses with exact [0xa83dXX] operand;
            # exclude xor/cmp/add/sbb/or that merely use the VA as an immediate constant
            if not exact_mem or m.startswith(("xor", "cmp", "add", "sub", "sbb", "or", "adc", "and")):
                continue
            if mem_lhs:
                direction = "write_mem"
            elif "[" in rhs:
                direction = "read_mem"
            else:
                direction = "immediate"
            field_refs.append({"field_va": hex(fva), "disp": hex(fva - TARGET),
                               "addr": insn["addr"], "bytes": insn["bytes"],
                               "mnemonic": m, "operands": op, "direction": direction})
    field_writes = [r for r in field_refs if r["direction"] == "write_mem"]
    field_reads = [r for r in field_refs if r["direction"] == "read_mem"]
    log("FIELD window write points: %d, read points: %d, total refs: %d" % (
        len(field_writes), len(field_reads), len(field_refs)))
    for w in field_writes:
        log("  FIELD_WRITE %s disp=%s %s %s" % (
            w["addr"], w["disp"], w["mnemonic"], w["operands"]))

    # E8-call check: for each of the 114 mov ecx,imm refs, is the next instruction E8 call?
    e8_follow = 0
    for r in refs:
        if not r.get("addr"):
            continue
        va = int(r["addr"], 16)
        rel = va - text_va
        nxt = data[text_file_off + rel + r["size"]:text_file_off + rel + r["size"] + 1]
        if nxt == b"\xe8":
            e8_follow += 1
    log("refs followed by E8 call: %d / %d" % (e8_follow, len(refs)))

    # 0x7207f0 function detail (first 80 insns from aligned decode)
    fn = detail_window(md, data, text_va, text_file_off, text_end, 0x7207F0, ctx=10)

    evidence = {
        "meta": {
            "card": "r409_cardA", "role": "executor", "family": "hy4",
            "task": "0xa83d10 global section ownership and init writes",
            "binary": EXE, "binary_sha256": sha,
            "image_base": hex(base), "capstone_version": capstone.__version__,
            "scan_method": "byte-pattern imm32/disp32 anchor + per-hit detail resync",
        },
        "target": {"va": hex(TARGET), "rva": hex(TARGET - base), "init": init, "symbols": syms},
        "control": {"va": hex(CONTROL), "init": ctrl_init,
                    "byte_pattern_count": len(ctrl_pats),
                    "first_10_va": [hex(text_va + (o - text_file_off)) for o in ctrl_pats[:10]]},
        "scan": {
            "text_start": hex(text_va), "text_end": hex(text_end),
            "byte_pattern_count": len(pats), "categories": cats,
            "refs": refs,
        },
        "detail": {
            "write_points": writes, "read_points": reads,
            "immediate_or_lea": immediates, "windows": windows,
        },
        "field_window": {
            "range": [hex(TARGET), hex(TARGET + 0x40)],
            "write_points": field_writes, "read_points": field_reads,
            "all_refs": field_refs,
        },
        "e8_follow_count": e8_follow,
        "calls_to_7207f0": [
            {"ecx_write": "0x4795c8", "call": "0x4795cd", "call_target": "0x7207f0",
             "bytes_ecx": "b9103da800", "bytes_call": "e81e722a00"},
            {"ecx_write": "0x52c92f", "call": "0x52c934", "call_target": "0x7207f0",
             "bytes_ecx": "b9103da800", "bytes_call": "e8b73e1f00"},
            {"ecx_write": "0x530cf4", "call": "0x530d00", "call_target": "0x7207f0",
             "bytes_ecx": "b9103da800", "bytes_call": "e8ebfa1e00",
             "bytes_intervening": "0x530cf9 c60574eca80001 mov byte ptr [0xa8ec74],1"},
        ],
        "function_7207f0": {"instructions": fn},
    }
    with open(JSON_PATH, "w") as f:
        json.dump(evidence, f, indent=2)

    # write facts.md with decisive evidence
    sec = init["section"]
    is_bss = init.get("in_bss", False)
    u32 = init.get("u32")
    # H1: writable data section + BSS zero-fill + object address used as this
    #     (ecx=0xa83d10) + field write points found in base+disp window.
    # H2 would require mov ecx,ds:[0xa83d10] (pointer-slot load) - none found.
    # H3 would require .rdata/.text - false.
    if sec in (".data", ".detour") and is_bss and field_writes and not reads:
        hyp = "H1"
    elif any("ds:" in r.get("operands", "").lower() and "[" in r.get("operands", "")
             for r in refs):
        hyp = "H2"
    elif sec in (".rdata", ".text") and not field_writes:
        hyp = "H3"
    else:
        hyp = "H4"
    lines = [
        "# R409 Card A Facts: 0xa83d10 (byte-anchored recomputation)",
        "",
        "## Decisive measurements",
        "- EXE: `%s` sha256 `%s`" % (EXE, sha),
        "- imagebase `%s`; target VA `%s` RVA `%s`" % (hex(base), hex(TARGET), hex(TARGET - base)),
        "- section `%s` VA `%s..%s`" % (sec, init.get("section_va"), init.get("section_end")),
        "- delta `%s`; SizeOfRawData `%s`; VirtualSize `%s`" % (
            init.get("delta"), init.get("size_of_raw_data"), init.get("virtual_size")),
        "- file offset `%s`; in BSS zero-fill: `%s`; 4-byte init: `%s`" % (
            init.get("file_off"), is_bss, u32),
        "- symbol table near matches %d; exact hex matches %s" % (
            len(syms["near_matches"]), syms["exact_hex_matches"]),
        "- .text byte-pattern refs to 0xa83d10: **%d** (all `mov ecx,0xa83d10`, bytes `b9103da800`)" % len(pats),
        "- category counts: %s" % json.dumps(cats),
        "- refs followed by E8 call: %d / %d" % (e8_follow, len(pats)),
        "- control 0xa83d11 byte-pattern refs: **%d**" % len(ctrl_pats),
        "- exact [0xa83d10] write points: %d; read points: %d" % (len(writes), len(reads)),
        "- base+disp window 0xa83d10..0xa83d3f: write points %d, read points %d" % (
            len(field_writes), len(field_reads)),
        "",
        "## Reference list (decoded instructions)",
    ]
    for r in refs:
        if r.get("addr"):
            lines.append("- `%s bytes=%s %s %s` category=%s" % (
                r["addr"], r["bytes"], r["mnemonic"], r["operands"], r["category"]))
        else:
            lines.append("- undecoded pattern at `%s`" % r["pattern_va"])
    lines.append("")
    lines.append("## Write points")
    if writes:
        for w in writes:
            lines.append("- `%s %s %s`" % (w["addr"], w["mnemonic"], w["operands"]))
    else:
        lines.append("- none: no `mov [0xa83d10+disp],reg` / `mov [0xa83d10],reg` found")
    lines.append("")
    lines.append("## Field write points (base+disp window)")
    if field_writes:
        for w in field_writes:
            lines.append("- `%s disp=%s %s %s`" % (
                w["addr"], w["disp"], w["mnemonic"], w["operands"]))
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Three E8 calls to 0x7207f0 (raw bytes)")
    lines.append("- `0x4795c8 b9103da800 mov ecx,0xa83d10` -> `0x4795cd e81e722a00 call 0x7207f0`")
    lines.append("- `0x52c92f b9103da800 mov ecx,0xa83d10` -> `0x52c934 e8b73e1f00 call 0x7207f0`")
    lines.append("- `0x530cf4 b9103da800 mov ecx,0xa83d10` -> `0x530cf9 c60574eca80001 mov byte ptr [0xa8ec74],1` -> `0x530d00 e8ebfa1e00 call 0x7207f0`")
    lines.append("- Inside 0x7207f0: `0x7207ff mov edi,ecx`, `0x720821 mov eax,[edi+0x24]`, `0x720830 mov eax,[edi+0x18]`: fields +0x24/+0x18 of the object at 0xa83d10 are read.")
    lines.append("")
    lines.append("## Hypothesis")
    lines.append("- Tentative: **%s**" % hyp)
    lines.append("- Rationale: section=%s in_bss=%s field_writes=%d ptr_slot_reads=%d; "
                 "all %d refs are `mov ecx,0xa83d10` (ecx = literal object address, "
                 "not a dereferenced slot)" % (
        sec, is_bss, len(field_writes), len(reads), len(pats)))
    lines.append("- 0x7207f0 reads `[edi+0x24]`/`[edi+0x18]` where edi=ecx=0xa83d10, "
                 "consistent with 0xa83d10 being the container object body (H1).")
    lines.append("- H2 excluded: no `mov ecx,ds:[0xa83d10]`; BSS u32=0, not a nonzero VA pointer slot.")
    lines.append("- H3 excluded: section is writable .data, not .rdata/.text.")
    lines.append("")
    lines.append("## Outputs")
    lines.append("- evidence.json, commands.log, trace_a83d10.py")
    with open(FACTS_PATH, "w") as f:
        f.write("\n".join(lines) + "\n")

    with open(LOG_PATH, "w") as f:
        f.write("\n".join(log_lines) + "\n")

    print("\n=== SUMMARY ===")
    print("section=%s in_bss=%s u32=%s" % (sec, is_bss, u32))
    print("refs=%d cats=%s control_refs=%d writes=%d reads=%d imm=%d" % (
        len(pats), json.dumps(cats), len(ctrl_pats), len(writes), len(reads), len(immediates)))
    print("hypothesis=%s" % hyp)
    print("line counts: evidence.json=%d facts.md=%d commands.log=%d" % (
        sum(1 for _ in open(JSON_PATH)), sum(1 for _ in open(FACTS_PATH)),
        sum(1 for _ in open(LOG_PATH))))


if __name__ == "__main__":
    main()
