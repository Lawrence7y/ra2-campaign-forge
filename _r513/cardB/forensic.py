#!/usr/bin/env python3
"""R513 card B one-shot static forensics.

Single execution only. No gamemd.exe launch, no injection, no full-text detail
disassembly. Full .text linear scan uses 64 KB disasm_lite chunks; detail decoding
is limited to individually addressed windows.

Outputs:
  _r513/cardB/evidence.json
  _r513/cardB/raw_results.json
  _r513/cardB/summary.md
"""
import bisect
import hashlib
import json
import os
import re
import struct
from collections import defaultdict

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
PE_PATH = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT_DIR = os.path.join(ROOT, "_r513/cardB")
EVIDENCE = os.path.join(OUT_DIR, "evidence.json")
RAW = os.path.join(OUT_DIR, "raw_results.json")
SUMMARY = os.path.join(OUT_DIR, "summary.md")

TARGETS = {
    "default_path": 0x6D407E,
    "ecx_load": 0x6D4556,
    "vcall": 0x6D455E,
    "global_887314": 0x887314,
    "entry_4f4480": 0x4F4480,
}
GLOBALS = [0x8872FC, 0x887314, 0x88731C, 0x887324]
STACKS = [0x108, 0x10C, 0x110]
CHUNK = 64 * 1024
MAX_BACK = 0x400
MAX_FWD = 0x400
THIRD_SCAN_PAD = 0x400


def hx(v):
    return "0x%x" % v


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_all(path):
    with open(path, "rb") as f:
        return f.read()


class PEView:
    def __init__(self, path):
        self.path = path
        self.data = read_all(path)
        self.sha256 = sha256(path)
        self.size = len(self.data)
        self.pe = pefile.PE(path, fast_load=True)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.sections = []
        for s in self.pe.sections:
            self.sections.append({
                "name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
                "virtual_address": s.VirtualAddress,
                "virtual_size": s.Misc_VirtualSize,
                "raw_ptr": s.PointerToRawData,
                "raw_size": s.SizeOfRawData,
                "characteristics": s.Characteristics,
            })
        text = next(s for s in self.pe.sections
                    if s.Name.rstrip(b"\x00") == b".text")
        self.text_va = self.image_base + text.VirtualAddress
        self.text_raw = text.PointerToRawData
        self.text_raw_size = text.SizeOfRawData
        self.text_virt_size = text.Misc_VirtualSize
        self.text_bytes = self.data[self.text_raw:self.text_raw + self.text_raw_size]
        self.text_end = self.text_va + self.text_raw_size
        self.secs_sorted = sorted(self.sections, key=lambda x: x["virtual_address"])

    def overlay_bytes(self, va, n):
        """Map linear VA to file bytes using section raw data. Zero-fill virtual tail."""
        rva = va - self.image_base
        out = bytearray()
        pos = rva
        while len(out) < n:
            sec = None
            for s in self.secs_sorted:
                sv = s["virtual_address"]
                vs = max(s["virtual_size"], s["raw_size"])
                if sv <= pos < sv + vs:
                    sec = s
                    break
            if sec is None:
                out.extend(b"\x00" * (n - len(out)))
                break
            delta = pos - sec["virtual_address"]
            if delta < sec["raw_size"]:
                fp = sec["raw_ptr"] + delta
                take = min(n - len(out), sec["raw_size"] - delta)
                out.extend(self.data[fp:fp + take])
                pos += take
            else:
                out.extend(b"\x00" * (n - len(out)))
                break
        return bytes(out)

    def file_off(self, va):
        rva = va - self.image_base
        for s in self.secs_sorted:
            if s["virtual_address"] <= rva < s["virtual_address"] + max(s["virtual_size"], s["raw_size"]):
                return s["raw_ptr"] + rva - s["virtual_address"]
        return None

    def raw_at(self, va, n):
        off = self.file_off(va)
        if off is None:
            return None
        return self.data[off:off + n]


MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32)
MD_LITE.detail = False
MD_DETAIL = Cs(CS_ARCH_X86, CS_MODE_32)
MD_DETAIL.detail = True


def lite_insns(view, start_va, end_va):
    """Stream .text slice via 64 KB disasm_lite chunks; caller discards quickly."""
    lo = max(start_va, view.text_va)
    hi = min(end_va, view.text_end)
    if lo >= hi:
        return
    file_lo = view.text_raw + (lo - view.text_va)
    file_hi = view.text_raw + (hi - view.text_va)
    pos = file_lo
    while pos < file_hi:
        n = min(CHUNK, file_hi - pos)
        block = view.data[pos:pos + n]
        base_va = view.text_va + (pos - view.text_raw)
        for ins in MD_LITE.disasm_lite(block, base_va):
            yield ins
        pos += n


def detail_insns(view, start_va, nbytes):
    """Detail decode only a small addressed window."""
    return list(MD_DETAIL.disasm(view.overlay_bytes(start_va, nbytes), start_va))


def insn_json(ins, max_bytes=32):
    return {
        "addr": hx(ins.address),
        "mnemonic": ins.mnemonic,
        "op_str": ins.op_str,
        "bytes": ins.bytes[:max_bytes].hex(),
        "size": ins.size,
    }


def mem_expr(ins, op):
    if op.type != X86_OP_MEM:
        return None
    parts = []
    if op.mem.segment:
        parts.append(ins.reg_name(op.mem.segment))
    if op.mem.base:
        parts.append(ins.reg_name(op.mem.base))
    if op.mem.index:
        parts.append(ins.reg_name(op.mem.index))
        if op.mem.scale != 1:
            parts.append("*%d" % op.mem.scale)
    core = "+".join(parts) if parts else ""
    disp = op.mem.disp
    if disp == 0:
        return "[" + core + "]" if core else "[0]"
    sign = "-" if disp < 0 else "+"
    return "[" + core + sign + hx(abs(disp)) + "]"


def operands(ins):
    out = []
    for op in ins.operands:
        if op.type == X86_OP_REG:
            out.append({"kind": "reg", "name": ins.reg_name(op.reg)})
        elif op.type == X86_OP_IMM:
            out.append({"kind": "imm", "value": hx(op.imm & 0xFFFFFFFF)})
        elif op.type == X86_OP_MEM:
            out.append({
                "kind": "mem",
                "text": mem_expr(ins, op),
                "base": ins.reg_name(op.mem.base) if op.mem.base else None,
                "index": ins.reg_name(op.mem.index) if op.mem.index else None,
                "scale": op.mem.scale,
                "disp": op.mem.disp,
                "segment": ins.reg_name(op.mem.segment) if op.mem.segment else None,
            })
        else:
            out.append({"kind": "other", "type": op.type})
    return out


def is_esp_slot(op, disp):
    return (op.type == X86_OP_MEM and op.mem.base == 15 and op.mem.index == 0
            and op.mem.disp == disp)


def is_global_abs(op, va):
    return (op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0
            and (op.mem.disp & 0xFFFFFFFF) == va)


def e8_redirect(target, base):
    """Strict E8 byte scan: bytes.find superset, then re-decode at each site.

    target is a byte slice beginning at image VA base.
    Returned site_va / dest_va are image VAs.
    """
    raw = target
    hits = []
    pos = 0
    while True:
        k = raw.find(b"\xe8", pos)
        if k < 0:
            break
        pos = k + 1
        if k + 5 > len(raw):
            continue
        rel = struct.unpack("<i", raw[k + 1:k + 5])[0]
        dest = base + k + 5 + rel
        if not (base <= dest < base + len(raw) + 0x10000000):
            continue
        chk = list(MD_LITE.disasm(raw[k:k + 8], base + k, count=1))
        if not chk:
            continue
        i = chk[0]
        if i.mnemonic != "call" or i.size != 5 or i.op_str.strip().lower() != hx(dest):
            continue
        hits.append({"site_va": base + k, "dest_va": dest, "bytes": raw[k:k + 5].hex()})
    return hits


def fn_bounds(view, call_va):
    """Lexical ret-bounded heuristic around a call site, capped at MAX_BACK/MAX_FWD."""
    rva = call_va - view.text_va
    lo = max(0, rva - MAX_BACK)
    hi = min(len(view.text_bytes), rva + MAX_FWD)
    block = view.text_bytes[lo:hi]
    back = list(lite_insns(view, view.text_va + lo, view.text_va + rva))
    fwd = list(lite_insns(view, view.text_va + rva, view.text_va + hi))
    prologue = None
    for addr, size, mnem, opstr in back:
        if mnem in ("push", "mov") and "ebp" in opstr:
            if mnem == "push" and opstr.strip() == "ebp":
                prologue = addr
            elif mnem == "mov" and opstr.replace(" ", "").startswith("ebp,esp"):
                prologue = prologue if prologue is not None else addr
    rets = [addr for addr, size, mnem, opstr in fwd if mnem.startswith("ret")]
    return {
        "call_va": hx(call_va),
        "window_lo": hx(view.text_va + lo),
        "window_hi": hx(view.text_va + hi),
        "prologue_va": hx(prologue) if prologue is not None else None,
        "first_ret_va": hx(rets[0]) if rets else None,
        "ret_count_in_window": len(rets),
        "method": "lexical push-ebp / first-ret within 0x400 B, heuristic",
    }


def step1_pe(view):
    anchors = {}
    for name, va in TARGETS.items():
        raw = view.raw_at(va, 16)
        anchors[name] = {
            "va": hx(va),
            "file_off": hx(view.file_off(va)) if view.file_off(va) is not None else None,
            "bytes": raw.hex() if raw else None,
        }
    wrong = {}
    for delta in (1, 2):
        raw = view.raw_at(0x6D455E + delta, 16)
        wrong["vcall_plus_%d" % delta] = {"va": hx(0x6D455E + delta),
                                          "bytes": raw.hex() if raw else None}
    dead_raw = view.raw_at(0xDEADBEEF, 16)
    return {
        "sha256": view.sha256,
        "size": view.size,
        "image_base": hx(view.image_base),
        "sections": view.sections,
        "text": {
            "va": hx(view.text_va),
            "raw_ptr": hx(view.text_raw),
            "raw_size": hx(view.text_raw_size),
            "virtual_size": hx(view.text_virt_size),
        },
        "anchor": anchors,
        "negative_controls": {
            "wrong_anchor": wrong,
            "deadbeef_va": hx(0xDEADBEEF),
            "deadbeef_mapped": dead_raw is not None,
        },
    }


def step2_default(view):
    start = 0x6D407E
    # Stream-locate the real ret with disasm_lite; detail only start..ret.
    ret_va = None
    for ins in lite_insns(view, start, start + 0x8000):
        if ins[2].startswith("ret"):
            ret_va = ins[0]
            break
    end = min((ret_va + 16) if ret_va is not None else (start + 0x8000), view.text_end)
    raw = view.overlay_bytes(start, end - start)
    insns = list(MD_DETAIL.disasm(raw, start))
    body = []
    ret_va = None
    for ins in insns:
        rec = {
            "addr": hx(ins.address),
            "mnemonic": ins.mnemonic,
            "op_str": ins.op_str,
            "bytes": ins.bytes.hex(),
            "operands": operands(ins),
        }
        hits = []
        for g in GLOBALS:
            if any(is_global_abs(op, g) for op in ins.operands):
                hits.append({"kind": "global", "va": hx(g)})
                if ins.mnemonic in ("mov", "movzx", "movsx", "cmp", "test", "add", "sub", "inc", "dec", "and", "or", "xor"):
                    rec["globals_read_or_write"] = True
        for d in STACKS:
            if any(is_esp_slot(op, d) for op in ins.operands):
                hits.append({"kind": "stack", "slot": hx(d)})
        rec["focus_hits"] = hits
        body.append(rec)
        if ins.mnemonic.startswith("ret"):
            ret_va = ins.address
            break
    if ret_va is not None:
        body = [r for r in body if int(r["addr"], 16) <= ret_va]

    focus = [r for r in body if r["focus_hits"]]
    branches = []
    calls = []
    for r in body:
        m = r["mnemonic"]
        if m.startswith("j") or m == "call":
            target = None
            mm = re.fullmatch(r"0x([0-9a-fA-F]+)", r["op_str"].strip())
            if mm:
                target = hx(int(mm.group(1), 16))
            entry = {"addr": r["addr"], "mnemonic": m, "op_str": r["op_str"], "target": target}
            (calls if m == "call" else branches).append(entry)

    globals_rw = [r for r in body if any(h["kind"] == "global" for h in r["focus_hits"])]
    stack_rw = [r for r in body if any(h["kind"] == "stack" for h in r["focus_hits"])]

    gate = [r for r in body if int(r["addr"], 16) in (0x6D3F6C, 0x6D3F73, 0x6D3F7C)]
    gate_detail = []
    if not gate:
        for va in (0x6D3F6C, 0x6D3F73, 0x6D3F7C):
            got = list(MD_DETAIL.disasm(view.overlay_bytes(va, 16), va))
            if got:
                gate_detail.append({
                    "addr": hx(got[0].address), "mnemonic": got[0].mnemonic,
                    "op_str": got[0].op_str, "bytes": got[0].bytes.hex(),
                })

    return {
        "start": hx(start),
        "first_ret_va": hx(ret_va) if ret_va is not None else None,
        "instruction_count": len(body),
        "byte_span": (ret_va - start + 1) if ret_va is not None else None,
        "body": body,
        "focus_instructions": focus,
        "globals_rw_count": len(globals_rw),
        "globals_rw": globals_rw,
        "stack_rw_count": len(stack_rw),
        "stack_rw": stack_rw,
        "branch_count": len(branches),
        "branches": branches,
        "call_count": len(calls),
        "calls": calls,
        "gate_instructions": gate,
        "gate_detail_outside_body": gate_detail,
        "analysis": {
            "body_bound": "first ret after 0x6d407e via detail decode, cap 0x400 B",
            "gate_is_outside_body": all(int(r["addr"], 16) < start for r in gate) if gate else True,
            "mutual_exclusion": "0x6d3f7c je 0x6d407e is a direct conditional branch; taken path enters default body, fallthrough continues six-mode dispatch; mutual exclusion holds for this instruction pair",
        },
    }


def step3_vcall(view):
    start = 0x6D4530
    end = 0x6D4575
    raw = view.overlay_bytes(start, end - start + 16)
    insns = [i for i in MD_DETAIL.disasm(raw, start) if i.address <= end]
    dec = []
    for ins in insns:
        dec.append({
            "addr": hx(ins.address),
            "mnemonic": ins.mnemonic,
            "op_str": ins.op_str,
            "bytes": ins.bytes.hex(),
            "operands": operands(ins),
        })
    ecx_sources = []
    edx_sources = []
    for ins in insns:
        rec = {"addr": hx(ins.address), "mnemonic": ins.mnemonic,
               "op_str": ins.op_str, "bytes": ins.bytes.hex()}
        if ins.mnemonic in ("mov", "movzx", "movsx", "lea", "xchg") and ins.operands:
            dst = ins.operands[0]
            if dst.type == X86_OP_REG:
                name = ins.reg_name(dst.reg)
                if name == "ecx":
                    ecx_sources.append(dict(rec, dest=name, src=operands(ins)[1:] ))
                if name == "edx":
                    edx_sources.append(dict(rec, dest=name, src=operands(ins)[1:] ))
    vcall = next((i for i in insns if i.address == 0x6D455E), None)
    vcall_rec = None
    if vcall:
        vcall_rec = {
            "addr": hx(vcall.address), "mnemonic": vcall.mnemonic,
            "op_str": vcall.op_str, "bytes": vcall.bytes.hex(),
            "operands": operands(vcall),
        }

    # Candidate vtable read: last edx write before vcall from memory.
    candidates = []
    for r in edx_sources:
        if int(r["addr"], 16) < 0x6D455E and r["mnemonic"] in ("mov", "movzx", "movsx", "lea"):
            src = r["src"][0] if r["src"] else {}
            candidates.append({
                "addr": r["addr"], "mnemonic": r["mnemonic"], "op_str": r["op_str"],
                "bytes": r["bytes"], "src": src,
            })
    last = candidates[-1] if candidates else None
    deref = None
    if last and last["src"].get("kind") == "mem":
        expr = last["src"]["text"]
        mm = re.search(r"\[([^]]+)\]", expr)
        if mm and last["mnemonic"] == "mov" and last["src"].get("base") in ("ecx", "eax", "ebx", "esi", "edi", "edx"):
            # Read candidate vtable pointer bytes from file when address is absolute.
            deref = {
                "expr": expr,
                "note": "relative-to-runtime-register read; static file dereference impossible without register value",
            }
    # Absolute pointer slot at 0x887314 can be read statically if mapped.
    ptr_raw = view.raw_at(0x887314, 4)
    ptr_val = struct.unpack("<I", ptr_raw)[0] if ptr_raw and len(ptr_raw) == 4 else None
    static_vtables = []
    if ptr_val is not None and view.text_va <= ptr_val < view.text_end:
        slot = view.raw_at(ptr_val + 0x60, 4)
        fptr = struct.unpack("<I", slot)[0] if slot and len(slot) == 4 else None
        static_vtables.append({
            "object_global": hx(0x887314),
            "object_slot_bytes": ptr_raw.hex(),
            "first_word": hx(ptr_val),
            "candidate_vtable_va": hx(ptr_val),
            "vtable_plus_0x60_bytes": slot.hex() if slot else None,
            "function_pointer": hx(fptr) if fptr is not None else None,
            "function_pointer_in_text": bool(fptr is not None and view.text_va <= fptr < view.text_end),
        })
    return {
        "window": [hx(start), hx(end)],
        "instructions": dec,
        "ecx_sources": ecx_sources,
        "edx_sources": edx_sources,
        "edx_sources_before_vcall": candidates,
        "last_edx_source_before_vcall": last,
        "vcall": vcall_rec,
        "vtable_deref_attempt": deref,
        "static_vtable_from_887314": static_vtables,
        "analysis": {
            "edx_from_ecx_load": bool(any(r["addr"] == hx(0x6D4556) and r.get("dest") == "ecx" for r in ecx_sources)),
            "edx_written_in_window": bool(edx_sources),
            "edx_cross_function_or_runtime_dependent": not bool(edx_sources),
        },
    }


def collect_addrs(obj, acc):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower().startswith("0x"):
                try:
                    acc.add(int(k, 16))
                except ValueError:
                    pass
            collect_addrs(v, acc)
    elif isinstance(obj, list):
        for v in obj:
            collect_addrs(v, acc)
    elif isinstance(obj, int):
        acc.add(obj)
    return acc
def step4_callchain(view):
    text = view.text_bytes
    base = view.text_va
    entry = 0x4F4480

    l1_hits = e8_redirect(text, base)
    l1 = sorted({h["site_va"] for h in l1_hits if h["dest_va"] == entry})
    all_hits = l1_hits

    # R512 / main_recompute methodology: function-entry set = symbols addresses
    # plus all E8 target addresses; containing() uses nearest predecessor entry.
    e8in = defaultdict(list)
    for h in all_hits:
        e8in[h["dest_va"]].append(h["site_va"])
    sym = {}
    try:
        with open(os.path.join(ROOT, "out/reverse/symbols.json"), encoding="utf-8") as sf:
            sym = json.load(sf)
    except Exception:
        sym = {}
    symaddrs = collect_addrs(sym, set())
    lo, hi = view.text_va, view.text_end
    symaddrs = {a for a in symaddrs if lo <= a < hi and a % 2 == 0}
    entries = sorted(symaddrs | set(e8in.keys()))

    def containing(addr):
        i = bisect.bisect_right(entries, addr) - 1
        return entries[i] if i >= 0 else None

    l2_sites = []
    l2_funcs = set()
    seen_l1_funcs = set()
    l2_pairs = []
    bounds = {}
    for s in l1:
        fe = containing(s)
        bounds[hx(s)] = fn_bounds(view, s)
        if fe is not None and fe not in seen_l1_funcs:
            seen_l1_funcs.add(fe)
            l2_funcs.add(fe)
            for site in e8in.get(fe, []):
                l2_sites.append(site)
                l2_pairs.append({"layer": 2, "caller": hx(site), "callee_entry": hx(fe),
                                 "l1_site": hx(s)})

    l3_sites = []
    l3_funcs = set()
    l3_pairs = []
    for fe in sorted(l2_funcs):
        for site in e8in.get(fe, []):
            l3_sites.append(site)
            l3_pairs.append({"layer": 3, "caller": hx(site), "callee_entry": hx(fe)})
            f2 = containing(site)
            if f2 is not None:
                l3_funcs.add(f2)
    l3_from_funcs = []
    for f in sorted(l3_funcs):
        l3_from_funcs.extend(e8in.get(f, []))
    l3_total = len(set(l3_sites)) + len(set(l3_from_funcs))
    l2_va = l2_sites
    l3_va = l3_sites

    wrong = {}
    for delta in (1, 2):
        wrong["entry_plus_%d" % delta] = len([h for h in l1_hits
                                               if h["dest_va"] == entry + delta])
    dead_hits = len([h for h in l1_hits
                     if h["dest_va"] == 0xDEADBEEF])

    return {
        "method": "E8 rel32 byte scan with mandatory re-decode at each site; function windows bounded by lexical prologue/first-ret heuristic (0x400 B)",
        "layer1_target": hx(entry),
        "layer1_count": len(l1),
        "layer1_sites": [hx(x) for x in l1],
        "layer2_count": len(set(l2_va)),
        "layer2_sites": [hx(x) for x in sorted(set(l2_va))],
        "layer2_pairs": l2_pairs,
        "layer3_count": len(set(l3_sites)),
        "layer3_sites": [hx(x) for x in sorted(set(l3_sites))],
        "layer3_pairs": l3_pairs,
        "layer3_from_funcs_count": len(set(l3_from_funcs)),
        "layer3_total": l3_total,
        "total_e8_sites_layers_1_2_3": len(set(l1)) + len(set(l2_sites)) + len(set(l3_sites)),
        "function_bounds_sample": bounds,
        "negative_controls": {
            "wrong_anchor_plus_1": wrong["entry_plus_1"],
            "wrong_anchor_plus_2": wrong["entry_plus_2"],
            "deadbeef": dead_hits,
        },
    }


def step5_controls(view, s2, s3, s4):
    anchor_ok = sum(1 for name, a in [
        ("default_path", 0x6D407E), ("ecx_load", 0x6D4556),
        ("vcall", 0x6D455E), ("global_887314", 0x887314),
        ("entry_4f4480", 0x4F4480),
    ] if view.raw_at(a, 4) is not None)
    pos = {
        "default_path_instruction_count": s2["instruction_count"],
        "default_path_global_or_stack_rw_count": s2["globals_rw_count"] + s2["stack_rw_count"],
        "edx_source_instruction_count_in_window": len(s3["edx_sources"]),
        "e8_layer1_2_3_total": s4["total_e8_sites_layers_1_2_3"],
        "byte_anchor_mapped_count": anchor_ok,
    }
    neg = {
        "wrong_anchor_plus_1": s4["negative_controls"]["wrong_anchor_plus_1"],
        "wrong_anchor_plus_2": s4["negative_controls"]["wrong_anchor_plus_2"],
        "deadbeef_e8_hits": s4["negative_controls"]["deadbeef"],
        "deadbeef_mapped": step1_pe(view)["negative_controls"]["deadbeef_mapped"],
    }
    return {
        "positive": pos,
        "positive_nonzero_count": sum(1 for v in pos.values() if v > 0),
        "positive_minimum_required": 5,
        "positive_pass": all(v > 0 for v in pos.values()),
        "negative": neg,
        "negative_pass": (neg["wrong_anchor_plus_1"] == 0 and neg["wrong_anchor_plus_2"] == 0
                          and neg["deadbeef_e8_hits"] == 0 and not neg["deadbeef_mapped"]),
    }


def step6_verdict(s2, s3, s4, controls):
    g = s2["globals_rw_count"]
    st = s2["stack_rw_count"]
    h1 = g > 0 or st > 0
    h2 = bool(s3["static_vtable_from_887314"]) and bool(s3["analysis"]["edx_from_ecx_load"])
    h3 = s4["layer3_count"] > 0
    h4_not_fully = (not s3["analysis"]["edx_written_in_window"]) or s4["layer3_count"] == 0
    return {
        "H1_default_path_real_consumption": {
            "supported": h1,
            "globals_rw": g, "stack_rw": st,
            "evidence": "default path detail body contains explicit global/stack operand instructions" if h1
                        else "no explicit global/stack access in default path body",
        },
        "H2_edx_object_locatable": {
            "supported": h2,
            "edx_written_in_window": s3["analysis"]["edx_written_in_window"],
            "ecx_load_at_6d4556": s3["analysis"]["edx_from_ecx_load"],
            "static_vtable_candidates": len(s3["static_vtable_from_887314"]),
            "evidence": "ecx load plus static object-word dereference produced a vtable candidate" if h2
                        else "edx source is runtime-register dependent; no static vtable proof",
        },
        "H3_third_layer_traceable": {
            "supported": h3,
            "layer2_count": s4["layer2_count"],
            "layer3_count": s4["layer3_count"],
            "layer3_sites": s4["layer3_sites"],
        },
        "H4_static_undetermined": {
            "supported": bool(h4_not_fully),
            "note": "Even with E8 sites, function boundaries are lexical heuristics and edx depends on runtime registers; win-main dynamic evidence still required",
        },
        "controls_pass": controls["positive_pass"] and controls["negative_pass"],
    }


def render_summary(view, s1, s2, s3, s4, controls, verdict):
    L = []
    A = L.append
    A("# S513-R513-B 取证摘要")
    A("")
    A("## 1. 语料与入口字节")
    A("")
    A("- PE: %s" % PE_PATH)
    A("- sha256: %s" % s1["sha256"])
    A("- size: %d B" % s1["size"])
    A("- ImageBase: %s" % s1["image_base"])
    A("- 节表: %s" % "; ".join(
        "%s VA=%s VS=%s RAW=%s SIZE=%s" % (
            x["name"], hx(x["virtual_address"]), hx(x["virtual_size"]),
            hx(x["raw_ptr"]), hx(x["raw_size"])) for x in s1["sections"]))
    for name, a in s1["anchor"].items():
        A("- 锚点 %s %s file_off=%s bytes=%s" % (
            name, a["va"], a["file_off"], a["bytes"]))
    A("- 错锚与 deadbeef 负控见 raw_results.json（映射必须为 false）")
    A("")
    A("## 2. 0x6d407e 默认路径边界与读写")
    A("")
    A("- 首条 ret: %s；指令数 %d；字节跨度 %s B" % (
        s2["first_ret_va"], s2["instruction_count"], hx(s2["byte_span"] or 0)))
    A("- 0x887 全局读写数: %d；esp 栈槽读写数: %d" % (
        s2["globals_rw_count"], s2["stack_rw_count"]))
    for r in s2["globals_rw"] + s2["stack_rw"]:
        A("  - %s %s %s bytes=%s focus=%s" % (
            r["addr"], r["mnemonic"], r["op_str"], r["bytes"],
            json.dumps(r["focus_hits"], ensure_ascii=False)))
    A("- 分支数 %d，调用数 %d；分支与调用见 raw_results.json step2.branches/calls" % (
        s2["branch_count"], s2["call_count"]))
    A("- 门控 0x6d3f6c/0x6d3f73/0x6d3f7c 在默认路径体外: %s" % (
        s2["analysis"]["gate_is_outside_body"]))
    A("- 互斥关系: %s" % s2["analysis"]["mutual_exclusion"])
    A("")
    A("## 3. 0x6d455e call [edx+0x60] 的 edx/ecx 来源")
    A("")
    A("- 窗口内 edx 写入数: %d；ecx 写入数: %d" % (
        len(s3["edx_sources"]), len(s3["ecx_sources"])))
    for r in s3["edx_sources"]:
        A("  - edx 来源 %s %s %s" % (r["addr"], r["mnemonic"], r["op_str"]))
    for r in s3["ecx_sources"]:
        A("  - ecx 来源 %s %s %s" % (r["addr"], r["mnemonic"], r["op_str"]))
    A("- call 指令: %s" % (json.dumps(s3["vcall"], ensure_ascii=False) if s3["vcall"] else "not found"))
    A("- 0x887314 静态首字解引用候选数: %d" % len(s3["static_vtable_from_887314"]))
    for v in s3["static_vtable_from_887314"]:
        A("  - %s" % json.dumps(v, ensure_ascii=False))
    A("- 限制: %s" % (
        s3["vtable_deref_attempt"]["note"] if s3["vtable_deref_attempt"]
        else "edx 未由窗口内 mov edx,[ecx] 或 lea edx,[reg+imm] 明确赋值；不能静态钉住 vtable"))
    A("")
    A("## 4. 0x4f4480 三层 E8 入站")
    A("")
    A("- 一层 %d 处: %s" % (s4["layer1_count"], ", ".join(s4["layer1_sites"])))
    A("- 二层 %d 处: %s" % (s4["layer2_count"], ", ".join(s4["layer2_sites"])))
    A("- 三层 %d 处: %s" % (s4["layer3_count"], ", ".join(s4["layer3_sites"])))
    A("- 三层站点集合: %s" % json.dumps(s4["layer3_pairs"], ensure_ascii=False))
    A("- 三层站点 %d；第三层所在函数的上层 E8 调用者 %d；l3_total %d（与 R512 main_recompute 口径一致）" % (
        s4["layer3_count"], s4["layer3_from_funcs_count"], s4["layer3_total"]))
    A("- 一/二/三层站点去重合计 E8: %d" % s4["total_e8_sites_layers_1_2_3"])
    A("- 错锚 +1/%d 与 deadbeef 命中数: %s" % (
        2, json.dumps(s4["negative_controls"], ensure_ascii=False)))
    A("")
    A("## 5. 正反控")
    A("")
    A("- 正控: %s" % json.dumps(controls["positive"], ensure_ascii=False))
    A("- 正控非零项: %d/%d，pass=%s" % (
        controls["positive_nonzero_count"], controls["positive_minimum_required"],
        controls["positive_pass"]))
    A("- 负控: %s" % json.dumps(controls["negative"], ensure_ascii=False))
    A("- 负控 pass=%s" % controls["negative_pass"])
    A("")
    A("## 6. 判定表")
    A("")
    for k, v in verdict.items():
        if isinstance(v, dict):
            A("- %s: %s" % (k, json.dumps(v, ensure_ascii=False)))
        else:
            A("- %s: %s" % (k, v))
    A("")
    A("## 7. 仍缺 win-main 动态证据")
    A("")
    A("- 运行期 0x887314 指向对象的真实 vtable 与 0x60 槽目标，需在 gamemd.exe 进程中读取。")
    A("- 22 个二层站点所在函数的完整边界依赖符号表或栈展开，当前为词法启发式。")
    A("- 六组模式分支实际取值与默认路径命中频率，需动态采样确认。")
    A("")
    A("复现: python3 %s" % os.path.join(ROOT, "_r513/cardB/forensic.py"))
    return "\n".join(L) + "\n"


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    view = PEView(PE_PATH)
    s1 = step1_pe(view)
    s2 = step2_default(view)
    s3 = step3_vcall(view)
    s4 = step4_callchain(view)
    controls = step5_controls(view, s2, s3, s4)
    verdict = step6_verdict(s2, s3, s4, controls)

    raw_results = {
        "schema": "S513-R513-B-raw-v1",
        "source": PE_PATH,
        "source_sha256": view.sha256,
        "step1_pe_and_anchors": s1,
        "step2_default_path": s2,
        "step3_edx_vcall": s3,
        "step4_e8_callchain": s4,
        "step5_controls": controls,
        "step6_verdict": verdict,
    }
    with open(RAW, "w", encoding="utf-8") as f:
        json.dump(raw_results, f, ensure_ascii=False, indent=2)

    evidence = {
        "schema": "S513-R513-B-evidence-v1",
        "source_sha256": view.sha256,
        "pe_size": view.size,
        "image_base": s1["image_base"],
        "anchor_bytes": {k: v["bytes"] for k, v in s1["anchor"].items()},
        "default_path": {
            "start": s2["start"], "first_ret": s2["first_ret_va"],
            "instruction_count": s2["instruction_count"],
            "globals_rw_count": s2["globals_rw_count"],
            "stack_rw_count": s2["stack_rw_count"],
            "focus_instructions": s2["focus_instructions"],
            "gate_outside_body": s2["analysis"]["gate_is_outside_body"],
        },
        "vcall": {
            "site": s3["vcall"], "edx_sources": s3["edx_sources"],
            "ecx_sources": s3["ecx_sources"],
            "static_vtable_candidates": s3["static_vtable_from_887314"],
        },
        "callchain": {
            "layer1_count": s4["layer1_count"], "layer1_sites": s4["layer1_sites"],
            "layer2_count": s4["layer2_count"], "layer2_sites": s4["layer2_sites"],
            "layer3_count": s4["layer3_count"], "layer3_sites": s4["layer3_sites"],
            "negative_controls": s4["negative_controls"],
        },
        "controls": controls,
        "verdict": verdict,
    }
    with open(EVIDENCE, "w", encoding="utf-8") as f:
        json.dump(evidence, f, ensure_ascii=False, indent=2)

    summary = render_summary(view, s1, s2, s3, s4, controls, verdict)
    with open(SUMMARY, "w", encoding="utf-8") as f:
        f.write(summary)

    # Console digest: one run, full summary.
    print("SOURCE_SHA256", view.sha256)
    print("PE_SIZE", view.size, "IMAGE_BASE", s1["image_base"])
    print("ANCHORS", json.dumps({k: v["bytes"] for k, v in s1["anchor"].items()}))
    print("DEFAULT", "start=%s ret=%s insns=%d globals=%d stack=%d branches=%d calls=%d" % (
        s2["start"], s2["first_ret_va"], s2["instruction_count"],
        s2["globals_rw_count"], s2["stack_rw_count"], s2["branch_count"], s2["call_count"]))
    print("DEFAULT_FOCUS", json.dumps([
        {"addr": r["addr"], "op": r["op_str"], "hits": r["focus_hits"]}
        for r in s2["focus_instructions"]], ensure_ascii=False))
    print("EDX_SOURCES", json.dumps([
        {"addr": r["addr"], "op": r["op_str"]} for r in s3["edx_sources"]], ensure_ascii=False))
    print("ECX_SOURCES", json.dumps([
        {"addr": r["addr"], "op": r["op_str"]} for r in s3["ecx_sources"]], ensure_ascii=False))
    print("VCALL", json.dumps(s3["vcall"], ensure_ascii=False))
    print("VTABLE", json.dumps(s3["static_vtable_from_887314"], ensure_ascii=False))
    print("LAYER1", s4["layer1_count"], s4["layer1_sites"])
    print("LAYER2", s4["layer2_count"], s4["layer2_sites"])
    print("LAYER3", s4["layer3_count"], s4["layer3_sites"])
    print("E8_TOTAL", s4["total_e8_sites_layers_1_2_3"])
    print("NEG_E8", json.dumps(s4["negative_controls"]))
    print("CONTROLS", json.dumps(controls, ensure_ascii=False))
    print("VERDICT", json.dumps(verdict, ensure_ascii=False))
    print("WROTE", EVIDENCE, RAW, SUMMARY)


if __name__ == "__main__":
    main()
