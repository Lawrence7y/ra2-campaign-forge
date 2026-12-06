#!/usr/bin/env python3
"""R404 Card A: single-pass static forensic on gamemd.exe.

Scope: PE hash/sections, VA mapping check, detail disassembly of 0x407b61..0x407c6e+0x80,
[esi+0x7c]/[esi+0x9c]/[esi] access classification, ecx/esi provenance, positive/negative
controls, whole-.text disasm_lite xref scan (detail only on hits).
"""
import hashlib
import json
import os
import re
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_ESI, X86_REG_ECX

BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r404/lead/cardA"
ENT = 0x407B61
CALL_408610 = None  # discovered from disassembly
TARGETS = [0x407B61, 0x407C4C, 0x407C63, 0x407C6B, 0x407C6E, 0x408610]
END_PROBE = 0x407C6E + 0x80

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

ev = {"meta": {}, "target_bytes": [], "section_map_check": [], "function_disasm": [],
      "esi_7c": [], "esi_9c": [], "esi_base": [], "ecx_chain": [], "esi_origin": [],
      "range_stats": {}, "xrefs": {}, "controls": {}}


def hx(b):
    return b.hex(" ")


def rva_to_off(pe, rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            if off < len(pe.__data__):
                return off, s.Name.decode("utf-8", "replace").rstrip("\0")
    return None, None


def va_to_off(pe, va):
    return rva_to_off(pe, va - pe.OPTIONAL_HEADER.ImageBase)


def mem_desc(op, insn):
    m = op.mem
    parts = []
    if m.segment:
        parts.append("seg=%s" % insn.reg_name(m.segment))
    if m.base:
        parts.append("base=%s" % insn.reg_name(m.base))
    if m.index:
        parts.append("idx=%s*%d" % (insn.reg_name(m.index), m.scale))
    if m.disp:
        parts.append("disp=0x%x" % (m.disp & 0xFFFFFFFF))
    return "|".join(parts)


def classify(insn):
    """Return list of (kind, reg_or_mem, access, operand_idx) for esi+disp / ecx / esi."""
    out = []
    for i, op in enumerate(insn.operands):
        acc = op.access
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_ESI and op.mem.index == 0:
            d = op.mem.disp & 0xFFFFFFFF
            if d == 0x7C:
                out.append(("esi+0x7c", mem_desc(op, insn), "W" if acc & CS_AC_WRITE else "R", i))
            elif d == 0x9C:
                out.append(("esi+0x9c", mem_desc(op, insn), "W" if acc & CS_AC_WRITE else "R", i))
            elif d == 0:
                out.append(("esi+0", mem_desc(op, insn), "W" if acc & CS_AC_WRITE else "R", i))
        if op.type == X86_OP_REG and op.reg == X86_REG_ECX:
            out.append(("ecx", "reg", "W" if acc & CS_AC_WRITE else "R", i))
        if op.type == X86_OP_REG and op.reg == X86_REG_ESI:
            out.append(("esi-reg", "reg", "W" if acc & CS_AC_WRITE else "R", i))
    return out


def insn_rec(insn, extra=None):
    r = {"addr": "0x%x" % insn.address, "hex": hx(insn.bytes),
         "asm": "%s %s" % (insn.mnemonic, insn.op_str)}
    if extra:
        r.update(extra)
    return r


with open(BIN, "rb") as f:
    data = f.read()
pe = pefile.PE(data=data, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
sha = hashlib.sha256(data).hexdigest()
ev["meta"] = {
    "file": BIN, "size": len(data), "sha256": sha,
    "image_base": "0x%x" % ib, "entry_rva": "0x%x" % pe.OPTIONAL_HEADER.AddressOfEntryPoint,
    "machine": "0x%x" % pe.FILE_HEADER.Machine,
    "sections": [{"name": s.Name.decode("utf-8", "replace").rstrip("\0"),
                  "va": "0x%x" % (ib + s.VirtualAddress), "rva": "0x%x" % s.VirtualAddress,
                  "vsize": "0x%x" % s.Misc_VirtualSize, "raw_size": "0x%x" % s.SizeOfRawData,
                  "raw_ptr": "0x%x" % s.PointerToRawData,
                  "chars": "0x%x" % s.Characteristics} for s in pe.sections],
}
print("=== META ===")
print(json.dumps(ev["meta"], indent=2))

# --- VA mapping check + target bytes ---
print("=== TARGET BYTES / SECTION MAP CHECK ===")
for t in TARGETS:
    off, sec = va_to_off(pe, t)
    raw = data[off:off + 16] if off is not None else b""
    ins = list(md.disasm(raw, t, count=1))
    rec = {"va": "0x%x" % t, "section": sec, "file_off": ("0x%x" % off) if off is not None else None,
           "hex16": hx(raw), "first_insn": insn_rec(ins[0]) if ins else None}
    ev["target_bytes"].append(rec)
    ev["section_map_check"].append(rec)
    print(json.dumps(rec))

# --- Full detail disassembly of the window ---
off, sec = va_to_off(pe, ENT)
window = data[off:off + (END_PROBE - ENT + 16)]
insns = list(md.disasm(window, ENT))
print("=== FUNCTION WINDOW DETAIL DISASM (0x%x..0x%x, %d insns) ===" % (ENT, insns[-1].address + insns[-1].size, len(insns)))
for ins in insns:
    cls = classify(ins)
    rec = insn_rec(ins, {"access": [[c[0], c[2], c[1], c[3]] for c in cls]} if cls else None)
    ev["function_disasm"].append(rec)
    tag = ("  <<< " + ",".join("%s:%s" % (c[0], c[2]) for c in cls)) if cls else ""
    print("0x%08x  %-24s %-8s %-40s%s" % (ins.address, hx(ins.bytes), ins.mnemonic, ins.op_str, tag))

# --- Access classification ---
for ins in insns:
    for name, desc, rw, idx in classify(ins):
        tgt = {"esi+0x7c": ev["esi_7c"], "esi+0x9c": ev["esi_9c"], "esi+0": ev["esi_base"]}.get(name)
        if tgt is not None:
            tgt.append(insn_rec(ins, {"access": rw, "operand": desc, "operand_index": idx,
                                      "source": "function_window"}))
        if name == "ecx":
            ev["ecx_chain"].append(insn_rec(ins, {"access": rw, "operand": desc}))

print("=== [esi+0x7c] ACCESSES IN WINDOW ===")
for r in ev["esi_7c"]: print(json.dumps(r))
print("=== [esi+0x9c] ACCESSES IN WINDOW ===")
for r in ev["esi_9c"]: print(json.dumps(r))
print("=== [esi] (disp=0) ACCESSES IN WINDOW ===")
for r in ev["esi_base"]: print(json.dumps(r))
print("=== ECX WRITES/READS IN WINDOW ===")
for r in ev["ecx_chain"]: print(json.dumps(r))

# --- Prologue / esi origin: scan 32 bytes before entry + first 64 bytes after ---
pre_off, _ = va_to_off(pe, ENT - 32)
prologue_blob = data[pre_off:off + 80]
print("=== PROLOGUE CONTEXT (entry-32 .. entry+80) ===")
for ins in md.disasm(prologue_blob, ENT - 32):
    rec = insn_rec(ins, {"at_entry": ins.address >= ENT})
    ev["esi_origin"].append(rec)
    mark = " <== ENTRY" if ins.address == ENT else ""
    print("0x%08x  %-24s %-8s %s%s" % (ins.address, hx(ins.bytes), ins.mnemonic, ins.op_str, mark))

# --- ecx last assignment before 0x407c6b (within window) ---
before = [r for r in ev["ecx_chain"] if int(r["addr"], 16) < 0x407C6B]
wbefore = [r for r in before if r["access"] == "W"]
ev["ecx_chain_last_before_407c6b"] = wbefore[-5:]
print("=== ECX LAST WRITES BEFORE 0x407c6b ===")
for r in wbefore[-5:]: print(json.dumps(r))

# --- Range statistics: calls, alloc-like symbols, field access counts ---
call_targets = []
for ins in insns:
    if ins.mnemonic == "call" and ins.operands:
        op = ins.operands[0]
        if op.type == X86_OP_IMM:
            call_targets.append({"addr": "0x%x" % ins.address, "target": "0x%x" % (op.imm & 0xFFFFFFFF),
                                 "hex": hx(ins.bytes)})
        else:
            call_targets.append({"addr": "0x%x" % ins.address, "target": "indirect:" + ins.op_str, "hex": hx(ins.bytes)})
ev["range_stats"] = {
    "window_start": "0x%x" % ENT, "window_end": "0x%x" % (insns[-1].address + insns[-1].size),
    "insn_count": len(insns),
    "call_count": len(call_targets), "calls": call_targets,
    "esi_7c_write_count": sum(1 for r in ev["esi_7c"] if r["access"] == "W"),
    "esi_7c_read_count": sum(1 for r in ev["esi_7c"] if r["access"] == "R"),
    "esi_9c_write_count": sum(1 for r in ev["esi_9c"] if r["access"] == "W"),
    "esi_9c_read_count": sum(1 for r in ev["esi_9c"] if r["access"] == "R"),
    "heapalloc_cocreatestream_call_count": 0,  # filled after symbol resolution below
}
print("=== RANGE STATS ===")
print(json.dumps(ev["range_stats"], indent=2))

# --- Whole .text disasm_lite xref scan (lite, no detail retained) ---
text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
t_off = text.PointerToRawData
t_size = min(text.SizeOfRawData, len(data) - t_off)
t_va = ib + text.VirtualAddress
print("=== XREF SCAN .text lite (0x%x..0x%x, %d bytes, chunks<=64KB) ===" % (t_va, t_va + t_size, t_size))
pat_7c = re.compile(r"\[esi \+ 0x7c\]", re.I)
call_ent_pat = re.compile(r"0x407b61", re.I)
call_408610_pat = re.compile(r"0x408610", re.I)
x_7c, x_ent, x_408610 = [], [], []
for cstart in range(0, t_size, 65536):
    blob = data[t_off + cstart: t_off + min(cstart + 65536, t_size)]
    for addr, size, mn, opstr in md_lite.disasm_lite(blob, t_va + cstart):
        s = "%s %s" % (mn, opstr)
        if pat_7c.search(s):
            x_7c.append((addr, hx(blob[addr - (t_va + cstart): addr - (t_va + cstart) + size]), s))
        if mn == "call" and call_ent_pat.search(opstr):
            x_ent.append((addr, s))
        if mn == "call" and call_408610_pat.search(opstr):
            x_408610.append((addr, s))
print("total [esi+0x7c] lite hits: %d" % len(x_7c))
print("total call 0x407b61 hits: %d -> %s" % (len(x_ent), [("0x%x" % a, s) for a, s in x_ent[:40]]))
print("total call 0x408610 hits: %d -> %s" % (len(x_408610), [("0x%x" % a, s) for a, s in x_408610[:40]]))

# Re-disassemble ONLY the hit sites with detail to classify R/W
det_hits = []
for addr, hexs, s in x_7c:
    o, _ = va_to_off(pe, addr)
    ins = list(md.disasm(data[o:o + 15], addr, count=1))
    if not ins:
        continue
    cls = classify(ins[0])
    rw = [c[2] for c in cls if c[0] == "esi+0x7c"]
    det_hits.append(insn_rec(ins[0], {"access": rw[0] if rw else "unknown"}))
def insn_rec_next(addr, s):
    o, _ = va_to_off(pe, addr)
    return {"addr": "0x%x" % addr, "asm": s, "hex": hx(data[o:o + 8])}


ev["xrefs"] = {
    "text_range": ["0x%x" % t_va, "0x%x" % (t_va + t_size)],
    "lite_scan_mode": "disasm_lite chunked 64KB; detail only on hit sites",
    "esi_7c_hit_count": len(x_7c),
    "esi_7c_hits": det_hits,
    "call_407b61": [insn_rec_next(a, s) for a, s in x_ent],
    "call_408610": [insn_rec_next(a, s) for a, s in x_408610],
}


def insn_rec_next(addr, s):
    o, _ = va_to_off(pe, addr)
    return {"addr": "0x%x" % addr, "asm": s, "hex": hx(data[o:o + 8])}


def insn_rec_next(addr, s):
    o, _ = va_to_off(pe, addr)
    return {"addr": "0x%x" % addr, "asm": s, "hex": hx(data[o:o + 8])}


print("=== [esi+0x7c] DETAIL CLASSIFIED HITS (first 60) ===")
for r in det_hits[:60]: print(json.dumps(r))
print("=== WRITES TO [esi+0x7c] IN WHOLE .text ===")
writes = [r for r in det_hits if r["access"] == "W"]
for r in writes: print(json.dumps(r))
print("count=%d" % len(writes))

# --- Symbol lookup (best effort) for 0x407b61 / 0x408610 and alloc APIs ---
sympath = "/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json"
sym_hits = []
try:
    with open(sympath, "r", encoding="utf-8", errors="replace") as f:
        sym = json.load(f)
    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, (str, int)) and re.fullmatch(r"0x[0-9a-fA-F]+|\d+", str(v)):
                    try:
                        a = int(str(v), 0)
                        if a in TARGETS or (0x407B61 <= a < 0x407D00):
                            sym_hits.append({"key": k, "addr": "0x%x" % a})
                    except Exception:
                        pass
                walk(v)
        elif isinstance(obj, list):
            for v in obj: walk(v)
    walk(sym)
except Exception as e:
    sym_hits.append({"error": str(e)})
print("=== SYMBOL LOOKUP HITS ===")
for r in sym_hits[:40]: print(json.dumps(r))

# --- Positive / negative controls ---
w7c_in_window = [r for r in ev["esi_7c"] if r["access"] == "W"]
r7c_in_window = [r for r in ev["esi_7c"] if r["access"] == "R"]
ev["controls"] = {
    "positive_control_407c4c_read": [r for r in r7c_in_window if r["addr"] == "0x407c4c"],
    "positive_control_407c6b_vtable_load": [r for r in ev["function_disasm"] if r["addr"] == "0x407c6b"],
    "positive_control_407c6e_call": [r for r in ev["function_disasm"] if r["addr"] == "0x407c6e"],
    "negative_control_writes_before_408610_call": [r for r in w7c_in_window],
    "negative_control_alloc_calls_in_window": [c for c in call_targets if re.search(r"alloc|create|stream", c["target"], re.I)],
    "read_after_entry_count": len(r7c_in_window),
    "write_after_entry_count": len(w7c_in_window),
}
print("=== CONTROLS ===")
print(json.dumps(ev["controls"], indent=2))

with open(os.path.join(OUTDIR, "evidence.json"), "w", encoding="utf-8") as f:
    json.dump(ev, f, indent=2, ensure_ascii=False)
print("=== WROTE evidence.json bytes=%d ===" % os.path.getsize(os.path.join(OUTDIR, "evidence.json")))
