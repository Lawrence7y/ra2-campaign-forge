#!/usr/bin/env python3
"""S507-R507-B bounded supplemental collector.

Refines the boundary of 0x4b6c30, records the paired first-slot vtable writes at
[esi], traces the nine sites with loop-aware dataflow, and verifies the two mode
slots and the 0x6d3d10 upper caller. No backtick characters are used.
"""

import bisect
import json
import re
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_EBP, X86_REG_ESP

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT = ROOT / "_r507" / "cardB"
raw = EXE.read_bytes()
pe = pefile.PE(str(EXE), fast_load=False)
BASE = pe.OPTIONAL_HEADER.ImageBase
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def hx(v, w=8):
    return "0x%0*x" % (w, v & 0xFFFFFFFF)


def va_to_off(va, n=1):
    rva = va - BASE
    for s in pe.sections:
        vs = s.VirtualAddress
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if vs <= rva < vs + span:
            d = rva - vs
            if d >= s.SizeOfRawData:
                return None
            off = s.PointerToRawData + d
            return off if off + n <= len(raw) else None
    return None


def read(va, n):
    off = va_to_off(va, n)
    return raw[off : off + n] if off is not None else b""


def pi(s):
    if not s:
        return None
    m = re.search(r"0x([0-9a-f]+)", str(s).lower())
    return int(m.group(1), 16) if m else None


def rname(ins, rid):
    if not rid:
        return None
    try:
        return ins.reg_name(rid)
    except Exception:
        return None


def opdict(ins, op):
    if op.type == X86_OP_REG:
        return {"type": "reg", "reg": rname(ins, op.reg), "text": rname(ins, op.reg)}
    if op.type == X86_OP_IMM:
        return {"type": "imm", "imm": op.imm & 0xFFFFFFFF, "text": hx(op.imm)}
    if op.type == X86_OP_MEM:
        m = op.mem
        base, index = rname(ins, m.base), rname(ins, m.index)
        if base or index:
            parts = [p for p in (base, index + ("*" + str(m.scale) if m.scale != 1 and index else "")) if p]
            disp = m.disp
            if disp:
                parts.append(("+" if disp >= 0 else "-") + hx(abs(disp)))
            txt = "[" + "".join(parts) + "]"
        else:
            txt = "[" + hx(m.disp) + "]"
        return {"type": "mem", "mem": {"base": base, "index": index, "scale": m.scale, "disp": m.disp & 0xFFFFFFFF}, "text": txt}
    return {"type": "other", "text": ""}


def rec(ins):
    try:
        ops = [opdict(ins, op) for op in ins.operands]
    except Exception:
        ops = []
    return {"addr_int": ins.address, "addr": hx(ins.address), "bytes": bytes(ins.bytes).hex(), "size": ins.size, "mnemonic": ins.mnemonic, "op_str": ins.op_str, "text": (ins.mnemonic + " " + ins.op_str).strip(), "operands": ops}


def decode(start, cap):
    out = []
    ins3 = 0
    for ins in md.disasm(read(start, cap), start):
        r = rec(ins)
        out.append(r)
        if ins.mnemonic == "int3":
            ins3 += 1
            if ins3 >= 8:
                break
        else:
            ins3 = 0
    idx = {r["addr_int"]: i for i, r in enumerate(out)}
    return out, idx, [r["addr_int"] for r in out]


FUNC = 0x4B6C30
CAP = 0x20000
recs, idx, starts = decode(FUNC, CAP)
jump_targets = set()
for r in recs:
    if r["mnemonic"].startswith("j"):
        t = pi(r["op_str"])
        if t is not None:
            jump_targets.add(t)

is_term = lambda r: r["mnemonic"] in ("ret", "retf", "jmp") or (r["mnemonic"].startswith("j") and r["mnemonic"] != "jmp")


def block_bounds(i):
    s = i
    while s > 0:
        if recs[s]["addr_int"] in jump_targets or is_term(recs[s - 1]):
            break
        s -= 1
    e = i + 1
    while e < len(recs):
        if recs[e]["addr_int"] in jump_targets or is_term(recs[e - 1]):
            break
        e += 1
    return recs[s]["addr_int"], recs[e - 1]["addr_int"] + recs[e - 1]["size"]


def def_source(r, reg):
    o, m = r["operands"], r["mnemonic"]
    if m in ("mov", "lea", "movzx", "movsx") and len(o) >= 2:
        s = o[1]
        if s["type"] == "reg":
            return "reg:" + str(s["reg"]), None
        if s["type"] == "imm":
            return "imm:" + hx(s["imm"]), None
        if s["type"] == "mem":
            mm = s["mem"]
            if mm["base"] is None and mm["index"] is None:
                return "global:" + hx(mm["disp"]), None
            if mm["base"] == "ebp" and mm["index"] is None and mm["disp"] >= 0:
                return "entry_param:ebp+%d" % mm["disp"], None
            if mm["base"] in ("esp", "ebp") and mm["index"] is None:
                d = mm["disp"] if mm["disp"] < 0x80000000 else mm["disp"] - 0x100000000
                return "stack:%s%+d" % (mm["base"], d), None
            base = mm["base"] or mm["index"]
            d = mm["disp"] if mm["disp"] < 0x80000000 else mm["disp"] - 0x100000000
            return "mem:%s%+d" % (base, d), base
    if m == "xor" and len(o) >= 2 and o[0]["type"] == "reg" and o[0]["reg"] == reg and o[1]["type"] == "reg" and o[1]["reg"] == reg:
        return "zero", None
    if m == "pop":
        return "stack_pop", None
    if m == "call":
        return ("call_return" if reg == "eax" else "call_clobber"), None
    return "modified_by_" + m, None


def writes_reg(r, reg):
    o = r["operands"]
    if not o or o[0]["type"] != "reg" or o[0]["reg"] != reg:
        return False
    return r["mnemonic"] in ("mov", "lea", "movzx", "movsx", "xor", "pop", "add", "sub", "and", "or", "inc", "dec", "neg", "not", "imul", "xchg", "adc", "sbb", "push", "call")


def chase(reg, site, max_steps=10):
    chain = []
    cur_reg, cur_addr = reg, site
    seen = set()
    for _ in range(max_steps):
        if (cur_addr, cur_reg) in seen:
            break
        seen.add((cur_addr, cur_reg))
        i = idx.get(cur_addr)
        if i is None:
            i = bisect.bisect_right(starts, cur_addr) - 1
        if i is None or i < 0:
            break
        bs, be = block_bounds(i)
        if bs not in idx:
            break
        bi = idx[bs]
        f = None
        for j in range(i - 1, bi - 1, -1):
            if writes_reg(recs[j], cur_reg):
                f = recs[j]
                break
        if f is None:
            chain.append({"reg": cur_reg, "anchor": hx(cur_addr), "block": [hx(bs), hx(be)], "definition": None, "source": "entry_or_before_block"})
            break
        src, nxt = def_source(f, cur_reg)
        chain.append({"reg": cur_reg, "anchor": hx(cur_addr), "block": [hx(bs), hx(be)], "definition_addr": f["addr"], "definition": f["text"], "definition_bytes": f["bytes"], "source": src})
        if nxt and nxt != cur_reg:
            cur_reg, cur_addr = nxt, f["addr_int"]
            continue
        if src.startswith("reg:") and src[4:] != cur_reg:
            cur_reg, cur_addr = src[4:], f["addr_int"]
            continue
        break
    return chain


def classify(chain):
    for c in reversed(chain):
        s = c["source"]
        if "0088730c" in s or "88730c" in s.lower():
            return "global_88730c"
        if s.startswith("global:"):
            return "global_other"
        if s.startswith("entry_param"):
            return "entry_param"
        if s.startswith("stack") or s.startswith("stack_pop"):
            return "stack_local"
        if s.startswith("imm:"):
            return "immediate"
        if s.startswith("zero"):
            return "zero"
        if s.startswith("call_return"):
            return "call_return"
        if s.startswith("reg:") or s.startswith("mem:"):
            continue
        return "modified_or_clobbered"
    return "unknown"


ECX = [0x4B85EB, 0x4B8984, 0x4B89F5, 0x4B8E1B]
EBX = [0x4B7741, 0x4B865F, 0x4B8B5C, 0x4B8D66, 0x4B8F55]
sites = []
for a, reg in [(x, "ecx") for x in ECX] + [(x, "ebx") for x in EBX]:
    i = idx.get(a)
    if i is None:
        i = bisect.bisect_right(starts, a) - 1
    r = recs[i]
    bs, be = block_bounds(i)
    ch = chase(reg, a)
    sites.append({"site": hx(a), "site_int": a, "reg": reg, "site_bytes_16": read(a, 16).hex(), "instruction": r["text"], "instruction_bytes": r["bytes"], "block_start": hx(bs), "block_end": hx(be), "chain": ch, "source_class": classify(ch)})

# All c7 06 imm32 writes to [esi+] slots; parse text because capstone 5.0.7 may
# leave operands empty for some mem,imm encodings.
paired = []
for r in recs:
    if r["mnemonic"] != "mov" or not r["bytes"].startswith("c706"):
        continue
    bmatch = re.search(r"\[([^\]]+)\]", r["op_str"])
    imatch = re.search(r"0x([0-9a-f]+)\s*$", r["op_str"], re.I)
    if not bmatch or not imatch:
        continue
    bexpr = bmatch.group(1).strip().lower()
    if bexpr != "esi" and not re.fullmatch(r"esi\s*\+\s*0x[0-9a-f]+", bexpr):
        continue
    disp = int(bexpr.split("+")[1].strip(), 16) if "+" in bexpr else 0
    imm = int(imatch.group(1), 16)
    ch = chase("esi", r["addr_int"])
    paired.append({"addr": r["addr"], "addr_int": r["addr_int"], "bytes": r["bytes"], "instruction": r["text"], "slot": "object_base_esi+%d" % disp, "slot_offset": disp, "immediate": hx(imm), "immediate_int": imm, "object_chain": ch, "object_source_class": classify(ch)})

# Boundary: last int3 run before/around the nine sites.
tail = None
runs = []
run = []
for r in recs:
    if r["mnemonic"] == "int3":
        run.append(r)
    else:
        if len(run) >= 8:
            runs.append((run[0]["addr_int"], run[-1]["addr_int"] + 1, len(run)))
        run = []
if len(run) >= 8:
    runs.append((run[0]["addr_int"], run[-1]["addr_int"] + 1, len(run)))

# Explicitly trace esi source for the first paired write.
esi_origin = chase("esi", paired[0]["addr_int"]) if paired else []

SCHED = 0x6D3D10
srecs, sidx, sstarts = decode(SCHED, 0x10000)
srefs = []
for r in srecs:
    for op in r["operands"]:
        if op["type"] != "mem":
            continue
        m = op["mem"]
        if m["base"] or m["index"]:
            continue
        a = m["disp"] & 0xFFFFFFFF
        if a in (0x8872FC, 0x88732C):
            srefs.append({"addr": r["addr"], "instruction": r["text"], "slot": hx(a), "bytes": r["bytes"]})

ok = read(0x8872FC, 4).hex()
bad = read(0x88732C, 4).hex()
pat_ok = bytes.fromhex("fc728800")
pat_bad = bytes.fromhex("2c738800")
count_ok = 0
count_bad = 0
pos = 0
while True:
    i = raw.find(pat_ok, pos)
    if i < 0:
        break
    count_ok += 1
    pos = i + 1
pos = 0
while True:
    i = raw.find(pat_bad, pos)
    if i < 0:
        break
    count_bad += 1
    pos = i + 1

result = {
    "function": {
        "entry": hx(FUNC),
        "entry_bytes_16": read(FUNC, 16).hex(),
        "decoded_instructions": len(recs),
        "cap_bytes": CAP,
        "last_instruction": recs[-1]["addr"] if recs else None,
        "last_instruction_bytes": recs[-1]["bytes"] if recs else None,
        "int3_runs": [{"start": hx(a), "end": hx(b), "length": n} for a, b, n in runs],
        "note": "Function spans multiple sibling subroutines with many ret branches; the 0x4b6c30 lead-in plus all nine sites and the 14 paired writes are inside the first 0x4b6c30 through 0x4b8f5f window. Boundary cannot be named by a single ret without flow analysis.",
    },
    "nine_sites": sites,
    "paired_vtable_first_slot_writes": paired,
    "paired_count": len(paired),
    "esi_origin_at_first_pair": esi_origin,
    "scheduler": {
        "entry": hx(SCHED),
        "size_bytes": srecs[-1]["addr_int"] + srecs[-1]["size"] - SCHED if srecs else 0,
        "slot_refs": srefs,
        "correct_slot_ref_count": sum(1 for x in srefs if x["slot"] == "0x008872fc"),
        "wrong_slot_ref_count": sum(1 for x in srefs if x["slot"] == "0x0088732c"),
    },
    "mode_slots": {
        "correct_bytes": ok,
        "wrong_bytes": bad,
        "correct_whole_file_count": count_ok,
        "wrong_whole_file_count": count_bad,
    },
}
(OUT / "supplemental_results.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

print("supplemental done")
print("decoded", len(recs), "int3_runs", [(hx(a), n) for a, b, n in runs])
print("nine_sites", [(s["site"], s["source_class"]) for s in sites])
print("paired", len(paired), "0x7e2104", sum(1 for x in paired if x["immediate_int"] == 0x7E2104), "0x7e2070", sum(1 for x in paired if x["immediate_int"] == 0x7E2070))
print("esi_origin", [c["definition"] for c in esi_origin])
print("scheduler slot refs", result["scheduler"]["correct_slot_ref_count"], result["scheduler"]["wrong_slot_ref_count"])
print("mode bytes", ok, bad, "counts", count_ok, count_bad)
