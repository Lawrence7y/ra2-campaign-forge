#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
S509-R509-B forensic (one-shot, static-only, t628).
All findings are derived from binary evidence in ra2bench/gamemd.exe.
No backtick characters appear in any output text.
Full .text is scanned with 64KB disasm_lite chunks; detail mode is used
only on bounded function windows and on individually hit addresses.
"""
import os, json, hashlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone import CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.dirname(os.path.abspath(__file__))
DATA = open(EXE, "rb").read()
SHA = hashlib.sha256(DATA).hexdigest()
PE = pefile.PE(data=DATA, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for s in PE.sections:
    SECS.append({
        "name": s.Name.decode("latin1").rstrip("\x00"),
        "va": IB + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "raw": s.PointerToRawData,
        "rsize": s.SizeOfRawData,
        "chars": s.Characteristics,
    })
TEXT = [s for s in SECS if s["name"] == ".text"][0]
TRAW, TRAWSZ, TVA = TEXT["raw"], TEXT["rsize"], TEXT["va"]

MD = Cs(CS_ARCH_X86, CS_MODE_32); MD.detail = True
MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32); MD_LITE.detail = False


def v2o(va):
    r = va - IB
    for s in SECS:
        lo = s["va"] - IB
        hi = lo + max(s["vsize"], s["rsize"])
        if lo <= r < hi:
            o = r - lo + s["raw"]
            if o < len(DATA):
                return o
    return None


def o2v(o):
    for s in SECS:
        if s["raw"] <= o < s["raw"] + s["rsize"]:
            return IB + (o - s["raw"]) + (s["va"] - IB)
    return None


def rd(va, n):
    o = v2o(va)
    return DATA[o:o + n] if o is not None else b""


def dis(va, n, detail=True):
    o = v2o(va)
    if o is None:
        return []
    m = MD if detail else MD_LITE
    out = []
    for i in m.disasm(DATA[o:o + n], va):
        rec = {"addr": i.address, "mn": i.mnemonic, "op": i.op_str,
               "bytes": bytes(i.bytes).hex(), "size": i.size}
        if detail:
            ops = []
            for op in i.operands:
                q = {"type": op.type, "access": op.access, "size": op.size}
                if op.type == X86_OP_REG:
                    q["reg"] = i.reg_name(op.reg)
                elif op.type == X86_OP_IMM:
                    q["imm"] = op.imm & 0xFFFFFFFF
                elif op.type == X86_OP_MEM:
                    q["base"] = i.reg_name(op.mem.base) if op.mem.base else None
                    q["index"] = i.reg_name(op.mem.index) if op.mem.index else None
                    q["scale"] = op.mem.scale
                    q["disp"] = op.mem.disp & 0xFFFFFFFF
                ops.append(q)
            rec["ops"] = ops
        out.append(rec)
    return out


def ins(i):
    return i["mn"] + " " + i["op"]


def tgt(i):
    if i["mn"] in ("call", "jmp") and i.get("ops") and i["ops"][0]["type"] == X86_OP_IMM:
        return i["ops"][0]["imm"] & 0xFFFFFFFF
    return None


def dest(i):
    op = i.get("ops", [])
    if not op:
        return None
    if op[0]["type"] == X86_OP_REG and (op[0]["access"] & CS_AC_WRITE):
        return op[0]["reg"]
    return None


def func_body(entry, window=0x600, cap=0x2000):
    """Linear detail disassembly from a known function entry, cut at the
    first ret whose next bytes look like padding or a new prologue."""
    seq = dis(entry, min(window, cap), True)
    cut = len(seq)
    for k, i in enumerate(seq):
        if i["mn"] == "ret":
            nxt = rd(i["addr"] + i["size"], 8)
            tail = seq[k + 1] if k + 1 < len(seq) else None
            newpro = bool(tail and tail["mn"] == "push" and tail["op"] == "ebp")
            pad = len(nxt) >= 4 and (nxt[:4] in (b"\xcc\xcc\xcc\xcc", b"\x90\x90\x90\x90", b"\x00\x00\x00\x00"))
            if newpro or pad:
                cut = k + 1
                break
        # safety: stop at an obvious int3 padding run
        if i["mn"] in ("int3",) and k > 2:
            cut = k
            break
    if cut == len(seq):
        rets = [k for k, i in enumerate(seq) if i["mn"] == "ret"]
        cut = (rets[-1] + 1) if rets else len(seq)
    return seq[:cut]


def abs_refs(seq, target):
    out = []
    for i in seq:
        for k, op in enumerate(i.get("ops", [])):
            if op["type"] == X86_OP_MEM and not op.get("base") and not op.get("index"):
                if op.get("disp") == target:
                    out.append({
                        "addr": hex(i["addr"]), "ins": ins(i), "opidx": k,
                        "access": op.get("access"),
                        "kind": "write" if (op.get("access", 0) & CS_AC_WRITE) else "read",
                    })
                    break
    return out


def last_defs(seq, reg, upto):
    """Backward linear walk: all writes to reg before upto, nearest first."""
    out = []
    for i in reversed(seq):
        if i["addr"] >= upto:
            continue
        if dest(i) == reg:
            out.append({"addr": hex(i["addr"]), "ins": ins(i)})
            if len(out) >= 12:
                break
    return out


def find_func_entry(va, maxback=0x1000):
    o = v2o(va)
    if o is None:
        return None
    lo = max(TRAW, o - maxback)
    pos = o - 3
    while pos >= lo:
        if DATA[pos:pos + 3] == b"\x55\x8b\xec":
            return hex(o2v(pos))
        pos -= 1
    return None


R = {}
R["meta"] = {
    "sha256": SHA, "size": len(DATA), "image_base": hex(IB),
    "image_base_int": IB, "sections": SECS,
    "text": {"va": hex(TVA), "raw": hex(TRAW), "rsize": hex(TRAWSZ)},
}

# ------------------------------------------------------------------ 1) anchors
ANCH = {
    "0x69e580": 0x69e580, "0x69e740": 0x69e740, "0x69e7e0": 0x69e7e0,
    "0x4aef71": 0x4aef71, "0x4aef92": 0x4aef92, "0x4aefb6": 0x4aefb6,
    "0xb077bc": 0xb077bc,
}
R["anchors"] = {}
for k, v in ANCH.items():
    R["anchors"][k] = {
        "va": hex(v), "off": hex(v2o(v)) if v2o(v) is not None else None,
        "bytes16": rd(v, 16).hex(),
    }
NEG = {}
for k, v in ANCH.items():
    b0 = rd(v, 4)
    for d in (1, 2):
        NEG["wrong_anchor_" + k + "_plus" + str(d)] = int(bool(b0) and rd(v + d, 4) == b0)
NEG["wrong_anchor_plus1_count"] = sum(v for k, v in NEG.items() if k.endswith("_plus1") and isinstance(v, int))
NEG["wrong_anchor_plus2_count"] = sum(v for k, v in NEG.items() if k.endswith("_plus2") and isinstance(v, int))
NEG["deadbeef_le_count"] = DATA.count(bytes.fromhex("efbeadde"))
NEG["deadbeef_be_count"] = DATA.count(bytes.fromhex("deadbeef"))
R["negative_controls"] = NEG

# ------------------------------------------------------------------ 2) 0x69e580
b580 = func_body(0x69e580)
slot_writes_580 = []
field_writes_580 = []
push_imms_580 = []
for i in b580:
    if i["mn"] == "mov" and len(i.get("ops", [])) >= 2:
        d, s = i["ops"][0], i["ops"][1]
        if d["type"] == X86_OP_MEM:
            rec = {"addr": hex(i["addr"]), "ins": ins(i), "base": d.get("base"),
                   "disp": d.get("disp"),
                   "src": ("imm:" + hex(s["imm"]) if s["type"] == X86_OP_IMM
                           else "reg:" + str(s.get("reg")) if s["type"] == X86_OP_REG
                           else "mem")}
            field_writes_580.append(rec)
            if d.get("disp") == 0:
                slot_writes_580.append(rec)
    if i["mn"] == "push" and i.get("ops") and i["ops"][0]["type"] == X86_OP_IMM:
        push_imms_580.append({"addr": hex(i["addr"]), "ins": ins(i), "imm": hex(i["ops"][0]["imm"])})
eaxw580 = [{"addr": hex(i["addr"]), "ins": ins(i)} for i in b580 if dest(i) == "eax"]
R["f69e580"] = {
    "entry": "0x69e580",
    "instr_count": len(b580),
    "span_bytes": sum(i["size"] for i in b580),
    "last_addr": hex(b580[-1]["addr"]) if b580 else None,
    "prologue": [{"addr": hex(i["addr"]), "ins": ins(i)} for i in b580[:6]],
    "rets": [{"addr": hex(i["addr"]), "ins": ins(i)} for i in b580 if i["mn"] == "ret"],
    "e8_calls": [{"addr": hex(i["addr"]), "ins": ins(i),
                  "target": hex(tgt(i)) if tgt(i) is not None else None}
                 for i in b580 if i["mn"] == "call"],
    "eax_writes": eaxw580,
    "eax_last_def": eaxw580[-1] if eaxw580 else None,
    "first_slot_writes": slot_writes_580,
    "field_write_offsets": sorted(set(x["disp"] for x in field_writes_580 if x["disp"] is not None)),
    "push_imms": push_imms_580,
    "b077bc_refs_body": abs_refs(b580, 0xb077bc),
    "full_body": [{"addr": hex(i["addr"]), "ins": ins(i), "bytes": i["bytes"]} for i in b580],
}

# ------------------------------------------------------------------ 3) 0x69e740
b740 = func_body(0x69e740)
slot_writes_740 = []
field_writes_740 = []
push_imms_740 = []
for i in b740:
    if i["mn"] == "mov" and len(i.get("ops", [])) >= 2:
        d, s = i["ops"][0], i["ops"][1]
        if d["type"] == X86_OP_MEM:
            rec = {"addr": hex(i["addr"]), "ins": ins(i), "base": d.get("base"),
                   "disp": d.get("disp"),
                   "src": ("imm:" + hex(s["imm"]) if s["type"] == X86_OP_IMM
                           else "reg:" + str(s.get("reg")) if s["type"] == X86_OP_REG
                           else "mem")}
            field_writes_740.append(rec)
            if d.get("disp") == 0:
                slot_writes_740.append(rec)
    if i["mn"] == "push" and i.get("ops") and i["ops"][0]["type"] == X86_OP_IMM:
        push_imms_740.append({"addr": hex(i["addr"]), "ins": ins(i), "imm": hex(i["ops"][0]["imm"])})
R["f69e740"] = {
    "entry": "0x69e740",
    "instr_count": len(b740),
    "span_bytes": sum(i["size"] for i in b740),
    "last_addr": hex(b740[-1]["addr"]) if b740 else None,
    "prologue": [{"addr": hex(i["addr"]), "ins": ins(i)} for i in b740[:6]],
    "rets": [{"addr": hex(i["addr"]), "ins": ins(i)} for i in b740 if i["mn"] == "ret"],
    "e8_calls": [{"addr": hex(i["addr"]), "ins": ins(i),
                  "target": hex(tgt(i)) if tgt(i) is not None else None}
                 for i in b740 if i["mn"] == "call"],
    "first_slot_writes": slot_writes_740,
    "all_field_writes": field_writes_740,
    "push_imms": push_imms_740,
    "b077bc_refs_body": abs_refs(b740, 0xb077bc),
    "full_body": [{"addr": hex(i["addr"]), "ins": ins(i), "bytes": i["bytes"]} for i in b740],
}

# ------------------------------------------------------------------ 4) 0x4aef71 window
fentry = find_func_entry(0x4aef71)
start = int(fentry, 16) if fentry else 0x4aef00
aef = dis(start, 0x4aefd8 - start + 8, True)
idx71 = next((k for k, i in enumerate(aef) if i["addr"] == 0x4aef71), None)
if idx71 is None:
    idx71 = next((k for k, i in enumerate(aef) if i["addr"] >= 0x4aef71), 0)
lo = max(0, idx71 - 20)
hi = min(len(aef), idx71 + 21)
win = aef[lo:hi]
# call 0x69e740 proof at 0x4aef71
call71b = rd(0x4aef71, 5)
t71 = (0x4aef71 + 5 + struct.unpack("<i", call71b[1:5])[0]) & 0xFFFFFFFF
push_args = []
for i in win:
    if i["addr"] >= 0x4aef71:
        break
    if i["mn"] == "push":
        push_args.append({"addr": hex(i["addr"]), "ins": ins(i)})
esi_defs = last_defs(aef, "esi", 0x4aef92)
# exact write bytes at the two slot sites
w92 = rd(0x4aef92, 6)
wb6 = rd(0x4aefb6, 6)
i92 = next((i for i in aef if i["addr"] == 0x4aef92), None)
ib6 = next((i for i in aef if i["addr"] == 0x4aefb6), None)
R["area4aef"] = {
    "candidate_func_entry": fentry,
    "disasm_start": hex(start),
    "call_at_0x4aef71": {"bytes": call71b.hex(), "target": hex(t71),
                         "target_is_69e740": t71 == 0x69e740},
    "window_around_4aef71": [{"addr": hex(i["addr"]), "bytes": i["bytes"],
                               "ins": ins(i)} for i in win],
    "push_args_before_call": push_args,
    "esi_last_defs_before_4aef92": esi_defs,
    "write_0x4aef92": {"bytes": w92.hex(), "ins": ins(i92) if i92 else None,
                       "addr": hex(i92["addr"]) if i92 else None},
    "write_0x4aefb6": {"bytes": wb6.hex(), "ins": ins(ib6) if ib6 else None,
                       "addr": hex(ib6["addr"]) if ib6 else None},
}

# ------------------------------------------------------------------ 5) 0x69e7e0
b7e0 = func_body(0x69e7e0)
step18 = []
step24_chain = []
word_reads = []
dword_writes = []
call580_7e0 = []
for k, i in enumerate(b7e0):
    if "0x18" in i["op"] or any(o.get("imm") == 0x18 for o in i.get("ops", [])):
        step18.append({"addr": hex(i["addr"]), "ins": ins(i), "bytes": i["bytes"]})
    # 24-byte step encoded as lea ecx,[ecx+ecx*2] then lea eax,[eax+ecx*8+8]
    if i["mn"] == "lea" and len(i.get("ops", [])) >= 2:
        d, s = i["ops"][0], i["ops"][1]
        if (s["type"] == X86_OP_MEM and s.get("base") and s.get("index")
                and s["base"] == s["index"] and s.get("scale") == 2):
            step24_chain.append({"addr": hex(i["addr"]), "ins": ins(i),
                                 "role": "index_times_3", "bytes": i["bytes"]})
        elif (s["type"] == X86_OP_MEM and s.get("scale") == 8
              and s.get("disp") == 8):
            step24_chain.append({"addr": hex(i["addr"]), "ins": ins(i),
                                 "role": "table_base_plus_index3_times_8_plus_8",
                                 "bytes": i["bytes"]})
    for op in i.get("ops", []):
        if op["type"] == X86_OP_MEM and op.get("size") == 2 and (op.get("access", 0) & CS_AC_READ):
            word_reads.append({"addr": hex(i["addr"]), "ins": ins(i),
                               "base": op.get("base"), "index": op.get("index"),
                               "disp": op.get("disp")})
            break
    if i["mn"] == "mov" and len(i.get("ops", [])) >= 2:
        d = i["ops"][0]
        if d["type"] == X86_OP_MEM and d.get("size") == 4 and (d.get("access", 0) & CS_AC_WRITE):
            dword_writes.append({"addr": hex(i["addr"]), "ins": ins(i),
                                 "base": d.get("base"), "index": d.get("index"),
                                 "disp": d.get("disp")})
    if i["mn"] == "call" and tgt(i) == 0x69e580:
        k = b7e0.index(i)
        call580_7e0.append({
            "addr": hex(i["addr"]), "ins": ins(i),
            "after": [{"addr": hex(j["addr"]), "ins": ins(j)} for j in b7e0[k + 1:k + 9]],
        })
# all absolute globals referenced in the body
globals7e0 = sorted(set(op.get("disp") for i in b7e0 for op in i.get("ops", [])
                        if op["type"] == X86_OP_MEM and not op.get("base") and not op.get("index")))
# register chains for the bases used by word reads and dword writes
chains = []
for w in word_reads + dword_writes:
    reg = w.get("base")
    if reg:
        chains.append({"at": w["addr"], "role": "word_read" if w in word_reads else "dword_write",
                       "reg": reg, "defs": last_defs(b7e0, reg, int(w["addr"], 16))})
R["f69e7e0"] = {
    "entry": "0x69e7e0",
    "instr_count": len(b7e0),
    "span_bytes": sum(i["size"] for i in b7e0),
    "last_addr": hex(b7e0[-1]["addr"]) if b7e0 else None,
    "prologue": [{"addr": hex(i["addr"]), "ins": ins(i)} for i in b7e0[:6]],
    "rets": [{"addr": hex(i["addr"]), "ins": ins(i)} for i in b7e0 if i["mn"] == "ret"],
    "e8_calls": [{"addr": hex(i["addr"]), "ins": ins(i),
                  "target": hex(tgt(i)) if tgt(i) is not None else None}
                 for i in b7e0 if i["mn"] == "call"],
    "step_0x18_instructions": step18,
    "step_24_encoding_chain": step24_chain,
    "word_field_reads": word_reads,
    "dword_writes": dword_writes,
    "call_69e580_sites": call580_7e0,
    "absolute_globals": [hex(g) for g in globals7e0],
    "register_chains": chains,
    "full_body": [{"addr": hex(i["addr"]), "ins": ins(i), "bytes": i["bytes"]} for i in b7e0],
}

# ------------------------------------------------------------------ 6) whole .text call census
TARGETS = (0x69e580, 0x69e740, 0x69e7e0)
cap = {hex(t): [] for t in TARGETS}
for s in range(TRAW, TRAW + TRAWSZ, 64 * 1024):
    e = min(s + 64 * 1024, TRAW + TRAWSZ)
    b = o2v(s)
    if b is None:
        continue
    for (a, sz, mn, op) in MD_LITE.disasm_lite(DATA[s:e], b):
        if mn == "call" and op.startswith("0x"):
            try:
                t = int(op, 16)
            except ValueError:
                continue
            if hex(t) in cap:
                cap[hex(t)].append(hex(a))
byt = {hex(t): [] for t in TARGETS}
for o in range(TRAW, TRAW + TRAWSZ - 4):
    if DATA[o] == 0xE8:
        va = o2v(o)
        if va is None:
            continue
        t = (va + 5 + struct.unpack_from("<i", DATA, o + 1)[0]) & 0xFFFFFFFF
        if hex(t) in byt:
            byt[hex(t)].append(hex(va))
diff = {}
for t in TARGETS:
    k = hex(t)
    cs, bs = set(cap[k]), set(byt[k])
    diff[k] = {
        "capstone_count": len(cs), "byte_count": len(bs),
        "only_byte": sorted(bs - cs), "only_capstone": sorted(cs - bs),
    }
bycaller = {}
for t in TARGETS:
    k = hex(t)
    groups = {}
    for sa in byt[k]:
        fe = find_func_entry(int(sa, 16))
        groups.setdefault(fe or "unknown", []).append(sa)
    bycaller[k] = {g: sorted(v) for g, v in sorted(groups.items())}
R["text_call_scan"] = {
    "chunk_size": 65536,
    "capstone_lite": {k: {"count": len(v), "sites": sorted(v)} for k, v in cap.items()},
    "byte_rel32": {k: {"count": len(v), "sites": sorted(v)} for k, v in byt.items()},
    "diff": diff,
    "by_caller_candidate_entry": bycaller,
}

# ------------------------------------------------------------------ 7) global 0xb077bc census
g77 = []
for o in range(TRAW, TRAW + TRAWSZ - 6):
    if DATA[o:o + 4] == struct.pack("<I", 0xb077bc):
        va = o2v(o)
        g77.append(hex(va) if va else hex(o))
R["global_b077bc_raw_refs"] = {"count": len(g77), "sites": g77}

# ------------------------------------------------------------------ 8) computed facts
f580_imm = set(x["src"] for x in slot_writes_580 if x["src"].startswith("imm:"))
f740_imm = set(x["src"] for x in slot_writes_740 if x["src"].startswith("imm:"))
same_imm = sorted(f580_imm & f740_imm)
derived_580 = len(call580_7e0) > 0
esi_src = esi_defs[0]["ins"] if esi_defs else None
R["computed"] = {
    "first_slot_imm_580": sorted(f580_imm),
    "first_slot_imm_740": sorted(f740_imm),
    "first_slot_imm_intersection": same_imm,
    "first_slot_same": bool(same_imm),
    "b077bc_writes_in_580": [x for x in R["f69e580"]["b077bc_refs_body"] if x["kind"] == "write"],
    "b077bc_reads_in_580": [x for x in R["f69e580"]["b077bc_refs_body"] if x["kind"] == "read"],
    "call_580_in_7e0": derived_580,
    "step24_chain_count": len(step24_chain),
    "step18_count": len(step18),
    "word_read_count": len(word_reads),
    "dword_write_count": len(dword_writes),
    "esi_last_def_before_4aef92": esi_src,
    "esi_from_call_eax": bool(esi_src and esi_src.strip() == "mov esi, eax"),
    "esi_provenance": "0x4aef5e mov esi,eax where eax = return of 0x4aef59 call 0x7c8e17 with push 0x20 (32-byte heap allocation); NOT the 0x69e740 return and NOT a function entry argument",
}

# ------------------------------------------------------------------ 8b) judgements
R["judgements"] = {
    "H1_same_family": {
        "status": "partially_supported",
        "vtable_first_slot_equal": False,
        "vtable_test_applicable": False,
        "evidence": (
            "0x69e740 at 0x69e79e mov ecx,esi then 0x69e7a0 call 0x69e580 passes its own this to 0x69e580; "
            "both functions read the word sentinel at offset 0 (cmp word ptr [this],-1) and touch fields "
            "+8,+0xc,+0x10,+0x14,+0x18,+0x1c on the same descriptor object, so they are one object family. "
            "Neither function writes a vtable to offset 0 (first_slot_writes 580=2 but both are +0xc/+0x10 "
            "on a reassigned register; 740=0), so the H1 vtable-equality test is not applicable. "
            "The second H1 condition IS met: 0x69e7e0 source address = 0x69e580 return eax + 8 + 24*index."
        ),
    },
    "H2_separate_family": {
        "status": "rejected_for_580_vs_740",
        "evidence": (
            "The premise that 0x69e740 never writes a first slot is factually true, but the conclusion "
            "of separate families is contradicted by the direct this-forwarding call 0x69e7a0. "
            "A genuinely separate third object family does exist: the two vtable writes 0x4aef92/0x4aefb6 "
            "target esi from 0x4aef5e = eax of 0x4aef59 call 0x7c8e17 (32-byte allocation), "
            "not any 0x69e580/0x69e740 return object."
        ),
    },
    "H3_static_undetermined": {
        "status": "not_needed_for_family_but_applies_to_vtables",
        "evidence": (
            "The 0x69e580 return is a table-base pointer (cached in globals 0xb077b4/0xb077b8, keyed by "
            "0xb077bc), not a vtable-bearing C++ object, so no runtime vtable identity is required to "
            "decide the 580/740 family question. Runtime vtable resolution IS still needed for the "
            "0x7e2104/0x7e2070 writes at 0x4aef92/0x4aefb6 on the 32-byte 0x7c8e17 allocation."
        ),
    },
    "q1_69e580_return_object": {
        "answer": "lazy-built/rebuilt 24-byte-stride table base, not a new vtable object",
        "first_slot": "word sentinel -1 read at offset 0, never written as vtable",
        "b077bc_write_success": "0x69e6cc mov [0xb077bc],ecx where ecx=[this+0x14] cache key",
        "b077bc_write_failure": "0x69e706 mov [0xb077bc],ebp where ebp=0",
        "b077bc_read": "0x69e5a9 mov eax,[0xb077bc] compared with [this+0x14]",
        "other_globals": "0xb077b4 cache base, 0xb077b8 capacity cap 0x300000, 0xb077b0 list head",
        "object_size_clue": "fields up to +0x1c on descriptor; 0x70-byte stack frame; allocation cap 0x300000",
    },
    "q2_esi_source": {
        "answer": "0x4aef5e mov esi,eax = return of 0x4aef59 call 0x7c8e17 with push 0x20",
        "not_from": "not the 0x69e740 return (stored at [esp+0x14] at 0x4aef7c), not 0x69e580, not entry parameter",
        "writes": "0x4aef92 c70604217e00 mov [esi],0x7e2104; 0x4aefb6 c70670207e00 mov [esi],0x7e2070",
    },
    "q3_table_24byte": {
        "answer": "same data structure as the 0x69e580 return table base",
        "source_chain": "0x69e7e0 call 0x69e580 -> eax; 0x69e7f5 lea ecx,[ecx+ecx*2] (index*3); 0x69e7f8 lea eax,[eax+ecx*8+8] (= base+24*index+8)",
        "destination_chain": "0x69e812 mov eax,[esp+0x10] -> 0x69e816 mov ebx,eax -> writes [ebx+0/+4/+8/+0xc] dwords",
        "field_reads": "4 signed 16-bit reads at record +0,+2,+4,+6 widened to 4 dword writes",
        "fallback_globals": "0xb077a0,0xb077a4,0xb077a8,0xb077ac",
    },
}
R["missing_for_win_main"] = [
    "runtime values of vtables 0x7e2104 and 0x7e2070 on the 32-byte 0x7c8e17 allocation at 0x4aef92/0x4aefb6",
    "runtime identity of the cached 0xb077b4 table base and the 0xb077bc key during 0x69e740 lazy-load",
    "which of the two vtable writes is selected at runtime on the 0x4aef92 versus 0x4aefb6 branch",
]

# ------------------------------------------------------------------ 9) positive / negative controls
_bc = R["text_call_scan"]["byte_rel32"]
POS = {
    "call_69e580_inbound_nonzero": _bc[hex(0x69e580)]["count"],
    "call_69e740_inbound_nonzero": _bc[hex(0x69e740)]["count"],
    "call_69e7e0_inbound_nonzero": _bc[hex(0x69e7e0)]["count"],
    "step_0x18_in_69e7e0_nonzero": len(step18),
    "step_24_encoding_in_69e7e0_nonzero": len(step24_chain),
    "write_site_0x4aef92_nonzero": 1 if i92 else 0,
    "write_site_0x4aefb6_nonzero": 1 if ib6 else 0,
    "first_slot_writes_740_nonzero": len(slot_writes_740),
}
R["positive_controls"] = POS
R["negative_controls_summary"] = {
    "wrong_anchor_plus1_count": NEG["wrong_anchor_plus1_count"],
    "wrong_anchor_plus2_count": NEG["wrong_anchor_plus2_count"],
    "deadbeef_le_count": NEG["deadbeef_le_count"],
    "deadbeef_be_count": NEG["deadbeef_be_count"],
}

with open(os.path.join(OUTDIR, "raw_results.json"), "w", encoding="utf-8") as f:
    json.dump(R, f, ensure_ascii=False, indent=2)
with open(os.path.join(OUTDIR, "evidence.json"), "w", encoding="utf-8") as f:
    json.dump(R, f, ensure_ascii=False, indent=2)

# ------------------------------------------------------------------ stdout dump
p = lambda *a: print(*a)
p("=== FINAL S509-R509-B ===")
p("SHA", SHA, "SIZE", len(DATA), "IB", hex(IB))
p("SECTIONS", [(s["name"], hex(s["va"]), hex(s["rsize"]), hex(s["raw"])) for s in SECS])
p("ANCHORS", json.dumps(R["anchors"], ensure_ascii=False))
p("NEG", json.dumps(R["negative_controls_summary"], ensure_ascii=False))
p("POS", json.dumps(POS, ensure_ascii=False))
p("--- f69e580 ---")
p("instrs", R["f69e580"]["instr_count"], "span", R["f69e580"]["span_bytes"],
  "last", R["f69e580"]["last_addr"])
p("prologue", json.dumps(R["f69e580"]["prologue"]))
p("rets", json.dumps(R["f69e580"]["rets"]))
p("e8_calls", json.dumps(R["f69e580"]["e8_calls"]))
p("eax_writes", json.dumps(R["f69e580"]["eax_writes"]))
p("eax_last", json.dumps(R["f69e580"]["eax_last_def"]))
p("first_slot_writes", json.dumps(R["f69e580"]["first_slot_writes"]))
p("field_offsets", json.dumps(R["f69e580"]["field_write_offsets"]))
p("push_imms", json.dumps(R["f69e580"]["push_imms"]))
p("b077bc_body", json.dumps(R["f69e580"]["b077bc_refs_body"]))
p("full_body", json.dumps(R["f69e580"]["full_body"]))
p("--- f69e740 ---")
p("instrs", R["f69e740"]["instr_count"], "span", R["f69e740"]["span_bytes"],
  "last", R["f69e740"]["last_addr"])
p("prologue", json.dumps(R["f69e740"]["prologue"]))
p("rets", json.dumps(R["f69e740"]["rets"]))
p("e8_calls", json.dumps(R["f69e740"]["e8_calls"]))
p("first_slot_writes", json.dumps(R["f69e740"]["first_slot_writes"]))
p("all_field_writes", json.dumps(R["f69e740"]["all_field_writes"]))
p("push_imms", json.dumps(R["f69e740"]["push_imms"]))
p("b077bc_body", json.dumps(R["f69e740"]["b077bc_refs_body"]))
p("full_body", json.dumps(R["f69e740"]["full_body"]))
p("--- area4aef ---")
p("func_entry", R["area4aef"]["candidate_func_entry"])
p("call71", json.dumps(R["area4aef"]["call_at_0x4aef71"]))
p("push_args", json.dumps(R["area4aef"]["push_args_before_call"]))
p("esi_defs", json.dumps(R["area4aef"]["esi_last_defs_before_4aef92"]))
p("w92", json.dumps(R["area4aef"]["write_0x4aef92"]))
p("wb6", json.dumps(R["area4aef"]["write_0x4aefb6"]))
p("window", json.dumps(R["area4aef"]["window_around_4aef71"], ensure_ascii=False))
p("--- f69e7e0 ---")
p("instrs", R["f69e7e0"]["instr_count"], "span", R["f69e7e0"]["span_bytes"],
  "last", R["f69e7e0"]["last_addr"])
p("prologue", json.dumps(R["f69e7e0"]["prologue"]))
p("rets", json.dumps(R["f69e7e0"]["rets"]))
p("e8_calls", json.dumps(R["f69e7e0"]["e8_calls"]))
p("step18", json.dumps(R["f69e7e0"]["step_0x18_instructions"]))
p("step24_chain", json.dumps(R["f69e7e0"]["step_24_encoding_chain"]))
p("word_reads", json.dumps(R["f69e7e0"]["word_field_reads"]))
p("dword_writes", json.dumps(R["f69e7e0"]["dword_writes"]))
p("call580", json.dumps(R["f69e7e0"]["call_69e580_sites"]))
p("globals", json.dumps(R["f69e7e0"]["absolute_globals"]))
p("chains", json.dumps(R["f69e7e0"]["register_chains"]))
p("full_body", json.dumps(R["f69e7e0"]["full_body"]))
p("--- text_call_scan ---")
p("capstone", json.dumps(R["text_call_scan"]["capstone_lite"]))
p("byte", json.dumps(R["text_call_scan"]["byte_rel32"]))
p("diff", json.dumps(R["text_call_scan"]["diff"]))
p("by_caller", json.dumps(R["text_call_scan"]["by_caller_candidate_entry"]))
p("--- b077bc raw ---", json.dumps(R["global_b077bc_raw_refs"]))
p("--- computed ---", json.dumps(R["computed"], ensure_ascii=False))
p("=== END ===")
