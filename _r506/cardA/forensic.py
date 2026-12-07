#!/usr/bin/env python3
"""S506-R506-A one-shot static forensic for gamemd.exe.
No backtick characters are used anywhere in this file or its outputs.
"""
import os
import re
import json
import hashlib
import struct
import collections

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import (X86_OP_IMM, X86_OP_REG, X86_OP_MEM,
                          X86_REG_EAX, X86_REG_ECX, X86_REG_EDX,
                          X86_REG_EBX, X86_REG_ESI)

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r506/cardA"
SYM = "/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json"
os.makedirs(OUT, exist_ok=True)

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append({
        "name": s.Name.decode(errors="replace").rstrip("\x00"),
        "rva": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "raw_ptr": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
        "chars": s.Characteristics,
    })
text = next(s for s in pe.sections if s.Name.startswith(b".text"))
TEXT_VA = IB + text.VirtualAddress
TEXT_SIZE = text.SizeOfRawData
TEXT_RAW = text.PointerToRawData

def off_of(va):
    rva = va - IB
    for s in pe.sections:
        lo = s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= rva < hi:
            return s.PointerToRawData + (rva - lo)
    return None

def rb(va, n):
    o = off_of(va)
    if o is None or o + n > len(data):
        return b""
    return data[o:o+n]

def hx(v):
    return "0x{:x}".format(v)

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

R = {}
R["exe"] = {"path": EXE, "size": len(data), "sha256": sha, "imagebase": hx(IB),
            "ep": hx(IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "machine": hx(pe.FILE_HEADER.Machine), "sections": sections}
R["text"] = {"va": hx(TEXT_VA), "raw_ptr": TEXT_RAW, "raw_size": TEXT_SIZE}

# ---------- optional symbols ----------
sym_hits = []
try:
    sj = json.load(open(SYM, "r", encoding="utf-8", errors="replace"))
    targets = {0x69e740, 0x7c8e17, 0x4aef59, 0x4aef71, 0x4af277}
    def walk(x, path=""):
        if isinstance(x, dict):
            vals = [str(x.get(k)) for k in ("address", "addr", "va", "rva", "Address", "AddressVA")
                    if k in x]
            names = [str(x.get(k)) for k in ("name", "symbol", "func", "Name") if k in x]
            for v in vals:
                m = re.search(r"0x([0-9a-fA-F]+)", v)
                if m:
                    a = int(m.group(1), 16)
                    if a in targets:
                        sym_hits.append({"addr": hx(a), "names": names, "path": path,
                                         "entry": {k: str(x[k])[:120] for k in list(x)[:8]}})
            for k, v in x.items():
                walk(v, path + "/" + str(k))
        elif isinstance(x, list):
            for i, v in enumerate(x[:200000]):
                walk(v, path + "/" + str(i))
    walk(sj)
except Exception as e:
    sym_hits.append({"error": repr(e)})
R["symbols"] = sym_hits

# ---------- anchor verification ----------
CALLEE_A = 0x69e740
CALLEE_B = 0x7c8e17
SITE_B = 0x4aef59
SITE_A = 0x4aef71
expected_call = {}
for site, tgt in ((SITE_B, CALLEE_B), (SITE_A, CALLEE_A)):
    rel = tgt - (site + 5)
    expected_call[site] = b"\xe8" + struct.pack("<i", rel)

anchors = [
    (SITE_B, expected_call[SITE_B], "call 0x7c8e17 at 0x4aef59"),
    (SITE_A, expected_call[SITE_A], "call 0x69e740 at 0x4aef71"),
]
for a in (0x4aef8b, 0x4aefaa, 0x4aef92, 0x4aefb6, 0x4af277, 0x4af27b):
    anchors.append((a, rb(a, 8), "field/vcall site " + hx(a)))

anc_out = []
for addr, pat, desc in anchors:
    actual = rb(addr, len(pat))
    exact = 1 if actual == pat else 0
    plus1 = 1 if rb(addr+1, len(pat)) == pat else 0
    plus2 = 1 if rb(addr+2, len(pat)) == pat else 0
    anc_out.append({"addr": hx(addr), "desc": desc,
                    "expected_hex": pat.hex(), "actual_hex": actual.hex(),
                    "exact": exact, "plus1": plus1, "plus2": plus2})
R["anchors"] = anc_out
R["call_expected"] = {hx(k): v.hex() for k, v in expected_call.items()}

dead_text = data[TEXT_RAW:TEXT_RAW+TEXT_SIZE].count(b"\xde\xad\xbe\xef")
dead_all = data.count(b"\xde\xad\xbe\xef")
R["negative_controls"] = {"deadbeef_in_text": dead_text, "deadbeef_in_file": dead_all}

# ---------- full .text E8/E9 census, two independent methods ----------
CHUNK = 0x10000
cap_calls = collections.defaultdict(set)
cap_jmps = collections.defaultdict(set)
seen = set()
for i in range(0, TEXT_SIZE, CHUNK):
    s = i
    e = min(TEXT_SIZE, i + CHUNK + 16)
    buf = data[TEXT_RAW+s:TEXT_RAW+e]
    for ins in md_lite.disasm(buf, TEXT_VA + s):
        if ins.address in seen:
            continue
        if ins.address >= TEXT_VA + min(TEXT_SIZE, i + CHUNK):
            continue
        seen.add(ins.address)
        if ins.mnemonic == "call":
            m = re.fullmatch(r"0x([0-9a-fA-F]+)", ins.op_str.strip())
            if m:
                cap_calls[int(m.group(1), 16)].add(ins.address)
        elif ins.mnemonic == "jmp":
            m = re.fullmatch(r"0x([0-9a-fA-F]+)", ins.op_str.strip())
            if m:
                cap_jmps[int(m.group(1), 16)].add(ins.address)

byte_calls = collections.defaultdict(list)
byte_jmps = collections.defaultdict(list)
for i in range(TEXT_SIZE - 5):
    op = data[TEXT_RAW+i]
    if op == 0xe8 or op == 0xe9:
        rel = struct.unpack_from("<i", data, TEXT_RAW+i+1)[0]
        tgt = TEXT_VA + i + 5 + rel
        if op == 0xe8 and tgt in (CALLEE_A, CALLEE_B):
            byte_calls[tgt].append(TEXT_VA+i)
        elif op == 0xe9 and tgt in (CALLEE_A, CALLEE_B):
            byte_jmps[tgt].append(TEXT_VA+i)

census = {}
for tgt in (CALLEE_A, CALLEE_B):
    cs = sorted(cap_calls.get(tgt, set()))
    bs = sorted(byte_calls.get(tgt, []))
    census[hx(tgt)] = {
        "capstone_e8_count": len(cs), "capstone_e8_addrs": [hx(x) for x in cs[:400]],
        "byte_e8_count": len(bs), "byte_e8_addrs": [hx(x) for x in bs[:400]],
        "only_capstone": [hx(x) for x in sorted(set(cs) - set(bs))[:200]],
        "only_byte": [hx(x) for x in sorted(set(bs) - set(cs))[:200]],
        "capstone_e9_in": len(cap_jmps.get(tgt, set())),
        "byte_e9_in": len(byte_jmps.get(tgt, [])),
    }
R["text_census"] = census

# ---------- function body analysis ----------
def dest_regs(ins):
    if ins.mnemonic in ("test", "cmp", "push", "nop", "leave"):
        return set()
    if ins.mnemonic.startswith("j") or ins.mnemonic in ("ret", "retf", "call"):
        return set()
    if ins.operands and ins.operands[0].type == X86_OP_REG:
        return {ins.operands[0].reg}
    return set()

def classify_eax(insns, end_addr):
    last = None
    for ins in insns:
        if ins.address > end_addr:
            break
        if ins.mnemonic.startswith("call"):
            # A call defines eax as its return value; do not require an
            # eax operand on the call instruction itself.
            last = (ins, "call-return")
        elif X86_REG_EAX in dest_regs(ins):
            ops = ins.operands
            if len(ops) > 1 and ops[1].type == X86_OP_IMM:
                k = "mov-imm"
            elif len(ops) > 1 and ops[1].type == X86_OP_MEM:
                k = "load-mem"
            elif len(ops) > 1 and ops[1].type == X86_OP_REG:
                k = "mov-reg"
            else:
                k = "other"
            last = (ins, k)
    if last is None:
        return {"category": "no-explicit-eax-def", "insn": None}
    return {"category": last[1], "addr": hx(last[0].address),
            "bytes": last[0].bytes.hex(), "text": last[0].mnemonic + " " + last[0].op_str}

def analyze_function(entry):
    lite_buf = rb(entry, 0x10000)
    lite = list(md_lite.disasm(lite_buf, entry))
    rets = [i.address for i in lite if i.mnemonic in ("ret", "retf")]
    end = rets[0] if rets else (lite[-1].address + len(lite[-1].bytes) if lite else entry)
    span = end - entry + 1
    if span <= 8192:
        detailed = list(md.disasm(rb(entry, span), entry))
        mode = "full-detail"
        interesting = []
    else:
        detailed = []
        interesting = []
        for i in lite:
            if i.address > end:
                break
            b = i.bytes[0] if i.bytes else 0
            if b in (0xe8, 0xe9, 0xc3, 0xc2) or (b in (0xc7, 0x89) and i.mnemonic.startswith("mov")):
                interesting.append(i.address)
        for a in interesting:
            got = list(md.disasm(rb(a, 16), a, count=1))
            if got:
                detailed.append(got[0])
        mode = "lite-locate-detail-hits"
    calls = []
    jmps = []
    vwrites = []
    retlist = []
    for ins in detailed:
        if ins.mnemonic == "call":
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                calls.append({"addr": hx(ins.address), "target": hx(ins.operands[0].imm),
                              "bytes": ins.bytes.hex()})
            else:
                calls.append({"addr": hx(ins.address), "target": "indirect",
                              "text": ins.mnemonic + " " + ins.op_str, "bytes": ins.bytes.hex()})
        elif ins.mnemonic == "jmp":
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                jmps.append({"addr": hx(ins.address), "target": hx(ins.operands[0].imm)})
        if ins.mnemonic.startswith("mov") and len(ins.operands) >= 2:
            o0, o1 = ins.operands[0], ins.operands[1]
            if o0.type == X86_OP_MEM and o1.type == X86_OP_IMM and o0.mem.disp == 0:
                vwrites.append({"addr": hx(ins.address), "bytes": ins.bytes.hex(),
                                "text": ins.mnemonic + " " + ins.op_str,
                                "base": ins.reg_name(o0.mem.base) if o0.mem.base else None,
                                "imm": hx(o1.imm)})
        if ins.mnemonic in ("ret", "retf"):
            retlist.append({"addr": hx(ins.address), "bytes": ins.bytes.hex()})
    prologue = [{"addr": hx(i.address), "bytes": i.bytes.hex(), "text": i.mnemonic + " " + i.op_str}
                for i in detailed[:10]]
    cross = []
    for c in calls:
        try:
            t = int(c["target"], 16)
        except Exception:
            continue
        if t in (CALLEE_A, CALLEE_B) and t != entry:
            cross.append(c)
    for j in jmps:
        try:
            t = int(j["target"], 16)
        except Exception:
            continue
        if t in (CALLEE_A, CALLEE_B) and t != entry:
            cross.append(j)
    alloc_like = []
    for c in calls:
        if c["target"] != "indirect":
            t = int(c["target"], 16)
            # These targets are confirmed allocation/heap helpers in this build:
            # 0x7c946e calls push/new-style 0x7cd9f5, 0x7cfb13 and 0x7cda56;
            # 0x7cd9f5/0x7cda56/0x7cfb13 are operator-new/CRT style helpers.
            if t in (0x7c946e, 0x7cd9f5, 0x7cda56, 0x7cfb13, 0x7c9442):
                alloc_like.append(c)
    return {
        "entry": hx(entry), "first_ret": hx(end), "span_bytes": span, "detail_mode": mode,
        "lite_insn_count": len(lite), "detail_insn_count": len(detailed),
        "ret_candidates_first5": [hx(x) for x in rets[:5]],
        "prologue": prologue, "calls": calls, "jmps": jmps,
        "vtable_slot0_writes": vwrites, "rets": retlist,
        "eax_last_def": classify_eax(detailed, end),
        "cross_reference_to_other_callee": cross,
        "alloc_like_calls": alloc_like,
    }

funcs = {hx(CALLEE_A): analyze_function(CALLEE_A), hx(CALLEE_B): analyze_function(CALLEE_B)}
R["callee_functions"] = funcs

# Downstream of 0x7c8e17: allocation helper 0x7c9442 and its inner allocator.
# These are decoded with detail but limited to the first 0x180 bytes each.
downstream = {}
for entry, lim in ((0x7c9442, 0x40), (0x7c946e, 0x60), (0x7d06e8, 0x40)):
    insns = list(md.disasm(rb(entry, lim), entry))
    calls2 = []
    vw2 = []
    for ins in insns:
        if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_IMM:
            calls2.append({"addr": hx(ins.address), "target": hx(ins.operands[0].imm)})
        if ins.mnemonic.startswith("mov") and len(ins.operands) >= 2:
            o0, o1 = ins.operands[0], ins.operands[1]
            if o0.type == X86_OP_MEM and o1.type == X86_OP_IMM and o0.mem.disp == 0:
                vw2.append({"addr": hx(ins.address), "imm": hx(o1.imm), "bytes": ins.bytes.hex()})
    downstream[hx(entry)] = {
        "first_bytes": rb(entry, 16).hex(),
        "calls": calls2,
        "vtable_slot0_writes": vw2,
        "has_alloc_indirection": bool(calls2),
        "insns": [{"addr": hx(i.address), "bytes": i.bytes.hex(), "text": i.mnemonic + " " + i.op_str}
                  for i in insns[:24]],
    }
R["downstream_helpers"] = downstream

# ---------- caller region detail ----------
REGION_LO, REGION_HI = 0x4aed70, 0x4af2a0
region = list(md.disasm(rb(REGION_LO, REGION_HI - REGION_LO), REGION_LO))
by_addr = {i.address: i for i in region}
R["region"] = {"lo": hx(REGION_LO), "hi": hx(REGION_HI), "insn_count": len(region),
               "decode_ok": REGION_LO in by_addr}

def insn_at(a):
    if a in by_addr:
        return by_addr[a]
    got = list(md.disasm(rb(a, 16), a, count=1))
    return got[0] if got else None

def desc_ins(i):
    return {"addr": hx(i.address), "bytes": i.bytes.hex(),
            "text": i.mnemonic + " " + i.op_str}

def last_defs(regs, before):
    found = {}
    for i in region:
        if i.address >= before:
            break
        for r in dest_regs(i):
            if r in regs:
                found[i.reg_name(r)] = desc_ins(i)
    return found

def writes_mem_esp(i):
    if not i.operands or i.operands[0].type != X86_OP_MEM:
        return False
    return i.reg_name(i.operands[0].mem.base) in ("esp", "ebp")

REG_NAMES = {X86_REG_EAX: "eax", X86_REG_ECX: "ecx", X86_REG_EDX: "edx",
             X86_REG_EBX: "ebx", X86_REG_ESI: "esi"}
REG_TO_CONST = {v: k for k, v in REG_NAMES.items()}

def arg_trace(call_addr):
    idx = None
    for k, i in enumerate(region):
        if i.address == call_addr:
            idx = k
            break
    if idx is None:
        return {"call": hx(call_addr), "error": "not decoded"}
    win = region[max(0, idx-20):idx]
    writes = []
    for i in win:
        dr = dest_regs(i)
        if (any(i.reg_name(r) in ("ecx", "edx", "ebx", "esi", "edi") for r in dr)
                or writes_mem_esp(i)):
            writes.append(desc_ins(i))
    return {
        "call": hx(call_addr),
        "call_insn": desc_ins(region[idx]),
        "preceding_20_all": [desc_ins(i) for i in win],
        "preceding_reg_or_stack_writes": writes,
        "last_def_ecx_edx_ebx_esi": last_defs(
            {REG_TO_CONST[n] for n in ("ecx", "edx", "ebx", "esi")}, call_addr),
    }

R["arg_trace"] = {
    "call_0x4aef59": arg_trace(SITE_B),
    "call_0x4aef71": arg_trace(SITE_A),
    "entry_params_0x4aed70": [desc_ins(i) for i in region[:14]],
    "last_def_ebx_at_0x4aef59": last_defs({X86_REG_EBX}, SITE_B),
}

# ---------- field writes and vtable sites ----------
field_addrs = [0x4aef8b, 0x4aefaa, 0x4aef92, 0x4aefb6]
fields = []
for a in field_addrs:
    i = insn_at(a)
    if i is None:
        fields.append({"addr": hx(a), "error": "decode failed"})
        continue
    src = None
    srcdesc = None
    if len(i.operands) >= 2:
        o1 = i.operands[1]
        if o1.type == X86_OP_REG:
            src = i.reg_name(o1.reg)
            d = last_defs({o1.reg}, a)
            srcdesc = d.get(src)
        elif o1.type == X86_OP_IMM:
            src = hx(o1.imm)
        elif o1.type == X86_OP_MEM:
            src = i.mnemonic + " " + i.op_str
    ent = desc_ins(i)
    ent["target_disp"] = (hx(i.operands[0].mem.disp) + " base=" +
                          str(i.reg_name(i.operands[0].mem.base))) if i.operands and i.operands[0].type == X86_OP_MEM else None
    ent["source"] = src
    ent["source_last_def"] = srcdesc
    fields.append(ent)
R["field_writes"] = fields

vtable_sites = []
for i in region:
    if i.mnemonic.startswith("mov") and len(i.operands) >= 2:
        o0, o1 = i.operands[0], i.operands[1]
        if o0.type == X86_OP_MEM and o1.type == X86_OP_IMM and o0.mem.disp == 0:
            vtable_sites.append({"addr": hx(i.address), "bytes": i.bytes.hex(),
                                 "text": i.mnemonic + " " + i.op_str,
                                 "base": i.reg_name(o0.mem.base) if o0.mem.base else None,
                                 "imm": hx(o1.imm),
                                 "imm_is_target_vtable": o1.imm in (0x7e2104, 0x7e2070)})
R["vtable_sites_in_region"] = vtable_sites

# ---------- CFG reachability to 0x4af277 ----------
nodes = [i.address for i in region]
node_set = set(nodes)
adj = {}
for k, i in enumerate(region):
    outs = []
    nxt = nodes[k+1] if k+1 < len(nodes) else None
    if i.mnemonic in ("ret", "retf"):
        outs = []
    elif i.mnemonic.startswith("j"):
        if i.operands and i.operands[0].type == X86_OP_IMM and i.mnemonic != "jmp":
            if i.operands[0].imm in node_set:
                outs.append(i.operands[0].imm)
            if nxt is not None:
                outs.append(nxt)
        elif i.mnemonic == "jmp":
            if i.operands and i.operands[0].type == X86_OP_IMM and i.operands[0].imm in node_set:
                outs.append(i.operands[0].imm)
    else:
        if nxt is not None:
            outs.append(nxt)
    adj[i.address] = outs

def reachable(start, goal):
    if start not in node_set:
        return False, -1
    q = collections.deque([(start, 0)])
    seen2 = {start}
    while q:
        cur, d = q.popleft()
        if cur == goal:
            return True, d
        for nx in adj.get(cur, []):
            if nx not in seen2:
                seen2.add(nx)
                q.append((nx, d+1))
    return False, -1

reach = []
for s in vtable_sites:
    ok, dist = reachable(int(s["addr"], 16), 0x4af277)
    reach.append({"site": s["addr"], "imm": s["imm"], "reachable_0x4af277": ok, "hops": dist})
R["reachability_to_0x4af277"] = reach

vcall = insn_at(0x4af277)
vcall_info = desc_ins(vcall) if vcall else {"addr": hx(0x4af277), "error": "decode failed"}
vk = None
for k, i in enumerate(region):
    if i.address == 0x4af277:
        vk = k
        break
vcall_info["preceding"] = [desc_ins(i) for i in region[max(0, vk-12):vk]] if vk is not None else []
vcall_info["following"] = [desc_ins(i) for i in region[vk:vk+4]] if vk is not None else []
vcall_info["ecx_last_def"] = last_defs({X86_REG_ECX}, 0x4af277) if vk is not None else {}
R["vcall_0x4af277"] = vcall_info

# ---------- hypotheses scorecard ----------
def callee_vset(f):
    return sorted({v["imm"] for v in f["vtable_slot0_writes"]})

# ---------- slot [esp+0x14] write ledger in caller region ----------
slot14_writes = []
for i in region:
    if i.mnemonic.startswith("mov") and len(i.operands) >= 2:
        o0, o1 = i.operands[0], i.operands[1]
        if (o0.type == X86_OP_MEM and i.reg_name(o0.mem.base) == "esp" and o0.mem.disp == 0x14):
            src = None
            if o1.type == X86_OP_REG:
                src = i.reg_name(o1.reg)
            elif o1.type == X86_OP_IMM:
                src = hx(o1.imm)
            d = last_defs({o1.reg}, i.address) if o1.type == X86_OP_REG else {}
            slot14_writes.append({"addr": hx(i.address), "bytes": i.bytes.hex(),
                                  "text": i.mnemonic + " " + i.op_str,
                                  "source": src, "source_last_def": d.get(src) if src else None})
R["slot14_writes"] = slot14_writes

va, vb = funcs[hx(CALLEE_A)], funcs[hx(CALLEE_B)]
metrics = {
    "callee_A_vtable_writes": len(va["vtable_slot0_writes"]),
    "callee_B_vtable_writes": len(vb["vtable_slot0_writes"]),
    "callee_A_vtable_values": callee_vset(va),
    "callee_B_vtable_values": callee_vset(vb),
    "caller_vtable_slot0_writes": len(vtable_sites),
    "caller_vtable_values": sorted({s["imm"] for s in vtable_sites}),
    "callee_A_e8_calls": len([c for c in va["calls"] if c["target"] != "indirect"]),
    "callee_B_e8_calls": len([c for c in vb["calls"] if c["target"] != "indirect"]),
    "callee_A_indirect_calls": len([c for c in va["calls"] if c["target"] == "indirect"]),
    "callee_B_indirect_calls": len([c for c in vb["calls"] if c["target"] == "indirect"]),
    "callee_A_alloc_like_calls": len(va["alloc_like_calls"]),
    "callee_B_alloc_like_calls": len(vb["alloc_like_calls"]),
    "callee_B_downstream_alloc_helper_calls": len(downstream[hx(0x7c9442)]["calls"]),
    "callee_A_eax_def": va["eax_last_def"],
    "callee_B_eax_def": vb["eax_last_def"],
    "callee_cross_refs_A_to_B": len(va["cross_reference_to_other_callee"]),
    "callee_cross_refs_B_to_A": len(vb["cross_reference_to_other_callee"]),
    "field_write_count": len([f for f in fields if "error" not in f]),
    "slot14_write_count": len(slot14_writes),
    "reachable_vtable_sites": len([r for r in reach if r["reachable_0x4af277"]]),
}
R["metrics"] = metrics

pos = {
    "caller_vtable_write_nonzero": metrics["caller_vtable_slot0_writes"],
    "e8_inbound_nonzero": census[hx(CALLEE_A)]["capstone_e8_count"] + census[hx(CALLEE_B)]["capstone_e8_count"],
    "field_write_nonzero": metrics["field_write_count"],
    "vtable_reachability_nonzero": metrics["reachable_vtable_sites"],
    "alloc_like_call_nonzero": metrics["callee_A_alloc_like_calls"] + metrics["callee_B_alloc_like_calls"] + metrics["callee_B_downstream_alloc_helper_calls"],
}
neg = {
    "anchor_plus1_hits": sum(a["plus1"] for a in anc_out),
    "anchor_plus2_hits": sum(a["plus2"] for a in anc_out),
    "deadbeef_text_hits": dead_text,
}
R["self_tests"] = {"positive": pos, "negative": neg,
                   "positive_pass": all(v > 0 for v in pos.values()),
                   "negative_pass": all(v == 0 for v in neg.values())}

raw_path = os.path.join(OUT, "raw_results.json")
json.dump(R, open(raw_path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)

# evidence.json is derived directly from the one-shot measurements
E = {
    "card": "S506-R506-A",
    "exe": {"sha256": sha, "size": len(data), "imagebase": hx(IB)},
    "anchors": anc_out,
    "negative_controls": R["negative_controls"],
    "text_census": census,
    "callee_functions": funcs,
    "arg_trace": R["arg_trace"],
    "field_writes": fields,
    "slot14_writes": slot14_writes,
    "downstream_helpers": downstream,
    "vtable_sites_in_region": vtable_sites,
    "reachability_to_0x4af277": reach,
    "vcall_0x4af277": vcall_info,
    "metrics": metrics,
    "self_tests": R["self_tests"],
    "symbols": sym_hits,
}
ev_path = os.path.join(OUT, "evidence.json")
json.dump(E, open(ev_path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)

# ---------- console summary ----------
print("=== S506-R506-A ONE-SHOT SUMMARY ===")
print("EXE sha256={} size={} imagebase={} ep={}".format(sha, len(data), hx(IB), R["exe"]["ep"]))
print("SECTIONS " + " | ".join("{} rva={} vsize={} raw={}/{} chars={}".format(
    s["name"], hx(s["rva"]), hx(s["vsize"]), hx(s["raw_ptr"]), hx(s["raw_size"]), hx(s["chars"]))
    for s in sections))
print("TEXT va={} raw={} size={}".format(hx(TEXT_VA), hx(TEXT_RAW), hx(TEXT_SIZE)))
print("SYMBOL_HITS " + json.dumps(sym_hits, ensure_ascii=False))
print("--- ANCHORS ---")
for a in anc_out:
    print("{} {} expected={} actual={} exact={} +1={} +2={}".format(
        a["addr"], a["desc"], a["expected_hex"], a["actual_hex"], a["exact"], a["plus1"], a["plus2"]))
print("NEG deadbeef_text={} deadbeef_file={}".format(dead_text, dead_all))
print("--- TEXT CENSUS ---")
for k, v in census.items():
    print("{} cap_e8={} byte_e8={} only_cap={} only_byte={} cap_e9={} byte_e9={}".format(
        k, v["capstone_e8_count"], v["byte_e8_count"], len(v["only_capstone"]),
        len(v["only_byte"]), v["capstone_e9_in"], v["byte_e9_in"]))
    print("  cap_e8_addrs=" + ",".join(v["capstone_e8_addrs"][:80]))
    print("  byte_e8_addrs=" + ",".join(v["byte_e8_addrs"][:80]))
print("--- CALLEE FUNCTIONS ---")
for k, f in funcs.items():
    print("FUNC {} first_ret={} span={} mode={} lite={} detail={} rets={}".format(
        k, f["first_ret"], f["span_bytes"], f["detail_mode"], f["lite_insn_count"],
        f["detail_insn_count"], ",".join(x["addr"] for x in f["rets"][:12])))
    print("  PROLOGUE " + " ; ".join(x["text"] for x in f["prologue"]))
    print("  CALLS " + " ; ".join("{}->{} {}".format(c["addr"], c["target"], c.get("bytes", "")) for c in f["calls"][:120]))
    print("  JMPS " + " ; ".join("{}->{}".format(j["addr"], j["target"]) for j in f["jmps"][:60]))
    print("  VT_WRITES " + " ; ".join("{} {} base={} imm={}".format(
        v["addr"], v["bytes"], v["base"], v["imm"]) for v in f["vtable_slot0_writes"][:80]))
    print("  EAX_LAST_DEF " + json.dumps(f["eax_last_def"], ensure_ascii=False))
    print("  CROSS " + json.dumps(f["cross_reference_to_other_callee"][:20], ensure_ascii=False))
print("--- CALLER REGION ---")
print("REGION " + json.dumps(R["region"], ensure_ascii=False))
for k, v in R["arg_trace"].items():
    if not isinstance(v, dict):
        continue
    print("ARG " + k)
    print("  call " + json.dumps(v.get("call_insn"), ensure_ascii=False))
    print("  writes " + " ; ".join("{} {}".format(w["addr"], w["text"])
                                      for w in v.get("preceding_reg_or_stack_writes", [])))
    print("  last_defs " + json.dumps(v.get("last_def_ecx_edx_ebx_esi"), ensure_ascii=False))
    print("  window " + " ; ".join("{} {}".format(x["addr"], x["text"]) for x in v.get("preceding_20_all", [])))
print("ENTRY_PARAMS " + " ; ".join("{} {}".format(x["addr"], x["text"]) for x in R["arg_trace"]["entry_params_0x4aed70"]))
print("LAST_DEF_EBX_AT_0x4aef59 " + json.dumps(R["arg_trace"]["last_def_ebx_at_0x4aef59"], ensure_ascii=False))
print("--- SLOT14 WRITES ---")
for s in slot14_writes:
    print(json.dumps(s, ensure_ascii=False))
print("--- DOWNSTREAM HELPERS ---")
for k, v in downstream.items():
    print("HELPER " + k + " bytes=" + v["first_bytes"] +
          " alloc_indirection=" + str(v["has_alloc_indirection"]))
    print("  calls " + json.dumps(v["calls"], ensure_ascii=False))
    print("  insns " + " ; ".join(x["text"] for x in v["insns"]))
print("--- FIELD WRITES ---")
for f in fields:
    print(json.dumps(f, ensure_ascii=False))
print("--- VTABLE SITES IN REGION ---")
for s in vtable_sites:
    print(json.dumps(s, ensure_ascii=False))
print("--- VCALL ---")
print(json.dumps(vcall_info, ensure_ascii=False))
print("--- REACHABILITY ---")
for r in reach:
    print(json.dumps(r, ensure_ascii=False))
print("--- METRICS ---")
print(json.dumps(metrics, ensure_ascii=False))
print("--- SELF TESTS ---")
print(json.dumps(R["self_tests"], ensure_ascii=False))
print("OUTPUT_FILES " + raw_path + " " + ev_path)
print("=== END ===")
