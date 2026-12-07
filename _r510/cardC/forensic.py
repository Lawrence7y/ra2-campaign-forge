#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# S510-R510-C forensic collector - single-pass, t628 static only.
import os, json, hashlib, struct, re, bisect, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r510/cardC"
os.makedirs(OUT, exist_ok=True)

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
EP = IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint

sections = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\0").decode("latin1")
    sections.append({
        "name": nm,
        "va": IB + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "rawsize": s.SizeOfRawData,
        "rawptr": s.PointerToRawData,
        "chars": "0x%08x" % s.Characteristics,
    })

def va2off(va):
    rva = va - IB
    # choose the section with the highest start RVA not exceeding target
    cands = [s for s in sections if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["rawsize"])]
    if not cands:
        return None, None
    s = max(cands, key=lambda x: x["rva"])
    d = rva - s["rva"]
    if d < s["rawsize"]:
        return s["rawptr"] + d, s
    return None, s

def off2va(off):
    # choose the section with the highest raw pointer not exceeding target
    cands = [s for s in sections if s["rawptr"] <= off < s["rawptr"] + s["rawsize"]]
    if not cands:
        return None, None
    s = max(cands, key=lambda x: x["rawptr"])
    return IB + s["rva"] + (off - s["rawptr"]), s

text = next(s for s in sections if s["name"].lower().startswith(".text"))
TEXT_VA = text["va"]; TEXT_OFF = text["rawptr"]; TEXT_SZ = text["rawsize"]

TARGETS = {
    "func_4f4480": 0x004f4480,
    "func_6d3d10": 0x006d3d10,
    "g_88731c": 0x0088731c,
    "g_887324": 0x00887324,
    "g_8872fc": 0x008872fc,
    "g_88732c": 0x0088732c,
    "vt_7e2104": 0x007e2104,
    "vt_7e2070": 0x007e2070,
}

# ---------- 1. anchors + negative controls ----------
anchors = {}
all_16 = {}
for name, va in TARGETS.items():
    off, sec = va2off(va)
    rec = {"va": "0x%08x" % va, "section": sec["name"] if sec else None,
           "file_off": off, "has_raw": off is not None}
    if off is not None:
        b = data[off:off+16]
        rec["hex16"] = b.hex()
        rec["sha256_16"] = hashlib.sha256(b).hexdigest()
        rec["first4"] = "0x%08x" % struct.unpack_from("<I", b)[0]
        all_16[name] = b
    else:
        rec["note"] = "address in uninitialized tail (VirtualSize > SizeOfRawData); no raw bytes"
    anchors[name] = rec

# wrong-anchor +1/+2 search: use 8-byte window from target+1/+2, count in whole file
wrong = {}
for name, va in TARGETS.items():
    off, sec = va2off(va)
    if off is None: continue
    for shift in (1, 2):
        pat = data[off+shift:off+shift+8]
        cnt = 0; pos = 0
        while True:
            i = data.find(pat, pos)
            if i < 0: break
            cnt += 1; pos = i + 1
        wrong.setdefault(name, {})["plus%d" % shift] = {
            "pattern": pat.hex(), "file_hits": cnt
        }
# deadbeef negative control
dead = b"\xde\xad\xbe\xef"
dc = 0; pos = 0
while True:
    i = data.find(dead, pos)
    if i < 0: break
    dc += 1; pos = i + 1
wrong["global_deadbeef"] = {"file_hits": dc}

# ---------- capstone instances ----------
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False

def insn_json(insn):
    r = {"addr": "0x%08x" % insn.address, "bytes": insn.bytes.hex(),
         "mn": insn.mnemonic, "ops": insn.op_str}
    ods = []
    for op in insn.operands:
        d = {"type": {X86_OP_REG:"reg",X86_OP_IMM:"imm",X86_OP_MEM:"mem"}.get(op.type,str(op.type))}
        if op.type == X86_OP_REG: d["reg"] = insn.reg_name(op.reg)
        elif op.type == X86_OP_IMM: d["imm"] = "0x%x" % (op.imm & 0xffffffff)
        elif op.type == X86_OP_MEM:
            d["base"] = insn.reg_name(op.mem.base) if op.mem.base else None
            d["index"] = insn.reg_name(op.mem.index) if op.mem.index else None
            d["scale"] = op.mem.scale
            d["disp"] = "0x%x" % (op.mem.disp & 0xffffffff)
            d["seg"] = insn.reg_name(op.mem.segment) if op.mem.segment else None
        ods.append(d)
    r["operands"] = ods
    return r

def disasm_func(va, max_bytes=65536):
    off, sec = va2off(va)
    if off is None:
        return {"va":"0x%08x"%va,"error":"no raw bytes"}
    code = data[off:off+max_bytes]
    out = []; end = va
    for insn in md.disasm(code, va):
        out.append(insn); end = insn.address + insn.size
        if insn.mnemonic in ("ret","retf","iret") or insn.mnemonic.startswith("ret "):
            break
    return {"insns": out, "byte_span": end-va, "count": len(out)}

# ---------- 2. callee 0x6d3d10 ----------
cal = disasm_func(TARGETS["func_6d3d10"])
cal_ins = cal.get("insns", [])
cal_param_reads = []
cal_cmpjcc = []
cal_calls = []
cal_rets = []
for insn in cal_ins:
    txt = insn.op_str
    j = insn_json(insn)
    if re.search(r"\[ebp\s*\+\s*(0x8|0xc|0x10|8|12|16)\]", txt, re.I) or \
       re.search(r"\b(ecx|edx)\b", txt, re.I):
        if insn.address - TARGETS["func_6d3d10"] < 0x200 or "[ebp" in txt:
            cal_param_reads.append(j)
    if insn.mnemonic.startswith("cmp") or insn.mnemonic.startswith("test") or \
       insn.mnemonic.startswith("j") or insn.mnemonic in ("call",):
        if insn.mnemonic == "call":
            cal_calls.append(j)
        else:
            cal_cmpjcc.append(j)
    if insn.mnemonic.startswith("ret"):
        cal_rets.append(j)
cal_summary = {
    "va": "0x%08x" % TARGETS["func_6d3d10"],
    "byte_span": cal.get("byte_span"), "instruction_count": len(cal_ins),
    "cap_exceeded": cal.get("byte_span",0) > 8192,
    "param_reads": cal_param_reads,
    "cmp_test_jcc": cal_cmpjcc,
    "calls": cal_calls,
    "return_paths": cal_rets,
    "first_40": [insn_json(i) for i in cal_ins[:40]],
    "all_insns": [insn_json(i) for i in cal_ins],
}

# ---------- 3. caller 0x004f4480 ----------
caller = disasm_func(TARGETS["func_4f4480"])
c_ins = caller.get("insns", [])
push_sites = []
for idx, insn in enumerate(c_ins):
    if insn.mnemonic == "push":
        m = re.fullmatch(r"(0x)?([0-9a-fA-F]+)", insn.op_str.strip())
        if m:
            val = int(m.group(2), 16)
            if val in (0,1,2):
                lo = max(0, idx-15); hi = min(len(c_ins), idx+16)
                window = [insn_json(x) for x in c_ins[lo:hi]]
                # next call target within window
                nxt = None
                for x in c_ins[idx+1:idx+6]:
                    if x.mnemonic == "call":
                        nxt = "0x%08x" % int(re.search(r"0x[0-9a-fA-F]+", x.op_str).group(0),16) if re.search(r"0x[0-9a-fA-F]+", x.op_str) else x.op_str
                        break
                push_sites.append({
                    "push_va": "0x%08x" % insn.address, "value": val,
                    "next_call": nxt, "window": window,
                })
# global reads/writes in caller
caller_globals = []
for insn in c_ins:
    j = insn_json(insn)
    for op in insn.operands:
        if op.type == X86_OP_MEM:
            d = op.mem.disp & 0xffffffff
            if d in (0x88731c, 0x887324, 0x8872fc, 0x88732c):
                caller_globals.append({**j, "global": "0x%08x" % d,
                                       "dir": "write" if insn.mnemonic in ("mov","movzx","movsx","add","sub","or","and","xor","inc","dec") and insn.operands and insn.operands[0].type==X86_OP_MEM else "read_or_other"})
caller_summary = {
    "va": "0x%08x" % TARGETS["func_4f4480"],
    "byte_span": caller.get("byte_span"), "instruction_count": len(c_ins),
    "push_012_sites": push_sites,
    "global_refs": caller_globals,
    "all_insns": [insn_json(i) for i in c_ins],
}

# ---------- 4. globals mapping + raw ----------
globals_raw = {}
for name in ("g_88731c","g_887324","g_8872fc","g_88732c","vt_7e2104","vt_7e2070"):
    va = TARGETS[name]; off, sec = va2off(va)
    r = {"va":"0x%08x"%va, "section": sec["name"] if sec else None,
         "file_off": off, "has_raw": off is not None}
    if off is not None:
        b = data[off:off+16]
        r["hex16"] = b.hex()
        r["u32"] = "0x%08x" % struct.unpack_from("<I", b)[0]
        r["u64"] = "0x%016x" % struct.unpack_from("<Q", b)[0]
    else:
        r["note"] = "uninitialized tail: no raw bytes in file"
    globals_raw[name] = r

# ---------- function entry map ----------
entries = set()
# E8 call targets (scan .text file range)
e8_targets = {}
for i in range(TEXT_OFF, TEXT_OFF+TEXT_SZ-5):
    if data[i] == 0xE8:
        rel = struct.unpack_from("<i", data, i+1)[0]
        site = off2va(i)[0]
        if site is None: continue
        tgt = (site + 5 + rel) & 0xffffffff
        e8_targets.setdefault(tgt, []).append("0x%08x" % site)
        if TEXT_VA <= tgt < TEXT_VA+TEXT_SZ:
            entries.add(tgt)
# prologue scan
pos = TEXT_OFF
while True:
    i = data.find(b"\x55\x8b\xec", pos, TEXT_OFF+TEXT_SZ)
    if i < 0: break
    entries.add(off2va(i)[0]); pos = i+1
entries.add(EP); entries.add(TARGETS["func_4f4480"]); entries.add(TARGETS["func_6d3d10"])
sorted_entries = sorted(entries)
def containing(va):
    k = bisect.bisect_right(sorted_entries, va) - 1
    return "0x%08x" % sorted_entries[k] if k >= 0 else None

# ---------- 5. full .text lite scan -> refs ----------
REF_VAS = {0x88731c:"g_88731c",0x887324:"g_887324",0x8872fc:"g_8872fc",
           0x88732c:"g_88732c",0x7e2104:"vt_7e2104",0x7e2070:"vt_7e2070"}
hexpat = {("0x%08x"%v):v for v in REF_VAS}
hexpat.update({("0x%x"%v):v for v in REF_VAS})
cands = []
for cstart in range(0, TEXT_SZ, 65536):
    chunk = data[TEXT_OFF+cstart:TEXT_OFF+cstart+65536]
    bva = TEXT_VA + cstart
    for insn in mdl.disasm(chunk, bva):
        ops = insn.op_str
        for hx, tv in hexpat.items():
            if re.search(r"(?<![0-9a-fA-F])" + re.escape(hx) + r"(?![0-9a-fA-F])", ops, re.I):
                cands.append((insn.address, tv))
# detail verify
verified = {}
for addr, tv in cands:
    off, sec = va2off(addr)
    if off is None: continue
    got = False
    for insn in md.disasm(data[off:off+16], addr):
        if insn.address != addr: break
        for op in insn.operands:
            if op.type == X86_OP_IMM and (op.imm & 0xffffffff) == tv: got = True
            if op.type == X86_OP_MEM and (op.mem.disp & 0xffffffff) == tv: got = True
        j = insn_json(insn)
        break
    if not got: continue
    key = REF_VAS[tv]
    verified.setdefault(key, []).append({"site":"0x%08x"%addr,"func":containing(addr),
                                          "insn": j["mn"]+" "+j["ops"],
                                          "bytes": j["bytes"]})
for k in verified: verified[k].sort(key=lambda x:int(x["site"],16))

# ---------- 6. E8 inbound vs disasm_lite ----------
inbound = {}
for fn, va in (("func_4f4480",TARGETS["func_4f4480"]),("func_6d3d10",TARGETS["func_6d3d10"])):
    e8 = e8_targets.get(va, [])
    inbound[fn] = {"e8_rel32_sites": e8, "e8_count": len(e8)}
# disasm_lite call inbound (from full scan reconstructed quickly)
litecall = {"func_4f4480":[], "func_6d3d10":[]}
for cstart in range(0, TEXT_SZ, 65536):
    chunk = data[TEXT_OFF+cstart:TEXT_OFF+cstart+65536]
    bva = TEXT_VA+cstart
    for insn in mdl.disasm(chunk, bva):
        if insn.mnemonic == "call":
            m = re.fullmatch(r"0x([0-9a-fA-F]+)", insn.op_str.strip())
            if m:
                t = int(m.group(1),16)
                if t == TARGETS["func_4f4480"]: litecall["func_4f4480"].append("0x%08x"%insn.address)
                if t == TARGETS["func_6d3d10"]: litecall["func_6d3d10"].append("0x%08x"%insn.address)
for fn in litecall:
    inbound[fn]["disasm_lite_sites"] = litecall[fn]
    inbound[fn]["disasm_lite_count"] = len(litecall[fn])

# vtable paired writes
vtw = {}
for vk in ("vt_7e2104","vt_7e2070"):
    va = TARGETS[vk]
    writes = []
    for r in verified.get(vk, []):
        # heuristic: mov [va], reg / mov [va], imm => write
        if re.match(r"mov\s+\[", r["insn"], re.I):
            writes.append(r)
    vtw[vk] = {"write_sites": writes, "count": len(writes)}
# paired: same function writes both within 32 bytes
pair_funcs = set()
fmap = {}
for vk in ("vt_7e2104","vt_7e2070"):
    for r in vtw[vk]["write_sites"]:
        fmap.setdefault(r["func"], set()).add(vk)
pairs = {f:sorted(v) for f,v in fmap.items() if len(v)==2}
vtw["paired_functions"] = pairs

# ---------- 7. controls ----------
controls = {
    "positive": {
        "callee_insn_count": len(cal_ins),
        "caller_push012_count": len(push_sites),
        "global_ref_sites_total": sum(len(v) for k,v in verified.items() if k.startswith("g_")),
        "vtable_ref_sites_total": sum(len(v) for k,v in verified.items() if k.startswith("vt_")),
        "e8_inbound_total": sum(v["e8_count"] for v in inbound.values()),
    },
    "negative": {
        "wrong_anchor_plus1_total": sum(wrong[n]["plus%d"%s]["file_hits"] for n in wrong if n in TARGETS for s in (1,2) if "plus%d"%s in wrong[n]),
        "deadbeef_hits": dc,
    },
}

result = {
    "meta": {"sha256":sha, "size":len(data), "image_base":"0x%08x"%IB,
             "entry_point":"0x%08x"%EP, "sections":sections,
             "capstone":"5.0.7","pefile":"2024.8.26"},
    "anchors":anchors,
    "negative_controls":wrong,
    "callee_6d3d10":cal_summary,
    "caller_4f4480":caller_summary,
    "globals_raw":globals_raw,
    "xrefs_verified":verified,
    "inbound":inbound,
    "vtable_writes":vtw,
    "controls":controls,
}
with open(os.path.join(OUT,"raw_results.json"),"w") as f:
    json.dump(result,f,indent=2,ensure_ascii=False)

# compact stdout summary
out = {
    "sha256":sha, "size":len(data), "image_base":"0x%08x"%IB,
    "anchors":{k:{"va":v["va"],"section":v["section"],"off":v["file_off"],
                  "hex16":v.get("hex16"),"first4":v.get("first4")} for k,v in anchors.items()},
    "negative":wrong,
    "callee":{"insn_count":len(cal_ins),"span":cal.get("byte_span"),
              "param_reads":len(cal_param_reads),"cmp_test_jcc":len(cal_cmpjcc),
              "calls":len(cal_calls),"rets":len(cal_rets),
              "param_read_list":cal_param_reads[:20],
              "cmpjcc_list":cal_cmpjcc[:40],"call_list":cal_calls[:40]},
    "caller":{"insn_count":len(c_ins),"span":caller.get("byte_span"),
              "push_sites":[{"va":p["push_va"],"value":p["value"],"next_call":p["next_call"]} for p in push_sites],
              "global_refs":caller_globals},
    "globals_raw":globals_raw,
    "xref_counts":{k:len(v) for k,v in verified.items()},
    "xref_funcs":{k:sorted(set(r["func"] for r in v)) for k,v in verified.items()},
    "inbound":inbound,
    "vtable_pairs":pairs,
    "controls":controls,
}
print(json.dumps(out,indent=2,ensure_ascii=False))
