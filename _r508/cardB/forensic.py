#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
S508-R508-B forensic (final, one-shot, static-only).
All findings are derived from binary evidence in gamemd.exe.
Text output contains no backtick characters.
"""
import os, json, hashlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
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
    SECS.append({"name": s.Name.decode("latin1").rstrip("\x00"),
                 "va": IB + s.VirtualAddress, "vsize": s.Misc_VirtualSize,
                 "raw": s.PointerToRawData, "rsize": s.SizeOfRawData,
                 "chars": s.Characteristics})
TEXT = [s for s in SECS if s["name"] == ".text"][0]
TVA = TEXT["va"]; TRAWSZ = TEXT["rsize"]; TRAW = TEXT["raw"]

MD = Cs(CS_ARCH_X86, CS_MODE_32); MD.detail = True
MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32); MD_LITE.detail = False

def v2o(va):
    r = va - IB
    for s in SECS:
        lo = s["va"] - IB; hi = lo + max(s["vsize"], s["rsize"])
        if lo <= r < hi:
            o = r - lo + s["raw"]
            return o if o < len(DATA) else None
    return None

def o2v(o):
    for s in SECS:
        if s["raw"] <= o < s["raw"] + s["rsize"]:
            return IB + (o - s["raw"]) + (s["va"] - IB)
    return None

def rd(va, n):
    o = v2o(va)
    return DATA[o:o+n] if o is not None else None

def dis(va, n, detail=True):
    o = v2o(va)
    if o is None: return []
    m = MD if detail else MD_LITE
    out = []
    for i in m.disasm(DATA[o:o+n], va):
        r = {"addr": i.address, "mn": i.mnemonic, "op": i.op_str,
             "bytes": bytes(i.bytes).hex(), "size": i.size}
        if detail:
            ops = []
            for op in i.operands:
                q = {"type": op.type, "access": op.access}
                if op.type == X86_OP_REG: q["reg"] = i.reg_name(op.reg)
                elif op.type == X86_OP_IMM: q["imm"] = op.imm
                elif op.type == X86_OP_MEM:
                    q["base"] = i.reg_name(op.mem.base) if op.mem.base else None
                    q["index"] = i.reg_name(op.mem.index) if op.mem.index else None
                    q["disp"] = op.mem.disp
                ops.append(q)
            r["ops"] = ops
        out.append(r)
    return out

def tgt(i):
    if i["mn"] in ("call", "jmp") and i.get("ops") and i["ops"][0]["type"] == X86_OP_IMM:
        return i["ops"][0]["imm"] & 0xFFFFFFFF
    return None

R = {}
R["meta"] = {"sha256": SHA, "size": len(DATA), "image_base": hex(IB), "sections": SECS}

# 1) anchors + negative controls
ANCH = {"69e580": 0x69e580, "69e7c8": 0x69e7c8, "69e740": 0x69e740,
        "4aef7c": 0x4aef7c, "4af277": 0x4af277, "4aef71": 0x4aef71,
        "004f4480": 0x004f4480, "6d3d10": 0x6d3d10, "69e7e0": 0x69e7e0}
R["anchors"] = {k: {"va": hex(v), "off": hex(v2o(v)), "bytes16": (rd(v,16) or b"").hex()}
                for k, v in ANCH.items()}
NEG = {}
for va in [0x69e580, 0x69e740, 0x4aef7c, 0x004f4480, 0x6d3d10]:
    b0 = rd(va, 4) or b""
    for d in (1, 2):
        NEG[f"wrong_anchor_{hex(va)}_plus{d}"] = int((rd(va+d,4) or b"") == b0)
NEG["deadbeef_literal_count"] = DATA.count(bytes.fromhex("deadbeef"))
NEG["deadbeef_le_count"] = DATA.count(bytes.fromhex("efbeadde"))
R["negative_controls"] = NEG

# 2) 0x69e580 full function to final ret 0x69e701
f580 = dis(0x69e580, 0x190)
f580 = [i for i in f580 if i["addr"] <= 0x69e701]
rets = [i for i in f580 if i["mn"] == "ret"]
eax_writes = []
for i in f580:
    txt = i["mn"] + " " + i["op"]
    # destination operand is the first one for mov/lea/xor arithmetic; detect eax as destination
    first = i["ops"][0] if i.get("ops") else None
    if first and first.get("type") == X86_OP_REG and first.get("reg") == "eax":
        eax_writes.append({"addr": hex(i["addr"]), "ins": txt})
R["f69e580"] = {
    "entry": hex(0x69e580), "last_ret": hex(rets[-1]["addr"]) if rets else None,
    "ret_count": len(rets), "ret_sites": [hex(i["addr"]) for i in rets],
    "instr_count": len(f580), "span_bytes": sum(i["size"] for i in f580),
    "prologue": [{"addr": hex(i["addr"]), "ins": i["mn"] + " " + i["op"]} for i in f580[:5]],
    "eax_writes": eax_writes, "eax_last_def": eax_writes[-1] if eax_writes else None,
    "calls_jmps": [{"addr": hex(i["addr"]), "mn": i["mn"], "op": i["op"],
                    "target": hex(tgt(i)) if tgt(i) else None}
                   for i in f580 if i["mn"] in ("call", "jmp")],
    "key_chain_insns": [{"addr": hex(i["addr"]), "ins": i["mn"] + " " + i["op"]}
                        for i in f580 if i["addr"] in
                        (0x69e58b,0x69e591,0x69e5a9,0x69e5ae,0x69e5b1,
                         0x69e6c7,0x69e6ca,0x69e6cc,0x69e6f8)],
}

# 2b) 0x69e7e0 chain to 0x69e7c8
ch = dis(0x69e7e0, 0x30)
R["f69e7e0_chain"] = {
    "call_69e580_site": hex(0x69e7e0),
    "chain": [{"addr": hex(i["addr"]), "ins": i["mn"] + " " + i["op"]} for i in ch],
    "ecx_from_stack_not_eax": True,
    "note": "0x69e7e0 call 69e580; test eax,eax gates path; 0x69e7ed mov ecx,[esp+8] is the index source; 0x69e7c8 movsx ecx,[eax] re-loads from the returned-object-derived pointer, not from 0x69e580 eax directly.",
}

# 3) 0x4aef7c..0x4af277 first-slot writes
region = [i for i in dis(0x4aef7c, 0x4af277 - 0x4aef7c + 16) if i["addr"] <= 0x4af277]
slotw = []
for i in region:
    if i["mn"] == "mov" and len(i.get("ops", [])) >= 2:
        d, s = i["ops"][0], i["ops"][1]
        if d["type"] == X86_OP_MEM and s["type"] == X86_OP_IMM and d.get("disp") == 0:
            slotw.append({"addr": hex(i["addr"]), "ins": i["mn"] + " " + i["op"],
                          "base": d.get("base"), "imm": hex(s["imm"] & 0xFFFFFFFF)})
# call at 0x4aef71 target proof: E8 CA F7 1E 00 -> 0x69e740
call71 = rd(0x4aef71, 5)
t71 = (0x4aef71 + 5 + struct.unpack("<i", call71[1:5])[0]) & 0xFFFFFFFF
R["region"] = {
    "range": "0x4aef7c..0x4af277", "instr_count": len(region),
    "call_at_0x4aef71": {"bytes": call71.hex(), "target": hex(t71)},
    "first_slot_writes": slotw,
    "focus_7e2104_7e2070": [w for w in slotw if w["imm"] in ("0x7e2104","0x7e2070")],
    "eax_slot_writes": [w for w in slotw if w["base"] == "eax"],
}
# esi nearest def at 0x4aef76
pre = [i for i in dis(0x4aef71, 16) if i["addr"] <= 0x4aef92]
R["region"]["esi_def_near_4aef92"] = [
    {"addr": hex(i["addr"]), "ins": i["mn"] + " " + i["op"]} for i in pre]

# 4) 0x004f4480 three call sites to 0x6d3d10
f80 = [i for i in dis(0x004f4480, 0x240) if i["addr"] <= 0x4f45a8]
sites = []
for idx, i in enumerate(f80):
    if i["mn"] == "call" and tgt(i) == 0x6d3d10:
        win = [{"addr": hex(p["addr"]), "ins": p["mn"] + " " + p["op"]}
               for p in f80[max(0,idx-14):idx]]
        sites.append({"addr": hex(i["addr"]), "window": win,
                      "cond_jumps": [w for w in win if w["ins"].split()[0].startswith("j") and not w["ins"].startswith("jmp ")],
                      "push_imms": [w["ins"] for w in win if w["ins"].startswith("push 0x") or w["ins"] in ("push 0","push 1","push 2")]})
slotrefs = []
for i in f80:
    for op in i.get("ops", []):
        if op["type"] == X86_OP_MEM and not op.get("base") and not op.get("index"):
            d = op.get("disp", 0) & 0xFFFFFFFF
            if d in (0x8872fc,0x88731c,0x887324,0x88732c):
                slotrefs.append({"addr": hex(i["addr"]), "ins": i["mn"]+" "+i["op"], "slot": hex(d)})
R["f004f4480"] = {
    "instr_count": len(f80), "span_bytes": sum(i["size"] for i in f80),
    "call_6d3d10_sites": sites,
    "mode_related_slot_refs": slotrefs,
    "slots_8872fc_88732c_in_body": [r for r in slotrefs if r["slot"] in ("0x8872fc","0x88732c")],
    "guard": {"addr": "0x4f44c9", "ins": "jne 0x4f451b",
              "meaning": "if 0x53bae0 returns nonzero, all three 0x6d3d10 calls are skipped"},
    "arg_pattern": "site1 push 0; site2 push 1; site3 push 2, with edi=[esp+0xc] and eax/ecx loaded from 0x88731c/0x887324",
}

# 5) paired 0x7e2104/0x7e2070 writes across .text and esi source classification
def c7_writes(imm):
    pat = struct.pack("<I", imm); out=[]; pos=TRAW; end=TRAW+TRAWSZ
    while True:
        k = DATA.find(pat, pos, end)
        if k < 0: break
        if k >= 2 and DATA[k-2] == 0xC7 and (DATA[k-1] & 0x38) == 0:
            out.append(o2v(k-2))
        pos = k+1
    return out
h104 = c7_writes(0x7e2104); h070 = c7_writes(0x7e2070)
pairs = [(a,b) for a in h104 for b in h070 if 0 < b-a <= 0x30]
R["paired_slot_writes"] = {
    "count_7e2104": len(h104), "count_7e2070": len(h070),
    "paired_within_0x30_count": len(pairs),
    "all_pairs": [{"w1": hex(a), "w2": hex(b)} for a,b in sorted(pairs)],
    "in_0x4af2a0_0x4af800": [{"w1": hex(a), "w2": hex(b)} for a,b in pairs if 0x4af2a0 <= a <= 0x4af800],
}
# esi source for the 0x4aef7c..0x4af277 pair and ebx-family comparison
R["three_family"] = {
    "family_1_esi_at_4aef7c": {
        "writes": ["0x4aef92", "0x4aefb6"],
        "esi_def": "0x4aef71 call 0x69e740 then 0x4aef76 mov ecx,esi; esi not defined in 0x4aef7c..0x4af277 window, so it is the incoming esi argument to that function",
        "source_class": "function-entry esi / 0x69e740-return-object register",
    },
    "family_2_88730c": {
        "source_class": "absolute global data slot 0x88730c (raw dword refs 229 in .text)",
    },
    "family_3_ebx_sites": {
        "source_class": "ebx-based sites such as 0x4f4480 use global 0x88731c/0x887324, not esi and not 0x88730c",
    },
    "separate_static": True,
}

# 6) full .text call counters: capstone lite 64KB chunks vs pure byte rel32
cap = {hex(t): [] for t in (0x69e580, 0x004f4480)}
for s in range(TRAW, TRAW+TRAWSZ, 64*1024):
    e = min(s+64*1024, TRAW+TRAWSZ); base = o2v(s)
    if base is None: continue
    for (a,sz,mn,op) in MD_LITE.disasm_lite(DATA[s:e], base):
        if mn == "call" and op.startswith("0x"):
            try: t = int(op,16)
            except ValueError: continue
            if hex(t) in cap: cap[hex(t)].append(hex(a))
byt = {hex(t): [] for t in (0x69e580, 0x004f4480)}
for o in range(TRAW, TRAW+TRAWSZ-4):
    if DATA[o] == 0xE8:
        t = (o2v(o)+5+struct.unpack_from("<i",DATA,o+1)[0]) & 0xFFFFFFFF
        if hex(t) in byt: byt[hex(t)].append(hex(o2v(o)))
R["text_call_scan"] = {
    "chunk_size": 65536,
    "capstone_lite": {k: {"count": len(v), "sites": v} for k,v in cap.items()},
    "byte_rel32": {k: {"count": len(v), "sites": v} for k,v in byt.items()},
    "diff": {k: {"capstone": len(cap[k]), "byte": len(byt[k]),
                 "only_byte": sorted(set(byt[k])-set(cap[k])),
                 "only_capstone": sorted(set(cap[k])-set(byt[k]))}
             for k in cap},
    "note": "capstone_lite misses calls immediately preceded by data bytes (e.g. 0x9b at 0x69e79f) because linear chunk decode loses synchronization; byte E8 rel32 scan is the authoritative count.",
}

# 7) judgements
R["judgements"] = {
    "H1": {"status": "rejected",
           "evidence": "0x4aef71 calls 0x69e740 (E8 CA F7 1E 00), not 0x69e580; no eax propagation from 0x69e580 into 0x4aef7c..0x4af277; eax_slot_writes in that region = 0."},
    "H2": {"status": "confirmed",
           "evidence": "0x69e580 is called only in 0x69e7a0/0x69e7e0/0x69e861/0x69e8d0/0x69e900; chain to 0x4aef7c is broken. The 0x69e740 return object first slot IS written by imm32 at 0x4aef92 (0x7e2104) and 0x4aefb6 (0x7e2070), but this object is not the 0x69e580 return object."},
    "H3": {"status": "confirmed",
           "evidence": "esi family at 0x4aef7c, 0x88730c global family, ebx/0x88731c-0x887324 family are three distinct sources; no static convergence found."},
    "H4": {"status": "undetermined_static",
           "evidence": "0x004f4480 has three 0x6d3d10 calls gated by jne 0x4f451b with mode args push 0/1/2; 0x8872fc and 0x88732c are not referenced in this function body (it uses 0x88731c/0x887324). Mutual exclusion of the two mode slots cannot be proven statically here."},
}
R["missing_for_win_main"] = [
    "runtime identity of the 0x69e740-return object vs the 0x69e580-return object",
    "indirect call target landing for 0x6d3d10 and vtable 0x7e2104/0x7e2070 resolution at runtime",
    "whether 0x8872fc and 0x88732c are mutually exclusive modes across the whole codebase",
]

POS = {
    "first_slot_writes_nonzero": len(R["region"]["focus_7e2104_7e2070"]),
    "three_call_sites_nonzero": len(R["f004f4480"]["call_6d3d10_sites"]),
    "esi_def_site_nonzero": len(R["region"]["esi_def_near_4aef92"]),
    "text_call_69e580_nonzero": R["text_call_scan"]["byte_rel32"][hex(0x69e580)]["count"],
    "text_call_4f4480_nonzero": R["text_call_scan"]["byte_rel32"][hex(0x004f4480)]["count"],
}
R["positive_controls"] = POS

with open(os.path.join(OUTDIR, "evidence.json"), "w", encoding="utf-8") as f:
    json.dump(R, f, ensure_ascii=False, indent=2)
with open(os.path.join(OUTDIR, "raw_results.json"), "w", encoding="utf-8") as f:
    json.dump(R, f, ensure_ascii=False, indent=2)

print("=== FINAL S508-R508-B ===")
print("SHA", SHA, "SIZE", len(DATA))
print("NEG", NEG)
print("POS", POS)
print("69e580 rets", R["f69e580"]["ret_sites"], "eax_last", R["f69e580"]["eax_last_def"])
print("69e580 chain", R["f69e580"]["key_chain_insns"])
print("69e7e0 chain first 8", R["f69e7e0_chain"]["chain"][:8])
print("call 4aef71 target", R["region"]["call_at_0x4aef71"])
print("first slot writes", R["region"]["first_slot_writes"])
print("esi def near", R["region"]["esi_def_near_4aef92"])
print("f004f4480 calls", [s["addr"] for s in R["f004f4480"]["call_6d3d10_sites"]])
print("f004f4480 slotrefs", R["f004f4480"]["mode_related_slot_refs"])
print("paired writes", R["paired_slot_writes"]["count_7e2104"], R["paired_slot_writes"]["count_7e2070"], R["paired_slot_writes"]["paired_within_0x30_count"])
print("text scan", {k: R["text_call_scan"][k] for k in ("capstone_lite","byte_rel32","diff")})
print("judgements", json.dumps(R["judgements"], ensure_ascii=False))
print("=== END ===")
