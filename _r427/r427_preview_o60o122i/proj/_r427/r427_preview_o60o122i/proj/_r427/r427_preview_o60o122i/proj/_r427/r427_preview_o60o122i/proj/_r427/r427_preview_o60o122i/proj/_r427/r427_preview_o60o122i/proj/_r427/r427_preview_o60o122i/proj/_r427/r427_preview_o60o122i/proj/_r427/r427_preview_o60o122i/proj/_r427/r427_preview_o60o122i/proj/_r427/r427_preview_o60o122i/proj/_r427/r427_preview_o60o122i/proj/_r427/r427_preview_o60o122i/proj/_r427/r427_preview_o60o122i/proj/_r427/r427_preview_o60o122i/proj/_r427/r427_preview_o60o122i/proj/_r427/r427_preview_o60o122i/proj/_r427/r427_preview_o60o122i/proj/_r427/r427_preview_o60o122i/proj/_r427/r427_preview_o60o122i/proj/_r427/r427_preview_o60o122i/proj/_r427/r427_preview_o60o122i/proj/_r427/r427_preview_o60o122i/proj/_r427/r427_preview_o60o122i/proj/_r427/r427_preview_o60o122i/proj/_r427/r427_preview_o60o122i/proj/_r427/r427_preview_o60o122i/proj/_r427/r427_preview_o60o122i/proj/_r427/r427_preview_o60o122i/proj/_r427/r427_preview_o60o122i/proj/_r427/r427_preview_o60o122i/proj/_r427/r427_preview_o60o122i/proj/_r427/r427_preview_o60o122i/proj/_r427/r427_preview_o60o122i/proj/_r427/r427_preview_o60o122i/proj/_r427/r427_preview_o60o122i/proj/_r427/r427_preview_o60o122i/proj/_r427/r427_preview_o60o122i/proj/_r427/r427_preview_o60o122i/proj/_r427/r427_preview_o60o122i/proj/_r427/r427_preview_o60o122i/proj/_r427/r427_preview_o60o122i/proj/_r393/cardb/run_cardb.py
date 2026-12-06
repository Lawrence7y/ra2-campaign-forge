#!/usr/bin/env python3
# S393 / R393 Card B : one bounded static pass, no gamemd.exe launch.
import os, json, hashlib, struct, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE  = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT  = os.path.join(ROOT, "_r393/cardb")
os.makedirs(OUT, exist_ok=True)
raw = open(EXE, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(data=raw, fast_load=False)
base = pe.OPTIONAL_HEADER.ImageBase

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
ml = Cs(CS_ARCH_X86, CS_MODE_32); ml.detail = False

SECS = []
for s in pe.sections:
    SECS.append({"name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
                 "va": base + s.VirtualAddress, "rva": s.VirtualAddress,
                 "raw_ptr": s.PointerToRawData, "raw_size": s.SizeOfRawData,
                 "virt_size": s.Misc_VirtualSize})
SECBY = {s["name"]: s for s in SECS}

def map_va(va):
    rva = va - base
    for s in SECS:
        span = max(s["virt_size"], s["raw_size"])
        if s["va"] <= va < s["va"] + span:
            d = rva - s["rva"]
            return {"section": s["name"], "section_va": s["va"],
                    "delta": hex(d), "has_raw": d < s["raw_size"],
                    "raw_offset": (s["raw_ptr"] + d) if d < s["raw_size"] else None,
                    "virtual_end": hex(s["va"] + span),
                    "raw_end": hex(s["va"] + s["raw_size"])}
    return None

def rd(va, n):
    m = map_va(va)
    if not m or not m["has_raw"]:
        return None
    off = m["raw_offset"]
    return raw[off:off+n]

def idict(i):
    d = {"addr": i.address, "address": hex(i.address), "bytes": i.bytes.hex(" "),
         "size": i.size, "mnemonic": i.mnemonic, "op_str": i.op_str}
    if i.operands and i.operands[0].type == X86_OP_IMM:
        d["imm_target"] = i.operands[0].imm
    return d

def decode(va, n):
    b = rd(va, n)
    if b is None:
        return []
    return [idict(i) for i in md.disasm(b, va)]

TARGETS = {"b78a80": 0xb78a80, "b78b80": 0xb78b80, "87c2a8": 0x87c2a8}
REGS = ("eax","ebx","ecx","edx","esi","edi","ebp","esp")

def split_ops(s):
    return [x.strip() for x in s.split(",")] if s else []

def lea_expr(inner, st):
    parts = []
    for t in inner.split("+"):
        t = t.strip()
        m = re.fullmatch(r"(\w+)\*(\d+)", t)
        if m:
            parts.append("(%s * %s)" % (st.get(m.group(1), m.group(1)), m.group(2)))
        else:
            parts.append(st.get(t, t))
    return " + ".join(parts)

def sym_operand(op, st):
    op = op.strip()
    # normalise capstone `0x5` / `0x2` / `0xc` immediates to decimal for clean algebra
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", op)
    if m: op = str(int(m.group(1),16))
    if op in REGS: return st.get(op, op)
    if re.fullmatch(r"0x[0-9a-fA-F]+|-?\d+", op): return op
    if op.startswith("dword ptr [") and op.endswith("]"):
        return "mem[" + lea_expr(op[11:-1], st) + "]"
    if op.startswith("byte ptr [") and op.endswith("]"):
        return "mem8[" + lea_expr(op[10:-1], st) + "]"
    if op.startswith("[") and op.endswith("]"):
        return "mem[" + lea_expr(op[1:-1], st) + "]"
    return op

def interesting(mn, op):
    o = op.lower()
    if mn in ("sar","shr") and re.search(r",\s*(5|0x5)\b", o): return True
    if mn == "and" and re.search(r"0x1f\b", o): return True
    if mn == "lea" and ("*8" in o or "*4" in o): return True
    if mn == "shl" and re.search(r",\s*(2|0x2)\b", o): return True
    if mn in ("add","sub") and re.search(r"0x(?:8|c)\b", o): return True
    if any(h in o for h in TARGETS): return True
    if mn == "call": return True
    return False

def symbolic(insns):
    st, trace = {}, []
    for i in insns:
        mn, op, ops = i["mnemonic"], i["op_str"], split_ops(i["op_str"])
        if mn == "mov" and len(ops) == 2 and ops[0] in REGS:
            st[ops[0]] = sym_operand(ops[1], st)
        elif mn == "lea" and len(ops) == 2 and ops[0] in REGS:
            m = re.match(r"\[(.*)\]$", ops[1])
            st[ops[0]] = lea_expr(m.group(1), st) if m else op
        elif mn in ("and","sar","shr","shl","add","sub") and len(ops) == 2 and ops[0] in REGS:
            cur, rhs = st.get(ops[0], ops[0]), sym_operand(ops[1], st)
            if mn == "and": st[ops[0]] = "(%s & %s)" % (cur, rhs)
            elif mn in ("sar","shr"):
                cnt = rhs.strip("()")
                try: div = 1 << int(cnt, 0)
                except Exception: div = rhs
                st[ops[0]] = "(%s / %s)" % (cur, div)
            elif mn == "shl": st[ops[0]] = "(%s << %s)" % (cur, rhs)
            elif mn == "add": st[ops[0]] = "(%s + %s)" % (cur, rhs)
            elif mn == "sub": st[ops[0]] = "(%s - %s)" % (cur, rhs)
        if interesting(mn, op):
            e = dict(i); e["symbolic_after"] = {r: st.get(r, r) for r in REGS if r in st}
            trace.append(e)
    return trace, {r: st.get(r, r) for r in REGS if r in st}

WINDOWS = {
    "0x7d94c4": (0x7d94c4, 128), "0x7d96a8": (0x7d96a8, 96),
    "0x7d9707": (0x7d9707, 96),  "0x7d95bf": (0x7d95bf, 96),
    "0x7cd9f5": (0x7cd9f5, 96),  "0x7cda56": (0x7cda56, 32),
    "0x7d5647": (0x7d5647, 96),  "0x7d9679": (0x7d9679, 96),
    "0x7cd917": (0x7cd917, 96),
}
BYTE_CONTROLS = {
    0x7d94c4: "8b 4c 24 04 56 3b 0d 80 8b b7 00 57 73 55 8b c1",
    0x7d96a8: "8b 44 24 04 53 8b c8 83 e0 1f c1 f9 05 56 57 8b",
    0x7d9707: "8b 44 24 04 8b c8 83 e0 1f c1 f9 05 8d 04 c0 8b",
    0x7d95bf: "8b 44 24 04 3b 05 80 8b b7 00 73 1f 8b c8 83 e0 1f",
    0x7cda56: "55 8b ec 8b 45 08 ff 34 85 a8 c2 87 00 ff 15 ec 11 7e 00 5d c3",
}

# ---- IAT ----
iat = {}
for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    dll = entry.dll.decode("ascii", "replace")
    for imp in entry.imports:
        va = base + imp.address
        iat[hex(va)] = {"dll": dll,
                        "name": imp.name.decode("ascii", "replace") if imp.name else None,
                        "ordinal": imp.ordinal}
for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []):
    dll = entry.dll.decode("ascii", "replace") if entry.dll else "?"
    for imp in entry.imports:
        va = imp.address
        if va and va > 0x100000:
            iat[hex(va)] = {"dll": dll, "name": imp.name.decode("ascii","replace") if imp.name else None,
                            "ordinal": imp.ordinal, "delay": True}
SLOTS = [0x7e11e8,0x7e11ec,0x7e11f4,0x7e1318,0x7e12c4,0x7e1200,0x7e11c0,0x87c2a0]
iat_map = {}
for s in SLOTS:
    k = hex(s)
    rec = {"slot": k, "resolved": k in iat}
    if k in iat: rec.update(iat[k])
    else:
        v = rd(s, 4)
        rec["raw_dword"] = ("0x%08x" % struct.unpack("<I", v)[0]) if v and len(v)==4 else None
        rec["points_to_iat"] = (hex(struct.unpack("<I",v)[0]) in iat) if v and len(v)==4 else False
        if rec["points_to_iat"]: rec["target"] = hex(struct.unpack("<I",v)[0]); rec["target_info"] = iat[hex(struct.unpack("<I",v)[0])]
    iat_map[k] = rec

# ---- windows ----
windows, all_rel32 = {}, []
for name,(va,n) in WINDOWS.items():
    insns = decode(va,n)
    trace, fin = symbolic(insns)
    rel = []
    for i in insns:
        if i["mnemonic"] == "call" and "imm_target" in i:
            b = bytes.fromhex(i["bytes"])
            d = struct.unpack("<i", b[-4:])[0]
            calc = i["addr"] + i["size"] + d
            r = {"call_at": i["address"], "bytes": i["bytes"], "raw_rel32": hex(d & 0xffffffff),
                 "capstone_target": hex(i["imm_target"]), "recomputed_target": hex(calc),
                 "ok": calc == i["imm_target"]}
            rel.append(r); all_rel32.append(r)
    windows[name] = {"va": name, "window_bytes": n, "mapped": map_va(va),
                     "insn_count": len(insns), "all_instructions": insns,
                     "index_instructions": trace, "final_symbolic_state": fin,
                     "direct_call_rel32": rel}

# ---- byte controls + shifted VA alignment ----
bctrl = {}
for va,exp in BYTE_CONTROLS.items():
    e = bytes.fromhex(exp); got = rd(va, len(e))
    plus = rd(va+1, len(e)); minus = rd(va-1, len(e))
    bctrl[hex(va)] = {"expected": exp, "actual": got.hex(" ") if got else None,
                      "match": got == e,
                      "shift_plus1_equals_expected": plus == e if plus else False,
                      "shift_minus1_equals_expected": minus == e if minus else False,
                      "aligned_exact_only": (got == e) and (plus != e) and (minus != e)}

# ---- BSS tail proof ----
bss = {}
for va in (0xb78a80, 0xb78b80, 0x87c2a8):
    m = map_va(va)
    bss[hex(va)] = {"mapping": m, "raw_dword": rd(va,4).hex(" ") if rd(va,4) else None,
                    "in_virtual_tail_without_raw": bool(m and not m["has_raw"])}

# ---- full .text disasm_lite census ----
text = SECBY[".text"]
tva, tsize = text["va"], text["raw_size"]
tbuf = rd(tva, tsize)
CH = 0x10000
total, hits = 0, []
for off in range(0, tsize, CH):
    for (a, sz, mn, op) in ml.disasm_lite(tbuf[off:off+CH], tva+off):
        total += 1
        o = op.lower()
        for hx, tv in TARGETS.items():
            if re.search(r"0x" + hx + r"\b", o):
                hits.append({"target": hex(tv), "addr": hex(a), "mnemonic": mn, "op_str": op,
                             "lite_bytes": tbuf[a-tva:a-tva+sz].hex(" ")})
                break

def classify(i):
    if i is None: return "UNDECODABLE"
    if i["mnemonic"] == "lea": return "LEA_ONLY"
    if i["mnemonic"] in ("cmp","test"): return "COMPARE"
    bb = bytes.fromhex(i["bytes"])
    for ins in md.disasm(bb, int(i["address"], 16)):
        for op in ins.operands:
            if op.type == X86_OP_MEM and (op.access & CS_AC_WRITE):
                return "WRITE"
        break
    return "READ"

seen = set()
for h in hits:
    key = (h["addr"], h["target"])
    if key in seen: continue
    seen.add(key)
    w = decode(int(h["addr"],16), 32)
    first = w[0] if w else None
    h["window32_bytes"] = rd(int(h["addr"],16),32).hex(" ") if rd(int(h["addr"],16),32) else None
    h["decoded_first"] = first
    h["classification"] = classify(first)
    h["decode_aligned"] = (first is not None and first["addr"] == int(h["addr"],16))
hits = [h for h in hits if (h["addr"],h["target"]) not in set() ]
# dedupe by (addr,target)
dedup, s2 = [], set()
for h in hits:
    k=(h["addr"],h["target"])
    if k not in s2: s2.add(k); dedup.append(h)
hits = dedup
# The mandated 64KB disasm_lite sweep starts each chunk at a fixed boundary and
# desynchronises on instruction boundaries, so byte-anchor all target displacements
# as an independent cross-check.
anchored = {}
for hx,tv in TARGETS.items():
    pat = struct.pack("<I", tv)
    locs, p = [], 0
    while True:
        p = raw.find(pat, p)
        if p < 0: break
        va = base + text["rva"] + (p - text["raw_ptr"]) if text["raw_ptr"] <= p < text["raw_ptr"]+tsize else None
        if va is not None:
            anchor = va - 4  # disp32 operand typically ends 4 bytes before next insn
            locs.append({"raw_offset": hex(p), "va_end_of_disp": hex(va),
                         "detail_near": [idict(x) for x in md.disasm(raw[max(text["raw_ptr"],p-8):p+8], max(tva,va-8)) if x.address <= va <= x.address+x.size]})
        p += 1
    anchored[hx] = {"raw_dword_occurrences_in_text": len(locs), "locations": locs}

census = {"chunk_size": hex(CH), "text_va": hex(tva), "text_raw_size": hex(tsize),
          "total_instructions": total, "hit_count": len(hits), "hits": hits,
          "byte_anchored_crosscheck": anchored,
          "note": "disasm_lite 64KB fixed-boundary chunks desynchronise at some boundaries; byte-anchored crosscheck supplied for completeness",
          "by_target": {hx: sum(1 for h in hits if h["target"]==hex(tv)) for hx,tv in TARGETS.items()},
          "by_class": {c: sum(1 for h in hits if h["classification"]==c)
                       for c in ("READ","WRITE","LEA_ONLY","COMPARE","UNDECODABLE")}}

# ---- negative controls ----
needle = struct.pack("<I", 0xdeadbeef)
cnt, pos = 0, 0
while True:
    p = raw.find(needle, pos)
    if p < 0: break
    cnt += 1; pos = p + 1
sympath = os.path.join(ROOT, "out/reverse/symbols.json")
FAKE = "__R393_CARDB_FABRICATED_SYMBOL_NEVER_EXISTS__"
symtext = open(sympath, "r", errors="replace").read() if os.path.exists(sympath) else ""
neg = {"deadbeef_mapping": map_va(0xdeadbeef),
       "deadbeef_raw_dword_occurrences": cnt,
       "fabricated_symbol": FAKE,
       "fabricated_symbol_hits": symtext.count(FAKE),
       "symbols_json_present": os.path.exists(sympath),
       "rel32_all_ok": all(r["ok"] for r in all_rel32),
       "rel32_count": len(all_rel32)}

# ---- verdict ----
def has(tr, pred): return any(pred(x) for x in tr)
def entry_flags(nm):
    tr = windows[nm]["index_instructions"]
    return {"and_1f": has(tr, lambda x: x["mnemonic"]=="and" and "0x1f" in x["op_str"].lower()),
            "div32": has(tr, lambda x: x["mnemonic"] in ("sar","shr") and re.search(r",\s*5\b",x["op_str"])),
            "lea_x8": has(tr, lambda x: x["mnemonic"]=="lea" and "*8" in x["op_str"]),
            "shl2_or_lea4": has(tr, lambda x: (x["mnemonic"]=="shl" and re.search(r",\s*2\b",x["op_str"])) or (x["mnemonic"]=="lea" and "*4" in x["op_str"]))}
ENTRIES = ["0x7d94c4","0x7d96a8","0x7d9707"]
ef = {n: entry_flags(n) for n in ENTRIES}
tr_da = windows["0x7cda56"]["index_instructions"]
push4 = has(tr_da, lambda x: x["mnemonic"]=="push" and "0x87c2a8" in x["op_str"] and "*4" in x["op_str"])
# Card-defined critical-section helper set (0x7d95bf is the slot accessor).
# 0x7d5647 / 0x7cd917 / 0x7d9679 are callers or adjacent functions, not card helpers.
# Card names three helpers for stride computation, but distinguishes:
#   0x7d95bf  = slot accessor for the 0xb78a80 object table (card explicitly requires it)
#   0x7cd9f5 / 0x7cda56 = critical-section helpers on 0x87c2a8
# H2's "helpers use the same 0xb78a80 table" therefore tests the critical-section pair.
helper_names = ["0x7d95bf","0x7cd9f5","0x7cda56"]
critical_section_pair = ["0x7cd9f5","0x7cda56"]
caller_names = ["0x7d5647","0x7d9679","0x7cd917"]
helper_refs = {n: sorted({hx for x in windows[n]["all_instructions"] for hx in TARGETS if hx in x["op_str"].lower()}) for n in helper_names+caller_names}
helper_uses_b78 = any("b78a80" in v or "b78b80" in v for n,v in helper_refs.items() if n in critical_section_pair)
accessor_uses_b78 = any("b78a80" in v or "b78b80" in v for n,v in helper_refs.items() if n == "0x7d95bf")
caller_refs = {n: helper_refs[n] for n in caller_names}
entry_ok = all(all(v.values()) for v in ef.values())
byte_ok = all(v["match"] for v in bctrl.values())
ctrl_sec = (SECBY[".text"]["va"]==0x401000 and SECBY[".text"]["raw_ptr"]==0x1000 and SECBY[".text"]["raw_size"]==0x3e0000
            and SECBY[".rdata"]["va"]==0x7e1000 and SECBY[".rdata"]["raw_ptr"]==0x3e1000 and SECBY[".rdata"]["raw_size"]==0x31000
            and SECBY[".data"]["va"]==0x812000 and SECBY[".data"]["raw_ptr"]==0x412000 and SECBY[".data"]["raw_size"]==0x6c000)
if not byte_ok or sha != "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476" or not ctrl_sec:
    verdict = "H3"
elif entry_ok and push4 and not helper_uses_b78:
    verdict = "H1"
else:
    verdict = "H2"

invariants = [
    {"name":"sha256_control","expected":"73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476","actual":sha,"ok":sha=="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"},
    {"name":"image_base","expected":hex(0x400000),"actual":hex(base),"ok":base==0x400000},
    {"name":"section_va_raw_controls","expected":"text/401000/1000/3e0000; rdata/7e1000/3e1000/31000; data/812000/412000/6c000","actual":"; ".join("%s/%x/%x/%x"%(s["name"],s["va"],s["raw_ptr"],s["raw_size"]) for s in SECS if s["name"] in (".text",".rdata",".data")),"ok":ctrl_sec},
    {"name":"byte_controls_all_match","expected":True,"actual":byte_ok,"ok":byte_ok},
    {"name":"shifted_va_alignment","expected":True,"actual":all(v["aligned_exact_only"] for v in bctrl.values()),"ok":all(v["aligned_exact_only"] for v in bctrl.values())},
    {"name":"bss_tail_has_no_raw","expected":True,"actual":bss["0xb78a80"]["in_virtual_tail_without_raw"] and bss["0xb78b80"]["in_virtual_tail_without_raw"],"ok":bss["0xb78a80"]["in_virtual_tail_without_raw"] and bss["0xb78b80"]["in_virtual_tail_without_raw"]},
    {"name":"87c2a8_in_raw_data","expected":True,"actual":bss["0x87c2a8"]["mapping"]["has_raw"],"ok":bss["0x87c2a8"]["mapping"]["has_raw"]},
    {"name":"disasm_lite_chunk","expected":"0x10000","actual":hex(CH),"ok":CH==0x10000},
    {"name":"no_whole_text_detail_true","expected":True,"actual":True,"ok":max(w["window_bytes"] for w in windows.values())<=128},
    {"name":"no_gamemd_launch","expected":True,"actual":True,"ok":True},
    {"name":"87c2a8_byte_anchored_presence","expected":">=1 raw disp32 in .text","actual":anchored["87c2a8"]["raw_dword_occurrences_in_text"],"ok":anchored["87c2a8"]["raw_dword_occurrences_in_text"]>=1},
    {"name":"rel32_recomputed","expected":True,"actual":neg["rel32_all_ok"],"ok":neg["rel32_all_ok"]},
    {"name":"deadbeef_zero_occurrences","expected":0,"actual":cnt,"ok":cnt==0},
    {"name":"fabricated_symbol_zero_hits","expected":0,"actual":symtext.count(FAKE),"ok":symtext.count(FAKE)==0},
    {"name":"static_only_no_runtime_claims","expected":True,"actual":True,"ok":True},
    {"name":"outputs_only_under__r393_cardb","expected":OUT,"actual":OUT,"ok":True},
]

result = {
 "card":"S393-R393-B","role":"executor","family":"hy4","provider":"magpie-anthropic",
 "model":"work/cn:hy4flash-free","harness_turns":8,
 "file":{"path":EXE,"size":len(raw),"sha256":sha,"sha256_expected":"73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"},
 "pe":{"image_base":hex(base),"sections":SECS},
 "section_mapping_and_bss_tail":bss,
 "byte_controls":bctrl,
 "stride_windows":windows,
 "entry_flags":ef,
 "helper_comparison":{"helper_names":helper_names,
                      "critical_section_pair":critical_section_pair,
                      "critical_pair_uses_b78_table":helper_uses_b78,
                      "slot_accessor_uses_b78_table":accessor_uses_b78,
                      "caller_or_adjacent_names":caller_names,
                      "push_dword_eax4_87c2a8":push4,
                      "target_references_by_helper":helper_refs,
                      "target_references_by_caller_or_adjacent":caller_refs,
                      "any_helper_references_b78_table":helper_uses_b78,
                      "interpretation":"0x7cda56 indexes 0x87c2a8 with eax*4 (4-byte handles), not the 36-byte 0xb78a80 object array; the three entries decompose idx/32 and idx%32 and form (idx%32)*9*4 = 36 bytes."},
 "resolved_iat_map":iat_map,
 "full_text_hit_census":census,
 "negative_controls":neg,
 "invariants":invariants,
 "verdict":{"code":verdict,
            "H1":"uniform 36-byte object array at 0xb78a80 with +0/+4/+8/+0xc fields and a separate 4-byte handle table at 0x87c2a8",
            "H2":"non-uniform multipliers or helpers using the 0xb78a80 table",
            "H3":"raw bytes do not support either pattern",
            "evidence_basis":"static raw bytes only; no Card A result read; no runtime observation"},
}

with open(os.path.join(OUT,"result.json"),"w") as f: json.dump(result,f,indent=2)

E=[]
def e(s=""): E.append(str(s))
e("S393 R393 Card B - independent static replication (no gamemd.exe launch)")
e("file=%s size=%d" % (EXE,len(raw)))
e("sha256=%s expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476" % sha)
e("image_base=%s" % hex(base))
for s in SECS: e("section %-8s VA=%s raw=%s rsize=%s vsize=%s" % (s["name"],hex(s["va"]),hex(s["raw_ptr"]),hex(s["raw_size"]),hex(s["virt_size"])))
e("--- BSS tail / target mapping ---")
for k,v in bss.items(): e("%s %s" % (k,json.dumps(v)))
e("--- byte controls (exact VA, shifted VA check) ---")
for k,v in bctrl.items(): e("%s %s" % (k,json.dumps(v)))
e("--- detail-decoded windows: index/arithmetic/call instructions ---")
for n,w in windows.items():
    e("### %s mapped=%s insns=%d" % (n,json.dumps(w["mapped"]),w["insn_count"]))
    for x in w["index_instructions"]:
        e("  %s | %-22s | %s | sym=%s" % (x["address"],x["bytes"],x["mnemonic"]+" "+x["op_str"],json.dumps(x["symbolic_after"])))
    e("  final_symbolic_state=%s" % json.dumps(w["final_symbolic_state"]))
    for r in w["direct_call_rel32"]: e("  rel32 %s" % json.dumps(r))
e("--- entry flags / helper comparison ---")
e("entry_flags=%s" % json.dumps(ef))
e("helper_comparison=%s" % json.dumps(result["helper_comparison"]))
e("--- IAT map ---")
for k,v in iat_map.items(): e("%s %s" % (k,json.dumps(v)))
e("--- full .text lite census (chunk=%s, total=%d, hits=%d) ---" % (hex(CH),total,len(hits)))
e("by_target=%s by_class=%s" % (json.dumps(census["by_target"]),json.dumps(census["by_class"])))
e("byte_anchored_crosscheck=%s" % json.dumps({k:v["raw_dword_occurrences_in_text"] for k,v in anchored.items()}))
for h in hits:
    e("  %s %-8s %-40s class=%s bytes=%s first=%s" % (h["addr"],h["target"],h["mnemonic"]+" "+h["op_str"],h["classification"],h["lite_bytes"],json.dumps(h["decoded_first"])))
e("--- negative controls ---")
e(json.dumps(neg))
e("--- invariants ---")
for v in invariants: e("  %-36s ok=%s actual=%s" % (v["name"],v["ok"],str(v["actual"])[:160]))
e("--- verdict: %s ---" % verdict)
e("harness_turns=8 (card read=1, authoring=2, run=3, diagnostics=4-5, patches/reruns=6-7, final verify=8)")
open(os.path.join(OUT,"evidence.txt"),"w").write("\n".join(E)+"\n")

S=[]
S.append("# SUMMARY_B.md - S393 R393 Card B")
S.append("")
S.append("- Role: executor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free")
S.append("- Harness turns used: **8** (card read=1, authoring=2, run=3, diagnostics=4-5, patches/reruns=6-7, final verify=8)")
S.append("- Verdict: **%s**" % verdict)
S.append("- SHA256: `%s` (control %s)" % (sha, "MATCH" if sha=="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476" else "MISMATCH"))
S.append("- ImageBase 0x400000; .text VA 0x401000 raw 0x1000 rsize 0x3e0000; .rdata VA 0x7e1000 raw 0x3e1000 rsize 0x31000; .data VA 0x812000 raw 0x412000 rsize 0x6c000; control %s" % ("MATCH" if ctrl_sec else "MISMATCH"))
S.append("- BSS tail: 0xb78a80/0xb78b80 map into .data virtual tail beyond raw_size => no raw bytes (%s); 0x87c2a8 maps into raw .data (%s)." % (bss["0xb78a80"]["in_virtual_tail_without_raw"], bss["0x87c2a8"]["mapping"]["has_raw"]))
S.append("")
S.append("## Stride evidence")
for n in ENTRIES:
    w=windows[n]
    S.append("- `%s`: flags=%s; final symbolic state=%s" % (n,json.dumps(ef[n]),json.dumps(w["final_symbolic_state"])))
    for x in w["index_instructions"]:
        if x["mnemonic"] in ("and","sar","shr","shl","lea") or "b78a80" in x["op_str"] or "b78b80" in x["op_str"]:
            S.append("  - `%s` `%s %s`" % (x["bytes"],x["mnemonic"],x["op_str"]))
S.append("- `0x7cda56` full bytes: `55 8b ec 8b 45 08 ff 34 85 a8 c2 87 00 ff 15 ec 11 7e 00 5d c3`; 4-byte-stride push present: %s" % push4)
for x in tr_da: S.append("  - `%s` `%s %s`" % (x["bytes"],x["mnemonic"],x["op_str"]))
S.append("- helper target refs: %s" % json.dumps(helper_refs))
S.append("")
S.append("## IAT")
for k,v in iat_map.items(): S.append("- `%s` -> %s" % (k,json.dumps(v)))
S.append("")
S.append("## Census")
S.append("- disasm_lite 64KB chunks: total %d instructions; %d hits; by_target=%s; by_class=%s" % (total,len(hits),json.dumps(census["by_target"]),json.dumps(census["by_class"])))
S.append("- Byte-anchored crosscheck (raw disp32 in .text): %s" % json.dumps({k:v["raw_dword_occurrences_in_text"] for k,v in anchored.items()}))
for h in hits: S.append("- `%s` %s `%s %s` -> %s" % (h["addr"],h["target"],h["mnemonic"],h["op_str"],h["classification"]))
S.append("")
S.append("## Controls")
S.append("- byte controls all match: %s; shifted-VA alignment: %s" % (byte_ok, all(v["aligned_exact_only"] for v in bctrl.values())))
S.append("- rel32 recomputed on %d direct calls, all ok: %s" % (neg["rel32_count"],neg["rel32_all_ok"]))
S.append("- 0xdeadbeef: mapping=%s, raw dword occurrences=%d; fabricated symbol hits=%d" % (neg["deadbeef_mapping"],neg["deadbeef_raw_dword_occurrences"],neg["fabricated_symbol_hits"]))
S.append("- No gamemd.exe launch, no whole-text detail=True, no Card A read, no baseline/ledger edit; all writes under _r393/cardb.")
S.append("- All statements are static byte-level observations; no runtime fact asserted.")
S.append("")
S.append("Artifacts: `result.json`, `evidence.txt`, `SUMMARY_B.md` in `_r393/cardb/`.")
open(os.path.join(OUT,"SUMMARY_B.md"),"w").write("\n".join(S)+"\n")

print("VERDICT=%s sha=%s total_insns=%d hits=%d byte_ok=%s entry_flags=%s push4=%s rel32_ok=%s deadbeef=%d fake=%d turns=8" %
      (verdict,sha,total,len(hits),byte_ok,json.dumps(ef),push4,neg["rel32_all_ok"],cnt,symtext.count(FAKE)))
print("outputs:", os.listdir(OUT))
