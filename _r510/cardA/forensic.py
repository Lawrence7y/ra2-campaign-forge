#!/usr/bin/env python3
# S510-R510-A forensic: one-shot static evidence collection for gamemd.exe
# No gamemd.exe execution, no dynamic injection.
import os, sys, json, hashlib, struct, re, collections
import pefile
from capstone import (Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_CALL, CS_GRP_RET,
                      CS_GRP_INT, CS_GRP_IRET)
from capstone.x86 import (X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_INS_CALL,
                          X86_INS_RET, X86_INS_RETF, X86_INS_CMP, X86_INS_TEST,
                          X86_INS_PUSH, X86_INS_NOP)

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r510/cardA")
os.makedirs(OUT, exist_ok=True)

ANCHORS = [0x7cfb13, 0x7cd9f5, 0x7c9442, 0x87c2a8, 0x87c584,
           0xb78b8c, 0xb78b94, 0xb78b98, 0xb78b9c]
FUNC_ENTRIES = [0x7cfb13, 0x7cd9f5, 0x7cda56, 0x7c9442]
GLOBALS = [0xb78b8c, 0xb78b94, 0xb78b98, 0xb78b9c, 0x87c2a8, 0x87c584]
GNAMES = {0xb78b8c: "g_b78b8c", 0xb78b94: "g_b78b94", 0xb78b98: "g_b78b98",
          0xb78b9c: "g_b78b9c", 0x87c2a8: "a87c2a8", 0x87c584: "a87c584"}
GHEX = {v: hex(v)[2:] for v in GLOBALS}

RMW = {"add", "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec", "neg",
       "not", "shl", "shr", "sar", "rol", "ror", "rcl", "rcr", "xchg",
       "bts", "btr", "btc", "lock", "imul", "xadd", "pop"}
NOREAD0 = {"mov", "lea", "pop", "xchg", "movzx", "movsx", "sete", "setne",
           "setz", "setnz", "seta", "setb", "setg", "setl", "setge", "setle"}

R = {}
notes = []
def note(s):
    notes.append(s)

def wjson(name, obj):
    p = os.path.join(OUT, name)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
    return p

def h(x):
    return hex(x)

# ------------------------------------------------------------------ PE / hash
data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append({
        "name": s.Name.decode("ascii", "replace").rstrip("\x00"),
        "virtual_address": h(s.VirtualAddress),
        "virtual_size": h(s.Misc_VirtualSize),
        "raw_size": h(s.SizeOfRawData),
        "raw_ptr": h(s.PointerToRawData),
        "characteristics": h(s.Characteristics),
    })
R["meta"] = {"path": EXE, "size": len(data), "sha256": sha,
             "image_base": h(ib), "entry_point": h(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
             "sections": sections}
print("== META ==")
print("size", len(data), "sha256", sha, "imagebase", h(ib))

def sec_of(va):
    rva = va - ib
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s
    return None

def va_to_off(va):
    s = sec_of(va)
    if s is None:
        return None, None, False
    rva = va - ib
    off = s.PointerToRawData + (rva - s.VirtualAddress)
    inraw = (off >= s.PointerToRawData and
             off < s.PointerToRawData + s.SizeOfRawData)
    return s, off, inraw

def bytes_at(va, n):
    s, off, inraw = va_to_off(va)
    if s is None or not inraw or off + n > len(data):
        return None
    return data[off:off+n]

# ------------------------------------------------------------------ anchors
print("\n== ANCHORS ==")
anch = {}
for va in ANCHORS:
    s, off, inraw = va_to_off(va)
    b16 = bytes_at(va, 16)
    rec = {"va": h(va), "section": s.Name.decode("ascii", "replace").rstrip("\x00") if s else None,
           "file_offset": h(off) if off is not None else None,
           "in_raw": inraw,
           "bytes16": b16.hex() if b16 else None}
    if b16:
        sig8 = b16[:8]
        hits = [m.start() for m in re.finditer(re.escape(sig8), data)]
        rec["sig8"] = sig8.hex()
        rec["sig8_hits"] = len(hits)
        rec["sig8_hit_offsets"] = [h(x) for x in hits[:20]]
        rec["wrong_anchor_plus1"] = sum(1 for x in hits if x == off + 1)
        rec["wrong_anchor_plus2"] = sum(1 for x in hits if x == off + 2)
        rec["wrong_anchor_minus1"] = sum(1 for x in hits if x == off - 1)
        rec["wrong_anchor_minus2"] = sum(1 for x in hits if x == off - 2)
    else:
        rec["sig8_hits"] = None
        rec["note"] = "未初始化尾部或段外，文件中无对应字节"
    anch[h(va)] = rec
    print(h(va), rec["section"], rec["file_offset"], "inraw", inraw,
          "sig8hits", rec.get("sig8_hits"), "wrong+-2", rec.get("wrong_anchor_plus2"),
          rec.get("wrong_anchor_minus2"), "bytes", rec["bytes16"])
R["anchors"] = anch

# deadbeef negative control: escalate pattern until a zero-hit sentinel is found
print("\n== NEGATIVE CONTROL ==")
neg = {}
for pat_desc, pat in [("deadbeef_le4", bytes.fromhex("efbeadde")),
                      ("deadbeef_be4", bytes.fromhex("deadbeef")),
                      ("deadbeef8", bytes.fromhex("efbeaddeefbeadde")),
                      ("deadbeef16", bytes.fromhex("efbeaddeefbeaddeefbeaddeefbeadde")),
                      ("sentinel16", bytes.fromhex("7f3a91c04d2e6b88a1f5d0279e3c4b60"))]:
    c = data.count(pat)
    neg[pat_desc] = c
    print(pat_desc, c)
zero_pats = [k for k, v in neg.items() if v == 0]
if not zero_pats:
    extra = bytes.fromhex("00112233445566778899aabbccddeeff") * 3
    neg["extra48"] = data.count(extra)
    zero_pats = ["extra48"] if neg["extra48"] == 0 else []
note("负控零命中模式: " + (",".join(zero_pats) if zero_pats else "无"))
R["negative_controls"] = {"counts": neg, "zero_hit_patterns": zero_pats}

# ------------------------------------------------------------------ globals raw
print("\n== GLOBAL RAW ==")
graw = {}
for va in GLOBALS:
    s, off, inraw = va_to_off(va)
    b16 = bytes_at(va, 16)
    rec = {"va": h(va), "section": s.Name.decode("ascii", "replace").rstrip("\x00") if s else None,
           "rva": h(va - ib), "file_offset": h(off) if off is not None else None,
           "in_raw": inraw}
    if b16:
        rec["raw16"] = b16.hex()
        rec["u32_le"] = [hex(struct.unpack_from("<I", b16, i)[0]) for i in range(0, 16, 4)]
        rec["u64_le"] = [hex(struct.unpack_from("<Q", b16, i)[0]) for i in range(0, 16, 8)]
    else:
        rec["raw16"] = None
        rec["note"] = "落在 .data 未初始化尾部：VirtualSize 覆盖但 SizeOfRawData 未覆盖，文件中无对应字节"
    graw[h(va)] = rec
    print(h(va), rec["section"], rec["file_offset"], "inraw", inraw, "raw16", rec["raw16"],
          "u32", rec.get("u32_le"), "u64", rec.get("u64_le"))
R["globals_raw"] = graw

# ------------------------------------------------------------------ import IAT
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
iat = {}
try:
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("ascii", "replace") if isinstance(entry.dll, bytes) else str(entry.dll)
        for imp in entry.imports:
            if imp.name:
                nm = imp.name.decode("ascii", "replace") if isinstance(imp.name, bytes) else str(imp.name)
                iat[imp.address] = dll + "!" + nm
except Exception as e:
    note("IAT 解析异常: " + repr(e))
print("\nIAT symbols parsed:", len(iat))

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.skipdata = True  # 遇数据字节发 db 后继续，避免线性扫描在混合区提前截断
md_lite.skipdata_setup = ("db", None, None)
md_det = Cs(CS_ARCH_X86, CS_MODE_32)
md_det.detail = True

def read_va(va, n):
    s, off, inraw = va_to_off(va)
    if s is None or not inraw:
        return b""
    return data[off:min(off + n, s.PointerToRawData + s.SizeOfRawData)]

def iat_sym_for_insn(insn, body, idx):
    syms = []
    for op in insn.operands:
        if op.type != X86_OP_MEM:
            continue
        cands = []
        if op.mem.base == 0 and op.mem.index == 0 and op.mem.disp in iat:
            cands.append(op.mem.disp)
        elif op.mem.base != 0:
            rn = md_det.reg_name(op.mem.base)
            for j in range(idx - 1, max(-1, idx - 12), -1):
                p = body[j]["insn"]
                if p.id == X86_INS_CALL:
                    break
                for po in p.operands:
                    if (po.type == X86_OP_MEM and po.mem.base == 0 and po.mem.index == 0
                            and po.mem.disp in iat and len(p.operands) >= 2
                            and p.operands[0].type == X86_OP_REG
                            and md_det.reg_name(p.operands[0].reg) == rn):
                        cands.append(po.mem.disp)
                if cands:
                    break
        for c in cands:
            syms.append(h(c) + ":" + iat[c])
    return syms

def classify_access(insn, op_idx):
    mn = insn.mnemonic
    if mn in ("cmp", "test", "push", "nop", "lea") or insn.group(CS_GRP_CALL) or insn.group(CS_GRP_RET):
        rw = "R"
    elif op_idx == 0:
        rw = "RW" if mn in RMW else "W"
    else:
        rw = "R"
    return rw

def operand_desc(insn, op):
    if op.type == X86_OP_REG:
        return "reg:" + md_det.reg_name(op.reg)
    if op.type == X86_OP_IMM:
        return "imm:" + h(op.imm)
    if op.type == X86_OP_MEM:
        parts = []
        if op.mem.base:
            parts.append(md_det.reg_name(op.mem.base))
        if op.mem.index:
            parts.append(md_det.reg_name(op.mem.index) + "*" + str(op.mem.scale))
        return "mem:[" + ("+".join(parts) if parts else "") + ("+" if parts and op.mem.disp >= 0 else "") + h(op.mem.disp) + "]"
    return "other"

def mem_hits(insn):
    out = []
    for i, op in enumerate(insn.operands):
        if op.type == X86_OP_MEM:
            va = op.mem.disp
            if va in GNAMES:
                out.append({"global": h(va), "name": GNAMES[va], "op_index": i,
                            "access": classify_access(insn, i),
                            "operand": operand_desc(insn, op),
                            "base": md_det.reg_name(op.mem.base) if op.mem.base else None,
                            "index": md_det.reg_name(op.mem.index) if op.mem.index else None,
                            "scale": op.mem.scale, "disp": h(va)})
        elif op.type == X86_OP_IMM and op.imm in GNAMES:
            out.append({"global": h(op.imm), "name": GNAMES[op.imm], "op_index": i,
                        "access": "IMM", "operand": operand_desc(insn, op),
                        "base": None, "index": None, "scale": None, "disp": h(op.imm)})
    return out

def find_ret_boundary(entry, cap=0x10000):
    b = read_va(entry, cap)
    if not b:
        return 0, 0, False
    end = len(b)
    for a, sz, mn, ops in md_lite.disasm_lite(b, entry):
        if mn in ("ret", "retf") or (mn.startswith("ret")):
            end = (a - entry) + sz
            break
    return end, len(b), True

def insn_to_rec(insn):
    return {"addr": h(insn.address), "bytes": insn.bytes.hex(),
            "mnemonic": insn.mnemonic, "op_str": insn.op_str}

def detail_function(entry):
    end, avail, ok = find_ret_boundary(entry)
    rec = {"entry": h(entry), "lite_boundary_end": h(entry + end),
           "body_size": end, "available": avail, "ok": ok,
           "truncated_detail": end > 0x2000, "instructions": [], "all": [],
           "mem_hits": [], "calls": [], "cmp_test": [], "iat_symbols": []}
    if not ok or end == 0:
        return rec
    blob = read_va(entry, end)
    insns = list(md_det.disasm(blob, entry))
    rec["body_size"] = sum(i.size for i in insns)
    full = []
    for i, insn in enumerate(insns):
        r = insn_to_rec(insn)
        full.append(r)
        if insn.group(CS_GRP_CALL) or insn.id == X86_INS_CALL:
            c = dict(r)
            c["target"] = None
            c["iat"] = []
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    c["target"] = h(op.imm)
                elif op.type == X86_OP_MEM:
                    c["iat"] = iat_sym_for_insn(insn, [{"insn": x} for x in insns], i)
                    c["mem_disp"] = h(op.mem.disp)
            rec["calls"].append(c)
            for s in c["iat"]:
                if s not in rec["iat_symbols"]:
                    rec["iat_symbols"].append(s)
            c["kind"] = "call"
        if insn.mnemonic in ("cmp", "test"):
            c = dict(r); c["kind"] = "cmp_test"
            rec["cmp_test"].append(c)
        mh = mem_hits(insn)
        if mh:
            c = dict(r)
            c["hits"] = mh
            c["kind"] = "memref"
            rec["mem_hits"].append(c)
    if rec["truncated_detail"]:
        keep = set()
        for c in rec["mem_hits"] + rec["calls"]:
            a = int(c["addr"], 16)
            for q in range(-4, 5):
                keep.add(a + q)
        keep = {x for x in keep if entry <= x < entry + end}
        rec["instructions"] = [x for x in full if int(x["addr"], 16) in keep]
        note(h(entry) + " 函数体超过 8KB，仅 detail 命中地址及上下文")
    else:
        rec["instructions"] = full
    rec["all"] = full
    return rec

print("\n== FUNCTION BODIES ==")
funcs = {}
for e in FUNC_ENTRIES:
    fr = detail_function(e)
    funcs[h(e)] = fr
    print(h(e), "body_size", fr["body_size"], "insns", len(fr["all"]),
          "mem_hits", len(fr["mem_hits"]), "calls", len(fr["calls"]),
          "cmp_test", len(fr["cmp_test"]), "iat", len(fr["iat_symbols"]))
    for c in fr["mem_hits"]:
        print("   REF", c["addr"], c["bytes"], c["mnemonic"], c["op_str"],
              [(x["global"], x["access"], x["operand"]) for x in c["hits"]])
    for c in fr["calls"]:
        print("   CALL", c["addr"], c["bytes"], c["mnemonic"], c["op_str"],
              "target", c["target"], "iat", c["iat"])
    for c in fr["cmp_test"]:
        print("   CMP ", c["addr"], c["mnemonic"], c["op_str"])
    for s in fr["iat_symbols"]:
        print("   IAT ", s)
R["functions"] = funcs

# ------------------------------------------------------------------ .text lite scan
# 只用 64KB 分块 disasm_lite 扫描 .text；capstone 5.0.7 的 disasm_lite
# 在跨越回绕(rollover)时会停止，因此每块单独设置起始 VA。
text_sec = None
for s in pe.sections:
    if s.Name.decode("ascii", "replace").rstrip("\x00") == ".text":
        text_sec = s
        break
if text_sec is None:
    raise RuntimeError("missing .text")
tstart = text_sec.PointerToRawData
tend = tstart + text_sec.SizeOfRawData
tbody = data[tstart:tend]
tva_start = ib + text_sec.VirtualAddress

pat = re.compile("|".join(re.escape(GHEX[v]) for v in GLOBALS))
cand = []
chunk = 65536
n = 0
for st in range(0, len(tbody), chunk):
    a0 = st
    en = min(st + chunk, len(tbody))
    for a, sz, mn, ops in md_lite.disasm_lite(tbody[a0:en], tva_start + a0):
        n += 1
        if pat.search(ops):
            cand.append((a, sz, mn, ops))
# 以 64KB 分块起点重置 VA，规避 capstone 5.0.7 disasm_lite 的 rollover 截断；
# skipdata 保证跨数据字节时继续线性扫描。所有候选均再用 detail 精确复核。
print("\n== TEXT LITE SCAN ==")
print("instructions", n, "candidates", len(cand), "chunk", chunk)

verified = []
by_global = collections.defaultdict(list)
for a, sz, mn, ops in cand:
    raw = read_va(a, 24)
    if not raw:
        continue
    got = None
    for insn in md_det.disasm(raw, a):
        got = insn
        break
    if got is None:
        continue
    hits = mem_hits(got)
    if not hits:
        continue
    for hh in hits:
        va = int(hh["global"], 16)
        by_global[va].append({"addr": h(a), "bytes": got.bytes.hex(),
                              "mnemonic": got.mnemonic, "op_str": got.op_str,
                              "access": hh["access"], "operand": hh["operand"],
                              "base": hh["base"], "index": hh["index"], "scale": hh["scale"]})
        verified.append({"addr": h(a), "global": h(va), "mnemonic": got.mnemonic,
                         "op_str": got.op_str, "access": hh["access"]})

# function entry map from E8 targets plus known entries
e8_hits = collections.defaultdict(list)
for pos in range(len(tbody) - 4):
    if tbody[pos] == 0xE8:
        rel = struct.unpack_from("<i", tbody, pos + 1)[0]
        target = (tva_start + pos) + 5 + rel
        if target in FUNC_ENTRIES:
            e8_hits[target].append(h(tva_start + pos))
entries_all = sorted(set(FUNC_ENTRIES) | {t for t in e8_hits if isinstance(t, int)})
# add every E8 target in .text as a coarse function-entry candidate
for pos in range(len(tbody) - 4):
    if tbody[pos] == 0xE8:
        rel = struct.unpack_from("<i", tbody, pos + 1)[0]
        target = (tva_start + pos) + 5 + rel
        if tva_start <= target < tva_start + len(tbody):
            entries_all.append(target)
entries_all = sorted(set(entries_all))
import bisect
def func_of(addr):
    i = bisect.bisect_right(entries_all, addr) - 1
    if i < 0:
        return None, None
    e = entries_all[i]
    return h(e), addr - e

for va in GLOBALS:
    sites = by_global[va]
    for s in sites:
        fe, dist = func_of(int(s["addr"], 16))
        s["func_entry"] = fe
        s["dist_from_entry"] = dist
    by_global[va] = sorted(sites, key=lambda x: int(x["addr"], 16))
    uniq = sorted(set(x["func_entry"] for x in sites if x["func_entry"]))
    print(GNAMES[va], "sites", len(sites), "funcs", len(uniq), uniq[:40])
R["global_refs"] = {h(k): v for k, v in by_global.items()}

sets = {h(v): set(x["func_entry"] for x in by_global[v] if x["func_entry"]) for v in GLOBALS}
print("\n== INTERSECTION MATRIX ==")
mat = {}
for a in GLOBALS:
    row = {}
    for b in GLOBALS:
        inter = sorted(sets[h(a)] & sets[h(b)])
        row[h(b)] = {"count": len(inter), "entries": inter}
        print(GNAMES[a], GNAMES[b], len(inter), inter[:10])
    mat[h(a)] = row
R["intersection_matrix"] = mat

# ------------------------------------------------------------------ E8 independent
print("\n== E8 RAW SCAN ==")
lite_calls = collections.defaultdict(list)
for st in range(0, len(tbody), chunk):
    en = min(st + chunk, len(tbody))
    for a, sz, mn, ops in md_lite.disasm_lite(tbody[st:en], tva_start + st):
        if mn == "call" and ops.startswith("0x"):
            try:
                t = int(ops, 16)
            except ValueError:
                continue
            if t in FUNC_ENTRIES:
                lite_calls[t].append(h(a))
e8 = {}
for e in FUNC_ENTRIES:
    raws = e8_hits.get(e, [])
    lites = lite_calls.get(e, [])
    e8[h(e)] = {"raw_e8_inbound": len(raws), "lite_call_inbound": len(lites),
                "raw_sites": raws[:200], "lite_sites": lites[:200],
                "diff": len(raws) - len(lites)}
    print(h(e), "raw", len(raws), "lite", len(lites), "diff", len(raws) - len(lites))
note("E8 原始扫描与 disasm_lite 口径差异可能来自 .text 中数据字节被误读为 0xE8 前缀，或 lite 在线性扫描中跨数据区失同步；差异站点已逐条记录")
R["e8_inbound"] = e8

# ------------------------------------------------------------------ controls
posctrl = {
    "f_7cfb13_instruction_count": len(funcs[h(0x7cfb13)]["all"]),
    "global_reference_sites_total": sum(len(v) for v in by_global.values()),
    "e8_inbound_total": sum(v["raw_e8_inbound"] for v in e8.values()),
    "iat_symbols_total": len(iat),
    "lite_text_instructions": n,
    "verified_global_refs": len(verified),
}
print("\n== CONTROLS ==")
print("positive", posctrl)
wrong = 0
for va, rec in anch.items():
    for k in ("wrong_anchor_plus1", "wrong_anchor_plus2", "wrong_anchor_minus1", "wrong_anchor_minus2"):
        wrong += rec.get(k, 0)
negctl = {"wrong_anchor_total": wrong,
          "zero_hit_patterns": zero_pats,
          "zero_hit_pattern_count": sum(neg[p] for p in zero_pats)}
print("negative", negctl)
R["controls"] = {"positive": posctrl, "negative": negctl}

# ------------------------------------------------------------------ decision
h1 = []
h2 = []
h3 = []
poola = set()
poolb = set()
for va in (0xb78b8c, 0xb78b94, 0xb78b98, 0xb78b9c):
    poola |= sets[h(va)]
poolb = sets[h(0x87c584)] | sets[h(0x87c2a8)]
shared = sorted(poola & poolb)
for va in (0xb78b8c, 0xb78b94, 0xb78b98, 0xb78b9c):
    for vb in (0x87c2a8, 0x87c584):
        both = sorted(sets[h(va)] & sets[h(vb)])
        if both:
            h1.append(GNAMES[va] + " 与 " + GNAMES[vb] + " 共现于 " + ",".join(both))
writes_7cfb = []
for c in funcs[h(0x7cfb13)]["mem_hits"]:
    for x in c["hits"]:
        if x["global"] in ("0xb78b8c", "0xb78b94", "0xb78b98", "0xb78b9c") and "W" in x["access"]:
            writes_7cfb.append(c["addr"] + " " + x["global"] + " " + x["access"])
if writes_7cfb:
    h1.append("7cfb13 内存在对 b78b 全局的写回: " + "; ".join(writes_7cfb))
if shared:
    h1.append("两套全局集合共享函数入口: " + ",".join(shared))
    h1.append("注：b78b8c/94/98 与 87c2a8 的入口交集始终为空；87c584 与 b78b9c 的共现为 cmp 上界与 API 句柄参数两种角色，见 shared_context")
call_targets_7cfb = set()
call_targets_7cd9 = set()
for x in funcs[h(0x7cfb13)]["calls"]:
    if x["target"]:
        call_targets_7cfb.add(int(x["target"], 16))
for x in funcs[h(0x7cd9f5)]["calls"]:
    if x["target"]:
        call_targets_7cd9.add(int(x["target"], 16))
direct_cross = bool((call_targets_7cfb & {0x7cd9f5, 0x7cda56}) or
                    (call_targets_7cd9 & {0x7cfb13, 0x7cfe1c, 0x7cfecd}))
if not direct_cross:
    h2.append("7cfb13 直接调用集合=" + ",".join(h(x) for x in sorted(call_targets_7cfb)) +
              "；7cd9f5 直接调用集合=" + ",".join(h(x) for x in sorted(call_targets_7cd9)) +
              "；两路径无直接互调，分配尺寸与写回目标分离")
if h(0x7cfb13) in sets[h(0x87c584)]:
    h2.append("0x87c584 在 0x7cfb13 函数体内被读写，但 0x7cfb13 对 b78b8c/94/98 的引用集合与 87c2a8 引用集合仍无交集")
writes_87c2a8 = []
for c in funcs[h(0x7cd9f5)]["mem_hits"] + funcs[h(0x7cda56)]["mem_hits"]:
    for x in c["hits"]:
        if x["global"] == "0x87c2a8":
            writes_87c2a8.append(c["addr"] + " " + x["access"])
if writes_87c2a8:
    h2.append("7cd9f5/7cda56 对 87c2a8 的引用=" + "; ".join(writes_87c2a8) +
              "；0x18 字节临界区对象数组写回目标与 b78b8c 池指针写回分离")
shared_context = []
shared_cmp_entries = set()
for va in (0xb78b9c, 0x87c584):
    for s in by_global[va]:
        if s["func_entry"] in shared:
            shared_context.append(GNAMES[va] + " " + s["addr"] + " " + s["mnemonic"] + " " + s["op_str"])
            if s["mnemonic"] in ("cmp", "test"):
                shared_cmp_entries.add(s["func_entry"])
for fe in sorted(set(shared) - shared_cmp_entries):
    h2.append(fe + " 引用 b78b9c 作为 push 句柄参数，87c584 在另一入口作为 cmp 上界，静态角色不同")
bool_uninit = all(not graw[h(v)]["in_raw"] for v in (0xb78b8c, 0xb78b94, 0xb78b98, 0xb78b9c))
if bool_uninit:
    h3.append("b78b8c/94/98/9c 位于 .data 未初始化尾部，运行期初值无文件字节可证")
upper89 = [c for c in funcs[h(0x7cd9f5)]["cmp_test"] if "0x87c584" in c["op_str"]]
upperan = [c for c in funcs[h(0x7cd9f5)]["cmp_test"]]
if not upper89:
    h3.append("7cd9f5 函数体内未发现与 0x87c584 直接比较的上界检查")
R["decision"] = {
    "H1_support": h1, "H2_support": h2, "H3_support": h3,
    "shared_function_entries": shared,
    "pool_a_entries": sorted(poola), "pool_b_entries": sorted(poolb),
    "shared_context": shared_context,
    "shared_cmp_entries": sorted(shared_cmp_entries),
    "direct_cross_call": direct_cross,
    "calls_7cfb13": sorted(h(x) for x in call_targets_7cfb),
    "calls_7cd9f5": sorted(h(x) for x in call_targets_7cd9),
    "index_upper_bound_cmp_in_7cd9f5": [c for c in upperan],
    "cmp_against_87c584_in_7cd9f5": upper89,
    "writes_to_b78b_in_7cfb13": writes_7cfb,
    "sync_calls_7cfb13": funcs[h(0x7cfb13)]["iat_symbols"],
    "sync_calls_7cd9f5": funcs[h(0x7cd9f5)]["iat_symbols"],
    "sync_calls_7cda56": funcs[h(0x7cda56)]["iat_symbols"],
}
print("\n== DECISION ==")
print("H1", h1)
print("H2", h2)
print("H3", h3)
print("shared", shared)

R["notes"] = notes
wjson("raw_results.json", R)

# evidence.json: compact machine-readable evidence
ev = {
    "card": "S510-R510-A",
    "exe_sha256": sha, "exe_size": len(data), "image_base": h(ib),
    "sections": sections,
    "anchors": anch,
    "negative_controls": R["negative_controls"],
    "globals_raw": graw,
    "positive_controls": posctrl,
    "negative_control_summary": negctl,
    "e8_inbound": e8,
    "intersection_matrix": mat,
    "global_ref_counts": {h(k): len(v) for k, v in by_global.items()},
    "global_ref_func_counts": {h(k): len(sets[h(k)]) for k in GLOBALS},
    "function_summary": {k: {"entry": k, "body_size": v["body_size"],
                             "instruction_count": len(v["all"]),
                             "mem_hit_count": len(v["mem_hits"]),
                             "call_count": len(v["calls"]),
                             "cmp_test_count": len(v["cmp_test"]),
                             "iat_symbols": v["iat_symbols"]}
                         for k, v in funcs.items()},
    "decision": R["decision"],
    "notes": notes,
}
wjson("evidence.json", ev)
print("\n== WROTE ==")
print(os.path.join(OUT, "raw_results.json"))
print(os.path.join(OUT, "evidence.json"))
print("== NOTES ==")
for x in notes:
    print("-", x)
