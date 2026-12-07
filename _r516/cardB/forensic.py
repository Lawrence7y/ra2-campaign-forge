#!/usr/bin/env python3
import os
import re
import json
import struct
import hashlib
import bisect
import glob
from collections import defaultdict, Counter

import pefile
import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r516/cardB")
os.makedirs(OUTDIR, exist_ok=True)

GLOBALS = [0x88730C, 0x887310, 0x887300, 0x8872FC, 0xB1D13C, 0x887314]
FIVE = set(GLOBALS[:5])
TARGET = 0x887314
CALL_SITES = [0x6D455E, 0x6D493E, 0x6D7BED, 0x760157, 0x7609A7, 0x760F1C]
CATS = ["immediate_code_addr", "immediate_other", "register_unknown", "global_or_memory", "stack", "call_return", "arithmetic"]
ARITH = set("add sub and or xor inc dec neg not adc sbb shl shr sar rol ror rcl rcr xchg xadd bts btr btc".split())
READ_ONLY = set("cmp test bt push call jmp".split())


def hx(x):
    return "0x%x" % x


def reg_base_name(n):
    if not n:
        return ""
    n = n.lower()
    m = {
        "ax": "eax", "al": "eax", "ah": "eax", "bx": "ebx", "bl": "ebx", "bh": "ebx",
        "cx": "ecx", "cl": "ecx", "ch": "ecx", "dx": "edx", "dl": "edx", "dh": "edx",
        "si": "esi", "sil": "esi", "di": "edi", "dil": "edi",
        "bp": "ebp", "bpl": "ebp", "sp": "esp", "spl": "esp",
    }
    return m.get(n, n)


with open(EXE, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data)
imagebase = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("latin1", "replace")
    sections.append({
        "name": name,
        "va": imagebase + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize or s.SizeOfRawData,
        "rawsize": s.SizeOfRawData,
        "ptr": s.PointerToRawData,
        "exec": bool(s.Characteristics & 0x20000000),
        "characteristics": s.Characteristics,
    })

text_sec = next((s for s in sections if s["name"] == ".text"), None)
if text_sec is None:
    text_sec = max([s for s in sections if s["exec"]], key=lambda x: x["rawsize"])
text_va = text_sec["va"]
scan_len = min(text_sec["vsize"], text_sec["rawsize"], len(data) - text_sec["ptr"])
code = data[text_sec["ptr"]:text_sec["ptr"] + scan_len]


def section_for_va(va):
    for s in sections:
        span = max(s["vsize"], s["rawsize"], 1)
        if s["va"] <= va < s["va"] + span:
            return s
    return None


def read_bytes(va, n):
    s = section_for_va(va)
    if not s:
        return b""
    off = s["ptr"] + (va - s["va"])
    if off < 0 or off + n > len(data):
        return b""
    return data[off:off + n]


function_starts = {text_va}
try:
    ed = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    if ed.VirtualAddress and ed.Size:
        off = pe.get_offset_from_rva(ed.VirtualAddress)
        for i in range(ed.Size // 12):
            begin, end, unwind = struct.unpack_from("<III", data, off + 12 * i)
            if 0 <= begin < scan_len:
                function_starts.add(imagebase + begin)
except Exception:
    pass

sym_path = os.path.join(ROOT, "out/reverse/symbols.json")
if os.path.isfile(sym_path):
    try:
        with open(sym_path, "r", errors="ignore") as f:
            symjson = json.load(f)

        def walk_symbols(obj, depth=0):
            if depth > 10:
                return
            if isinstance(obj, dict):
                addr = None
                for key in ("address", "addr", "va", "rva", "start", "entry", "func", "function"):
                    if key not in obj:
                        continue
                    v = obj[key]
                    if isinstance(v, bool):
                        continue
                    if isinstance(v, str):
                        vv = int(v, 0)
                    elif isinstance(v, int):
                        vv = v
                    else:
                        continue
                    if vv < 0x10000 and key.lower() in ("rva", "start", "entry"):
                        vv += imagebase
                    elif vv < imagebase and key.lower() in ("rva",):
                        vv += imagebase
                    addr = vv
                    break
                if addr is not None and text_va <= addr < text_va + scan_len:
                    function_starts.add(addr)
                for v in obj.values():
                    walk_symbols(v, depth + 1)
            elif isinstance(obj, list):
                for v in obj:
                    walk_symbols(v, depth + 1)

        walk_symbols(symjson)
    except Exception:
        pass

for pat in (b"\x55\x8b\xec", b"\x8b\xff\x55\x8b", b"\x53\x55\x8b\xec", b"\x56\x57\x55\x8b\xec", b"\x55\x89\xe5"):
    pos = 0
    while True:
        idx = code.find(pat, pos)
        if idx < 0:
            break
        function_starts.add(text_va + idx)
        pos = idx + 1
function_starts = sorted(s for s in function_starts if text_va <= s < text_va + scan_len)


def function_entry(addr):
    pos = bisect.bisect_right(function_starts, addr) - 1
    return function_starts[pos] if pos >= 0 else text_va


lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
lite.detail = False
detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
detail.detail = True

packed = {g: struct.pack("<I", g) for g in GLOBALS}
raw_hits = defaultdict(dict)
call60_sites = set()
call5c_count = 0
call64_count = 0
call_re = re.compile(r"^call\s+dword ptr \[(eax|ecx|edx|ebx|esp|ebp|esi|edi)\s*\+\s*(0x[0-9a-f]+)\]$", re.I)

STEP = 0x10000
for li in range(0, scan_len, STEP):
    logical_end = min(li + STEP, scan_len)
    read_start = max(0, li - 16)
    chunk = code[read_start:logical_end]
    base_va = text_va + read_start
    for addr, size, mnem, opstr in lite.disasm_lite(chunk, base_va):
        if not (text_va + li <= addr < text_va + logical_end):
            continue
        if mnem == "call":
            m = call_re.match(opstr.strip())
            if m:
                disp = int(m.group(2), 16)
                if disp == 0x60:
                    call60_sites.add(addr)
                elif disp == 0x5C:
                    call5c_count += 1
                elif disp == 0x64:
                    call64_count += 1
        off = addr - text_va
        raw = code[off:off + size]
        if len(raw) != size:
            continue
        for g, p in packed.items():
            if p in raw:
                raw_hits[g][addr] = (addr, size, mnem, opstr, raw.hex())


def insn_at(addr, size):
    off = addr - text_va
    raw = code[off:off + size]
    for ins in detail.disasm(raw, addr):
        return ins
    return None


def insns_before(addr):
    fs = function_entry(addr)
    end_off = min(addr - text_va + 16, scan_len)
    raw = code[fs - text_va:end_off]
    insns = list(detail.disasm(raw, fs))
    out = [i for i in insns if i.address <= addr]
    if any(i.address == addr for i in out):
        return out
    base = max(text_va, addr - 128)
    raw2 = code[base - text_va:end_off]
    out2 = [i for i in detail.disasm(raw2, base) if i.address <= addr]
    return out2 or out


def writes_reg(ins, reg):
    target = reg_base_name(reg)
    if not target:
        return False
    for r in ins.regs_write:
        n = reg_base_name(ins.reg_name(r))
        if n == target:
            return True
    return False


def section_for_imm(v):
    return section_for_va(v)


def imm_class(v):
    s = section_for_imm(v)
    if s and s["exec"]:
        return "immediate_code_addr"
    return "immediate_other"


def mem_role(ins, idx):
    mn = ins.mnemonic.lower()
    if mn.startswith("lea"):
        return "address"
    if mn.startswith("set"):
        return "write" if idx == 0 else "read"
    if mn in READ_ONLY:
        return "read"
    if mn == "pop":
        return "write"
    if mn in ARITH:
        return "write" if idx == 0 else "read"
    if mn in ("mov", "movzx", "movsx", "movabs", "movsd", "movss", "movq"):
        return "write" if idx == 0 else "read"
    return "write" if idx == 0 else "read"


def insn_record(ins):
    raw = code[ins.address - text_va:ins.address - text_va + ins.size]
    return {
        "addr": hx(ins.address),
        "bytes": raw.hex(),
        "text": (ins.mnemonic + " " + ins.op_str).strip(),
        "function": hx(function_entry(ins.address)),
    }


def backtrace_reg(insns, idx, reg):
    cur = reg_base_name(reg)
    for j in range(idx - 1, max(-1, idx - 33), -1):
        pi = insns[j]
        if pi.mnemonic.startswith("call") and cur == "eax":
            rec = insn_record(pi)
            return {"category": "call_return", "origin": rec["addr"], "reason": "eax after call"}
        if not writes_reg(pi, cur):
            continue
        mn = pi.mnemonic.lower()
        rec = insn_record(pi)
        ops = pi.operands
        if mn.startswith("mov") and len(ops) >= 2:
            src = ops[1]
            if src.type == X86_OP_IMM:
                return {"category": imm_class(src.imm), "imm": src.imm, "origin": rec["addr"], "reason": "immediate"}
            if src.type == X86_OP_MEM:
                base = pi.reg_name(src.mem.base) if src.mem.base else ""
                if base in ("esp", "ebp"):
                    return {"category": "stack", "origin": rec["addr"], "reason": "stack memory"}
                if src.mem.base == 0 and src.mem.index == 0 and src.mem.disp in GLOBALS:
                    return {"category": "global_or_memory", "upstream_global": src.mem.disp, "origin": rec["addr"], "reason": "absolute global"}
                return {"category": "global_or_memory", "origin": rec["addr"], "reason": "indirect memory"}
            if src.type == X86_OP_REG:
                cur = reg_base_name(pi.reg_name(src.reg))
                continue
            return {"category": "register_unknown", "origin": rec["addr"], "reason": "mov unsupported source"}
        if mn.startswith("lea"):
            return {"category": "arithmetic", "origin": rec["addr"], "reason": "lea address arithmetic"}
        if mn in ARITH:
            return {"category": "arithmetic", "origin": rec["addr"], "reason": "arithmetic"}
        return {"category": "register_unknown", "origin": rec["addr"], "reason": "unresolved writer"}
    return {"category": "register_unknown", "origin": "slice_exhausted", "reason": "no writer in 32 instruction window"}


def classify_write(ins, insns):
    mn = ins.mnemonic.lower()
    ops = ins.operands
    rec = insn_record(ins)
    if mn in ARITH and ops and ops[0].type == X86_OP_MEM:
        return {"category": "arithmetic", "origin": rec["addr"], "reason": "read-modify-write"}
    if mn.startswith("mov") and len(ops) >= 2:
        src = ops[1]
        if src.type == X86_OP_IMM:
            cat = imm_class(src.imm)
            s = section_for_imm(src.imm)
            out = {"category": cat, "imm": src.imm, "origin": rec["addr"], "reason": "immediate"}
            if s:
                out["imm_section"] = s["name"]
            return out
        if src.type == X86_OP_MEM:
            base = ins.reg_name(src.mem.base) if src.mem.base else ""
            if base in ("esp", "ebp"):
                return {"category": "stack", "origin": rec["addr"], "reason": "stack source"}
            if src.mem.base == 0 and src.mem.index == 0 and src.mem.disp in GLOBALS:
                return {"category": "global_or_memory", "upstream_global": src.mem.disp, "origin": rec["addr"], "reason": "absolute global source"}
            return {"category": "global_or_memory", "origin": rec["addr"], "reason": "memory source"}
        if src.type == X86_OP_REG:
            idx = len(insns) - 1
            return backtrace_reg(insns, idx, ins.reg_name(src.reg))
    return {"category": "register_unknown", "origin": rec["addr"], "reason": "unsupported write form"}


write_details = defaultdict(list)
read_lists = defaultdict(list)
address_lists = defaultdict(list)

for g in GLOBALS:
    for addr in sorted(raw_hits[g]):
        item = raw_hits[g][addr]
        _, size, mnem, opstr, rawhex = item
        ins = insn_at(addr, size)
        if ins is None:
            continue
        roles = []
        for i, op in enumerate(ins.operands):
            if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp == g:
                roles.append(mem_role(ins, i))
        if not roles:
            continue
        rec = {
            "addr": hx(addr),
            "bytes": rawhex,
            "text": (ins.mnemonic + " " + ins.op_str).strip(),
            "function": hx(function_entry(addr)),
        }
        if "write" in roles:
            rec.update(classify_write(ins, insns_before(addr)))
            write_details[g].append(rec)
        elif "address" in roles:
            address_lists[g].append(rec)
        else:
            read_lists[g].append(rec)

total_writes = sum(len(write_details[g]) for g in GLOBALS)
category_counter = Counter(d["category"] for g in GLOBALS for d in write_details[g])
write_conserved = sum(category_counter.values()) == total_writes
immediate_code_addr_count = category_counter.get("immediate_code_addr", 0)
five_immediate_code_addr_count = sum(1 for g in FIVE for d in write_details[g] if d.get("category") == "immediate_code_addr")

target_writes = write_details[TARGET]
target_groups = defaultdict(list)
for d in target_writes:
    if d.get("upstream_global") is not None:
        key = hx(d["upstream_global"])
    else:
        key = d["category"]
    target_groups[key].append(d["addr"])
target_upstream_five = sum(1 for d in target_writes if d.get("upstream_global") in FIVE)

edges = []
for dst in GLOBALS:
    for d in write_details[dst]:
        src = d.get("upstream_global")
        if src in GLOBALS and src != dst:
            edges.append({
                "src": hx(src),
                "dst": hx(dst),
                "write": d["addr"],
                "function": d["function"],
                "category": d["category"],
            })

adj = defaultdict(set)
for e in edges:
    adj[e["src"]].add(e["dst"])
color = {}
cycles = []


def dfs(u, stack):
    color[u] = 1
    stack.append(u)
    for v in sorted(adj.get(u, ())):
        if color.get(v) == 1:
            try:
                k = stack.index(v)
                cycles.append(stack[k:] + [v])
            except ValueError:
                cycles.append([v, v])
        elif color.get(v, 0) == 0:
            dfs(v, stack)
    stack.pop()
    color[u] = 2


for g in GLOBALS:
    key = hx(g)
    if color.get(key, 0) == 0:
        dfs(key, [])
two_hop_paths = []
for a in sorted(adj):
    for b in sorted(adj[a]):
        for c in sorted(adj.get(b, ())):
            two_hop_paths.append([a, b, c])


def find_prior_anchor(addr):
    needles = ["%x" % addr, "0x%x" % addr, "%X" % addr, "0x%X" % addr]
    candidates = []
    roots = [
        os.path.join(ROOT, "lead"),
        os.path.join(ROOT, "docs"),
        os.path.join(ROOT, "_r515"),
        os.path.join(ROOT, "_r516"),
    ]
    seen = set()
    for root in roots:
        for path in glob.glob(os.path.join(root, "**", "*"), recursive=True):
            if path in seen or not os.path.isfile(path):
                continue
            seen.add(path)
            if not path.endswith((".md", ".json", ".txt", ".py")):
                continue
            try:
                if os.path.getsize(path) > 2000000:
                    continue
                with open(path, "r", errors="ignore") as f:
                    text = f.read()
            except Exception:
                continue
            if not any(n in text for n in needles):
                continue
            for m in re.finditer(r"(?:0x)?[0-9a-fA-F]{2}(?:[\s,]+(?:0x)?[0-9a-fA-F]{2}){3,}", text):
                token = re.sub(r"0x", "", m.group(0))
                try:
                    b = bytes.fromhex(token)
                except Exception:
                    continue
                if len(b) >= 4 and read_bytes(addr, len(b)) == b:
                    candidates.append((b.hex(), path))
    if candidates:
        return bytes.fromhex(candidates[0][0]), candidates[0][1]
    return None, None


anchor_addresses = [TARGET, 0x6D4556, 0x6D455C, 0x6D455E, 0x6D456C]
anchors = {}
wrong_anchor_counts = {"plus1": 0, "plus2": 0, "deadbeef": 0}
for addr in anchor_addresses:
    if addr == TARGET:
        expected = bytes.fromhex("8c000e000f050000")
        source = "card_literal"
    else:
        expected, source = find_prior_anchor(addr)
        if expected is None:
            expected = read_bytes(addr, 8)
            source = "observed_in_exe"
    actual = read_bytes(addr, len(expected))
    db = (b"\xde\xad\xbe\xef" * ((len(expected) + 3) // 4))[:len(expected)]
    a1 = read_bytes(addr + 1, len(expected))
    a2 = read_bytes(addr + 2, len(expected))
    if expected == a1 or actual == a1:
        wrong_anchor_counts["plus1"] += 1
    if expected == a2 or actual == a2:
        wrong_anchor_counts["plus2"] += 1
    if expected == db or actual == db:
        wrong_anchor_counts["deadbeef"] += 1
    decoded = None
    for ins in detail.disasm(read_bytes(addr, 16), addr):
        decoded = (ins.mnemonic + " " + ins.op_str).strip()
        break
    anchors[hx(addr)] = {
        "expected": expected.hex(),
        "actual": actual.hex(),
        "source": source,
        "match": actual == expected,
        "plus1": a1.hex(),
        "plus2": a2.hex(),
        "deadbeef_pattern": db.hex(),
        "decoded": decoded,
    }


def analyze_call_site(addr):
    insns = insns_before(addr)
    idx = None
    for k in range(len(insns) - 1, -1, -1):
        if insns[k].address == addr:
            idx = k
            break
    out = {"addr": hx(addr), "present_in_text": text_va <= addr < text_va + scan_len}
    if idx is None:
        out.update({"call_decoded": False, "isomorphic": False, "reason": "site instruction not decoded"})
        return out
    site = insns[idx]
    prev12 = [insn_record(i) for i in insns[max(0, idx - 12):idx]]
    out["prev12"] = prev12
    out["call"] = insn_record(site)
    ops = site.operands
    call_decoded = site.mnemonic == "call" and bool(ops) and ops[0].type == X86_OP_MEM
    disp = ops[0].mem.disp if call_decoded else None
    vreg = site.reg_name(ops[0].mem.base) if call_decoded and ops[0].mem.base else ""
    out["call_decoded"] = bool(call_decoded and disp == 0x60)
    out["disp"] = disp
    out["vtable_reg_initial"] = vreg

    vt_ins = None
    vt_idx = None
    objreg = ""
    chase = reg_base_name(vreg)
    for j in range(idx - 1, max(-1, idx - 25), -1):
        pi = insns[j]
        if not writes_reg(pi, chase):
            continue
        mn = pi.mnemonic.lower()
        if mn.startswith("mov") and len(pi.operands) >= 2:
            src = pi.operands[1]
            if src.type == X86_OP_MEM and src.mem.base != 0 and src.mem.disp == 0:
                objreg = reg_base_name(pi.reg_name(src.mem.base))
                vt_ins = insn_record(pi)
                vt_idx = j
                break
            if src.type == X86_OP_REG:
                chase = reg_base_name(pi.reg_name(src.reg))
                continue
        break

    obj_load = None
    if objreg and vt_idx is not None:
        chase_obj = objreg
        for _ in range(4):
            found = False
            for j in range(vt_idx - 1, max(-1, vt_idx - 25), -1):
                pi = insns[j]
                if not writes_reg(pi, chase_obj) or not pi.mnemonic.lower().startswith("mov") or len(pi.operands) < 2:
                    continue
                src = pi.operands[1]
                if src.type == X86_OP_MEM and src.mem.base == 0 and src.mem.index == 0 and src.mem.disp in GLOBALS:
                    obj_load = {
                        "global": hx(src.mem.disp),
                        "addr": hx(pi.address),
                        "bytes": insn_record(pi)["bytes"],
                        "text": insn_record(pi)["text"],
                    }
                    found = True
                    break
                if src.type == X86_OP_REG:
                    chase_obj = reg_base_name(pi.reg_name(src.reg))
                    found = True
                    break
            if found and obj_load is None:
                continue
            break

    out["vtable_load"] = vt_ins
    out["object_reg"] = objreg
    out["object_load"] = obj_load
    isomorph = bool(call_decoded and objreg and vt_ins and obj_load and obj_load["global"] in {hx(g) for g in GLOBALS})
    out["isomorphic"] = isomorph
    valid = False
    if obj_load:
        gl = int(obj_load["global"], 16)
        for d in write_details.get(gl, []):
            imm = d.get("imm")
            if imm is None:
                continue
            s = section_for_imm(imm)
            if s and (s["exec"] or "rdata" in s["name"]):
                valid = True
                break
    out["vtable_static_candidate_valid"] = valid
    return out


call_results = [analyze_call_site(a) for a in CALL_SITES]
h3_clusters = sorted({r["object_load"]["global"] for r in call_results if r.get("object_load")})
h1_cluster_to_target = any(e["src"] in {hx(g) for g in FIVE} and e["dst"] == hx(TARGET) for e in edges)

h1 = bool(five_immediate_code_addr_count > 0 and h1_cluster_to_target)
h2 = bool(five_immediate_code_addr_count == 0 and immediate_code_addr_count == 0 and target_upstream_five >= 10)
h3 = bool(all(r.get("isomorphic") for r in call_results) and len(h3_clusters) == 1)
h4 = bool((not h3) and (any(not r.get("isomorphic") for r in call_results) or len(h3_clusters) > 1))

hypotheses = {
    "H1": {
        "supported": h1,
        "reason": "five upstream slots have immediate_code_addr writes reaching 0x887314" if h1 else "no executable or rdata immediate write observed on the five upstream slots",
    },
    "H2": {
        "supported": h2,
        "reason": "all observed writes are register, stack, memory state copies or arithmetic with no immediate code address" if h2 else "at least one immediate code address write was observed",
    },
    "H3": {
        "supported": h3,
        "reason": "all six sites are isomorphic and share one slot cluster" if h3 else "six sites are not all isomorphic or do not share one slot cluster",
    },
    "H4": {
        "supported": h4,
        "reason": "at least one site breaks the three-step form or uses a different slot cluster" if h4 else "no non-isomorphic site and no different slot cluster",
    },
}

positive_controls = [
    {"name": "pe_sections", "value": len(sections), "nonzero": len(sections) > 0},
    {"name": "sha256_length", "value": len(sha), "nonzero": len(sha) == 64},
    {"name": "target_static_anchor", "value": int(anchors[hx(TARGET)]["match"]), "nonzero": anchors[hx(TARGET)]["match"]},
    {"name": "call_disp_0x60_total", "value": len(call60_sites), "nonzero": len(call60_sites) > 0},
    {"name": "six_global_write_total", "value": total_writes, "nonzero": total_writes > 0},
    {"name": "function_entries", "value": len(function_starts), "nonzero": len(function_starts) > 0},
    {"name": "detailed_refs_total", "value": sum(len(read_lists[g]) + len(write_details[g]) + len(address_lists[g]) for g in GLOBALS), "nonzero": sum(len(read_lists[g]) + len(write_details[g]) + len(address_lists[g]) for g in GLOBALS) > 0},
    {"name": "six_sites_decoded", "value": sum(1 for r in call_results if r.get("call_decoded")), "nonzero": sum(1 for r in call_results if r.get("call_decoded")) > 0},
]

raw = {
    "meta": {
        "exe": EXE,
        "sha256": sha,
        "size": len(data),
        "imagebase": hx(imagebase),
        "scan_span": [hx(text_va), hx(text_va + scan_len)],
        "chunk_size": STEP,
        "function_entry_count": len(function_starts),
    },
    "pe": {
        "sections": [{k: (hx(v) if k in ("va", "rva", "vsize", "rawsize", "ptr", "characteristics") and isinstance(v, int) else v) for k, v in s.items()} for s in sections],
        "text_section": text_sec["name"],
    },
    "anchors": {
        "entries": anchors,
        "wrong_anchor_counts": wrong_anchor_counts,
        "wrong_anchor_zero": all(v == 0 for v in wrong_anchor_counts.values()),
    },
    "global_refs": {
        hx(g): {
            "read": read_lists[g],
            "write": write_details[g],
            "address": address_lists[g],
            "read_count": len(read_lists[g]),
            "write_count": len(write_details[g]),
            "address_count": len(address_lists[g]),
        }
        for g in GLOBALS
    },
    "write_source_categories": dict(category_counter),
    "write_conservation": {
        "total": total_writes,
        "category_sum": sum(category_counter.values()),
        "conserved": write_conserved,
        "immediate_code_addr_total": immediate_code_addr_count,
        "five_slot_immediate_code_addr": five_immediate_code_addr_count,
    },
    "target_writes": {
        "count": len(target_writes),
        "groups": {k: v for k, v in sorted(target_groups.items())},
        "upstream_five_count": target_upstream_five,
        "details": target_writes,
    },
    "copy_graph": {
        "edge_count": len(edges),
        "edges": edges,
        "two_hop_path_count": len(two_hop_paths),
        "two_hop_paths": two_hop_paths,
        "has_cycle": bool(cycles),
        "cycles": cycles,
    },
    "shared_call_sites": {
        "call_disp_0x60_total": len(call60_sites),
        "call_disp_0x5c_total": call5c_count,
        "call_disp_0x64_total": call64_count,
        "isomorphic_count": sum(1 for r in call_results if r.get("isomorphic")),
        "vtable_candidate_valid_count": sum(1 for r in call_results if r.get("vtable_static_candidate_valid")),
        "object_slot_clusters": h3_clusters,
        "details": call_results,
    },
    "controls": {
        "positive": positive_controls,
        "positive_nonzero_count": sum(1 for p in positive_controls if p["nonzero"]),
        "negative_wrong_anchor_counts": wrong_anchor_counts,
    },
    "hypotheses": hypotheses,
}

with open(os.path.join(OUTDIR, "raw_results.json"), "w") as f:
    json.dump(raw, f, indent=2)

print("CARD B STATIC FORENSIC SUMMARY")
print("sha256=%s size=%d imagebase=%s sections=%d" % (sha, len(data), hx(imagebase), len(sections)))
print("text_span=%s..%s chunk=%d function_entries=%d" % (hx(text_va), hx(text_va + scan_len), STEP, len(function_starts)))
print("ANCHORS")
for a in anchor_addresses:
    e = anchors[hx(a)]
    print("  %s expected=%s actual=%s match=%s source=%s decoded=%s" % (hx(a), e["expected"], e["actual"], e["match"], e["source"], e["decoded"]))
print("WRONG_ANCHOR_COUNTS %s zero=%s" % (json.dumps(wrong_anchor_counts), raw["anchors"]["wrong_anchor_zero"]))
print("GLOBAL_REFS")
for g in GLOBALS:
    e = raw["global_refs"][hx(g)]
    print("  %s read=%d write=%d address=%d" % (hx(g), e["read_count"], e["write_count"], e["address_count"]))
    for d in e["write"]:
        up = hx(d["upstream_global"]) if d.get("upstream_global") is not None else "-"
        print("    W %s %s %s func=%s cat=%s upstream=%s origin=%s" % (d["addr"], d["bytes"], d["text"], d["function"], d["category"], up, d.get("origin")))
print("WRITE_CATEGORIES %s total=%d conserved=%s" % (json.dumps(dict(category_counter)), total_writes, write_conserved))
print("TARGET_GROUPS count=%d upstream_five=%d groups=%s" % (len(target_writes), target_upstream_five, json.dumps(raw["target_writes"]["groups"])))
print("COPY_GRAPH edges=%d two_hop_paths=%d cycle=%s cycles=%d" % (len(edges), len(two_hop_paths), bool(cycles), len(cycles)))
for e in edges:
    print("  E %s -> %s at %s func=%s cat=%s" % (e["src"], e["dst"], e["write"], e["function"], e["category"]))
print("CALL_COUNTS plus60=%d plus5c=%d plus64=%d" % (len(call60_sites), call5c_count, call64_count))
print("SHARED_SITES isomorphic=%d vtable_candidate_valid=%d clusters=%s" % (sum(1 for r in call_results if r.get("isomorphic")), sum(1 for r in call_results if r.get("vtable_static_candidate_valid")), h3_clusters))
for r in call_results:
    ol = r.get("object_load")
    print("  %s call=%s disp=%s vreg=%s objreg=%s objload=%s vt=%s iso=%s vtvalid=%s prev12=%d" % (
        r["addr"], r.get("call", {}).get("text", "missing"), r.get("disp"), r.get("vtable_reg_initial"),
        r.get("object_reg"), ol["global"] if ol else None,
        r.get("vtable_load", {}).get("text") if r.get("vtable_load") else None,
        r.get("isomorphic"), r.get("vtable_static_candidate_valid"), len(r.get("prev12", []))))
print("CONTROLS positive_nonzero=%d/%d wrong_anchor_zero=%s" % (raw["controls"]["positive_nonzero_count"], len(positive_controls), raw["anchors"]["wrong_anchor_zero"]))
for p in positive_controls:
    print("  P %s=%s nonzero=%s" % (p["name"], p["value"], p["nonzero"]))
print("HYPOTHESES %s" % json.dumps({k: v["supported"] for k, v in hypotheses.items()}))
for k, v in hypotheses.items():
    print("  %s %s %s" % (k, v["supported"], v["reason"]))
print("OUTPUT %s" % os.path.join(OUTDIR, "raw_results.json"))
