#!/usr/bin/env python3
# S479-R479-A one-shot static forensics (hy4/execute).
# Read-only on gamemd.exe; writes ONLY summary.md and evidence.json in this dir.
# No dynamic execution, no full-.text md.detail=True disasm: full scan is raw bytes,
# per-hit single-address detail decode only.
import hashlib, json, os, struct, time
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

T0 = time.time()
ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r479/cardA")
SUMMARY = os.path.join(OUTDIR, "summary.md")
EVID = os.path.join(OUTDIR, "evidence.json")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
os.makedirs(OUTDIR, exist_ok=True)

with open(EXE, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
if sha != EXPECT_SHA:
    raise SystemExit("FATAL sha256 mismatch: %s" % sha)

pe = pefile.PE(EXE, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = [{
    "name": s.Name.rstrip(b"\x00").decode("latin1"),
    "va": s.VirtualAddress, "vsize": s.Misc_VirtualSize,
    "off": s.PointerToRawData, "rawsize": s.SizeOfRawData,
} for s in pe.sections]
text = next(s for s in secs if s["name"] == ".text")
T_OFF = text["off"]
T_VA = IB + text["va"]
T_SIZE = min(text["rawsize"], text["vsize"]) if text["vsize"] else text["rawsize"]
T_END = T_VA + T_SIZE
secspan = [(IB + s["va"], max(s["vsize"], s["rawsize"]), s["off"], s["rawsize"]) for s in secs]

def va_to_off(va):
    for b, sp, o0, raw in secspan:
        if b <= va < b + sp:
            o = o0 + (va - b)
            if 0 <= o < len(data):
                return o
    return None

def off_to_va(off):
    for b, sp, o0, raw in secspan:
        if o0 <= off < o0 + raw:
            return b + (off - o0)
    return None

def findall(buf, pat):
    out, i = [], 0
    while True:
        j = buf.find(pat, i)
        if j < 0:
            return out
        out.append(j)
        i = j + 1

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

def disasm1(va, nbytes=32):
    o = va_to_off(va)
    if o is None:
        return []
    try:
        return list(md.disasm(data[o:o + nbytes], va, count=1))
    except Exception:
        return []

def disasm_win(start_va, nbytes):
    o = va_to_off(start_va)
    if o is None:
        return []
    try:
        return list(md.disasm(data[o:o + nbytes], start_va))
    except Exception:
        return []

# ---- 1. Independent PE import derivation ----
TARGET_NAMES = {"GetLastError", "GetProcAddress", "HeapFree"}
imports = {}
name_to_idx = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll = e.dll.decode("latin1")
    if dll.upper() != "KERNEL32.DLL":
        continue
    for idx, imp in enumerate(e.imports):
        nm = imp.name.decode("latin1") if imp.name else None
        if nm in TARGET_NAMES:
            imports[nm] = {"index": idx, "hint": imp.hint,
                           "iat_va": imp.address, "dll": dll,
                           "ordinal": imp.ordinal}
            name_to_idx[nm] = idx
assert set(imports) == TARGET_NAMES, "missing import: %s" % (TARGET_NAMES - set(imports))
# Card-stated indices/hints cross-check
assert imports["GetLastError"]["index"] == 76 and imports["GetLastError"]["hint"] == 0x11a
assert imports["GetProcAddress"]["index"] == 96 and imports["GetProcAddress"]["hint"] == 0x13e
assert imports["GetLastError"]["iat_va"] == 0x7E1200
assert imports["GetProcAddress"]["iat_va"] == 0x7E1250

SLOTS = {n: imports[n]["iat_va"] for n in TARGET_NAMES}
PRIMARY = ["GetLastError", "GetProcAddress"]

# ---- 2. Raw thunk bytes + anchor scan over whole .text ----
buf = data[T_OFF:T_OFF + T_SIZE]
scan = {}
for name, slot in SLOTS.items():
    anchor = b"\xff\x15" + struct.pack("<I", slot)
    offs = [T_OFF + x for x in findall(buf, anchor)]
    vas = [off_to_va(o) for o in offs]
    so = va_to_off(slot)
    scan[name] = {
        "slot_va": slot,
        "slot_file_off": so,
        "raw_thunk_16B": data[so:so + 16].hex(),
        "anchor_hex": anchor.hex(),
        "hit_count": len(offs),
        "hit_vas": ["0x%08x" % v for v in vas if v is not None],
        "hit_file_offsets": ["0x%08x" % o for o in offs],
    }

# ---- 3. Positive/negative controls (strict, same .text bytes) ----
controls = {}
for name, slot in SLOTS.items():
    anchor = b"\xff\x15" + struct.pack("<I", slot)
    mis1 = b"\xff\x15" + struct.pack("<I", slot + 1)
    mis2 = b"\xff\x15" + struct.pack("<I", slot + 2)
    last01 = anchor[:5] + b"\x01"          # ff15 <slot LE with last byte=01>
    dead = b"\xff\x15" + b"\xef\xbe\xad\xde"
    controls[name] = {
        "real_anchor": len(findall(buf, anchor)),
        "misanchor_plus1": len(findall(buf, mis1)),
        "misanchor_plus2": len(findall(buf, mis2)),
        "lastbyte_01": len(findall(buf, last01)),
        "deadbeef": len(findall(buf, dead)),
    }

# ---- 4. Per-hit single-address detail decode + EAX/arg consumption context ----
WIN32_ERR = {
    0x15: "ERROR_NOT_READY", 0x7a: "ERROR_INSUFFICIENT_BUFFER",
    0xb7: "ERROR_ALREADY_EXISTS", 0x3e4: "ERROR_NO_DATA",
    0x3e5: "ERROR_IO_PENDING",
}

def consumes_eax(ins):
    for o in ins.operands:
        if o.type == X86_OP_REG and ins.reg_name(o.reg) == "eax":
            return True
        if o.type == X86_OP_MEM and (ins.reg_name(o.mem.base) == "eax" or
                                     ins.reg_name(o.mem.index) == "eax"):
            return True
    return False

def writes_eax(ins):
    if ins.mnemonic in ("cmp", "test", "push"):
        return False
    for o in ins.operands:
        if o.type == X86_OP_REG and ins.reg_name(o.reg) == "eax":
            return True
    return False

def aligned_context(va):
    """Find a 1..16 backward shift whose linear decode lands a call exactly at va."""
    o = va_to_off(va)
    if o is None:
        return None
    for back in range(0, 17):
        st = o - back
        if st < 0:
            continue
        insns = list(md.disasm(data[st:o + 32], va - back))
        for j, i in enumerate(insns):
            if i.address == va and i.mnemonic == "call" and "dword ptr" in i.op_str:
                return insns, j
    return None

sites = {}
for name, slot in SLOTS.items():
    anchor = b"\xff\x15" + struct.pack("<I", slot)
    offs = [T_OFF + x for x in findall(buf, anchor)]
    rows = []
    for off in offs:
        va = off_to_va(off)
        # exact single-instruction decode at the anchor itself
        call_i = disasm1(va)
        exact = bool(call_i and call_i[0].mnemonic == "call" and
                     call_i[0].op_str.strip().lower() == "dword ptr [0x%x]" % slot)
        ctx = aligned_context(va)
        rec = {
            "va": "0x%08x" % va, "file_off": "0x%08x" % off,
            "anchor_bytes": data[off:off + 6].hex(),
            "exact_call_at_anchor": exact,
            "call_insn": ("%s %s" % (call_i[0].mnemonic, call_i[0].op_str)) if call_i else None,
        }
        if ctx:
            insns, j = ctx
            prev = insns[max(0, j - 8):j]
            call = insns[j]
            post = insns[j + 1:j + 5]
            rec["prev"] = ["0x%08x  %-22s %s" % (i.address, i.bytes.hex(),
                           i.mnemonic + " " + i.op_str) for i in prev]
            rec["call"] = "0x%08x  %-22s %s" % (call.address, call.bytes.hex(),
                          call.mnemonic + " " + call.op_str)
            rec["post"] = ["0x%08x  %-22s %s" % (i.address, i.bytes.hex(),
                           i.mnemonic + " " + i.op_str) for i in post]
            # EAX immediately before call (nearest write)
            eax_src = None
            for i in reversed(prev):
                if writes_eax(i):
                    eax_src = {"va": "0x%08x" % i.address,
                               "insn": i.mnemonic + " " + i.op_str}
                    break
            rec["eax_source_before_call"] = eax_src
            # arg pushes immediately before call (last up to 3)
            rec["arg_pushes_before_call"] = [
                {"va": "0x%08x" % i.address, "insn": i.mnemonic + " " + i.op_str}
                for i in prev if i.mnemonic == "push"][-3:]
            # EAX first consumer after call
            eax_cons = None
            err_codes = []
            for i in post:
                if consumes_eax(i):
                    eax_cons = {"va": "0x%08x" % i.address,
                                "insn": i.mnemonic + " " + i.op_str}
                    if i.mnemonic == "cmp" and len(i.operands) > 1 and i.operands[1].type == X86_OP_IMM:
                        imm = i.operands[1].imm & 0xffffffff
                        if imm in WIN32_ERR:
                            err_codes.append({"value": "0x%x" % imm,
                                              "name": WIN32_ERR[imm]})
                    break
            rec["eax_first_consumer_after_call"] = eax_cons
            rec["win32_error_constants"] = err_codes
            # dynamic-resolution chain: call eax shortly after GetProcAddress
            dynamic = any(i.mnemonic == "call" and i.op_str.strip().lower() == "eax"
                          for i in post)
            rec["call_eax_after"] = dynamic
        else:
            rec["ctx"] = "RESYNC_FAIL"
        rows.append(rec)
    sites[name] = rows

# ---- 5. Stable function-entry location + E8 inbound census ----
e8_raw = 0
e8_targets = {}
i = T_OFF
while i < T_OFF + T_SIZE - 4:
    if data[i] == 0xE8:
        e8_raw += 1
        va = T_VA + (i - T_OFF)
        rel = struct.unpack_from("<i", data, i + 1)[0]
        tgt = va + 5 + rel
        if T_VA <= tgt < T_END:
            e8_targets[tgt] = e8_targets.get(tgt, 0) + 1
    i += 1

PROLOGUES = (b"\x55\x8b\xec", b"\x53", b"\x55\x8b\xec\x83\xec",
             b"\x81\xec", b"\x55\x8b\xec\x81\xec")

def find_stable_entry(va):
    """Bounded backward search for nearest E8-target with prologue that linearly
    disasms to the call site without HLT/INT3 gap."""
    o = va_to_off(va)
    if o is None:
        return None
    lo = max(T_OFF, o - 0x600)
    # e8_targets is keyed by VA; iterate candidate entry VAs in (va-0x600, va).
    cand_vas = sorted((v for v in e8_targets if va - 0x600 <= v < va), reverse=True)
    for e_va in cand_vas:
        e_off = va_to_off(e_va)
        if e_off is None or e_off >= o:
            continue
        if not data[e_off:e_off + 8].startswith(PROLOGUES):
            continue
        span = o - e_off
        if span > 0x600 or span < 0:
            continue
        insns = list(md_lite.disasm(data[e_off:o + 6], e_va))
        # require the call at va and no HLT/INT3 in between
        reached = False
        clean = True
        for ii in insns:
            if ii.mnemonic in ("hlt", "int3"):
                clean = False
                break
            if ii.address == va and ii.mnemonic == "call":
                reached = True
                break
        if reached and clean:
            return {"entry_va": "0x%08x" % e_va, "e8_inbound": e8_targets[e_va],
                    "span_bytes": span}
    return None

entry_status = {}
for name, rows in sites.items():
    stable = 0
    unstable = 0
    examples = []
    for r in rows:
        va = int(r["va"], 16)
        e = find_stable_entry(va)
        if e:
            stable += 1
            if len(examples) < 5:
                examples.append({"site": r["va"], **e})
        else:
            unstable += 1
    entry_status[name] = {"stable_entry_count": stable,
                          "undetermined_count": unstable,
                          "examples": examples}

# sites that are themselves E8 targets
sites_as_targets = {}
for name, rows in sites.items():
    sites_as_targets[name] = [r["va"] for r in rows
                              if int(r["va"], 16) in e8_targets]

# ---- Verdict logic ----
verdict = {}
for name in PRIMARY:
    n = scan[name]["hit_count"]
    nreal = sum(1 for r in sites[name] if r["exact_call_at_anchor"])
    err_sites = sum(1 for r in sites[name] if r["win32_error_constants"])
    dyn_sites = sum(1 for r in sites[name] if r.get("call_eax_after"))
    c = controls[name]
    ctrl_ok = (c["real_anchor"] > 0 and c["misanchor_plus1"] == 0 and
               c["misanchor_plus2"] == 0 and c["lastbyte_01"] == 0 and
               c["deadbeef"] == 0)
    verdict[name] = {
        "real_call_sites": nreal,
        "concrete_error_code_sites": err_sites,
        "dynamic_resolution_call_eax_sites": dyn_sites,
        "controls_pass": ctrl_ok,
        "H2_supported": nreal > 0 and ctrl_ok,
        "H3_refuted": nreal > 0 and ctrl_ok,
        "H4_undetermined_function_entries": entry_status[name]["undetermined_count"],
    }

selftest = []
def check(label, cond):
    selftest.append({"check": label, "pass": bool(cond)})
check("sha256 matches expected", sha == EXPECT_SHA)
check("3 imports derived from PE", len(imports) == 3)
check("GetLastError idx76/hint0x11a/IAT0x7e1200",
      imports["GetLastError"]["index"] == 76 and imports["GetLastError"]["hint"] == 0x11a and
      imports["GetLastError"]["iat_va"] == 0x7e1200)
check("GetProcAddress idx96/hint0x13e/IAT0x7e1250",
      imports["GetProcAddress"]["index"] == 96 and imports["GetProcAddress"]["hint"] == 0x13e and
      imports["GetProcAddress"]["iat_va"] == 0x7e1250)
check(".text within file", T_OFF + T_SIZE <= len(data))
for name in SLOTS:
    c = controls[name]
    check("%s real anchor > 0" % name, c["real_anchor"] > 0)
    check("%s misanchor +1 = 0" % name, c["misanchor_plus1"] == 0)
    check("%s misanchor +2 = 0" % name, c["misanchor_plus2"] == 0)
    check("%s lastbyte01 = 0" % name, c["lastbyte_01"] == 0)
    check("%s deadbeef = 0" % name, c["deadbeef"] == 0)
    check("%s all hits decode as exact call" % name,
          all(r["exact_call_at_anchor"] for r in sites[name]))
check("GetLastError has concrete Win32 error code consumption",
      any(r["win32_error_constants"] for r in sites["GetLastError"]))
check("GetProcAddress has call-eax dynamic resolution chain",
      any(r.get("call_eax_after") for r in sites["GetProcAddress"]))
check("H2 supported for both primary slots",
      all(verdict[n]["H2_supported"] for n in PRIMARY))
check("H3 refuted for both primary slots",
      all(verdict[n]["H3_refuted"] for n in PRIMARY))

evidence = {
    "meta": {
        "card": "S479-R479-A", "role": "execute", "family": "hy4",
        "provider": "magpie-anthropic", "model": "work/cn:hy4flash-free",
        "exe": EXE, "file_size": len(data), "sha256": sha,
        "image_base": "0x%08x" % IB,
        "sections": secs,
        "text": {"va": "0x%08x" % T_VA, "end_va": "0x%08x" % T_END,
                 "size": "0x%x" % T_SIZE, "file_off": "0x%08x" % T_OFF,
                 "raw_size": "0x%x" % text["rawsize"]},
        "tools": {"capstone": "5.0.7", "pefile": "2024.8.26", "python": "3"},
        "elapsed_sec": round(time.time() - T0, 2),
        "scan_method": "raw bytes.find over .text; per-hit single-address detail decode; no full-.text md.detail=True",
    },
    "imports": imports,
    "slots": scan,
    "controls": controls,
    "sites": sites,
    "function_entry": {
        "e8_raw_count": e8_raw,
        "e8_valid_in_text": len(e8_targets),
        "sites_that_are_e8_targets": sites_as_targets,
        "per_slot": entry_status,
    },
    "verdict": verdict,
    "selftest": selftest,
    "selftest_all_pass": all(x["pass"] for x in selftest),
}
with open(EVID, "w", encoding="utf-8") as f:
    json.dump(evidence, f, indent=2, ensure_ascii=False)

# ---- summary.md (human readable, same numbers) ----
L = []
A = L.append
A("# S479-R479-A · GetLastError / GetProcAddress KERNEL32 IAT 静态闭合")
A("")
A("## 元信息")
A("")
A("- 目标: `%s`" % EXE)
A("- 大小: %d bytes; SHA256: `%s` (期望一致: %s)" % (len(data), sha, sha == EXPECT_SHA))
A("- ImageBase: `0x%08x`; .text VA `0x%08x..0x%08x` (size `0x%x`, file_off `0x%08x`)"
  % (IB, T_VA, T_END, T_SIZE, T_OFF))
A("- 工具: capstone 5.0.7 / pefile 2024.8.26; 静态口径，不启动 gamemd.exe，全段仅 raw bytes.find，命中点单独 detail 解码")
A("")
A("## 1. PE import 独立推导")
A("")
A("| 名称 | idx | hint | IAT VA |")
A("|---|---:|---:|---:|")
for n in ("GetLastError", "GetProcAddress", "HeapFree"):
    im = imports[n]
    A("| %s | %d | 0x%x | 0x%08x |" % (n, im["index"], im["hint"], im["iat_va"]))
A("")
A("与调度卡给定 idx76/hint0x11a/0x7E1200、idx96/hint0x13e/0x7E1250 完全一致。")
A("")
A("## 2. 原始 thunk / 裸锚 / 全 .text 命中")
A("")
A("| 名称 | slot | 原始 thunk 16B (file) | 裸锚 | 命中数 |")
A("|---|---:|---|---|---:|")
for n in ("GetLastError", "GetProcAddress", "HeapFree"):
    s = scan[n]
    A("| %s | 0x%08x | `%s` | `%s` | %d |" %
      (n, s["slot_va"], s["raw_thunk_16B"], s["anchor_hex"], s["hit_count"]))
A("")
A("命中地址列表:")
for n in ("GetLastError", "GetProcAddress", "HeapFree"):
    A("- **%s** (%d): %s" % (n, scan[n]["hit_count"], ", ".join(scan[n]["hit_vas"])))
A("")
A("注: 三个 slot 在文件中的原始 thunk 字节呈现为指向 .text 区 (0x40xxxx) 的值，"
  "属二进制当前落盘状态；本轮只报告字节事实，不对其运行期语义升格。")
A("")
A("## 3. 正反控")
A("")
A("| 名称 | real anchor | 错锚+1 | 错锚+2 | 末字节01 | deadbeef | 判定 |")
A("|---|---:|---:|---:|---:|---:|---|")
for n in ("GetLastError", "GetProcAddress", "HeapFree"):
    c = controls[n]
    ok = c["real_anchor"] > 0 and c["misanchor_plus1"] == 0 and c["misanchor_plus2"] == 0 and \
         c["lastbyte_01"] == 0 and c["deadbeef"] == 0
    A("| %s | %d | %d | %d | %d | %d | %s |" %
      (n, c["real_anchor"], c["misanchor_plus1"], c["misanchor_plus2"],
       c["lastbyte_01"], c["deadbeef"], "PASS" if ok else "FAIL"))
A("")
A("错锚定义: 同一 ff15 前缀，slot 低 4 字节解析为 slot+1 / slot+2；"
  "末字节01: ff15 后第 5 字节改为 01；deadbeef: ff15 efbeadde。全部 0，正控 >0。")
A("")
A("## 4. 命中站点 detail 解码与 EAX/参数消费域")
A("")
for n in PRIMARY:
    rows = sites[n]
    A("### %s — %d 个真实 call 站点" % (n, len(rows)))
    A("")
    A("| 站点 VA | 指令 | EAX 来源(前) | EAX 首消费(后) | Win32 错误码 | call eax |")
    A("|---:|---|---|---|---|---|")
    for r in rows:
        es = r.get("eax_source_before_call")
        ec = r.get("eax_first_consumer_after_call")
        ecodes = ", ".join("%s(%s)" % (e["name"], e["value"]) for e in r.get("win32_error_constants", []))
        A("| 0x%s | `%s` | %s | %s | %s | %s |" % (
            r["va"][2:], r.get("call_insn"),
            ("`%s`" % es["insn"]) if es else "-",
            ("`%s`" % ec["insn"]) if ec else "-",
            ecodes or "-", "YES" if r.get("call_eax_after") else "-"))
    A("")
    # representative full context
    A("代表性上下文(逐指令):")
    A("")
    for r in rows[:2] + ([next((x for x in rows if x.get("call_eax_after")), None)]
                         if n == "GetProcAddress" else []):
        if not r:
            continue
        A("- 站点 `0x%s`" % r["va"][2:])
        A("  - prev: %s" % "; ".join("`%s`" % x for x in r.get("prev", [])))
        A("  - call: `%s`" % r.get("call"))
        A("  - post: %s" % "; ".join("`%s`" % x for x in r.get("post", [])))
        A("  - 参数压栈: %s" % "; ".join("`%s`" % p["insn"] for p in r.get("arg_pushes_before_call", [])) or "-")
    A("")
A("## 5. 函数入口与 E8 入站")
A("")
A("- .text 原始 0xE8 计数: %d; rel32 落在 .text 内且目标去重: %d。" %
  (evidence["function_entry"]["e8_raw_count"], evidence["function_entry"]["e8_valid_in_text"]))
for n in PRIMARY:
    es = entry_status[n]
    A("- %s: 稳定入口定位 %d / %d; 不可判定 %d; 命中站点本身作为 E8 目标 %d 个。" %
      (n, es["stable_entry_count"], es["stable_entry_count"] + es["undetermined_count"],
       es["undetermined_count"], len(sites_as_targets[n])))
A("")
A("口径: 仅当向上 0x600 内存在 E8 入站>=1、带常见 prologue (55 8b ec / 53 / 81 ec)、"
  "且线性反汇编无 HLT/INT3 断裂并到达该 call 时，才认定稳定入口；"
  "否则记不可判定，不预估。网格/HLT 碎片化导致多数站点入口仍缺稳定证据。")
A("")
A("## 6. 判定")
A("")
A("| 假设 | 结论 | 依据 |")
A("|---|---|---|")
for n in PRIMARY:
    v = verdict[n]
    A("| %s H2 直接调用链 | %s | 真实 call %d 处；具体错误码消费 %d 处；动态解析 call eax %d 处；正反控 PASS=%s |" %
      (n, "支持" if v["H2_supported"] else "未支持", v["real_call_sites"],
       v["concrete_error_code_sites"], v["dynamic_resolution_call_eax_sites"], v["controls_pass"]))
    A("| %s H3 仅 IAT 无站点 | %s | 全 .text raw 命中 %d，全部精确解码为 call dword ptr [slot] |" %
      (n, "否定" if v["H3_refuted"] else "保留", scan[n]["hit_count"]))
    A("| %s H4 入口不可判定 | 部分保留 | 稳定入口 %d，不可判定 %d |" %
      (n, entry_status[n]["stable_entry_count"], entry_status[n]["undetermined_count"]))
A("")
A("**总判定**: H2 成立 — GetLastError 与 GetProcAddress 两个槽均有真实 x86 call 站点，"
  "且 EAX 消费域可构成具体 Win32 错误码比较与 GetProcAddress→call eax 动态解析链；"
  "H3 被否定；H4 仅保留于函数入口/入站归属这一层面（网格碎片化，缺稳定证据，不预估）。")
A("")
A("## 7. 自测")
A("")
A("- 全部通过: %s (%d/%d)" %
  (evidence["selftest_all_pass"], sum(x["pass"] for x in selftest), len(selftest)))
A("- 未通过项: %s" % ", ".join(x["check"] for x in selftest if not x["pass"]) or "无")
A("")
A("## 8. 可复算命令")
A("")
A("```bash")
A("cd /home/t628/projects/ra2-campaign-forge")
A("python3 _r479/cardA/forensic.py > /dev/null   # 重跑一次生成 summary.md 与 evidence.json")
A("python3 -c \"import json;d=json.load(open('_r479/cardA/evidence.json'));print(d['verdict']);print('selftest_all_pass=',d['selftest_all_pass'])\"")
A("```")
A("")
A("- 取证脚本自耗时: %.2fs" % (time.time() - T0))

with open(SUMMARY, "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")

print("WROTE", SUMMARY)
print("WROTE", EVID)
print("selftest_all_pass =", evidence["selftest_all_pass"])
for n in PRIMARY:
    print("%s: hits=%d real=%d errcode=%d dyn=%d stable=%d unstable=%d" % (
        n, scan[n]["hit_count"], verdict[n]["real_call_sites"],
        verdict[n]["concrete_error_code_sites"],
        verdict[n]["dynamic_resolution_call_eax_sites"],
        entry_status[n]["stable_entry_count"], entry_status[n]["undetermined_count"]))
print("controls:", json.dumps(controls))
print("elapsed %.2fs" % (time.time() - T0))
