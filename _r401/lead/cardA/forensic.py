#!/usr/bin/env python3
# R401 Card A forensic: 0x408610 callers and 0x12 semantics. READ-ONLY.
import os, sys, json, hashlib, struct, time
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN  = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM  = os.path.join(ROOT, "out/reverse/symbols.json")
OUT  = os.path.join(ROOT, "_r401/lead/cardA")
os.makedirs(OUT, exist_ok=True)

t0 = time.time()
data = open(BIN, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(BIN, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
machine = pe.FILE_HEADER.Machine
nsecs  = pe.FILE_HEADER.NumberOfSections
ep     = pe.OPTIONAL_HEADER.AddressOfEntryPoint
ep_va  = ib + ep

# ---- section table ----
secs = []
for s in pe.sections:
    secs.append({
        "name": s.Name.rstrip(b"\x00").decode("latin1"),
        "va": ib + s.VirtualAddress, "rva": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData,
        "raw_ptr": s.PointerToRawData, "chars": "0x%08x" % s.Characteristics,
        "exec": bool(s.Characteristics & 0x20000000),
    })
rev = [(s["raw_ptr"], s["raw_size"], s["va"], s["name"], s["exec"]) for s in secs]

def va_to_off(va):
    rva = va - ib
    for s in secs:
        if s["rva"] <= rva < s["rva"] + s["raw_size"]:
            return s["raw_ptr"] + (rva - s["rva"]), s["name"]
    return None, None

def off_to_va(off):
    for rp, rs, va, nm, ex in rev:
        if rp <= off < rp + rs:
            return va + (off - rp), nm, ex
    return None, None, None

def read_va(va, n):
    off, sec = va_to_off(va)
    if off is None:
        return None, sec
    return data[off:off+n], sec

md = Cs(CS_ARCH_X86, CS_MODE_32)          # detail OFF = lite
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = True

def dis(va, n, detail=False):
    b, sec = read_va(va, n)
    if b is None:
        return [], sec
    engine = mdl if detail else md
    out = []
    for i in engine.disasm(b, va):
        out.append({"addr": "0x%x" % i.address, "bytes": i.bytes.hex(),
                    "mnem": i.mnemonic, "op": i.op_str})
    return out, sec

def fmt_ins(ins):
    return "%s  %-8s %s" % (ins["addr"], ins["mnem"], ins["op"])

# ---- symbols.json (auto-detect shape) ----
sym_raw = None
try:
    sym_raw = json.load(open(SYM, "r", encoding="utf-8", errors="replace"))
except Exception as e:
    sym_raw = {"__error__": str(e)}

sym_pairs = []   # (addr:int, name:str)
def collect_syms(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = k.lower().replace("0x", "")
            try:
                a = int(kl, 16)
                if isinstance(v, str):
                    sym_pairs.append((a, v))
                elif isinstance(v, dict):
                    nm = v.get("name") or v.get("symbol") or v.get("label")
                    if isinstance(nm, str):
                        sym_pairs.append((a, nm))
                continue
            except Exception:
                pass
            collect_syms(v)
    elif isinstance(obj, list):
        for it in obj:
            if isinstance(it, dict):
                a = None
                for key in ("addr", "address", "rva", "va"):
                    if key in it:
                        try:
                            a = int(str(it[key]).replace("0x", ""), 16); break
                        except Exception: pass
                nm = it.get("name") or it.get("symbol") or it.get("label")
                if a is not None and isinstance(nm, str):
                    sym_pairs.append((a, nm))
                else:
                    collect_syms(it)
            else:
                collect_syms(it)
collect_syms(sym_raw)
sym_pairs.sort()
sym_by_addr = {}
for a, n in sym_pairs:
    sym_by_addr.setdefault(a, n)

def sym_at(va):
    return sym_by_addr.get(va, sym_by_addr.get(va - ib, None))

def nearest_sym_before(va):
    best = None
    cands = [a for a in sym_by_addr if a <= va and (a == va or a <= 0x10000000)]
    # handle both VA-keyed and RVA-keyed
    for a in cands:
        va_a = a if a > 0x30000000 else ib + a
        if va_a <= va and (best is None or va_a > best[0]):
            best = (va_a, sym_by_addr[a], a)
    return best

# ---- global E8 rel32 scan (raw bytes, executable sections only) ----
TARGET = 0x408610
call_sites = []
e8_total = 0
for i in range(len(data) - 4):
    if data[i] != 0xE8:
        continue
    va, nm, ex = off_to_va(i)
    if va is None or not ex:
        continue
    e8_total += 1
    rel = struct.unpack_from("<i", data, i + 1)[0]
    tgt = (va + 5 + rel) & 0xFFFFFFFF
    if tgt == TARGET:
        call_sites.append({
            "site_va": "0x%x" % va, "target": "0x%x" % tgt,
            "file_off": "0x%x" % i, "section": nm,
            "bytes": data[i:i+5].hex(),
        })
# negative control target
neg_target = 0xDEADBEEF
neg_hits = 0
for i in range(len(data) - 4):
    if data[i] != 0xE8:
        continue
    va, nm, ex = off_to_va(i)
    if va is None or not ex:
        continue
    rel = struct.unpack_from("<i", data, i + 1)[0]
    if ((va + 5 + rel) & 0xFFFFFFFF) == neg_target:
        neg_hits += 1

# ---- function-entry backscan ----
PROLOGUES = [
    ("55 8b ec",       b"\x55\x8b\xec"),
    ("8b ff 55 8b ec", b"\x8b\xff\x55\x8b\xec"),
    ("53 55 8b ec",    b"\x53\x55\x8b\xec"),
    ("56 55 8b ec",    b"\x56\x55\x8b\xec"),
    ("57 55 8b ec",    b"\x57\x55\x8b\xec"),
    ("8b ff",          b"\x8b\xff"),
]
def backscan_entries(site, window=0x800):
    lo = max(0, site - window)
    off, sec = va_to_off(site)
    if off is None:
        return [], sec
    start_off = va_to_off(lo)[0] if va_to_off(lo)[0] is not None else max(0, off - window)
    blob = data[start_off:off]
    base_va = lo
    hits = []
    for label, pat in PROLOGUES:
        idx = 0
        while True:
            j = blob.find(pat, idx)
            if j < 0: break
            hits.append({"sig": label, "va": "0x%x" % (base_va + j),
                         "dist_from_call": site - (base_va + j)})
            idx = j + 1
    # unique by va, keep nearest-first
    seen = {}
    for h in hits:
        seen.setdefault(h["va"], h)
    uniq = sorted(seen.values(), key=lambda h: h["dist_from_call"])
    return uniq[:12], sec

# ---- per-caller detail ----
callers = []
for cs in call_sites:
    site = int(cs["site_va"], 16)
    entries, sec = backscan_entries(site)
    entry = int(entries[0]["va"], 16) if entries else None
    rawoff, _ = va_to_off(site)
    raw_hex = data[max(0, rawoff-0x80):raw_off_end] if False else data[max(0,rawoff-0x80):rawoff+0x80].hex()
    win_dis, _ = dis(site - 0x80, 0x100, detail=False)
    # clean disasm from function entry through call+0x80
    if entry is not None:
        clean, _ = dis(entry, (site + 0x80) - entry, detail=True)
    else:
        clean = []
    # collect E8 targets in the +-0x80 window (bytes-accurate)
    e8_tgt = {}
    for ins in win_dis:
        if ins["mnem"] == "call" and ins["op"].startswith("0x"):
            try:
                t = int(ins["op"], 16)
                e8_tgt["0x%x" % t] = e8_tgt.get("0x%x" % t, 0) + 1
            except Exception:
                pass
    # 0x12-related instruction evidence in window
    twelve = []
    for ins in win_dis + clean:
        if "0x12" in ins["op"] or ins["bytes"].startswith("6a12") or "18" == ins["op"].strip():
            twelve.append(fmt_ins(ins))
    # de-dup
    twelve = list(dict.fromkeys(twelve))
    nsym = nearest_sym_before(site)
    callers.append({
        "site": cs,
        "section": sec,
        "raw_window_hex": raw_hex,
        "window_disasm_lite": [fmt_ins(x) for x in win_dis],
        "function_entry_candidates": entries,
        "chosen_entry": "0x%x" % entry if entry is not None else None,
        "nearest_symbol_before": nsym,
        "disasm_from_entry_to_call_plus80": [fmt_ins(x) for x in clean],
        "e8_targets_in_window": e8_tgt,
        "twelve_related_in_window": twelve,
    })

# ---- 0x408610 function body ----
fn_dis, fn_sec = dis(0x408610, 0x180, detail=True)

# ---- known-byte verification (R400 anchors) ----
anchors = {}
for va, expect in [(0x4086c8, "3d12000000"), (0x4086cb, "7321"),
                   (0x4086cd, "6a12"), (0x4086cf, "e8")]:
    b, s = read_va(va, len(expect)//2)
    off, _ = va_to_off(va)
    anchors["0x%x" % va] = {
        "expected": expect, "actual": (b.hex() if b else None),
        "match": (b is not None and b.hex() == expect),
        "file_off": "0x%x" % off if off is not None else None, "section": s,
    }
# E8 at 0x4086cf target
bcf, _ = read_va(0x4086cf, 5)
if bcf and bcf[0] == 0xE8:
    rel = struct.unpack("<i", bcf[1:5])[0]
    anchors["0x4086cf"]["call_target"] = "0x%x" % (0x4086cf + 5 + rel)

# ---- byte-pattern baselines (exact, cheap) ----
patterns = {
    "cmp_eax_0x12 (3d12000000)": b"\x3d\x12\x00\x00\x00",
    "push_0x12 (6a12)": b"\x6a\x12",
    "mov_ecx_0x12 (b912000000)": b"\xb9\x12\x00\x00\x00",
    "mov_eax_0x12 (b812000000)": b"\xb8\x12\x00\x00\x00",
    "xor_eax_eax (31c0)": b"\x31\xc0",
    "rep_stosd (f3ab)": b"\xf3\xab",
    "rep_stosb (f3aa)": b"\xf3\xaa",
}
baseline = {}
for label, pat in patterns.items():
    c = 0
    idx = 0
    while True:
        j = data.find(pat, idx)
        if j < 0: break
        va, nm, ex = off_to_va(j)
        if ex: c += 1
        idx = j + 1
    baseline[label] = c

# ---- E8 target histogram inside function body window ----
fn_e8 = {}
for ins in fn_dis:
    if ins["mnem"] == "call" and ins["op"].startswith("0x"):
        fn_e8[ins["op"]] = fn_e8.get(ins["op"], 0) + 1

# ---- assemble ----
ev = {
  "meta": {
    "task": "R401 Card A", "role": "executor", "family": "hy4",
    "model": "work/cn:hy4flash-free", "time_unix": t0,
    "elapsed_sec": round(time.time() - t0, 2),
    "bin": BIN, "sha256": sha, "size": len(data),
    "symbols_json": SYM, "symbols_sha256": hashlib.sha256(open(SYM,'rb').read()).hexdigest(),
    "symbols_pairs_extracted": len(sym_pairs),
  },
  "pe": {"machine": hex(machine), "image_base": hex(ib),
         "entry_point_va": hex(ep_va), "num_sections": nsecs, "sections": secs},
  "anchors_r400": anchors,
  "global_e8": {"total_exec_e8_scanned": e8_total,
                "calls_to_0x408610": call_sites,
                "negative_control_target": hex(neg_target), "negative_control_hits": neg_hits},
  "function_408610": {"section": fn_sec,
        "sym": sym_at(0x408610),
        "disasm_detail": [fmt_ins(x) for x in fn_dis],
        "e8_targets": fn_e8},
  "callers": callers,
  "key_symbol_lookups": {hex(a): sym_at(a) for a in [0x408610, 0x7c9430, 0x401837, 0x407c51, 0x7208b8]},
  "byte_pattern_baselines_exec_only": baseline,
}

json.dump(ev, open(os.path.join(OUT, "evidence.json"), "w"), indent=2, ensure_ascii=False)

# ---- facts.md ----
L = []
L.append("# R401 Card A · 0x408610 上层调用链与 0x12 语义 · 实测证据\n")
L.append("生成时间(unix): %s · 耗时 %.2fs" % (t0, ev["meta"]["elapsed_sec"]))
L.append("\n## 0. 文件与 PE\n")
L.append("- BIN: `%s`" % BIN)
L.append("- SHA256: `%s`" % sha)
L.append("- size: %d bytes, ImageBase=%s, EntryPoint=%s, Machine=%s, sections=%d" %
         (len(data), hex(ib), hex(ep_va), hex(machine), nsecs))
L.append("\n| section | VA | RVA | VSize | RawSize | RawPtr | Exec | Chars |")
L.append("|---|---|---|---|---|---|---|---|")
for s in secs:
    L.append("| %s | 0x%x | 0x%x | 0x%x | 0x%x | 0x%x | %s | %s |" %
             (s["name"], s["va"], s["rva"], s["vsize"], s["raw_size"], s["raw_ptr"], s["exec"], s["chars"]))
L.append("\n## 1. R400 锚点校验 (VA/文件偏移映射)\n")
L.append("| VA | 期望 | 实测 | match | file_off | section |")
L.append("|---|---|---|---|---|---|")
for va, d in anchors.items():
    L.append("| %s | %s | %s | %s | %s | %s |" %
             (va, d["expected"], d["actual"], d["match"], d["file_off"], d["section"]))
if "call_target" in anchors.get("0x4086cf", {}):
    L.append("- 0x4086cf E8 目标: %s" % anchors["0x4086cf"]["call_target"])
L.append("\n## 2. 全局 E8→0x408610 调用点\n")
L.append("- 可执行段 E8 总数: %d" % e8_total)
L.append("- 命中 0x408610: %d 处" % len(call_sites))
for c in call_sites:
    L.append("  - %s @ file_off=%s (%s) bytes=%s" %
             (c["site_va"], c["file_off"], c["section"], c["bytes"]))
L.append("- 负控目标 %s 命中: %d (应为 0)" % (hex(neg_target), neg_hits))
L.append("\n## 3. 关键地址符号查询 (symbols.json, 提取 %d 对)\n" % len(sym_pairs))
for a, n in ev["key_symbol_lookups"].items():
    L.append("- %s -> %s" % (a, n))
L.append("\n## 4. 0x408610 函数体 (detail 反汇编)\n")
L.append("```asm")
for x in ev["function_408610"]["disasm_detail"]:
    L.append(x)
L.append("```")
L.append("- 函数体内 E8 目标: %s" % json.dumps(fn_e8))
L.append("\n## 5. 三处调用者上下文\n")
for c in callers:
    L.append("\n### 调用者 %s (section=%s)" % (c["site"]["site_va"], c["section"]))
    L.append("- call bytes: `%s` @ file_off=%s" % (c["site"]["bytes"], c["site"]["file_off"]))
    L.append("- 函数入口候选(向后 0x800, 近→远):")
    for e in c["function_entry_candidates"]:
        L.append("    - %s sig=%s dist=%d" % (e["va"], e["sig"], e["dist_from_call"]))
    L.append("- 选定入口: %s" % c["chosen_entry"])
    L.append("- 最近前置符号: %s" % json.dumps(c["nearest_symbol_before"]))
    L.append("- ±0x80 raw hex:\n  `%s`" % c["raw_window_hex"])
    L.append("- 窗口 E8 目标计数: %s" % json.dumps(c["e8_targets_in_window"]))
    L.append("- 0x12 相关指令:")
    for t in c["twelve_related_in_window"]:
        L.append("    - %s" % t)
    L.append("- 从入口反汇编到 call+0x80:")
    L.append("```asm")
    for x in c["disasm_from_entry_to_call_plus80"]:
        L.append(x)
    L.append("```")
L.append("\n## 6. 字节模式基线 (仅可执行段, 精确计数)\n")
for k, v in baseline.items():
    L.append("- %s : %d" % (k, v))
L.append("\n## 7. 调用点 ±0x80 lite 反汇编 (原始)\n")
for c in callers:
    L.append("\n### %s" % c["site"]["site_va"])
    L.append("```asm")
    for x in c["window_disasm_lite"]:
        L.append(x)
    L.append("```")
open(os.path.join(OUT, "facts.md"), "w").write("\n".join(L) + "\n")

# ---- commands.log ----
cmdlog = [
  "#!/bin/sh",
  "# R401 Card A forensic run (single batched command)",
  "cd %s" % ROOT,
  "python3 %s" % os.path.join(OUT, "forensic.py"),
  "# read-only; no gamemd.exe execution; full-section detail disasm forbidden;",
  "# E8 scan via raw bytes on executable sections; capstone detail only on <=0x180 windows.",
  "sha256sum %s" % BIN,
]
open(os.path.join(OUT, "commands.log"), "w").write("\n".join(cmdlog) + "\n")

# ---- STDOUT full summary ----
print("===== META =====")
print("sha256=%s size=%d ImageBase=%s EP=%s sects=%d symbols_pairs=%d elapsed=%.2fs" %
      (sha, len(data), hex(ib), hex(ep_va), nsecs, len(sym_pairs), ev["meta"]["elapsed_sec"]))
print("\n===== PE SECTIONS =====")
for s in secs:
    print("%-8s VA=0x%08x VS=0x%x RS=0x%x RP=0x%x exec=%d chars=%s" %
          (s["name"], s["va"], s["vsize"], s["raw_size"], s["raw_ptr"], s["exec"], s["chars"]))
print("\n===== R400 ANCHORS =====")
for va, d in anchors.items():
    print("%s exp=%s act=%s match=%s off=%s sec=%s ct=%s" %
          (va, d["expected"], d["actual"], d["match"], d["file_off"], d["section"], d.get("call_target")))
print("\n===== GLOBAL E8 XREF =====")
print("exec_e8_total=%d calls_to_408610=%d neg_target=%s neg_hits=%d" %
      (e8_total, len(call_sites), hex(neg_target), neg_hits))
for c in call_sites:
    print("  CALL %s -> %s off=%s sec=%s bytes=%s" %
          (c["site_va"], c["target"], c["file_off"], c["section"], c["bytes"]))
print("\n===== KEY SYMBOLS =====")
for a, n in ev["key_symbol_lookups"].items():
    print("  %s -> %s" % (a, n))
print("\n===== 0x408610 BODY =====")
for x in ev["function_408610"]["disasm_detail"]:
    print("  " + x)
print("  E8 targets: %s" % json.dumps(fn_e8))
print("\n===== CALLERS =====")
for c in callers:
    print("\n--- CALLER %s sec=%s ---" % (c["site"]["site_va"], c["section"]))
    print("  entry candidates: %s" % json.dumps(c["function_entry_candidates"]))
    print("  chosen_entry=%s nearest_sym=%s" % (c["chosen_entry"], json.dumps(c["nearest_symbol_before"])))
    print("  e8_targets_in_window=%s" % json.dumps(c["e8_targets_in_window"]))
    print("  twelve_related=%s" % json.dumps(c["twelve_related_in_window"]))
    print("  disasm_from_entry_to_call+0x80 (%d ins):" % len(c["disasm_from_entry_to_call_plus80"]))
    for x in c["disasm_from_entry_to_call_plus80"]:
        print("    " + x)
print("\n===== BASELINES =====")
for k, v in baseline.items():
    print("  %s : %d" % (k, v))
print("\n===== WINDOW LITE DISASM =====")
for c in callers:
    print("\n--- %s ---" % c["site"]["site_va"])
    for x in c["window_disasm_lite"]:
        print("  " + x)
print("\n===== FILES WRITTEN =====")
for f in ["evidence.json", "facts.md", "commands.log", "forensic.py"]:
    p = os.path.join(OUT, f)
    print("  %s %d bytes" % (p, os.path.getsize(p)))
print("\nDONE")
