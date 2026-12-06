#!/usr/bin/env python3
# S442-R442-A one-shot static forensics. Emits all evidence files in a single run.
import hashlib
import json
import os
import struct

from capstone import (Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_REG, CS_OP_MEM,
                      CS_AC_READ, CS_AC_WRITE)
from capstone.x86 import X86_OP_REG, X86_OP_MEM

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r442/S442-R442-A"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
BASE_VA = 0x400000
S90, S88 = 0xB78B90, 0xB78B88
LITS90 = [0x7CF79E, 0x7CFA15, 0x7CFA48, 0x7CFA57, 0x7CFA6D, 0x7CFA78,
          0x7CFA8A, 0x7CFA9D, 0x7CFAC6, 0x7CFAE9, 0x7CFB04, 0x7CFDF7,
          0x7CFE0A, 0x7D02BF, 0x7D02EF, 0x7D02FE, 0x7D0314, 0x7D031F,
          0x7D0331, 0x7D0369, 0x7D0389]
LITS88 = [0x7CFA23, 0x7CFA43, 0x7CFA5D, 0x7CFB0A, 0x7CFE02, 0x7D02CD,
          0x7D02EA, 0x7D0304]
CLUSTERS = [("A", 0x7CFA00, 0x7CFAF0), ("B", 0x7D02B0, 0x7D03A0)]
SINKS = {"cmp", "test", "add", "sub", "adc", "sbb", "and", "or", "xor",
         "neg", "imul", "idiv", "div", "shl", "shr", "sar", "rol", "ror",
         "xadd", "cmpxchg"}

BASE = {r: r for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")}
for alias, base in (("ax", "eax"), ("al", "eax"), ("ah", "eax"),
                    ("bx", "ebx"), ("bl", "ebx"), ("bh", "ebx"),
                    ("cx", "ecx"), ("cl", "ecx"), ("ch", "ecx"),
                    ("dx", "edx"), ("dl", "edx"), ("dh", "edx"),
                    ("si", "esi"), ("di", "edi"), ("bp", "ebp"), ("sp", "esp")):
    BASE[alias] = base
def base_of(r):
    return BASE.get(r, r)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

with open(EXE, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
raw = lambda va: va - BASE_VA
at = lambda va: data[raw(va)] if 0 <= raw(va) < len(data) else 0
hx = lambda va, n: " ".join("%02x" % b for b in data[raw(va):raw(va) + n])
pack = lambda x: struct.pack("<I", x)

result = {
    "task": "S442-R442-A", "sha256": sha, "sha_ok": sha == EXPECT_SHA,
    "file_size": len(data), "rounds_actual": "__ROUND__", "overtime": "__OVERTIME__",
    "literals": [], "stats": {}, "controls": {}, "clusters": [], "verdict": "",
}

# ---------- controls ----------
res90 = 0
needle = pack(0xB78B8C)
pos = 0
while True:
    i = data.find(needle, pos)
    if i < 0:
        break
    res90 += 1
    pos = i + 1
pc_a = hx(0x7CFB03, 5)
pc_b = hx(0x7CFB08, 6)
result["controls"] = {
    "positive_0x7CFB03": pc_a,
    "positive_expect": "a3 90 8b b7 00",
    "positive_ok": pc_a == "a3 90 8b b7 00",
    "positive_0x7CFB08": pc_b,
    "positive_expect_2": "89 35 88 8b b7 00",
    "positive_ok_2": pc_b == "89 35 88 8b b7 00",
    "negative_literal_0xB78B8C_hits": res90,
    "negative_ok": res90 == 0,
}

# ---------- literal byte classification ----------
PATS = {
    b"\xa1": ("READ", "mov eax,[imm32]", 1),
    b"\xa3": ("WRITE", "mov [imm32],eax", 1),
    b"\x8b\x0d": ("READ", "mov ecx,[imm32]", 2),
    b"\x8b\x15": ("READ", "mov edx,[imm32]", 2),
    b"\x8b\x05": ("READ", "mov eax,[imm32]", 2),
    b"\x89\x35": ("WRITE", "mov [imm32],esi", 2),
    b"\x89\x05": ("WRITE", "mov [imm32],eax", 2),
    b"\x89\x1d": ("WRITE", "mov [imm32],ebx", 2),
    b"\x83\x25": ("READ", "cmp dword [imm32],imm8", 2),
    b"\x3b\x05": ("READ", "cmp eax,[imm32]", 2),
    b"\x3b\x1d": ("READ", "cmp ebx,[imm32]", 2),
    b"\x39\x05": ("READ", "cmp [imm32],eax", 2),
    b"\x85\xc0": ("OTHER", "test eax,eax", 2),
}

def lit_record(L, slot):
    lit_ok = data[raw(L):raw(L) + 4] == pack(slot)
    ctx = hx(L - 4, 12)
    mode, desc, n = "OTHER", "unclassified", 0
    for pat, (m, d, ln) in PATS.items():
        if bytes(data[raw(L) - ln:raw(L)]) == pat:
            mode, desc, n = m, d, ln
            break
    cap = []
    for back in (1, 2):
        s = L - back
        if raw(s) < 0:
            continue
        for ins in md.disasm(data[raw(s):raw(s) + 14], s, count=3):
            if ins.address <= L and ins.address + ins.size >= L + 4:
                disp_hit = any(o.type == X86_OP_MEM and o.mem.disp in (S90, S88)
                               for o in ins.operands)
                modes = []
                for o in ins.operands:
                    if o.type == X86_OP_MEM and o.mem.disp in (S90, S88):
                        tag = "S90" if o.mem.disp == S90 else "S88"
                        acc = (("R" if o.access & CS_AC_READ else "") +
                               ("W" if o.access & CS_AC_WRITE else ""))
                        modes.append(tag + ":" + acc)
                if disp_hit:
                    cap.append({"va": hex(ins.address), "bytes": ins.bytes.hex(" "),
                                "ins": ins.mnemonic + " " + ins.op_str,
                                "mem_modes": modes})
    bucket = "OTHER"
    if lit_ok:
        sl = "90" if slot == S90 else "88"
        if mode == "READ":
            bucket = "READ" + sl
        elif mode == "WRITE":
            bucket = "WRITE" + sl
    return {"va": hex(L), "slot": hex(slot), "literal_ok": lit_ok,
            "bytes_Lminus4": ctx, "pattern_end": desc, "mode": mode,
            "bucket": bucket, "capstone": cap}

for L in LITS90:
    result["literals"].append(lit_record(L, S90))
for L in LITS88:
    result["literals"].append(lit_record(L, S88))

stats = {k: 0 for k in ("READ90", "WRITE90", "READ88", "WRITE88", "OTHER")}
for r in result["literals"]:
    stats[r["bucket"]] += 1
result["stats"] = stats

# ---------- bounded per-cluster function analysis ----------
def analyze_function(start):
    buf = data[raw(start):raw(start) + 0x100]
    insns = list(md.disasm(buf, start))
    if not insns:
        return None
    end_va = insns[-1].address + insns[-1].size
    boundary = "window_truncated"
    for i, ins in enumerate(insns):
        if ins.mnemonic in ("ret", "retn", "retf"):
            nb = buf[ins.address + ins.size - start] if ins.address + ins.size - start < len(buf) else 0
            if nb in (0x55, 0xCC):
                end_va = ins.address + ins.size
                boundary = "ret_then_push_ebp" if nb == 0x55 else "ret_then_int3"
                break
    insns = [i for i in insns if i.address < end_va]
    accesses, chain, taint = [], [], {}
    for ins in insns:
        src, dst, lread, lwrite = set(), set(), set(), set()
        for o in ins.operands:
            if o.type == X86_OP_REG:
                rn = base_of(ins.reg_name(o.reg))
                if o.access & CS_AC_READ:
                    src.add(rn)
                if o.access & CS_AC_WRITE:
                    dst.add(rn)
            elif o.type == X86_OP_MEM:
                if o.mem.base:
                    src.add(base_of(ins.reg_name(o.mem.base)))
                if o.mem.index:
                    src.add(base_of(ins.reg_name(o.mem.index)))
                if o.mem.disp in (S90, S88):
                    lab = "S90" if o.mem.disp == S90 else "S88"
                    acc = (("R" if o.access & CS_AC_READ else "") +
                           ("W" if o.access & CS_AC_WRITE else ""))
                    accesses.append({"va": hex(ins.address), "bytes": ins.bytes.hex(" "),
                                     "ins": ins.mnemonic + " " + ins.op_str,
                                     "slot": lab, "access": acc})
                    if o.access & CS_AC_READ:
                        lread.add(lab)
                    if o.access & CS_AC_WRITE:
                        lwrite.add(lab)
        combined = set(lread)
        for r in src:
            combined |= taint.get(r, set())
        if {"S90", "S88"} <= combined and ins.mnemonic in SINKS:
            chain.append({"va": hex(ins.address), "bytes": ins.bytes.hex(" "),
                          "ins": ins.mnemonic + " " + ins.op_str,
                          "carries": sorted(combined)})
        for r in dst:
            taint.pop(r, None)
        for r in dst:
            taint[r] = set(combined)
    return {"start": hex(start), "end": hex(end_va), "boundary": boundary,
            "insn_count": len(insns),
            "slot_accesses": accesses, "shared_chain": chain,
            "reads": sorted({a["slot"] for a in accesses if "R" in a["access"]}),
            "writes": sorted({a["slot"] for a in accesses if "W" in a["access"]})}

for name, cstart, cend in CLUSTERS:
    # bounded backward prologue scan (byte patterns only, <=0x40 bytes)
    fn_start = cstart
    for va in range(max(BASE_VA, cstart - 0x40), cstart):
        if bytes(data[raw(va):raw(va) + 3]) in (b"\x55\x8b\xec", b"\x55\x8b\xff"):
            fn_start = va
    fns, cur = [], fn_start
    guard = 0
    while cur <= cend + 0x10 and guard < 6:
        guard += 1
        fn = analyze_function(cur)
        if not fn:
            break
        fns.append(fn)
        nxt = int(fn["end"], 16)
        if nxt <= cur or nxt > cend + 0x40:
            break
        while raw(nxt) < len(data) and data[raw(nxt)] == 0xCC and nxt <= cend + 0x40:
            nxt += 1
        cur = nxt
    result["clusters"].append({"name": name, "range": [hex(cstart), hex(cend)],
                               "prologue_scan_start": hex(fn_start),
                               "functions": fns})

h1 = any({"S90", "S88"} <= set(f["reads"]) and f["shared_chain"]
         for c in result["clusters"] for f in c["functions"])
all_read90 = any("S90" in f["reads"] for c in result["clusters"] for f in c["functions"])
all_read88 = any("S88" in f["reads"] for c in result["clusters"] for f in c["functions"])
bounded = all(f["boundary"] != "window_truncated"
              for c in result["clusters"] for f in c["functions"])
if h1:
    result["verdict"] = "H1"
elif bounded and not (all_read90 and all_read88):
    result["verdict"] = "H2"
elif not bounded:
    result["verdict"] = "H3"
else:
    result["verdict"] = "H2 (read sets disjoint or no shared chain; review chain_hits)"

# ---------- emit ----------
os.makedirs(OUTDIR, exist_ok=True)
with open(os.path.join(OUTDIR, "result.txt"), "w") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

L = []
L.append("# S442-R442-A EVIDENCE — 0xB78B90 / 0xB78B88 读取侧配对静态取证\n")
L.append("- 实际轮次: `__ROUND__`（主会话回填）  OVERTIME: `__OVERTIME__`（主会话回填）")
L.append("- 取证方式: t628 静态，单一脚本一次运行；未启动 gamemd.exe，未做运行期推断。")
L.append("- EXE: `%s`" % EXE)
L.append("- SHA256 实测: `%s`；期望 `%s`；一致: **%s**" % (sha, EXPECT_SHA, sha == EXPECT_SHA))
L.append("- 文件大小: %d 字节；VA→raw = VA-0x400000；Capstone detail=True 仅用于 ≤0x100 字节有界窗口。\n" % len(data))
c = result["controls"]
L.append("## 正控 / 反控\n")
L.append("| 项 | 实测字节 | 期望 | 结果 |")
L.append("|---|---|---|---|")
L.append("| 正控 0x7CFB03 | `%s` | `a3 90 8b b7 00` | %s |" % (c["positive_0x7CFB03"], c["positive_ok"]))
L.append("| 正控 0x7CFB08 | `%s` | `89 35 88 8b b7 00` | %s |" % (c["positive_0x7CFB08"], c["positive_ok_2"]))
L.append("| 反控 0xB78B8C 全文件字面命中 | %d | 0 | %s |\n" % (c["negative_literal_0xB78B8C_hits"], c["negative_ok"]))

L.append("## 逐字面判读（前 6 字节；L-4 起 12 字节窗口）\n")
L.append("| 字面 VA | slot | L-4..L+7 字节 | 前缀判读 | 桶 | Capstone 对应指令（VA / 字节 / 访问） |")
L.append("|---|---|---|---|---|---|")
for r in result["literals"]:
    cap = "<br>".join("%s `%s` %s [%s]" % (x["va"], x["bytes"], x["ins"], ",".join(x["mem_modes"]))
                      for x in r["capstone"]) if r["capstone"] else "—"
    L.append("| %s | %s | `%s` | %s | %s | %s |" %
             (r["va"], r["slot"], r["bytes_Lminus4"], r["pattern_end"], r["bucket"], cap))
L.append("")
L.append("| 桶 | 计数 |")
L.append("|---|---|")
for k in ("READ90", "WRITE90", "READ88", "WRITE88", "OTHER"):
    L.append("| %s | %d |" % (k, stats[k]))
L.append("")

for cl in result["clusters"]:
    L.append("## 密集簇 %s：`%s`..`%s`（向后 ≤0x40 字节仅字节模式扫 prologue）\n" %
             (cl["name"], cl["range"][0], cl["range"][1]))
    L.append("- 反汇编起点: `%s`（prologue 扫描起点 `%s`）" %
             (cl["functions"][0]["start"] if cl["functions"] else "n/a", cl["prologue_scan_start"]))
    for fn in cl["functions"]:
        L.append("\n### 函数 `%s`..`%s` — 边界=%s，指令=%d" %
                 (fn["start"], fn["end"], fn["boundary"], fn["insn_count"]))
        L.append("- 读取槽: %s；写入槽: %s" % (fn["reads"] or "无", fn["writes"] or "无"))
        L.append("\n| 指令 VA | 字节 | 指令 | 槽 | 访问 |")
        L.append("|---|---|---|---|---|")
        for a in fn["slot_accesses"]:
            L.append("| %s | `%s` | `%s` | %s | %s |" %
                     (a["va"], a["bytes"], a["ins"], a["slot"], a["access"]))
        L.append("")
        if fn["shared_chain"]:
            L.append("**同一算术/比较链命中（两槽数据流汇合）：**\n")
            for ch in fn["shared_chain"]:
                L.append("- %s `%s` `%s` 携带 %s" % (ch["va"], ch["bytes"], ch["ins"], ",".join(ch["carries"])))
        else:
            L.append("同一算术/比较链命中：无。")
        L.append("")
    L.append("")

L.append("## 判定（机械规则）\n")
L.append("- 同一可界定函数内同时 READ90+READ88 且出现共同算术/比较链命中 → H1。")
L.append("- 两槽读取函数集不相交/仅一槽被读且函数边界均可界定 → H2。")
L.append("- 读取点无法归入可界定函数体或编码歧义 → H3。")
L.append("- 簇内函数均成功界定: %s；簇内 READ90=%s, READ88=%s；同函数共用链=%s" %
         (bounded, all_read90, all_read88, h1))
L.append("- **实测结论: %s**" % result["verdict"])
L.append("- 数据等价不等于函数指针语义或运行期对象身份；本证据只陈述静态槽访问与数据流汇合。\n")
L.append("轮次占位: 实际轮次=`__ROUND__`，OVERTIME=`__OVERTIME__`（主会话回填）。")

with open(os.path.join(OUTDIR, "EVIDENCE.md"), "w") as f:
    f.write("\n".join(L))

S = []
S.append("# S442-R442-A SUMMARY_A\n")
S.append("- SHA256 校验: %s；正控 a3/8935 写识别: %s/%s；反控 0xB78B8C 命中=%d (%s)" %
         (sha == EXPECT_SHA, c["positive_ok"], c["positive_ok_2"],
          c["negative_literal_0xB78B8C_hits"], c["negative_ok"]))
S.append("- 桶计数: " + ", ".join("%s=%d" % (k, stats[k]) for k in ("READ90", "WRITE90", "READ88", "WRITE88", "OTHER")))
for cl in result["clusters"]:
    S.append("- 簇 %s 函数: %s" % (cl["name"], "; ".join(
        "%s..%s [%s] R=%s W=%s chain=%d" % (f["start"], f["end"], f["boundary"],
        f["reads"], f["writes"], len(f["shared_chain"])) for f in cl["functions"])))
S.append("- **判定: %s**" % result["verdict"])
S.append("- 实际轮次: `__ROUND__`；OVERTIME: `__OVERTIME__`（主会话回填）。")
with open(os.path.join(OUTDIR, "SUMMARY_A.md"), "w") as f:
    f.write("\n".join(S) + "\n")

print(json.dumps({
    "sha_ok": sha == EXPECT_SHA, "controls": c, "stats": stats,
    "clusters": [{"name": x["name"],
                  "functions": [{"start": f["start"], "end": f["end"],
                                 "boundary": f["boundary"], "reads": f["reads"],
                                 "writes": f["writes"],
                                 "slot_accesses": f["slot_accesses"],
                                 "shared_chain": f["shared_chain"]}
                                for f in x["functions"]]} for x in result["clusters"]],
    "verdict": result["verdict"],
    "outputs": ["EVIDENCE.md", "result.txt", "SUMMARY_A.md", "evidence.py"],
}, indent=2, ensure_ascii=False))
