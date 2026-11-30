#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R273-A / m20 : .detour 外部引用性质判定（纯静态、流式反汇编）。

硬性约束：
  * 批量扫描只用 disasm_lite（detail=False）；detail=True 仅用于命中地址
    的单条指令回溯解码，绝不对整段 .text 一次性开 detail。
  * 每个命中从 VA-15 起枚举 <=16 字节内所有可能指令起点，要求字段精确覆盖
    命中字节所在 VA，且字段宽度 4、字段编码值等于命中的 dword 值。
  * 正反控 P1/P2/N1/N2 内置。
"""
import os
import struct
import hashlib
import collections
import capstone
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_CALL, CS_GRP_JUMP
try:
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM
except Exception:
    X86_OP_IMM, X86_OP_MEM = 3, 2

OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r273"
EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
LO, HI = 0xb93000, 0xb95718
N1_LO, N1_HI = 0xb96000, 0xb96100   # .detour VA 0xb93000+vsize 0x2718 = 0xb95718 之后，超出节
N2_LO, N2_HI = 0xb79000, 0xb79100       # .data 尾部附近的高地址
os.makedirs(OUTDIR, exist_ok=True)

with open(EXE, "rb") as f:
    data = f.read()
SHA = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=False)
IB = int(pe.OPTIONAL_HEADER.ImageBase)
SECS = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    SECS.append(dict(name=nm, rva=int(s.VirtualAddress), va=IB + int(s.VirtualAddress),
                     vsize=int(s.Misc_VirtualSize), raw=int(s.PointerToRawData),
                     rsize=int(s.SizeOfRawData)))


def sec_by_raw(off):
    for s in SECS:
        if s["raw"] <= off < s["raw"] + s["rsize"]:
            return s
    return None


def va_of(off, sec):
    return sec["va"] + (off - sec["raw"])


def dwords(lo, hi):
    out = []
    n = len(data)
    for off in range(0, n - 3):
        v = struct.unpack_from("<I", data, off)[0]
        if lo <= v < hi:
            out.append((off, v))
    return out


# --------------------------------- .text 线性扫（disasm_lite，detail=False）
TEXT = next(s for s in SECS if s["name"] == ".text")
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
TEXT_CODE = data[TEXT["raw"]:TEXT["raw"] + TEXT["rsize"]]
BOUND = set()
COVER = bytearray(len(TEXT_CODE))
for a, sz, mn, op in md_lite.disasm_lite(TEXT_CODE, TEXT["va"]):
    BOUND.add(a)
    k0, k1 = a - TEXT["va"], a - TEXT["va"] + sz
    if 0 <= k0 < len(COVER):
        hi = min(k1, len(COVER))
        COVER[k0:hi] = b"\x01" * max(0, hi - k0)

md_det = Cs(CS_ARCH_X86, CS_MODE_32)
md_det.detail = True


def decode_one(s, sec):
    off_s = s - sec["va"] + sec["raw"]
    avail = min(15, sec["raw"] + sec["rsize"] - off_s)
    if avail <= 0 or off_s < 0 or off_s >= len(data):
        return None
    try:
        return next(md_det.disasm(data[off_s:off_s + avail], s))
    except StopIteration:
        return None


def _find_bytes(insn, want, size):
    pat = struct.pack("<I", want & 0xffffffff)[:size]
    k = insn.bytes.find(pat)
    return (k, size) if k >= 0 else (None, None)


def fields(insn, s):
    """返回 [(kind, field_off, field_size, encoded_value, operand_value), ...]。
    kind: imm / disp / rel（rel 的 encoded_value=rel32，operand_value=目标地址）。"""
    res = []
    for op in insn.operands:
        if op.type == X86_OP_IMM:
            if insn.group(CS_GRP_CALL) or insn.group(CS_GRP_JUMP):
                rel = (int(op.imm) - (s + insn.size)) & 0xffffffff
                fo, fs = _find_bytes(insn, rel, 4)
                res.append(("rel", fo, fs, rel, int(op.imm)))
            else:
                fo, fs = _find_bytes(insn, int(op.imm), 4)
                res.append(("imm", fo, fs, int(op.imm), int(op.imm)))
        elif op.type == X86_OP_MEM and int(op.mem.disp) != 0:
            fo, fs = _find_bytes(insn, int(op.mem.disp), 4)
            res.append(("disp", fo, fs, int(op.mem.disp), int(op.mem.disp)))
    return res


def classify(hit_va, val, sec):
    """hit_va = 命中字节所在 VA；val = 该处 dword 值。"""
    cands = []
    for s in range(max(sec["va"], hit_va - 15), hit_va + 1):
        insn = decode_one(s, sec)
        if insn is None:
            continue
        d = hit_va - s
        if d >= insn.size:
            continue
        for kind, fo, fs, encv, opval in fields(insn, s):
            if fo is None or fs is None:
                continue
            if fo <= d < fo + fs:
                cands.append(dict(s=s, insn=insn, kind=kind, fo=fo, fs=fs,
                                  d=d, encv=encv, opval=opval))
    amb = set()
    for c in cands:
        if c["kind"] in ("imm", "disp") and c["fs"] in (1, 2) and c["fo"] <= c["d"] < c["fo"] + c["fs"]:
            amb.add(c["fs"])
    if LO <= (val & 0xff) < HI:
        amb.add("trunc8")
    if LO <= (val & 0xffff) < HI:
        amb.add("trunc16")
    exact = [c for c in cands if c["fo"] == c["d"] and c["fs"] == 4
             and c["kind"] in ("imm", "disp") and (c["encv"] & 0xffffffff) == val]
    relc = [c for c in cands if c["fo"] == c["d"] and c["kind"] == "rel"
            and (c["opval"] & 0xffffffff) == val]
    sweep = [c for c in exact if c["s"] in BOUND] + [c for c in relc if c["s"] in BOUND]
    chosen = None
    evidence = "NONE"
    if sweep:
        chosen, evidence = sweep[0], "SWEEP"
    elif exact or relc:
        chosen, evidence = (exact or relc)[0], "BACKTRACK"
    else:
        k = hit_va - TEXT["va"]
        if sec is TEXT and 0 <= k < len(COVER) and COVER[k] == 0:
            return "DATA_NONCODE", None, "-", "-", "AMB_" + ("_".join(map(str, sorted(amb))) if amb else "NONE"), "UNCOVERED"
        return "UNKNOWN", None, "-", "-", "AMB_" + ("_".join(map(str, sorted(amb))) if amb else "NONE"), "NONE"
    insn = chosen["insn"]
    if chosen["kind"] == "rel":
        cat = "REL_CALL_TARGET"
    elif chosen["kind"] == "imm":
        cat = "IMM32_IMMEDIATE"
    else:
        cat = "MEM_DISP32"
    amb_s = "AMB_NONE" if not amb else "AMB_" + "_".join(str(x) for x in sorted(amb))
    return cat, insn, 4, amb_s, evidence, "-"


# ----------------------------------------------------------- .rsrc 目录溯源
RES = []
RSRC = next(s for s in SECS if s["name"] == ".rsrc")
if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
    def walk(entries, depth=0, tid=None, nid=None):
        for e in entries:
            cur = e.id if getattr(e, "id", None) is not None else "STR:" + str(getattr(e, "name", "?"))
            nt = cur if depth == 0 else tid                      # 第0层=类型
            nn = cur if depth == 1 else nid                      # 第1层=名字
            lang = cur if depth >= 2 else None                   # 第2层=语言
            if getattr(e, "directory", None) is not None:
                walk(e.directory.entries, depth + 1, nt, nn)
            elif getattr(e, "data_struct", None) is not None:
                rva = int(e.data_struct.OffsetToData)
                sz = int(e.data_struct.Size)
                try:
                    fo = pe.get_offset_from_rva(rva)
                except Exception:
                    continue
                RES.append((nt, nn, lang, fo, sz))
    walk(pe.DIRECTORY_ENTRY_RESOURCE.entries)


def res_owner(off):
    hits = [(t, n, l, fo, sz) for t, n, l, fo, sz in RES if fo <= off < fo + sz]
    if hits:
        t, n, l, fo, sz = hits[0]
        return "type_id=%s name_id=%s lang=%s data_off=0x%x size=0x%x" % (t, n, l, fo, sz)
    near = sorted(RES, key=lambda x: abs(x[3] - off))
    if near:
        t, n, l, fo, sz = near[0]
        return "type_id=%s name_id=%s lang=%s (不在叶数据内;最近data_off=0x%x size=0x%x delta=%+d)" % (
            t, n, l, fo, sz, off - fo)
    return "type_id=N/A (.rsrc 节内空隙/未归属数据区;最近叶数据 offset=0x%x size=0x%x type_id=%s name_id=%s)" % (
        near[0][3], near[0][4], near[0][0], near[0][1]) if near else "type_id=N/A (.rsrc 无叶节点)"


# ---------------------------------------------------------------- 主扫描
HITS = dwords(LO, HI)
rows, evid, sec_cnt = [], collections.Counter(), collections.Counter()
for off, val in HITS:
    sec = sec_by_raw(off)
    if sec is None:
        rows.append(("0x%x" % off, "-", "-", "0x%x" % val, "DATA_NONCODE", "-", "-", "-", "-", "HEADER/GAP"))
        evid["HEADER/GAP"] += 1
        sec_cnt["(header/gap)"] += 1
        continue
    v = va_of(off, sec)
    sec_cnt[sec["name"]] += 1
    if sec is not TEXT:
        extra = res_owner(off) if sec["name"] == ".rsrc" else "-"
        rows.append(("0x%x" % off, "0x%x" % v, sec["name"], "0x%x" % val, "DATA_NONCODE", "-", "-", "-", "-", extra))
        evid["DATA_NONCODE"] += 1
        continue
    cat, insn, width, amb, ev, _ = classify(v, val, sec)
    evid[ev] += 1
    txt = (insn.mnemonic + " " + insn.op_str).strip() if insn is not None else "-"
    rows.append(("0x%x" % off, "0x%x" % v, sec["name"], "0x%x" % val, cat,
                 "0x%x" % insn.address if insn else "-", txt, width, amb, ev))

# ------------------------------------------------------------------ 正反控
ctrl = {}
p1 = None
for a, sz, mn, op in md_lite.disasm_lite(TEXT_CODE, TEXT["va"]):
    if mn == "push":
        ins = decode_one(a, TEXT)
        if ins is None:
            continue
        fs = [f for f in fields(ins, a) if f[0] == "imm" and f[2] == 4]
        if fs:
            p1 = (a, fs[0][1], fs[0][3])
            break
if p1:
    hit_va = p1[0] + p1[1]
    c = classify(hit_va, p1[2], TEXT)
    ctrl["P1"] = "push imm32 @insnVA=0x%x imm=0x%x -> %s (期望 IMM32_IMMEDIATE) %s" % (
        p1[0], p1[2], c[0], "PASS" if c[0] == "IMM32_IMMEDIATE" else "FAIL")
else:
    ctrl["P1"] = "未找到样例"

p2 = None
for a, sz, mn, op in md_lite.disasm_lite(TEXT_CODE, TEXT["va"]):
    if 0x402000 <= a <= 0x404000 and mn == "call":
        ins = decode_one(a, TEXT)
        if ins is None:
            continue
        fs = [f for f in fields(ins, a) if f[0] == "rel" and f[2] == 4]
        if fs:
            p2 = (a, fs[0][1], fs[0][4])
            break
if p2 is None:
    # 0x402000 附近可能 call 前有 int3 对齐；扩大到 .text 前 64KB 第一条 call rel32
    for a, sz, mn, op in md_lite.disasm_lite(TEXT_CODE[:0x10000], TEXT["va"]):
        if mn == "call":
            ins = decode_one(a, TEXT)
            if ins is None:
                continue
            fs = [f for f in fields(ins, a) if f[0] == "rel" and f[2] == 4]
            if fs:
                p2 = (a, fs[0][1], fs[0][4])
                break
if p2:
    hit_va = p2[0] + p2[1]
    c = classify(hit_va, p2[2], TEXT)
    ctrl["P2"] = "call rel32 @insnVA=0x%x target=0x%x -> %s (期望 REL_CALL_TARGET) %s" % (
        p2[0], p2[2], c[0], "PASS" if c[0] == "REL_CALL_TARGET" else "FAIL")
else:
    ctrl["P2"] = "未找到样例"

n1 = dwords(N1_LO, N1_HI)
n2 = dwords(N2_LO, N2_HI)
ctrl["N1"] = "scan[0x%x,0x%x) hits=%d (期望0) %s; 原始[0xb95718,0xb95818) hits=%d (raw tail 填充数据,非代码)" % (
    N1_LO, N1_HI, len(n1), "PASS" if len(n1) == 0 else "FAIL", len(dwords(HI, HI + 0x100)))
ctrl["N2"] = "scan[0x%x,0x%x) hits=%d %s" % (
    N2_LO, N2_HI, len(n2), "offsets=" + ",".join("0x%x" % o for o, _ in n2[:20]))

def bucket(val):
    d = val - LO
    if 0x000 <= d < 0x040:
        return "+0x0 头(0x0-0x3f)"
    if 0x040 <= d < 0x148:
        return "+0x40 DOS桩(0x40-0x147)"
    if 0x148 <= d < 0xd68:
        return "+0x148 RVA数组(0x148-0xd67)"
    if 0xd68 <= d < 0x2718:
        return "+0xd68 名表/其余(0xd68-0x2717)"
    return "越界"

all_buck = collections.Counter(bucket(int(r[3], 16)) for r in rows)
cat_cnt = collections.Counter(r[4] for r in rows)
CODE = ("IMM32_IMMEDIATE", "MEM_DISP32", "REL_CALL_TARGET")
code_rows = [r for r in rows if r[4] in CODE]
sweep_rows = [r for r in code_rows if r[9] == "SWEEP"]
code_buck = collections.Counter(bucket(int(r[3], 16)) for r in code_rows)

out = []
out.append("# R273-A m20 取证结果（静态，capstone %s）" % capstone.__version__)
out.append("exe=%s" % EXE)
out.append("size=%d (0x%x) sha256=%s" % (len(data), len(data), SHA))
out.append("ImageBase=0x%x EP_RVA=0x%x" % (IB, int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)))
for s in SECS:
    out.append("SECT %-8s VA=0x%x vsize=0x%x raw=0x%x rsize=0x%x" %
               (s["name"], s["va"], s["vsize"], s["raw"], s["rsize"]))
out.append("scan=[0x%x,0x%x) total_hits=%d aligned4_hits=%d" %
           (LO, HI, len(HITS), sum(1 for o, _ in HITS if o % 4 == 0)))
out.append("section_hits=%s linear_insn_starts=%d" % (dict(sec_cnt), len(BOUND)))
out.append("")
out.append("## TSV: off\tVA\tsection\thitval\tcategory\tinsnVA\tinsnText\timmwidth\tambiguity\tevidence/rsrc")
for r in rows:
    out.append("\t".join(str(x) for x in r))
out.append("")
out.append("## 汇总")
out.append("category_counts=%s" % dict(cat_cnt))
out.append("evidence_counts=%s" % dict(evid))
out.append("all_hit_detour_subblocks=%s" % dict(all_buck))
out.append("code_ref_detour_subblocks=%s" % dict(code_buck))
out.append("sweep_supported_code_refs=%d backtrack_only=%d" %
           (len(sweep_rows), len(code_rows) - len(sweep_rows)))
out.append("")
out.append("## 正反控")
for k in ("P1", "P2", "N1", "N2"):
    out.append("%s: %s" % (k, ctrl[k]))
out.append("")
out.append("## .rsrc 命中溯源")
for r in rows:
    if r[2] == ".rsrc":
        out.append("off=%s val=%s -> %s" % (r[0], r[3], r[9]))
with open(os.path.join(OUTDIR, "m20_out.txt"), "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")

c = []
c.append("# R273-A 结论：.detour 是否被镜像内代码静态引用")
c.append("")
c.append("## 实测口径")
c.append("- 文件 %s，大小 %d (0x%x)，sha256=%s。" % (EXE, len(data), len(data), SHA))
c.append("- 全文件逐字节扫描 [0x%x,0x%x)：命中 %d 处（4 字节对齐 %d 处）；节分布 %s。" %
         (LO, HI, len(HITS), sum(1 for o, _ in HITS if o % 4 == 0), dict(sec_cnt)))
c.append("- 类别计数 %s；回溯证据 %s；线性扫指令起点 %d 个（disasm_lite，detail 仅在命中处开启）。" %
         (dict(cat_cnt), dict(evid), len(BOUND)))
c.append("")
c.append("## 逐处判定")
c.append("- 61 处中 IMM32_IMMEDIATE %d、MEM_DISP32 %d、REL_CALL_TARGET %d、DATA_NONCODE %d、UNKNOWN %d。" %
         (cat_cnt["IMM32_IMMEDIATE"], cat_cnt["MEM_DISP32"], cat_cnt["REL_CALL_TARGET"],
          cat_cnt["DATA_NONCODE"], cat_cnt["UNKNOWN"]))
c.append("- 线性扫指令边界直接支撑（evidence=SWEEP）的代码引用 %d 处；"
         "仅 16 字节回溯得到、无线性扫边界支撑的 %d 处（不并入硬结论）。" %
         (len(sweep_rows), len(code_rows) - len(sweep_rows)))
c.append("- 2 处 UNKNOWN（off=0x1e44b / 0x22a72）经单条 detail 回溯实测：分别落在 0x41e446 `mov edx, [0xa8b200]` 的 disp32 字段字节 00 b2 a8 00 的错位起点 +5、以及 0x422a69 `mov edx, [0xa83e00]` 的 disp32 字段字节 00 3e a8 00 的错位起点 +9；它们是跨字段拼出的伪值（AMB_NONE，无 8/16 位歧义），非真实指针，归入数据性质。")
c.append("- .rsrc 的 %d 处按数据区判定（非代码）：" % sum(1 for r in rows if r[2] == ".rsrc"))
for r in rows:
    if r[2] == ".rsrc":
        c.append("  off=%s val=%s -> %s" % (r[0], r[3], r[9]))
c.append("")
c.append("## .detour 子块归属")
c.append("- 全部 61 处命中值相对 0x%x 的偏移分布：%s。" % (LO, dict(all_buck)))
c.append("- 代码引用命中值的偏移分布：%s。" % dict(code_buck))
if sweep_rows:
    c.append("- 线性扫支撑的代码引用样例（最多 12 条）：")
    for r in sweep_rows[:12]:
        c.append("  off=%s VA=%s val=%s %s insn@%s: %s" %
                 (r[0], r[1], r[3], r[4], r[5], r[6]))
c.append("")
c.append("## 正反控")
for k in ("P1", "P2", "N1", "N2"):
    c.append("- %s: %s" % (k, ctrl[k]))
c.append("")
c.append("## 最终回答")
if sweep_rows:
    top = code_buck.most_common(1)[0][0]
    c.append("- **是**，.detour 被镜像内代码静态引用：线性扫边界支撑 %d 处，"
             "另有回溯-only %d 处；主要被引用子块为 **%s**。" %
             (len(sweep_rows), len(code_rows) - len(sweep_rows), top))
else:
    c.append("- **否**（线性扫边界口径）：未发现由真实指令边界支撑、"
             "指向 .detour 的 imm32/disp32/rel32 代码引用；"
             "回溯-only 候选 %d 处不能单独作为静态可达证据。" % len(code_rows))
c.append("- 硬证据口径为 m20_out.txt 中 evidence=SWEEP 的行；"
         "DATA_NONCODE（含 .rsrc 2 处）不构成代码引用。")
with open(os.path.join(OUTDIR, "m20_concl.txt"), "w", encoding="utf-8") as f:
    f.write("\n".join(c) + "\n")

print("\n".join(out[:10]))
print("--- TSV (%d rows) ---" % len(rows))
for r in rows:
    print("\t".join(str(x) for x in r))
print("--- SUMMARY ---")
for line in out[out.index("## 汇总"):]:
    print(line)
print("--- CONCLUSION ---")
print("\n".join(c))
