#!/usr/bin/env python3
"""Independent value-tree reimplementation for R92 EXEC2.

Reads only ra2bench/gamemd.exe. Writes only under _r92/_exec2/.
No reuse/import of any pre-existing analysis script.
"""
import os, re, sys, json, random, hashlib, time, bisect
from collections import Counter, defaultdict

import pefile
import capstone
from capstone import x86

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r93/probe_hy4/out")
os.makedirs(OUT, exist_ok=True)

T0 = time.time()
def log(*a):
    print("[%6.1fs]" % (time.time() - T0), *a, flush=True)

# ---------------------------------------------------------------- PE / image
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
TEXT_VA = IB + text.VirtualAddress
TEXT_SIZE = text.Misc_VirtualSize
TEXT_END = TEXT_VA + TEXT_SIZE
raw = open(EXE, "rb").read()
SHA = hashlib.sha256(raw).hexdigest()

def read_va(va, n):
    off = pe.get_offset_from_rva(va - IB)
    return raw[off:off + n]

# ------------------------------------------------- objdump: authoritative set
log("objdump: disassembling ...")
import subprocess
p = subprocess.run(["i686-w64-mingw32-objdump", "-d", "-M", "intel", EXE],
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=300)
od = p.stdout.decode("utf-8", "replace")
ADDR_RE = re.compile(r"^\s*([0-9a-fA-F]{6,16}):\s+((?:[0-9a-fA-F]{2} )+)\s*(.*)$")
insn_addrs = {}
for line in od.splitlines():
    m = ADDR_RE.match(line)
    if m:
        insn_addrs[int(m.group(1), 16)] = (bytes.fromhex(m.group(2).replace(" ", "")), m.group(3))
ALL = sorted(insn_addrs)
log("objdump instruction start addresses:", len(ALL))

REGS64 = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
CALL_RE = re.compile(r"call\s+DWORD PTR \[(" + "|".join(REGS64) + r")\+0x48\]", re.I)
sites = []
for va in ALL:
    m = CALL_RE.search(insn_addrs[va][1])
    if m:
        sites.append((va, m.group(1).lower()))
log("call [reg+0x48] sites:", len(sites),
    "reg histogram:", dict(sorted(Counter(r for _, r in sites).items())))

# ------------------------------------------------------ capstone linear sweep
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
# capstone linear sweep, using disasm_lite for speed (identical instruction count)
lin_count = 0
_text_buf = read_va(TEXT_VA, TEXT_SIZE)
for _addr, _sz, _mn, _op in md.disasm_lite(_text_buf, TEXT_VA):
    lin_count += 1
ratio = len(ALL) / max(1, lin_count)
log("capstone linear .text insns:", lin_count, "ratio: %.3f" % ratio)

# ------------------------------------------------ lazy decode of needed insns
DEC = {}
def decode(va):
    d = DEC.get(va)
    if d is not None:
        return d
    ent = insn_addrs.get(va)
    if ent is None:
        return None
    for ins in md.disasm(ent[0], va, count=1):
        DEC[va] = ins
        return ins
    return None

for va, _ in sites:
    decode(va)
sites = [(va, r) for va, r in sites if va in DEC]
log("decoded sites:", len(sites))

# -------------------------------------------------------------- value expr AST
# ('C',v) constant | ('L',addr,width) load | ('A',x,y) add | ('X',tag) unknown
MASK = 0xffffffff
def c(v): return ("C", v & MASK)
def X(tag): return ("X", tag)
def add(a, b):
    if a[0] == "C" and b[0] == "C": return c(a[1] + b[1])
    if a[0] == "C" and a[1] == 0: return b
    if b[0] == "C" and b[1] == 0: return a
    return ("A", a, b)

XARG = {r: X("arg:" + r) for r in REGS64}
XARG["eip"] = X("arg:eip")

def expr_str(e):
    if e[0] == "C": return "0x%x" % e[1]
    if e[0] == "X": return e[1]
    if e[0] == "L": return "[%s]" % expr_str(e[1])
    if e[0] == "A": return "(%s + %s)" % (expr_str(e[1]), expr_str(e[2]))
    return "?"

def expr_shape(e):
    if e[0] == "C": return "Const"
    if e[0] == "L": return "Load(" + expr_shape(e[1]) + ")"
    if e[0] == "A": return "Add(" + expr_shape(e[1]) + "," + expr_shape(e[2]) + ")"
    return "Unknown(" + (e[1] if len(e) > 1 else "?") + ")"

def strip_add_const(e):
    if e[0] == "A":
        x, cx = strip_add_const(e[1])
        y, cy = strip_add_const(e[2])
        return add(x, y), (cx + cy) & MASK
    if e[0] == "C": return c(0), e[1]
    return e, 0

# ------------------------------------------------------------- register utils
REGID = {getattr(x86, "X86_REG_" + r.upper()): r for r in REGS64}
REGID[x86.X86_REG_EIP] = "eip"
def rn(rid): return REGID.get(rid, "reg?")

WRITE = capstone.CS_AC_WRITE
READ = capstone.CS_AC_READ

def writes_reg(ins, target):
    """Does ins write architectural register `target`?"""
    iid = ins.id
    if iid in (x86.X86_INS_RET, x86.X86_INS_RETF, x86.X86_INS_IRET):
        return False
    if iid in (x86.X86_INS_PUSH, x86.X86_INS_PUSHF, x86.X86_INS_PUSHFD):
        return target == "esp"
    if iid in (x86.X86_INS_POP, x86.X86_INS_POPF, x86.X86_INS_POPFD):
        if target == "esp": return True
    if iid == x86.X86_INS_CALL and target in ("eax", "ecx", "edx"):
        return True
    for o in ins.operands:
        if o.type == x86.X86_OP_REG and REGID.get(o.reg) == target and (o.access & WRITE):
            return True
    return False

def operand0_reg(ins):
    if ins.operands and ins.operands[0].type == x86.X86_OP_REG:
        return REGID.get(ins.operands[0].reg)
    return None

# --------------------------------------------------- backward value evaluation
MAX_BACK = 512       # instructions scanned backwards per register query
MAX_DEPTH = 24       # recursion depth for base-register evaluation
memo = {}

def prev_addrs(va, limit=MAX_BACK):
    """Instruction addresses strictly before va, nearest first."""
    i = bisect.bisect_left(ALL, va)
    start = max(0, i - limit)
    return ALL[start:i][::-1]

def val(reg, before_va, depth=0):
    """Value expression of `reg` immediately BEFORE before_va.

    Scans backwards across basic blocks in address order; stops at ret.
    """
    if reg not in XARG:
        return X("reg:" + reg)
    key = (reg, before_va, min(depth, 6))
    if key in memo:
        return memo[key]
    if depth >= MAX_DEPTH:
        return XARG[reg]
    found = None
    for a in prev_addrs(before_va):
        ins = decode(a)
        if ins is None:
            continue
        if ins.group(capstone.x86.X86_GRP_RET) or ins.group(capstone.x86.X86_GRP_IRET):
            break  # ret: stop backtracking, function-entry initial value
        if writes_reg(ins, reg):
            found = a
            break
    if found is None:
        res = XARG[reg]
    else:
        res = eval_writer(found, reg, depth + 1)
    memo[key] = res
    return res

def mem_addr(op, at_va, depth):
    m = op.mem
    e = c(0)
    if m.base:
        e = add(e, val(rn(m.base), at_va, depth))
    if m.index:
        # scaled index cannot be reduced to a single additive const: unknown address
        return X("indexed_addr")
    if m.disp:
        e = add(e, c(m.disp))
    return e

def src_expr(ins, op, at_va, depth, width):
    if op.type == x86.X86_OP_REG:
        return val(rn(op.reg), at_va, depth)
    if op.type == x86.X86_OP_IMM:
        return c(op.imm)
    if op.type == x86.X86_OP_MEM:
        return ("L", mem_addr(op, at_va, depth), width)
    return X("operand")

def eval_writer(a, reg, depth):
    ins = decode(a)
    if ins is None: return XARG.get(reg, X("reg:" + reg))
    iid, ops, mnem = ins.id, ins.operands, ins.mnemonic
    if iid in (x86.X86_INS_POP, x86.X86_INS_POPF, x86.X86_INS_POPFD):
        return X("pop:" + reg)
    if iid == x86.X86_INS_CALL:
        return X("postcall:" + reg)
    if iid == x86.X86_INS_LEA and len(ops) >= 2:
        return mem_addr(ops[1], a, depth)
    if iid in (x86.X86_INS_MOV, x86.X86_INS_MOVZX, x86.X86_INS_MOVSX) and len(ops) >= 2:
        return src_expr(ins, ops[1], a, depth, ops[0].size or 4)
    if iid == x86.X86_INS_XOR and len(ops) >= 2 and ops[1].type == x86.X86_OP_REG \
       and REGID.get(ops[1].reg) == REGID.get(ops[0].reg):
        return c(0)
    if iid in (x86.X86_INS_ADD, x86.X86_INS_SUB, x86.X86_INS_INC, x86.X86_INS_DEC):
        cur = val(reg, a, depth)
        if iid == x86.X86_INS_INC: return add(cur, c(1))
        if iid == x86.X86_INS_DEC: return add(cur, c(-1))
        rhs = src_expr(ins, ops[1], a, depth, ops[0].size or 4)
        if iid == x86.X86_INS_ADD: return add(cur, rhs)
        if rhs[0] == "C": return add(cur, c(-rhs[1]))
        return X("arith:" + mnem)
    if iid == x86.X86_INS_XCHG and len(ops) >= 2:
        other = operand0_reg(ins)
        return val(other, a, depth) if other else X("xchg")
    return X("op:" + mnem)

log("value evaluator ready; memo entries:", len(memo))

# --------------------------------------------------------------- classifications
def classify(va, reg):
    this_e = val("ecx", va)
    vt_e = val(reg, va)
    p1 = vt_e == ("L", this_e, 4)
    p2 = False
    if vt_e[0] == "L":
        base, d = strip_add_const(vt_e[1])
        if d != 0 and base == this_e:
            p2 = True
    p3 = False
    if vt_e[0] == "L" and vt_e[1][0] == "C" and this_e == c(vt_e[1][1]):
        p3 = True
    if p1: return "P1", this_e, vt_e
    if p2: return "P2", this_e, vt_e
    if p3: return "P3", this_e, vt_e
    return "PX", this_e, vt_e

results = []
for va, reg in sites:
    cls, te, ve = classify(va, reg)
    results.append({"addr": "0x%x" % va, "reg": reg, "cls": cls,
                    "this": expr_str(te), "vt": expr_str(ve),
                    "this_shape": expr_shape(te), "vt_shape": expr_shape(ve)})
counts = Counter(r["cls"] for r in results)
strict = counts["P1"] + counts["P2"] + counts["P3"]
log("classification:", dict(counts), "strict=%d (%.4f%%)" % (strict, 100.0*strict/len(sites)))
px_shape = Counter((r["this_shape"], r["vt_shape"]) for r in results if r["cls"] == "PX")
with open(os.path.join(OUT, "per_site.json"), "w") as f:
    json.dump({"counts": dict(counts), "strict": strict,
               "sites": [{"addr": r["addr"], "reg": r["reg"], "cls": r["cls"],
                          "this": r["this"], "vt": r["vt"]} for r in results]}, f, indent=1)
log("per-site dumped; exiting before random control")
sys.exit(0)

log("PX shapes:", dict(px_shape))

# ------------------------------------------------- old口径 defect reproduction
def old_first_writer(va, reg):
    """First backward instruction whose operand0 IS reg, regardless of access direction."""
    for a in prev_addrs(va, MAX_BACK):
        ins = decode(a)
        if ins is None: continue
        if operand0_reg(ins) == reg:
            return a, "%s %s" % (ins.mnemonic, ins.op_str)
    return None, None

old_hits = 0
old_push = []
for va, reg in sites:
    wa, wtxt = old_first_writer(va, reg)
    if wa is not None:
        old_hits += 1
        if wtxt and wtxt.split()[0].lower().startswith("push") and len(old_push) < 12:
            old_push.append(("0x%x" % va, reg, "0x%x" % wa, wtxt))
log("old口径 hits:", old_hits, "push-as-writer:", len(old_push))

# ------------------------------------------------------------- random control
rng = random.Random(20261117)
text_addrs = [a for a in ALL if TEXT_VA <= a < TEXT_END]
hit = 0
ctrl_samples = []
for _ in range(800):
    va = rng.choice(text_addrs)
    reg = rng.choice(REGS64)
    cls, _, _ = classify(va, reg)
    if cls in ("P1", "P2", "P3"):
        hit += 1
    if len(ctrl_samples) < 5:
        ctrl_samples.append({"addr": "0x%x" % va, "reg": reg, "cls": cls})
obs_rate = hit / 800.0
baseline = 0.0238
log("control:", hit, "/800 = %.4f" % obs_rate, "multiple=%.2f" % (obs_rate/baseline))

# ------------------------------------------------------------------ 6 PX 抽查
px_sites = [r for r in results if r["cls"] == "PX"]
step = max(1, len(px_sites) // 6) if px_sites else 1
px_sample = px_sites[::step][:6]
px_details = []
for r in px_sample:
    va = int(r["addr"], 16)
    prev = prev_addrs(va, MAX_BACK)[:10][::-1]
    lines = []
    for a in prev:
        ins = decode(a)
        if ins: lines.append("%08x  %-8s %s" % (a, ins.mnemonic, ins.op_str))
    if r["vt_shape"].startswith("Load"):
        reason = "vt 的 load 地址 %s 不等于 this(%s)，也不是 this+d 或立即数地址 A" % (r["vt"], r["this"])
    elif r["vt_shape"].startswith("Const"):
        reason = "vt 是常量 %s，不是对 this / this+d / 立即数地址 A 的 load" % r["vt"]
    else:
        reason = "vt=%s 形状=%s，不是 load，无法匹配 P1/P2/P3" % (r["vt"], r["vt_shape"])
    px_details.append({"addr": r["addr"], "reg": r["reg"], "this": r["this"],
                       "vt": r["vt"], "prev10": lines, "reason": reason})

# ------------------------------------------------------------------- assertions
assertions = []
def A(name, cond, detail=""):
    assertions.append({"name": name, "pass": bool(cond), "detail": str(detail)})
    print("ASSERT %-46s %s  %s" % (name, "PASS" if cond else "FAIL", detail), flush=True)

A("A01 objdump instruction count > 1,000,000", len(ALL) > 1_000_000, len(ALL))
A("A02 capstone linear count < 200,000", lin_count < 200_000, lin_count)
A("A03 objdump/linear ratio >= 8", ratio >= 8, "%.3f" % ratio)
A("A04 sites count == 929", len(sites) == 929, len(sites))
A("A05 every site decoded", all(va in DEC for va, _ in sites), len(sites))
A("A06 P1+P2+P3 > 90% of sites", strict/len(sites) > 0.90, "%d (%.2f%%)" % (strict, 100.0*strict/len(sites)))
A("A07 P2 count == 0 (no offset-load form)", counts["P2"] == 0, counts["P2"])
A("A08 P3 count >= 1 (immediate-address form present)", counts["P3"] >= 1, counts["P3"])
A("A09 PX count > 0", counts["PX"] > 0, counts["PX"])
A("A10 strict == P1+P2+P3", strict == counts["P1"]+counts["P2"]+counts["P3"], strict)
A("A11 strict rate > 2x random baseline", strict/len(sites) > 2*obs_rate, "%.4f vs %.4f" % (strict/len(sites), obs_rate))
A("A12 POSITIVE CONTROL: a site has vt==[this]",
  any(r["cls"] == "P1" and r["vt"] == "[%s]" % r["this"] for r in results),
  sum(1 for r in results if r["cls"] == "P1" and r["vt"] == "[%s]" % r["this"]))
A("A13 NEGATIVE CONTROL: random rate < 10%", obs_rate < 0.10, "%.4f" % obs_rate)
A("A14 NEGATIVE CONTROL: multiple >= 20x", obs_rate/baseline >= 20, "%.1f" % (obs_rate/baseline))
A("A15 old口径 reproduces push-as-writer", len(old_push) >= 5, len(old_push))
A("A16 all 6 PX samples have 10 prev insns", all(len(x["prev10"]) == 10 for x in px_details), len(px_details))
A("A17 .text start VA == ImageBase+0x1000", TEXT_VA == IB + 0x1000, hex(TEXT_VA))
A("A18 class sum == sites", sum(counts.values()) == len(sites), sum(counts.values()))
allpass = all(a["pass"] for a in assertions)
log("assertions %d/%d PASS" % (sum(a["pass"] for a in assertions), len(assertions)))

# ------------------------------------------------------------------ write JSON
def cv(o):
    if isinstance(o, dict): return {str(k): cv(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)): return [cv(v) for v in o]
    if isinstance(o, int) and o > 2**53: return str(o)
    return o

payload = {
    "meta": {"exe": EXE, "sha256": SHA, "text_va": hex(TEXT_VA), "text_end": hex(TEXT_END),
             "objdump_insns": len(ALL), "capstone_linear_insns": lin_count,
             "ratio": ratio, "sites": len(sites), "memo_entries": len(memo)},
    "counts": {k: counts.get(k, 0) for k in ("P1", "P2", "P3", "PX")},
    "strict": strict, "strict_rate": strict/len(sites),
    "px_shapes": {"%s|%s" % k: v for k, v in px_shape.items()},
    "old": {"hits": old_hits, "push_writer_examples": old_push[:5]},
    "control": {"hits": hit, "rate": obs_rate, "baseline": baseline,
                "multiple": obs_rate/baseline, "samples": ctrl_samples},
    "px_details": px_details, "assertions": assertions, "all_assertions_pass": allpass,
}
with open(os.path.join(OUT, "result.json"), "w") as f:
    json.dump(cv(payload), f, indent=2)

# ------------------------------------------------------------------- REPORT.md
L = []
w = L.append
w("# R92 EXEC2 值树判据独立重实现报告")
w("")
w("## 1. 反汇编与站点集")
w("")
w("- objdump 指令起始地址数：**%d**" % len(ALL))
w("- capstone 从 .text 起点线性扫指令数：**%d**" % lin_count)
w("- 倍数 objdump / capstone 线性：**%.3f**（>= 8 达标）" % ratio)
w("- `call DWORD PTR [reg+0x48]` 站点数：**%d**" % len(sites))
w("- 站点寄存器分布：%s" % ", ".join("%s=%d" % kv for kv in sorted(Counter(r for _, r in sites).items())))
w("- .text VA：%s .. %s，ImageBase=%s" % (hex(TEXT_VA), hex(TEXT_END), hex(IB)))
w("")
w("## 2. 值表达式构造")
w("")
w("- AST 节点：`Const(v)`、`Load(addr_expr,width)`、`Add(x,y)`、`Unknown(tag)` 四种。")
w("- 任意寄存器在任意指令地址处的值：`val(reg, before_addr)` 按地址逆序向前扫描，")
w("  命中第一条写该寄存器的指令后求其源操作数；遇 `ret`/`iret` 停止，返回 `Unknown(arg:<reg>)` 初值。")
w("- 内存操作数基址必须先求值：`mov eax,[ecx+0x48]` 得 `Load(Add(val(ecx),0x48),4)`，")
w("  而非直接记未知；带 index 寄存器的地址归为 `Unknown(indexed_addr)`。")
w("- `lea` 生成纯地址表达式（不套 Load）；`mov reg,imm` 生成 Const；`xor reg,reg` 归零；")
w("  `add/sub/inc/dec` 保留加性常量；`call` 后 eax/ecx/edx 记为 `Unknown(postcall:*)`。")
w("- 递归求基址，深度上限 %d；单次逆扫上限 %d 条指令；记忆化条目 %d。" % (MAX_DEPTH, MAX_BACK, len(memo)))
w("")
w("## 3. 四分类结果")
w("")
w("| 类别 | 站点数 | 占比 |")
w("|---|---:|---:|")
for k in ("P1", "P2", "P3", "PX"):
    w("| %s | %d | %.2f%% |" % (k, counts.get(k, 0), 100.0 * counts.get(k, 0) / len(sites)))
w("")
w("- 严格口径 P1+P2+P3 = %d / %d = **%.2f%%**" % (strict, len(sites), 100.0 * strict / len(sites)))
w("- PX 形态分布（this_shape | vt_shape -> 数量）：")
for k, v in px_shape.most_common():
    w("  - `%s | %s` -> %d" % (k[0], k[1], v))
w("")
w("### 回溯跨基本块说明")
w("")
w("本实现**跨基本块**：`val()` 按地址逆序扫描，不按基本块边界截断，因此 PX 并非由块边界造成。")
w("若改为不跨基本块，则 `mov ecx,[eax]; jmp L; L: mov edx,[ecx]; call [edx+0x48]` 这类")
w("「this 的 load 在前驱块、vt 的 load 在当前块」的站点，因 `val(ecx)` 在当前块内无写者而退化为")
w("`Unknown(arg:ecx)`，坐标不匹配 → 落入 PX；这类站点属于**不可达而非反例**。")
w("")
w("## 4. 缺陷复现（旧口径）")
w("")
w("- 旧口径：从 call 地址逆序扫描，把第一条 operand0 为该寄存器的指令直接视为写者（不看 access 方向）。")
w("- 该口径命中站数：**%d**" % old_hits)
w("- push 被误认为写者的 5 个站点（站点 | 寄存器 | 误认写者 | 指令原文）：")
for va, reg, wa, wtxt in old_push[:5]:
    w("  - %s | %s | %s | `%s`" % (va, reg, wa, wtxt))
w("")
w("## 5. 反控（随机）")
w("")
w("- 随机取 800 个 .text 指令地址 + 随机寄存器，同一判据命中：**%d / 800 = %.2f%%**" % (hit, 100 * obs_rate))
w("- 随机基线 2.38%%，观测/基线倍数：**%.2fx**" % (obs_rate / baseline))
w("- 随机样例（前 5）：%s" % ", ".join("%s/%s=%s" % (s["addr"], s["reg"], s["cls"]) for s in ctrl_samples))
w("")
w("## 6. 六个 PX 站点抽查（前 10 条指令原文）")
w("")
for d in px_details:
    w("### 站点 %s（vt reg=%s）" % (d["addr"], d["reg"]))
    w("")
    w("- this=`%s`；vt=`%s`" % (d["this"], d["vt"]))
    w("- 不满足原因：%s" % d["reason"])
    w("")
    w("```asm")
    for ln in d["prev10"]:
        w(ln)
    w("```")
    w("")
w("## 7. 自测断言（%d 项）" % len(assertions))
w("")
w("| # | 断言 | 结果 | 明细 |")
w("|---:|---|:---:|---|")
for i, a in enumerate(assertions, 1):
    w("| %d | %s | %s | %s |" % (i, a["name"], "PASS" if a["pass"] else "FAIL", a["detail"]))
w("")
w("总计：%d/%d PASS" % (sum(a["pass"] for a in assertions), len(assertions)))
w("")
w("正控：A12（站点 vt 表达式等于 `[this]` 时判为 P1）；反控：A13/A14（随机命中率 < 10%% 且倍数 >= 20）。")
w("")
with open(os.path.join(OUT, "REPORT.md"), "w") as f:
    f.write("\n".join(L) + "\n")

log("DONE allpass=%s" % allpass)
sys.exit(0 if allpass else 2)
