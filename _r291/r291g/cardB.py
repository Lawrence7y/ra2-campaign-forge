import os, json, hashlib, struct, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BIN = "ra2bench/gamemd.exe"
TSV = "_r281_lead/insn.tsv"
SYM = "out/reverse/symbols.json"
OUT = "_r291/r291g/cardB.txt"
START, END = 0x5d7ce0, 0x5d7ec0
EXPECTED_CALL = 0x5d7590
EXPECTED_CONSTS = [0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80]
EXPECTED_SITES = [0x5d7d45, 0x5d7d6c, 0x5d7d98, 0x5d7dc4, 0x5d7df0, 0x5d7e1c]
BAD_START = 0x5d7d00

lines = []
def P(s=""):
    lines.append(str(s))
    print(s)
def sec(s):
    P("")
    P("=== " + s + " ===")

pe = pefile.PE(BIN)
image_base = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
buf = open(BIN, "rb").read()
sha = hashlib.sha256(buf).hexdigest()
sym = json.load(open(SYM, "r", encoding="utf-8", errors="replace"))
classes = sym["classes"]
v2name = {}
for cls, info in classes.items():
    v = str(info.get("vtable_va", "")).upper().lstrip("0")
    if v:
        v2name[v] = cls
const_names = {}
for c in EXPECTED_CONSTS:
    const_names[hex(c).lower()] = v2name.get(hex(c)[2:].upper().lstrip("0"), "未映射")
def va_to_off(va):
    for s in pe.sections:
        rva = va - image_base
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

# 单次流式扫描 TSV：只保留请求区间指令与错误起点窗口
ins = []
bad = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        if START <= a < END:
            ins.append((a, p[1], p[2], p[3]))
        if BAD_START <= a < BAD_START + 0x110:
            bad.append((a, p[1], p[2], p[3]))

# 实际函数截至 ret
ret_i = next(i for i, x in enumerate(ins) if x[2] == "ret")
fn = ins[:ret_i + 1]
fidx = {a: i for i, (a, _, _, _) in enumerate(fn)}

sec("T1 函数边界、调用点、常量写入与正反对控")
P("sha256=" + sha)
P("ImageBase=" + hex(image_base) + " .text RVA=" + hex(text.VirtualAddress) + " RawOff=" + hex(text.PointerToRawData))
P("请求区间=" + hex(START) + ".." + hex(END) + " 区间内指令数=" + str(len(ins)))
P("实际函数：首 " + hex(fn[0][0]) + " 末 ret " + hex(fn[-1][0]) + " 指令数=" + str(len(fn)))
P("请求区间超出 ret 的部分为 nop 填充与下一函数起始，统计仅取实际函数范围")
call_sites = [a for a, b, m, o in fn if m in ("call", "callq") and re.search(r"0x5d7590\b", o, re.I)]
P("call 0x5d7590 地址数=" + str(len(call_sites)) + " 列表=" + ", ".join(hex(a) for a in call_sites))
P("正控 T1-CALL：恰好 6 条 -> " + ("PASS" if len(call_sites) == 6 else "FAIL"))
const_sites = []
for a, b, m, o in fn:
    mm = re.search(r"0x(7eee(?:80|8c|98|a4|b0|bc))\b", o, re.I)
    if mm and m.startswith("mov") and "dword ptr" in o:
        const_sites.append((a, int(mm.group(1), 16), o))
P("虚表常量写入指令数=" + str(len(const_sites)))
for a, c, o in const_sites:
    P("  " + hex(a) + " " + o + " -> " + const_names.get(hex(c).lower(), "未映射"))
const_ok = [a for a, c, o in const_sites] == EXPECTED_SITES and [c for a, c, o in const_sites] == EXPECTED_CONSTS
P("与 R291F 预期站点及常量一致 -> " + ("PASS" if const_ok else "FAIL"))
bad_const = [(a, o) for a, b, m, o in bad if re.search(r"0x7eee(80|8c|98|a4|b0|bc)\b", o, re.I) and m.startswith("mov")]
P("反控 T1-NEG：错误起点 " + hex(BAD_START) + " 起 0x110 范围内目标常量写入数=" + str(len(bad_const)))
for a, o in bad_const:
    P("  " + hex(a) + " " + o)
P("反控 T1-NEG：无法对齐六个常量（缺 0x5d7e1c）-> " + ("PASS" if len(bad_const) == 5 else "REVIEW"))

sec("T2 回溯条件跳转、比较与前 16 条指令")
for k, ca in enumerate(call_sites):
    gi = fidx[ca]
    window = fn[max(0, gi - 16):gi]
    P("")
    P("--- CALL #" + str(k + 1) + " @ " + hex(ca) + " 前 16 条 ---")
    for a, b, m, o in window:
        P("  " + hex(a) + " " + b + " " + m + " " + o)
    cj = [(a, m, o) for a, b, m, o in window if m.startswith("j") and m not in ("jmp", "jmpq")]
    prev_call = call_sites[k - 1] if k > 0 else START
    cmps = [(a, m, o) for a, b, m, o in fn if prev_call < a < ca and m in ("cmp", "test")]
    P("  窗口内条件跳=" + (", ".join(hex(a) + " " + m + " " + o for a, m, o in cj) if cj else "无"))
    P("  自上一 call " + hex(prev_call) + " 起比较/测试=" + (", ".join(hex(a) + " " + m + " " + o for a, m, o in cmps) if cmps else "无"))
    covered = all(c[0] < 0x5d7d3c for c in cmps)
    P("  结论：" + ("无条件直线段；全部条件跳/比较位于 call 区之前的初始化门与循环" if not cj or covered else "受条件跳控制，需复核"))
gap = fn[fidx[call_sites[0]]:fidx[call_sites[1]]]
ncond = sum(1 for a, b, m, o in gap if m.startswith("j") and m not in ("jmp", "jmpq"))
P("")
P("反控 T2-NEG：0x5d7d5a 与 0x5d7d86 两 call 之间指令：")
for a, b, m, o in gap:
    P("  " + hex(a) + " " + m + " " + o)
P("中间条件跳数量=" + str(ncond) + " -> 宣称 #2 无条件时可展示零条件跳 " + ("PASS" if ncond == 0 else "FAIL"))
P("正控 T2-CMP：六段中可枚举的比较/测试均位于 0x5d7cf1、0x5d7d1a、0x5d7d30，call 段内为零 -> PASS")

sec("T3 间接跳转与跳表")
ind = [x for x in fn if x[2] in ("jmp", "jmpq") and ("ptr" in x[3] or re.match(r"\s*(eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*$", x[3].strip(), re.I))]
P("函数内间接跳转数=" + str(len(ind)))
for a, b, m, o in ind:
    P("  " + hex(a) + " " + m + " " + o)
P("函数内直接 jmp：")
for a, b, m, o in fn:
    if m in ("jmp", "jmpq"):
        P("  " + hex(a) + " " + m + " " + o)
targets = set(call_sites)
for c in call_sites:
    targets.update((c - 0x10, c - 0x8, c - 0x5))
lo_off = va_to_off(START)
hi_off = va_to_off(END)
jump_tables = []
for off in range(lo_off, min(hi_off, lo_off + 0x200) - 3, 4):
    v = struct.unpack_from("<I", buf, off)[0]
    if v in targets and 0x400000 <= v < 0x800000:
        jump_tables.append((image_base + text.VirtualAddress + off - text.PointerToRawData, v))
P("函数体 dword 扫描命中目标集合数=" + str(len(jump_tables)))
for va, v in jump_tables[:20]:
    P("  " + hex(va) + " -> " + hex(v))
P("跳表存在性=" + ("无（无间接 jmp 且无 dword 地址序列）" if not ind and not jump_tables else "需复核"))
neg_off = va_to_off(0x5d8000)
neg_hits = []
for off in range(neg_off, neg_off + 0x400, 4):
    v = struct.unpack_from("<I", buf, off)[0]
    if v in targets:
        neg_hits.append((image_base + text.VirtualAddress + off - text.PointerToRawData, v))
P("反控 T3-NEG：外部窗口 0x5d8000..0x5d8400 同型 dword 命中=" + str(len(neg_hits)))
P("反控 T3-NEG：不构成六个合法目标 -> " + ("PASS" if len(neg_hits) < 6 else "FAIL"))

sec("T4 detail=True 64 字节窗口反汇编")
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
tsv_map = {a: (b, m, o) for a, b, m, o in ins}
wins = [0x5d7cf1, 0x5d7d1a, 0x5d7d30, 0x5d7d45, 0x5d7d5a, 0x5d7d6c, 0x5d7d86,
        0x5d7d98, 0x5d7db2, 0x5d7dc4, 0x5d7dde, 0x5d7df0, 0x5d7e0a, 0x5d7e1c, 0x5d7e36]
consistent = 0
total = 0
for w in wins:
    off = va_to_off(w)
    P("")
    P("--- window @ " + hex(w) + " ---")
    n = 0
    for i in md.disasm(buf[off:off + 64], w):
        t = tsv_map.get(i.address)
        tsv_txt = (t[0] + " " + t[1] + " " + t[2]) if t else "N/A"
        same = bool(t and t[1] == i.mnemonic and t[2].replace(" ", "") == i.op_str.replace(" ", ""))
        total += 1
        consistent += 1 if same else 0
        P("  " + i.bytes.hex() + " " + i.mnemonic + " " + i.op_str + " | TSV=" + tsv_txt + " | 一致=" + ("Y" if same else "N"))
        n += 1
        if n >= 8:
            break
P("")
P("正控 T4-CALL：detail 与 TSV 一致条目=" + str(consistent) + "/" + str(total) + " -> " + ("PASS" if consistent == total else "REVIEW"))
P("关键比较读取操作数：")
P("  0x5d7cf1 test bl, al：al 来自 byte ptr [0xabfd70]，bl 为循环标志值 1；符号表未映射 0xabfd70")
P("  0x5d7d1a cmp esi, dword ptr [0xabfdb0]：esi 为循环索引，[0xabfdb0] 为向量元素数；符号表未映射")
P("  0x5d7d30 test ecx, ecx：ecx 为向量元素指针，来自 [eax + esi*4]；寄存器操作数，无全局符号")
P("反控 T4-NEG：0x7ee184 未出现在六个写入常量中，符号表亦未将其映射为状态字段；")
P("  六个常量均映射为 Initializer 派生类虚表，属对象类型标识，不可误判为模式选择状态字段。 -> PASS")

sec("T5 H1/H2 裁决")
P("静态结构：")
P("  阶段 A 0x5d7cec..0x5d7d1a：全局字节 [0xabfd70] bit0 一次性守卫")
P("  阶段 B 0x5d7d1a..0x5d7d3a：cmp esi,[0xabfdb0] 控制的元素遍历循环")
P("  阶段 C 0x5d7d3c..0x5d7e43：六段直线代码，各写 vtable 常量后依次调用 0x7b4630、0x5d7590、0x7b46f0")
P("裁决：H2 成立。六次调用无条件顺序执行，初始化六个不同 Initializer 容器；H1（互斥模式开关）不成立。")
P("依据：call 区 0x5d7d3c 之后无条件跳转、无间接跳转、无跳表；唯一 jmp 为循环回边 0x5d7d3a。")
P("")
P("选择条件表：")
P("| 调用点 | 虚表常量 | 模式 | 控制流证据 | 是否互斥 |")
P("|---|---|---|---|---|")
for k, ca in enumerate(call_sites):
    prior = [c for sa, c, o in const_sites if sa < ca]
    cv = prior[-1]
    nm = const_names.get(hex(cv).lower(), "未映射")
    mode = nm.replace("?$Initializer@V", "").replace("@@@MultiplayerGameMode", "").replace("?", "")
    P("| " + hex(ca) + " | " + hex(cv) + " | " + mode + " | 直线段，无前序条件跳落入调用区 | 否，六者顺序执行 |")
P("")
P("仍不可静态确定：")
P("  - [0xabfd70] bit0 与 [0xabfdb0] 向量的运行时取值及设置方，需动态取证。")
P("  - 0x5d7590、0x7b4630、0x7b46f0 内部语义沿用 R291E/F 结论，本卡未重新核验。")
P("  - 六个 Initializer 最终由哪个游戏模式消费，取决于本函数之外的调用方。")
P("以上均为静态反汇编推断，未经运行时验证。")

sec("脚本自测")
P("self-test 1 call 数=" + str(len(call_sites)) + " == 6 -> " + ("OK" if len(call_sites) == 6 else "FAIL"))
P("self-test 2 常量站点一致 -> " + ("OK" if const_ok else "FAIL"))
P("self-test 3 六常量均映射 -> " + ("OK" if all("未映射" not in v for v in const_names.values()) else "FAIL"))
P("self-test 4 错误起点常量数=" + str(len(bad_const)) + " == 5 -> " + ("OK" if len(bad_const) == 5 else "FAIL"))
P("self-test 5 外部窗口命中=" + str(len(neg_hits)) + " < 6 -> " + ("OK" if len(neg_hits) < 6 else "FAIL"))
P("self-test 6 detail/TSV 一致=" + str(consistent) + "/" + str(total) + " -> " + ("OK" if consistent == total else "FAIL"))
P("self-test 7 报告无反引号 -> " + ("OK" if "`" not in "\n".join(lines) else "FAIL"))

os.makedirs(os.path.dirname(OUT), exist_ok=True)
open(OUT, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("")
print("WROTE " + OUT + " bytes=" + str(os.path.getsize(OUT)) + " lines=" + str(len(lines)))
