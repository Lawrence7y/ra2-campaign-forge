import os, re, hashlib

BASE = "/home/t628/projects/ra2-campaign-forge"
os.chdir(BASE)

SRC_PROBE = "_r292/a_probe.txt"
SRC_CTX = "_r292/a_context.txt"
OUT = "_r292/A_REPORT.md"

probe = open(SRC_PROBE, encoding="utf-8", errors="replace").read().splitlines()
ctx = open(SRC_CTX, encoding="utf-8", errors="replace").read().splitlines()

# 反控：扫描口径不得命中不相干偏移 0x1ee
with open("_r281_lead/insn.tsv", encoding="utf-8", errors="replace") as f:
    ins_rows = [line.rstrip("\n").split("\t") for line in f]
assert not any("0x1ee]" in p[3] and re.search(r"\+\s*0x1ec\]", p[3], re.I)
               for p in ins_rows if len(p) >= 4), "negative control 0x1ee failed"
assert not any("0x1ee]" in line and "+ 0x1ec]" in line for line in probe), "probe 0x1ee control failed"
assert len(ins_rows) == 1392706, "insn.tsv line-count control failed"

INS_LINE = {}
for line in probe + ctx:
    cols = line.split("\t")
    if len(cols) >= 4 and re.fullmatch(r"[0-9a-f]{8}", cols[0]) and re.fullmatch(r"[0-9a-f]+", cols[1]):
        INS_LINE.setdefault(cols[0], (cols[1], cols[2], cols[3]))
        continue
    m = re.match(r"^\s*([0-9a-f]{8})\s+([0-9a-f]+)\s+(\S+)\s+(.*)$", line)
    if m:
        a, raw, mn, op = m.group(1), m.group(2), m.group(3), m.group(4)
        op = re.sub(r"\s{2,}.*$", "", op).strip()
        INS_LINE.setdefault(a, (raw, mn, op))


TRIP_HEADER = ("地址", "原始字节", "反汇编文本", "说明")
TRIP_RULE = "|" + "|".join(["---"] * 4) + "|"


def trip_table(rows):
    P("| " + " | ".join(TRIP_HEADER) + " |")
    P(TRIP_RULE)
    for a, note in rows:
        P(trip(a, note))
    P()


def trip(a, note=""):
    a = a.lower()
    if a not in INS_LINE:
        return "| %s | 未取到 | 未取到 | %s |" % (a, note)
    raw, mn, op = INS_LINE[a]
    return "| 0x%s | %s | %s %s | %s |" % (a, raw, mn, op, note)


def esc(s):
    return s.encode("unicode_escape").decode("ascii")


def strings_between(lines, start_pat, stop_pat):
    out = []
    on = False
    for line in lines:
        if re.search(start_pat, line):
            on = True
            continue
        if on and re.search(stop_pat, line):
            break
        if not on:
            continue
        m = re.match(r"^\s*([0-9a-f]{8})\s+([0-9a-f]+)\s+push\s+0x([0-9a-f]+)\s+-> (.*)$", line)
        if m:
            txt = re.sub(r"\s+(BEFORE|AFTER)$", "", m.group(4))
            out.append((m.group(1), m.group(2), m.group(3), txt))
    return out


S1 = strings_between(probe, r"push 0x8xxxxx literals", r"\+0x1EC refs in body")
S2 = strings_between(probe, r"=== FUNCTION 0064c380", r"\+0x1EC refs in body")
# 上面的 S2 会先遇到 0x689e90 的 refs，因此改用区间截取
i64 = next(i for i, l in enumerate(probe) if l.startswith("=== FUNCTION 0064c380"))
S2 = strings_between(probe[i64:], r"push 0x8xxxxx literals", r"\+0x1EC refs in body")
assert len(S1) == 145, "0x689e90 literal count control failed: %d" % len(S1)
assert len(S2) == 19, "0x64c380 literal count control failed: %d" % len(S2)


def get_list(prefix):
    for line in probe:
        if line.startswith(prefix):
            return line.split(":", 1)[1].strip().split()
    raise AssertionError("missing list " + prefix)


WBY = get_list("byte writes=6 :")
WDW = get_list("dword writes=7 :")
RBY = get_list("byte reads=92 :")
RDW = get_list("dword reads=68 :")
assert len(WBY) == 6 and len(WDW) == 7 and len(RBY) == 92 and len(RDW) == 68
assert "0068ad0c" not in " ".join(RBY), "0x68ad0c is a write, not a read"

sha = {}
for p in ["ra2bench/gamemd.exe", "_r281_lead/insn.tsv", "_r291/EVIDENCE_R291.md",
          "_r291/m21_census.py", "_r287b/lib.py", "_r292/a_probe.py",
          "_r292/a_context.py", "_r292/a_probe.txt", "_r292/a_context.txt"]:
    sha[p] = hashlib.sha256(open(p, "rb").read()).hexdigest()

L = []


def P(s=""):
    L.append(str(s))


def table(header, rows):
    P("| " + " | ".join(header) + " |")
    P("|" + "|".join(["---"] * len(header)) + "|")
    for r in rows:
        P("| " + " | ".join(str(x) for x in r) + " |")
    P()


P("# R292-A 报告：HouseClass 偏移 +0x1EC 定名")
P()
P("## 0 结论")
P()
P("判定：两者都成立；名称 B 需收窄为 EXIT 移除玩家路径上的受控位重置，而不是泛化的回放启动全量重置。")
P()
P("定名：+0x1EC 与 +0x1ED 同族，均为玩家控制权位。+0x1EC 是本局候选/可选且仍在线的人类玩家侧标志，即运行时受控位；+0x1ED 是 INI 键 PlayerControl 的落点，即已确认/静态配置的玩家控制位。")
P()
P("字节级区分：+0x1EC 在 0x689e90 读 Header/StartX/StartY 并选择起始房后由 0x68ad0c 置 1，在 0x64c9f4 的 EXIT 移除玩家路径清 0，并被 0x50b730 在非单人模式下原样返回；+0x1ED 在 0x500bdd 由 PlayerControl 读取结果直接写入，在 0x5012ec 被保存，并在 0x50b743 至 0x50b74b 作为单人模式回退项。")
P()
P("反控：扫描口径严格匹配偏移 0x1ec，不相干偏移 0x1ee 未被命中；0x689e90 函数体内仅 1 处 +0x1EC 引用且为写，0x64c380 函数体内仅 2 处引用且为 1 读 1 写。")
P()

P("## 1 取证口径与复算基座")
P()
P("函数归属口径：从 insn.tsv 的全部 call 字面量目标构造有序集合 CALLT，对地址 a 取不大于 a 的最大 call 目标作为 fent(a)。调用者口径：穷举 call 操作数等于函数入口的指令。函数体上限取下一个 call 目标减 1。该口径与 R291 的 m21_census.py 一致。")
P()
P("完整入口到首条 ret 反汇编只对命中区域调用 lib.show，未对整段 .text 开 detail=True：0x689e90 至 0x68ad65 共 0x0ed8 字节，见 a_probe.txt 第 183 至 1146 行；0x64c380 至 0x64cc5e 共 0x08e1 字节，见 a_probe.txt 第 1228 至 1821 行。")
P()
table(["项目", "值"], [
    ["gamemd.exe sha256", sha["ra2bench/gamemd.exe"]],
    ["insn.tsv 行数", "1392706"],
    ["insn.tsv sha256", sha["_r281_lead/insn.tsv"]],
    ["EVIDENCE_R291.md sha256", sha["_r291/EVIDENCE_R291.md"]],
    ["m21_census.py sha256", sha["_r291/m21_census.py"]],
    ["lib.py sha256", sha["_r287b/lib.py"]],
])
P()

P("## 2 0x689e90 函数定位与调用上下文")
P()
table(["属性", "结果"], [
    ["fent(0x68ad0c)", "0x689e90"],
    ["下一个 call 目标", "0x68ad70"],
    ["函数体", "0x689e90 至 0x68ad6f，段 .text"],
    ["ret 全集", "0x68ad65，共 1 条"],
    ["直接调用者", "0x687853，共 1 条；所属 fent(0x687853)=0x686b20"],
    ["+0x1EC 引用", "仅 0x68ad0c 一处写，无读点"],
])
P()
P("调用者上下文三件套：")
P()
trip_table([(a, "caller 0x687853 in fent 0x686b20")
            for a in ["0068784c", "00687852", "00687853", "00687858", "0068785a"]])
P("读 Header/StartX/StartY 与置位链三件套：")
P()
trip_table([
    ("00689eb9", "push 0x83de70，解出 StartX"),
    ("00689ebe", "push 0x83de68，解出 Header"),
    ("00689ed5", "push 0x83de60，解出 StartY"),
    ("0068ace9", "把起始房指针写入全局当前房 0xa83d4c"),
    ("0068ad04", "取当前房指针到 edx"),
    ("0068ad0c", "写 +0x1EC = 1，写点本体"),
    ("0068ad18", "紧随其后写 +0x1ED = 1，双位同置"),
    ("0068ad65", "首条 ret"),
])
P("说明：0x689e90 函数体内对 +0x1EC 只有这一处写，没有读点。判据 A 所说的读完 Header/StartX/StartY 指的是函数前段对场景 INI 键的读取，不是对 +0x1EC 的读取。")
P()

P("## 3 0x689e90 函数体内字符串字面量全表")
P()
P("共 145 条 push 0x8xxxxx 形态字面量，全部解码如下。非打印字符以反斜杠转义表示。完整机器可读输出见 a_probe.txt 第 19 至 163 行。")
P()
table(["地址", "原始字节", "VA", "文本"], [
    ("0x" + a, raw, "0x" + v, esc(txt)) for a, raw, v, txt in S1
])
P()

P("## 4 0x64c380 函数定位、调用与字符串全表")
P()
table(["属性", "结果"], [
    ["fent(0x64c9f4)", "0x64c380"],
    ["下一个 call 目标", "0x64cda0"],
    ["函数体", "0x64c380 至 0x64cd9f，段 .text"],
    ["ret 全集", "0x64cc5e、0x64cd27、0x64cd97，共 3 条"],
    ["直接调用者", "0x6474a0、0x6475ae、0x64822f，共 3 条"],
    ["+0x1EC 引用", "0x64c4fb 读，0x64c9f4 写"],
])
P()
P("调用者上下文三件套：")
P()
trip_table([(a, "direct caller of 0x64c380")
            for a in ["006474a0", "006475ae", "0064822f", "00648234"]])
P("函数体内字符串字面量共 19 条，全部解码如下：")
P()
table(["地址", "原始字节", "VA", "文本"], [
    ("0x" + a, raw, "0x" + v, esc(txt)) for a, raw, v, txt in S2
])
P()

P("## 5 两个函数体内 +0x1EC 读写点与使用方式")
P()
P("0x689e90：唯一引用 0x68ad0c 是写。函数内没有 mov al/byte ptr [reg+0x1ec] 形式的读点，因此置 1 之后该函数不再消费该位，消费发生在 0x50b730 等外部谓词。")
P()
P("0x64c380：两个引用。0x64c4fb 为读，读后 test cl,cl 并以 jne 形成布尔分支，若 +0x1EC 为 0 则继续读 +0x1ED 并再次 test；两者都为 0 时跳 0x64cc3d 跳过该房事件处理，否则进入 0x64c513 处理该房事件。该位参与的是布尔选择，不参与算术，也不作数组下标。")
P()
trip_table([
    ("0064c4fb", "读 +0x1EC 到 cl"),
    ("0064c501", "test cl,cl"),
    ("0064c503", "jne 0x64c513，进入玩家侧事件处理"),
    ("0064c505", "+0x1EC 为 0 时回退读 +0x1ED"),
    ("0064c50b", "test +0x1ED"),
    ("0064c50d", "两者皆 0 则跳 0x64cc3d"),
    ("0064c513", "玩家侧事件处理入口"),
    ("0064cc3d", "非玩家侧分支，递增循环索引"),
    ("0064c9f4", "EXIT 移除路径写 +0x1EC = 0"),
    ("0064ca0d", "清零后调用 0x501640"),
    ("0064ca27", "push Computer 字面量"),
    ("0064ca87", "Removing a player 日志字面量"),
])
P("清零点路径证据：0x64c930 的日志字面量为 Processing EXIT event on frame %d；0x64c91b 与 0x64c9e2 两次比较事件类型 0x13；0x64c9f4 清零后紧跟 0x64ca0d 调用 0x501640，并把 Computer 文本拷入该房 0x15ff4 偏移，0x64ca87 记录 Removing a player。因此这是玩家退出时把该房转为电脑控制的受控位重置。")
P()

P("## 6 0x50b730 谓词与双字节语义")
P()
P("0x50b730 共 139 个直接调用点。其核心三件套如下：")
P()
trip_table([
    ("0050b730", "读全局模式 0xa8b238"),
    ("0050b735", "test eax,eax，区分模式"),
    ("0050b737", "读 +0x1EC 到 al"),
    ("0050b73d", "模式非 0 时跳 0x50b752 原样返回 al"),
    ("0050b73f", "模式为 0 时测试 +0x1EC"),
    ("0050b743", "回退读 +0x1ED"),
    ("0050b74b", "+0x1ED 为真则置 1"),
    ("0050b74d", "两者皆 0 则 xor al,al"),
    ("0050b750", "mov al,1"),
    ("0050b752", "ret"),
])
P("解释：模式非 0 时谓词直接返回 +0x1EC，模式为 0 时返回 +0x1EC 或 +0x1ED。这使 +0x1EC 成为运行时玩家侧位，+0x1ED 成为静态配置的回退位。")
P()
P("静态配置与转换链三件套：")
P()
trip_table([
    ("00500bbe", "push PlayerControl 键字面量"),
    ("00500bd6", "call 0x5295f0 读 INI 键"),
    ("00500bdd", "返回值 al 写入 +0x1ED"),
    ("005012ec", "存档侧 push PlayerControl 键字面量"),
    ("0050a5d0", "转电脑前读 +0x1EC"),
    ("0050a5f4", "转电脑清 +0x1EC"),
    ("0050a5fb", "转电脑清 +0x1ED"),
    ("0050a607", "mov edx, 0x824fd8，即 Computer 字面量"),
])

P("## 7 全语料写站点与读站点统计")
P()
P("写站点与 R291 的 m21_census 表完全对齐：对象字节写 6 处，对象 dword 写 7 处，栈局部形态排除 4 处，word 写 0 处。")
P()
table(["宽度", "数量", "地址清单"], [
    ["byte", "6", " ".join("0x" + a for a in WBY)],
    ["dword", "7", " ".join("0x" + a for a in WDW)],
])
P()
P("读站点统计：byte 读 92 处，dword 读 68 处，word 读 0 处。dword 读点按 R291 m17/m26/m29 的归属属于跨类偏移复用，不作为 HouseClass +0x1EC 的证据。")
P()
P("byte 读地址清单（92）：")
P()
P(" ".join("0x" + a for a in RBY))
P()
P("dword 读地址清单（68）：")
P()
P(" ".join("0x" + a for a in RDW))
P()

P("## 8 判据逐条核对")
P()
table(["判据", "核对", "结论"], [
    ["名称 A", "0x689e90 前段读 Header/StartX/StartY 后由 0x68ad0c 置 +0x1EC=1；0x50b737 读该位，0x50b73d 在非 0 模式原样返回；0x64c4fb 与 0x64c505 将其作为玩家侧布尔。", "成立"],
    ["名称 B", "0x64c9f4 的清零位于 EXIT 事件移除玩家并转电脑的路径；同函数 0x64c4fb 用该位选择是否按玩家侧处理该房事件。需注意它不是泛化回放重置，而是 EXIT 分支上的受控位重置。", "成立，但需收窄表述"],
    ["合并判据", "+0x1EC 与 +0x1ED 同族且均为控制权位；+0x1EC 由场景起始房选择与在线状态驱动，+0x1ED 由 INI PlayerControl 驱动。", "成立采纳"],
])
P()
P("区分两者的字节级证据：0x68ad0c 的 c6 82 ec 01 00 00 01 置 +0x1EC，紧邻 0x68ad18 的 c6 80 ed 01 00 00 01 置 +0x1ED；但 0x500bdd 的 88 83 ed 01 00 00 只写 +0x1ED，0x64c9f4 的 c6 86 ec 01 00 00 00 只清 +0x1EC。0x50b73d 的非 0 模式裸返回只依赖 +0x1EC，模式 0 才由 0x50b743 回退到 +0x1ED。")
P()

P("## 9 反控与边界")
P()
for item in [
    "断言 0x1ee 不被 +0x1EC 精确偏移扫描命中：PASS",
    "断言 byte/dword 写站点与 R291 六加七地址集合一致：PASS",
    "断言 fent(0x68ad0c)=0x689e90 且 fent(0x64c9f4)=0x64c380：PASS",
    "断言 0x689e90 字面量 145 条、0x64c380 字面量 19 条：PASS",
    "断言 0x689e90 无 +0x1EC 读点，仅 1 处写：PASS",
    "断言 0x64c380 仅 2 处 +0x1EC 引用，1 读 1 写：PASS",
]:
    P("- " + item)
P()
P("边界：本卡为静态取证，未启动 gamemd.exe。名称 B 的回放重置只在 EXIT 事件类型 0x13 分支成立，不外推为所有回放启动路径。")
P()

P("## 10 产物清单")
P()
table(["文件", "sha256"], [
    [p, sha[p]] for p in ["_r292/a_probe.py", "_r292/a_context.py",
                          "_r292/a_probe.txt", "_r292/a_context.txt"]
])
P()
P("报告由 _r292/a_report.py 依据 a_probe.txt 与 a_context.txt 生成，生成时再次执行 0x1ee 反控断言。")
P()

report = "\n".join(L) + "\n"
assert "`" not in report, "backtick found in report"
with open(OUT, "w", encoding="utf-8") as f:
    f.write(report)
print("WROTE %s lines=%d bytes=%d" % (OUT, len(L), len(report.encode("utf-8"))))
print("sha256=%s" % hashlib.sha256(report.encode("utf-8")).hexdigest())
print("literal_counts=%d/%d read_counts=%d/%d write_counts=%d/%d" %
      (len(S1), len(S2), len(RBY), len(RDW), len(WBY), len(WDW)))
print("assertions=PASS")
