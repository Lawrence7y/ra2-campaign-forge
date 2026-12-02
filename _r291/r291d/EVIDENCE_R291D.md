# R291D 静态本体证据 — 0xabfda0 +0x28 全函数体数据流复检与 RTTI COL 归属链

## 0 开局问题与判据

承接 R293 审计把 +0x28 指针写假设从"证伪"降级为"未发现 INCONCLUSIVE"（窗口仅 40 条）。本轮两问：

1. 将窗口扩到完整函数体并做保守 def-use 后，是否存在可证的指针型写？判据：写类指令目的操作数为 [reg+0x28] 且 reg 由 mov reg,0xabfda0 定义、到写站点未覆盖。
2. 虚表 0x7eed20 的 -1 槽 0x806f28 是否可在 PE 字节层闭合到 DynamicVectorClass<MultiplayerGameMode> 类型描述符？判据：COL 首 dword 有效、名字串可读、某字段指向 0x7eed20/0x7eed1c。

## 1 子代理交付

- #1120 hy4flash-free/exec，卡 r291d-a-x28dataflow，申请 80 轮，实跑 15 轮（6.45 分），无 OVERTIME，交付 _r291/r291d/cardA.py（313 行）与 cardA.txt（77 行）。裁决 H2：在静态语料与报告函数边界内未发现可证指针写。
- #1121 hy4flash-free/exec，卡 r291d-b-rtti-col，申请 80 轮，实跑 17 轮（2.18 分），无 OVERTIME，交付 _r291/r291d/cardB.py（265 行）与 cardB.txt（136 行）。裁决 H2：仍缺 PE 字节链接。
- #1122 deepseek/audit，卡 r291d-c-audit，上限 50 轮，实跑 19 轮 [OVERTIME 14.98 分]，P4 中途截断，P5..P8 未交付；主会话复算 20/20 PASS 后采纳 P1/P2/P3、驳回 P6（见第 5 节）。

## 2 主会话独立复算（28/28 PASS，不采信卡报告原文）

语料 sha 3677ef4c（1392706 行），gamemd.exe sha 73201cc0，symbols.json sha 4446f4f6。四份产物反引号 0、CR 0。

### A 卡复算

- 10 处 mov reg,0xabfda0：0x5d5b12(eax)，0x5d5f5d/0x5d6043/0x5d6096/0x5d6177/0x5d61ca/0x5d79e6/0x5d7b11/0x5d7bc7/0x5d7d03(均 ecx)。反控 0x5d5ec7 是 mov eax,[0xabfda4] 读值，已排除。
- 按卡 A 边界方法（file start + direct call targets + first real insn after ret，span 内最后一个 ret 为终点）复算：10 个基址载入函数体内，原始目的操作数含 +0x28 的写类指令 0；按 base_reg 匹配与 def-use 过滤后 0。全语料原始写类 +0x28 命中 2488（均为类型未定，不归 0xabfda0 对象）。
- 正控 0x5d7d03 所在体 0x5d7ce0..0x5d7e49 含 0x5d7d08 call 0x5d86d0。负控 0x5d8713 在所有基址载入体外。叶子 0x5d58e0 体内无 mov reg,0xabfda0。
- PE 小窗口逐字节复核：0x5d58ec 以 dd1dc8fdab00 开头（fstp qword ptr [0xabfdc8]，绝对地址，base=NONE，宽度 8）；0x5d5fe6 以 394828 开头（cmp 读，非写站点）；0x5d7d03 以 b9a0fdab00 开头；0x5d8713 以 c70620ed7e00 开头。未开整段 detail。

### B 卡复算

- 0x806f28 起 20 字节 = 000000000000000000000000f0078300186f8000，五个 dword = 0/0/0/0x8307f0/0x806f18。首 dword 为 0，卡面 H1 正控条件（首 dword 为有效 VA）不成立。
- 0x8307f0 处读到完整 MSVC mangled 名字串 ?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@（VA 0x8307fe）。0x806f28 位于 .rdata，名字串位于 .data。
- 0x806f28 前后 ±0x100 内无 0x7eed20 或 0x7eed1c 的 dword。独立复核 -1 槽：0x7eed1c 读到 0x806f28，七槽 0x5d8900/0x5d8550/0x5d8730/0x5d8110/0x5d87e0/0x5d8140/0x5d8160，与历史一致。
- 补充发现：0x806ef0 处有符合 pTD-first 布局的标准 COL（pTD=0x8307f0，sig=1，offset=0，cdOffset=0xffffffff），指向同一类型描述符；但 0x806f28 字节内不含 0x806ef0，二者之间无可证 PE 字节链接字段。

## 3 净结论

- A：H2（严格限定）。在 10 处基址载入的完整函数体与保守 def-use 下未发现 0xabfda0 对象的 +0x28 指针写；0x5d58ec 是绝对地址标量化浮点写（速率换算），不属于对象成员访问路径。适用范围仅为静态语料与上述边界，不断言运行期必无写。
- B：H2。0x7eed20 与 MultiplayerGameMode 的关联在 PE 字节层仍缺链接：-1 槽指向 0x806f28（非标准 COL），另有标准 COL 0x806ef0 指向类型描述符，但二者之间无字节级链接。符号表中的类名标签不能替代 PE 字节证据。
- 仍缺证据：解析 0x5d79d0 间接调用 [edx+4] 目标（需动态）；0x806f28 与 0x806ef0 之间的结构关系（需更多 RTTI 布局样本或反编译器交叉验证）；运行期 new 返回地址。

## 4 纪律

全程只读 insn.tsv 与 PE 小窗口，未对 .text 开 detail=True 全段反汇编；无后台孤儿进程。所有数字先实测再填，四份产物反引号 0、CR 0。

## 5 审计状态与补订

卡1122 deepseek/audit 19 轮 [OVERTIME 14.98 分]，在 P4 中途截断，P5..P8 未交付。主会话以 _r291/r291d/audit_adjudication.py 20/20 PASS 独立复算后裁定：
- **采纳**：A 卡 T2 源侧 +0x28 读计数漏计 12 条（六 span 分别 0/1/1/1/9/0；span5 的 9 条中 7 条是 [esp+0x28] 栈暂存、2 条是 [edx+0x28] 对象读），不影响写侧 0 裁决；T4 的 pointer_offset_from_0xabfda0=NO 是硬编码断言（0xabfdc8−0xabfda0=0x28），作废但不改变 fstp 绝对地址非对象路径判定；ctor 0x5d86d0 最大写 +0x14、对象范围 0x18、+0x28 越界 0x10，构成 H2 的独立加固。
- **驳回**：审计声称 0x806f28 是标准 MSVC x86 COL 且到 0x806ef0 的 PE 字节链闭合。独立复算：0x806f28 五个 dword 为 0/0/0/0x8307f0/0x806f18，sig=0、pTD 在 +0xC，不是标准 COL；标准 COL 在 0x806ef0（sig=1、pTD=0x8307f0、offset=0、cdOffset=ffffffff）。CHD 0x806f18 中 0x806ef0 仅作为基类描述符经 0x806f08 被引用，不在 0x806f28 结构内，也不链接 0x7eed20/0x7eed1c。H2 与「仍缺链接」裁决不变。

四件套已追加 2.372/§1425/AAD/R291D 补订，C16_FLOORS 重钉至 360 节、pin a78ad7a2，门禁 0 FAIL。
