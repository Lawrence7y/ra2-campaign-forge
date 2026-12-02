# R291E-B — RTTI COL 0x806f28 是否为自定义 type_info 节点：独立结构链取证

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex 地址 p1=字节 p2=助记符 p3=操作数，1392706 行）
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA 0x1000 原始偏移 0x1000）
工具：python3 + pefile + capstone 5.0.7

防 OOM 硬红线：全段统计只用 insn.tsv 文本扫描；detail=True 只对少数命中地址的 16 字节窗口开启；禁止整段 .text 一次性 disasm；后台命令带 timeout。

## 开局问题与判据

R291 待办②问：0x806f28 是否为 std::type_info 风格的自定义 RTTI 节点？
候选 H1：0x806f28 是自定义 RTTI/COL 节点，含签名或标志字段与类型描述指针，且能追到 0x806f18 基类链与多个同布局兄弟节点。
候选 H2：0x806f28 只是普通全局数据（例如某个数组元素或虚函数表附属表），并无稳定跨节点布局，也不被类型识别代码引用。
区分观察：对 0x806f28 及邻近全局区做固定步长布局扫描，检查是否有多个节点共享同一 sig/pTD 形态，并在代码段查找以这些节点地址为立即数的引用（mov reg,addr / cmp [reg+off],imm 等），看引用是否落在类型判断/虚表初始化路径。

## 上游锚点（仅定位，不重复验证）

- 0x806f28 sig=0，pTD 在 +0xC，非标准 COL；0x8307f0 读出 DynamicVectorClass<MultiplayerGameMode> 名字串。
- 标准 COL 0x806ef0 经 CHD 基类 0x806f08 引用，但无到 -1 槽或虚表链接。

## 需要一次脚本算完并输出的事项

T1. 从 PE 原始字节按 ImageBase 映射读取 0x806ec0 到 0x806f60 的连续 4 字节字序列，按地址列出每个 dword 值。标注 0x806ef0、0x806f08、0x806f18、0x806f28、0x806f38、0x806f48、0x806f58 的值与 +0/+4/+8/+C 字段。正控：0x806f28 首 dword 必须为 0 且 +0xC 必须指向合法虚拟地址。反控：0x806ef0 的值必须与 0x806f28 不同，证明两者不是同一节点。

T2. 在 insn.tsv 中搜索所有以 0x806ec0..0x806f60 范围内地址为立即数或绝对寻址目标的指令，逐条给地址、字节、指令。按目标地址分组统计引用次数。正控：0x806ef0、0x806f08 必须至少各有一条引用；反控：0x806f28 若引用数为 0，必须明确记为无静态代码引用，不得推测有动态引用。

T3. 检查 0x806f18 是否被 0x806f28 的某个字段指向，或是否存在从 0x806f28 到 0x806f18 的 +0/+4/+8/+C 指针关系；反向检查 0x806f18 是否指向 0x806f28。给出明确的指针图（有向边列表）。正控：若存在边必须列出具体偏移与值；反控：若不存在边必须报告未发现。

T4. 在代码段统计把 0x806f28 或邻近节点地址用于 RTTI 相关比较模式的指令（cmp dword ptr [reg+off],imm 或 mov reg,[node+off] 后紧跟 test/cmp）。给出命中地址与指令。若无命中，明确记为无 RTTI 比较证据。正控：0x8307f0 的读出路径若涉及 0x806f28 必须出现；反控：仅作为普通全局数据 load 的指令不得计为 RTTI 比较。

T5. 给 H1 或 H2 裁决，并给严格适用范围。若证据不足，输出 INCONCLUSIVE 并列出仍缺的证据类型（例如运行期 typeid 比较点或 win-main 动态）。禁止把无静态引用表述为不存在运行时使用。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291e/cardB.py，输出写 _r291/r291e/cardB.txt；报告必须含正反控、脚本自测；每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
