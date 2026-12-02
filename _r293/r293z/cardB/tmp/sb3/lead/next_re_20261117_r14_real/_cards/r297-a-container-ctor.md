# R297-A — 0xabfda0 容器元素构造与初始化链静态取证

## 身份与任务

你是 gamemd.exe 静态逆向执行员。输出实测地址、字节和计数，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。只读语料：_r281_lead/insn.tsv（4 列制表符，p0=hex地址 p1=字节 p2=助记符 p3=操作数，1392706 行）；二进制 ra2bench/gamemd.exe（ImageBase 0x400000，.text 0x401000..0x7e038d）；out/reverse/symbols.json 可用。工具 python3 + pefile + capstone。

防 OOM 硬红线：严禁对整段 .text 开 detail=True 后 md.disasm；全段统计口径只用 insn.tsv 文本扫描；只有命中地址的小窗口（每个 <=64 字节）可用 objdump 或 capstone detail。所有后台命令带 timeout。

## 开局问题与判据

问题：R295/R296 已证容器 0xabfda0 的 Items=0xabfda4 / Count=0xabfdb0 / Capacity=0xabfdb4，虚表 0x7eed20 属 DynamicVectorClass<MultiplayerGameMode>，读侧 0x5d5ec7 mov eax,[0xabfda4] / 0x5d5ecd mov eax,[eax] 闭合，但元素构造/初始化链和任何 +0x28 写站点均未取得。本轮追问：能否静态定位到向 0xabfda0 容器写入元素指针或构造元素的代码路径，并沿该路径发现字段初始化？

候选 H1：存在静态可证的容器元素添加/构造路径，含对 0xabfdb0 Count 或 0xabfdb4 Capacity 的写、对 0xabfda4 Items 缓冲区的写、或 new/malloc 后写回 Items，且在该路径或其 callee 体内可见 +0x28 写；H2：只有读侧与虚表操作，静态看不到任何对容器头或元素缓冲的确定性写，元素构造只能来自间接调用/运行期。区分观察：若 insn.tsv 中出现对 0xabfda4/0xabfdb0/0xabfdb4 的写型指令（mov [imm],reg / add [imm],imm / inc [imm] 等），或其地址被用作 call 参数且下游函数写这些地址，且 callee 内有 +0x28 写，则 H1；否则 H2。

## 上游锚点（不要重复验证，仅作定位）

- 0x5d5f30 体 0x5d5f30..0x5d5ff8，0x5d5fe6 cmp [eax+0x28],ecx 字节 394828。
- 0x5d5e10：0x5d5ec7 a1a4fdab00 mov eax,[0xabfda4]，0x5d5ecc 5b pop ebx，0x5d5ecd 8b00 mov eax,[eax]，ret 0x5d5ecf。
- 虚表 0x7eed20 七槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]；-1 槽 0x7eed1c = COL 0x806f28 DynamicVectorClass<MultiplayerGameMode>。
- 0xa8b238 单例，+0x04 = 0xa8b23c = MultiplayerGameMode*。

## 需要一次脚本算完并输出的事项

T1. 在 insn.tsv 全语料扫描所有引用 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 的指令，逐条给地址+字节+指令+是否为写（按操作数语法判定），按地址排序；分别统计每个地址的读/写条数。正控：0x5d5ec7 必须命中为读；反控：0x83efd0 引用 6、0x83efcf/0x83efd1 各 0。

T2. 对 T1 中每个写型指令或引用 0xabfda4 作 call 实参的指令，定位所在函数起点（以 insn.tsv 顺序从入口扫到首个 ret 近似），给出该函数体内全部直接 call 目标地址（去重）和全部引用 +0x28 的指令清单（区分读/写），输出函数边界与指令条数。

T3. 对 T2 得到的所有直接 call 目标（限制一层，不递归全程序），在 insn.tsv 中定位其函数入口，检查函数体内是否有对 0xabfda4/0xabfdb0/0xabfdb4 的写、或 new/operator new（若 symbols.json 有命名）调用、或对 [eax+0x28] / [esi+0x28] 等 +0x28 写；给出命中清单与地址。若调用目标无函数入口或边界不明，明确写无法定位及原因。

T4. 从 PE 原始字节独立复核：虚表 0x7eed20 起 7 个槽各 4 字节（合计 28 字节）和 -1 槽 0x7eed1c 的 4 字节，给十六进制串和按 0x400000 基址解析的目标地址；再复核 T1/T2 中所有写型指令地址各 16 字节窗口，给字节串与 capstone 反汇编（detail 只对这几段开）。

T5. 给 H1/H2 裁决。若 H1，列出每条候选写站点地址+证据链；若 H2，明确缺失证据类型（例如需要运行期 new 返回地址或间接调用解析），并给静态可见的读侧闭合范围。禁止把未定型的 +0x28 访问直接称为元素写。

## 纪律

- 一次脚本完成全部取证，脚本写 _r297/cardA.py，输出写 _r297/cardA.txt；报告必须含正反控、脚本自测；每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
