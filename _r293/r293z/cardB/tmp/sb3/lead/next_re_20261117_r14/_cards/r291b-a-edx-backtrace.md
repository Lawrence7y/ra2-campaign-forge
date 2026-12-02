# R291B-A — 0x5d79d0 call [edx+4] 的 edx 来源静态回溯

## 身份与任务

你是 gamemd.exe 静态逆向执行员。输出实测地址、字节和计数，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。只读语料：_r281_lead/insn.tsv（4 列制表符，p0=hex地址 p1=字节 p2=助记符 p3=操作数，1392706 行）；二进制 ra2bench/gamemd.exe（ImageBase 0x400000，.text 0x401000..0x7e038d）；out/reverse/symbols.json 可用。工具 python3 + pefile + capstone。

防 OOM 硬红线：严禁对整段 .text 开 detail=True 后 md.disasm；全段统计口径只用 insn.tsv 文本扫描；只有命中地址的小窗口（每个 <=64 字节）可用 objdump 或 capstone detail。所有后台命令带 timeout。

## 开局问题与判据

问题：R297 已证 0x5d79d0 ff5204 call dword ptr [edx+4] 是容器 0xabfda0 元素构造链里的间接调用，疑似元素工厂/分配器，但 edx 来源与目标未定。本轮追问：edx 能否从静态证据回溯到具体对象/虚表赋值，从而确定 [edx+4] 指向的函数？

候选 H1：edx 在 0x5d79d0 所在函数内或其直接调用者中，有静态可证的来源（例如 lea edx,[虚表]、mov edx,[已知全局]、mov edx,ecx 且 ecx 来自某个已知对象构造），且该来源对象的 +4 槽可被唯一解析为一个函数地址；候选 H2：edx 是运行期参数或间接传播，静态无法收敛到唯一对象/函数，只能给调用点与 duty 分类。区分观察：若在 0x5d79d0 所属函数从入口到该 call 的指令序列中，能找到对 edx 的确定赋值且其源是立即数虚表地址或已知全局对象，并且该对象 +4 槽在 PE 虚表中恰有单值，则 H1；否则 H2。

## 上游锚点（不要重复验证，仅作定位）

- 0x5d79d0 ff5204 call dword ptr [edx+4]。
- 元素构造链：0x5d7b44 a1a4fdab00 mov eax,[0xabfda4]；0x5d7b4d 8910 mov [eax],edx；0x5d7bec 8b0da4fdab00 mov ecx,[0xabfda4]；0x5d7c10 8954b004 mov [eax+esi*4+4],edx；0x5d7c14 ff05b0fdab00 inc [0xabfdb0]。
- 虚表 0x7eed20 七槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]；-1 槽 0x7eed1c = COL 0x806f28 DynamicVectorClass<MultiplayerGameMode>。
- allocator thunk 0x7c8e17 到 0x7c9442；0x7c8b3d 是七槽函数里出现的另一个直接 call 目标。

## 需要一次脚本算完并输出的事项

T1. 在 insn.tsv 中定位 0x5d79d0 地址行，输出其前后各 40 行的地址+字节+指令+操作数原文；用首个 ret 近似给出所在函数入口与出口、指令条数。正控：0x5d79d0 行字节必须为 ff5204；反控：随机取同尺寸另一个 call [reg+4] 指令地址（例如从语料里找 ff5104 或 ff5004）作对照。

T2. 从函数入口逐条扫描到 0x5d79d0，列出所有对 edx 的写型指令（mov edx,xxx / lea edx,[xxx] / xchg / pop edx 等），标记每条的源操作数类别：立即数、寄存器、内存[全局]、内存[局部]、未初始化。若存在 lea edx,[imm] 或 mov edx,[imm] 且 imm 落在 0x7e0000..0x7f0000 虚表区，单独高亮。

T3. 若在 T2 找到 edx 的立即数虚表源（例如某 V 表地址 V），从 PE 原始字节按 RVA 读取 V+0 与 V+4 各 4 字节，解析两个函数地址，判断 V+4 是否等于已知七槽函数之一或 allocator thunk 0x7c8e17/0x7c9442/0x7c8b3d。若 edx 源是另一个寄存器，继续向前回溯最多 3 层寄存器传播，给出传播链或明确写跨层不可证。

T4. 在 insn.tsv 全语料扫描所有对虚表 0x7eed20 的引用（地址串 7eed20  operands 或 7eed24 即 +4 槽指针加载），逐条给地址+字节+指令；统计引用 0x7eed20 与 0x7eed24 的条数。正控：0x5d8713 附近 mov [esi],0x7eed20 应命中（c70620ed7e00 编码型）；反控：0x7eed21/0x7eed23 各 0。

T5. 对 0x5d79d0 所在函数的全部直接 call 目标（一层），在 insn.tsv 定位其入口，检查函数体内是否有 call [reg+4] 型间接调用或对 edx 的确定赋值来自已知对象；列出哪些 callee 体内也有 ff5204/ff5104/ff5004。

T6. 给 H1/H2 裁决。若 H1，给出 edx 来源地址+证据链+[edx+4] 唯一解析目标；若 H2，明确缺失证据类型（运行期参数、跨函数传播、多候选虚表等），并给静态可见的 edx 传播范围。禁止把 duty 分类当成唯一函数地址。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291b/cardA.py，输出写 _r291/r291b/cardA.txt；报告必须含正反控、脚本自测；每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
