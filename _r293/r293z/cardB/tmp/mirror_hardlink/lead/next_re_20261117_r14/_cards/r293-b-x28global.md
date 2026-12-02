# R293-B — 全局对象 0xabfda0 的 +0x28 写站点独立检验（double 标量 vs 指针型）

## 身份与任务

你是 gamemd.exe 静态逆向执行员。输出实测地址、字节和计数，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。只读语料：_r281_lead/insn.tsv（4 列制表符，p0=hex 地址 p1=字节 p2=助记符 p3=操作数，1392706 行）；二进制 ra2bench/gamemd.exe（ImageBase 0x400000，.text 0x401000..0x7e038d）；out/reverse/symbols.json 可用。工具 python3 + pefile + capstone。

防 OOM 硬红线：严禁对整段 .text 开 detail=True 后 md.disasm；全段统计只用 insn.tsv 文本扫描；只有命中地址的小窗口（每个 <=64 字节）可用 objdump 或 capstone detail。所有后台命令带 timeout。

## 开局问题与判据

R292 审计已订正：全局对象 0xabfda0 的 +0x28 写站点存在一处标量写 0x5d58ec fstp qword ptr [0xabfdc8]（0xabfda0+0x28=0xabfdc8，PE 16 字节窗口 dd1dc8fdab00c3 一致，qword 覆盖 +0x2c 故反控证伪），指针型 +0x28 写历史统计为 0，Q2 降为 INCONCLUSIVE。

本轮独立取证：0xabfda0 对象是否还有其它 +0x28 写（尤其指针型）？该 double 字段语义为何？

候选 H1：存在至少一处 dword/指针型写 0xabfdc8（说明 +0x28 承载指针）；候选 H2：全语料仅 0x5d58ec 一处标量化写，无指针型写，+0x28 是 double 字段。区分观察：全语料扫描 0xabfdc8 / 0xabfda0+0x28 形态的写站点，按写入宽度（fstp qword / mov dword / mov qword / stos / rep stos）分类并逐条给地址+字节+指令；若只出现 fstp qword 标量化则 H2，若出现 dword 指针写则 H1。

## 上游锚点

- 全局对象基址 0xabfda0；+0x28 = 0xabfdc8。R292 已发现 0x5d58ec fstp qword ptr [0xabfdc8]（double 标量写）。
- 0xabfda0 路径字面引用 29 条（R292 A 卡统计）。
- RTTI/COL 旁证 0x806f28（DynamicVectorClass<MultiplayerGameMode>）。

## 需要一次脚本算完并输出的事项

T1. 全语料扫描所有直接写 0xabfdc8 的指令（形态含 mov/fstp/fadd/stos 等，操作数含 [0xabfdc8] 或 [0xabfda0+0x28]），输出地址+字节+助记符+操作数+上下文前后各 5 行，统计条数。正控：0x5d58ec fstp qword 必命中；反控：只读 cmp [0xabfdc8] 不应算写站点。

T2. 对命中的写站点按写入宽度分类：标量化（fstp qword / fst qword / movsd 等浮点）与指针型（mov dword / mov qword 寄存器或立即数）。逐条给 PE 原始字节窗口（每处 16 字节）与 insn.tsv 字节一致性校验。正控：0x5d58ec 处 PE 16 字节应为 dd1dc8fdab00c3 开头（小端对应 fstp 指令字节）；反控：随机选一处非写站点地址，其字节不应匹配写指令。

T3. 回溯 0x5d58ec 所在函数边界（栈调整配对 + ret），列出该函数体内对 0xabfda0 对象的其它字段访问（+0..+0x30），判断该 double 是否同一对象的组成部分。正控：函数边界应含唯一 ret 且与栈调整配对；反控：跨过边界的地址不应计入。

T4. 全语料扫描所有 call 0x5d58ec 所在函数（直接调用者）及所有引用 0xabfda0 的指令位置，统计并按子系统聚类（按地址段）。正控：0xabfda0 路径字面引用历史为 29 条，脚本统计应一致或说明口径差异；反控：构造一条假引用行应被正确计数。

T5. 依据 T1..T4 裁决 H1/H2，明确 +0x28 在静态语料中是标量写还是指针写，以及该 double 字段的谨慎语义建议（不臆造 YRpp 名）。

## 纪律

- 一次脚本完成全部取证，脚本写 _r293/x28scan/cardB.py，输出写 _r293/x28scan/cardB.txt；报告必须含正反控、脚本自测；每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
