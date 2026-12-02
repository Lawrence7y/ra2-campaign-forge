# R291D-A — 全局对象 0xabfda0 的 +0x28 指针写假设：跨基本块全函数体数据流复检

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex 地址 p1=字节 p2=助记符 p3=操作数，1392706 行）
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA 0x1000 原始偏移 0x1000）
工具：python3 + pefile + capstone 5.0.7

防 OOM 硬红线：全段统计只用 insn.tsv 文本扫描；detail=True 只对少数命中地址的 16 字节窗口开启；禁止整段 .text 一次性 disasm；后台命令带 timeout。

## 开局问题与判据

R293 审计把 +0x28 指针写从「证伪」降级为「未发现 INCONCLUSIVE」，理由是 10 处 mov reg,0xabfda0 之后仅扫描 40 条、窗口有限。本轮追问：把窗口扩到完整函数体并跨基本块做保守 def-use 后，是否存在可证的指针型写。

候选 H1：至少一处写类指令的目的操作数为 [reg+0x28]，且该 reg 在同一函数体内由 mov reg,0xabfda0 定义、到写站点之间未被覆盖。
候选 H2：完整函数体内没有这样的写；已知 0x5d58ec fstp qword ptr [0xabfdc8] 是绝对地址标量写，不构成对象指针字段写。
区分观察：对每个基址载入点给出所在函数完整边界与函数体内全部 [reg+0x28] 写，逐条给出地址、字节、寄存器覆盖情况，再按指针型或标量化分类。

## 上游锚点（仅定位，不重复验证）

- 0xabfda0 + 0x28 = 0xabfdc8；0x5d58ec dd1dc8fdab00 fstp qword ptr [0xabfdc8]，0x5d5906 fdiv 读同一绝对地址；叶子函数 0x5d58e0..0x5d58f2 做 [0xabfd58] 除以常量 0x7eed08（60.0）。
- 0x5d7d03 b9a0fdab00 mov ecx,0xabfda0；0x5d7d08 call 0x5d86d0（容器初始化）。
- 0x7eed20 是 0xabfda0 对象的虚表；0x5d8713 mov [esi],0x7eed20。
- 历史口径：mov reg,0xabfda0 立即载入 10 处，后 40 条内 [reg+0x28] 写 0。

## 需要一次脚本算完并输出的事项

T1. 在 insn.tsv 全语料定位所有把 0xabfda0 作为立即数载入寄存器的指令（mov reg,0xabfda0 / lea reg,[0xabfda0] 形态），逐条给地址、字节、指令、目标寄存器。统计条数。正控：0x5d7d03 必须命中且寄存器为 ecx。反控：0x5d5ec7 a1a4fdab00 mov eax,[0xabfda4] 是从 0xabfda4 读值，不是 0xabfda0 基址载入，必须排除；0x5d5ec7 也不得被误列为 0xabfda0 引用。

T2. 对 T1 每个基址载入点确定所在函数完整边界。方法：以 insn.tsv 文件顺序向前扫到 ret 类指令并考虑 ret imm 与栈平衡，向后回溯到最近的函数序言或上一条 ret 之后的第一条指令；给出起点、终点、指令条数、全部 ret 地址。禁止只用首个 ret 截断点而不报告多 ret 风险。对每个函数体，列出全部目的操作数含 [reg+0x28] 的写类指令（mov/inc/add/sub/stos/fstp/fst 等），按原始命中与 def-use 过滤后命中两套口径分别输出；def-use 过滤需检查目标寄存器在基址载入之后是否被覆盖、写站点是否为同一基本块。正控：0x5d7d03 所在函数体应含 0x5d7d08 call 0x5d86d0。反控：函数边界之外的邻近地址不得计入。

T3. 对 T2 得到的每一条 [reg+0x28] 写候选，从 PE 原始字节读取该地址 16 字节窗口，与 insn.tsv 的 p1 字节逐字节比对，再用 capstone detail 对这一个小窗口反汇编确认目的操作数与宽度。正控：0x5d58ec 窗口以 dd1dc8fdab00 开头。反控：任取一条只读 cmp [eax+0x28] 的地址（例如 0x5d5fe6，字节 394828），不得被写成写站点。

T4. 按写入宽度与数据来源分类：指针型 dword/qword 写、标量化浮点写、其他。对 0x5d58ec 单独说明其目的地址是绝对立即数 0xabfdc8 而非从 0xabfda0 基址加偏移得到，并核对 0x5d58e0 函数体内是否出现 mov reg,0xabfda0；若没有，明确说明该 fstp 不属于对象成员访问路径。

T5. 给 H1 或 H2 裁决，并给本轮证据的严格适用范围（例如只在静态语料与上述函数边界内未发现，不能推断全程序运行时必无）。列出仍缺的证据类型。禁止把读侧访问称为写站点。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291d/cardA.py，输出写 _r291/r291d/cardA.txt；报告必须含正反控、脚本自测；每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
