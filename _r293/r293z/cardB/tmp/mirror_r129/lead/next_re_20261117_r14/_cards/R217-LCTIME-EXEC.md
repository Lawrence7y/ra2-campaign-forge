# R217 卡 B（执行员·hy4）：LC_TIME 静态结构 0x87c1e0 字段全图 + 0x7c8e17 上游 + 三 helper 身份

## 目标（只做静态取证，禁止动态运行 gamemd.exe）
1. **0x87c1e0 字段全图**：以它保存的初值指针为基址（已知初值 0x87c1e8），逐个 dword 解引用得到 0x00..0xb0 范围内每个偏移的内容：若指向 .rdata/.data 内可读字符串则给出字符串字面（用 repr 输出，含长度），否则给出原始十六进制值。必须至少覆盖偏移 0x00,0x04,...,0x34（逐 4 字节，共 14 项）、0x38 起逐 4 字节到 0x94（24 项）、0x98,0x9c,0xa0,0xa4,0xa8,0xac。
2. **0x87c1e0 全 .text 读者/写者普查**：线性扫描 .text（0x401000..0x7DF38D，disasm_lite <=64KB 分块），找出所有含 dword ptr [0x87c1e0] 操作数的指令地址，按函数归属分组（用有界 CFG 反推所属函数入口），并统计每个站点之后的 4 条指令里是否出现 lea reg,[reg+0xNN] 或 mov reg,[reg+0xNN]（用于判定它读的是哪个字段）。至少报告总数、写站点地址全集、读者所在函数入口全集。
3. **0x7c8e17 上游**：给出 0x7c8e17 的完整指令序列（应为一个 6 条指令的 malloc 包装），然后给出全 .text 对它入口的 E8/E9 调用者全集；再给出这些调用者各自所属函数入口，以及最外层调用链（最多 3 层，用 CFG 反推）。
4. **三 helper 身份核验**（只做字节级判据，不靠名字推断）：
   - 0x7d15a0：报告其是否含魔数 0x7efefeff 与 0x81010100，以及 ret 地址列表与 CFG 指令数/字节数。
   - 0x7d0a20：报告其是否含 rep movsd 与 jmp dword ptr [reg*4 + 0x7d0b68] 形式的分派表，以及函数体内是否含 jmp dword ptr 表基址集合。
   - 0x7d4bf0：报告 ret 地址列表（应为 4 个）与魔数出现位置。
   三者都要给出精确的 CFG 指令条数、字节跨度、ret 地址。

## 反控（实测后填写，前提被推翻按实测写并注明）
- N1 0x87c1e0 初值指针 0x87c1e8 的 0x00..0x18 共 7 个 dword 指向的字符串应为 Sun/Mon/Tue/Wed/Thu/Fri/Sat 或它们的缩写；若不同，必须逐个写出真实字符串。
- N2 0x87c1e8+0x1c 起的 7 个 dword 指向另一组字符串；写出真实值。
- N3 0x7c8e17 的调用者为 0；若不为 0 写出全部。
- N4 0x7d4bf0 的 ret 数为 4；若不同按实测写。
- N5 0x7d0a20 内 jmp dword ptr 表基址个数 >= 3；若不同按实测写。

## 输出与纪律
- 脚本写到 /home/t628/projects/ra2-campaign-forge/_r217/s2_exec/run.py，stdout 到同目录 stdout.txt，人读摘要到 report.txt（含 PASS/FAIL 计数）。
- 一条命令跑完，禁止拆多条单点命令。
- 内存红线：禁止整段 .text 开 detail=True；只用 disasm_lite 分块线性扫描，仅对命中地址开 detail=True；命令带 timeout 600。
- 禁止使用反引号；禁止修改仓库任何现有文件；只允许写 _r217/s2_exec/ 下文件。
