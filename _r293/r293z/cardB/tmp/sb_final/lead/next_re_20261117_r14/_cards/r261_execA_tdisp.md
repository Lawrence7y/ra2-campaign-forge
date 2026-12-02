# R261 执行卡 A：经槽虚调用站点 disp(0/8/0x10/0xc/0x48) 的语义归属 · 一次取证

机器：t628 本机静态。只读，不改任何文件，除输出两个文件：
- /home/t628/projects/ra2-campaign-forge/_r261_r17/A_tdisp.json
- /home/t628/projects/ra2-campaign-forge/_r261_r17/A_tdisp.txt

## 背景（已成立、不需复测）
- gamemd.exe：ImageBase 0x400000，.text VA 0x401000 大小 0x3df38d，.data VA 0x812000。
- 1214 条虚表记录在 _r255_r17/m7.json（字段 V=表 VA、voff、md、bcdnames）。
- R260 已证：177 个 .data 绝对地址槽（槽地址 = 静态对象地址）；对每个槽，最后一写装的表 voff==0 时槽就是对象基址；唯一例外 0x884d00 = 0x87f7e8+0x5518。
- R260 B 卡已给出 457 个「严格经槽虚调用」站点，字段为 [槽, 站点, disp, mov edx 站点, 函数起点]，见 _r260_r17/exec/B_absread.json 的 virtual_via_slot.strict_sites_detail。主会话已复算 disp 直方图 0x10:255 0x8:198 0x0:2 0xc:1 0x48:1，与之完全相同。

## 唯一的待回答代码问题
这 457 个站点的 disp 到底是「宿主类基类子对象 vptr 的字节偏移（即该处所装表的 voff）」，还是别的（例如 VectorClass 的成员指针字段偏移）？判别观察：对同一站点，槽地址 S、槽终态表 T0（voff==0）、站点调用的目标表记录 T0 的第 k 个槽位（k = disp/4），检查 T0 的 md[k]（该槽位虚函数所属基类的 mdisp）是否等于 0。若「槽是对象基址」成立，T0 里每个槽位的 md 只能是 0 或等于某个基类子对象偏移；而 disp 本身应由「接收者指针在调用前被加到哪个子对象」决定 —— 本轮请你用可达的字节证据判断 disp 与 T0.md 的关系。

## 必须一次命令完成的取证（最后运行时把全部证据一次输出）
写一个脚本 /home/t628/projects/ra2-campaign-forge/_r261_r17/a_tdisp.py，必须包含：

1. 自测（正控+反控，全部打印，任一失败即 exit 1）：
   - 正控：mov ecx,0x87f7e8 站点 0x6933ac 的 6 字节是 b9 e8 f7 87 00；其后 0x6933b1 为 ff 52 48。
   - 正控：0x412939 处为 ff 52 08；0x4109f3 处为 ff 52 10；0x4292f1 处为 ff 12。
   - 反控：从 .text 里随机取 1000 个位置，统计「前 4 字节 == ff 5x disp」的概率（应远小于 1，打印实测值）。
2. 逐站点重组「调用前接收者来源」：对每个站点，从站点地址向前最多回溯 12 条指令（用 objdump 单次全 .text 反汇编到内存字典；用 timeout 900 i686-w64-mingw32-objdump -d -M intel --section=.text，一次性解析，不要逐地址调用），记录出现在 [站点-64, 站点) 区间内、且在该函数起点之后的：
   - 最后一条 mov edx,DWORD PTR ds:槽 或 mov edx,DWORD PTR [槽]
   - 最后一条 mov ecx,<imm32 恰好等于 8 个槽之一> 或 mov ecx,DWORD PTR ds:槽
   - 任何 add/sub <reg>, <imm> 施加在 edx 或 ecx 上的最后一次（打印 imm 值与寄存器）
   输出每个站点的 {slot, site, disp, edx_src, ecx_src, last_add_on_edx, last_add_on_ecx, func_start}。
3. disp 与 T0.md 的关系矩阵：按 disp 分桶，打印
   - 站点数
   - 其中「mov edx,DWORD PTR ds:S」命中数（S = 槽地址）
   - 其中「mov ecx,S」命中数
   - 其中「mov ecx,DWORD PTR ds:S」命中数
   - 站点前最后一条对 edx 的 add/sub 立即数分布
4. 负控：把 457 个站点的槽地址替换成 177 个随机 .data 4 对齐地址（seed 20261130），重跑步骤 2 的「mov edx,ds:槽」匹配，打印命中数（期望极低）。
5. 结构补充（可复算，别用预估）：对每个站点用 T0（槽终态表）与 m7.json 计算 k=disp/4，打印 k 是否 < T0["slots"]，以及 T0["md"][k] 的值分布（k 越界单独计数）。

## 输出要求
- A_tdisp.json：{"meta": {...sha256 of exe...}, "selftest": {...}, "sites": [ ... 457 条 ... ], "disp_matrix": {...}, "neg_control": {...}, "md_k": {...}}
- A_tdisp.txt：以上每个数字的文本摘要（不超过 120 行），每条都要带计数，不要写形容词。
- 末尾打印一行 VERDICT: 一句话结论（disp 是否是基类子对象偏移 / 证据不足）。

## 纪律
- 只做一次 objdump 全 .text 反汇编（timeout 900），结果在内存里；禁止对逐地址反复调用 objdump。
- 禁止对整段 .text 开 capstone detail=True。
- 脚本必须用 timeout 包裹运行；结束后 ps 检查无残留 objdump。
- 卡面与本卡输出里不要出现反引号。
