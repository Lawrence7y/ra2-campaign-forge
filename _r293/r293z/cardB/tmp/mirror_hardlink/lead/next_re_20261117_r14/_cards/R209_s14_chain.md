# R209 第 14 段 执行卡：四表消费者簇的「上游调用者 + 所属类」与 ftol 第二截断路径

角色：exec / executor（work/cn:hy4flash-free）
预算：8 分钟。要求一条命令出全部证据，禁止把同一事实拆成多次单点命令。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 现成 PE 映射助手：/home/t628/projects/ra2-campaign-forge/_r185/pe185.py，提供 RAW（bytes）、r2o(va)、dw(va)、B[段名]（含 lo/hi_file/hi_virt/rawptr）
- 可用库：python3 + capstone + pefile。产物写入 /home/t628/projects/ra2-campaign-forge/_r209/x_exec_s14.json 与 x_exec_s14.txt

## 防 OOM 硬红线（违反即作废）
- 严禁对整段 .text（约 4 MB）开 detail=True 一次性 md.disasm()。
- 全段扫描只能用 disasm_lite，或按 <= 64 KB 分块流式迭代；只对命中的少量地址单独开 detail=True 且 count=1。
- 后台命令带 timeout，结束前用 ps 确认无孤儿进程。

## 已知前提（不要重复取证，直接使用）
- 12 个目标函数入口（.data 四张数学表的消费者）：
  0x4cac40 sqrt_a、0x4cb060 sqrt_b、0x4cacb0 sin_a、0x4cb150 sin_b、
  0x4cad00 cos_a、0x4cb1a0 cos_b、0x4cad50 tan_a、0x4cb320 tan_b、
  0x4cad80 asin_a、0x4cb260 asin_b、0x4cadb0 acos_a、0x4cb290 acos_b
- MSVC ftol 实现在 0x7c5f00（38 B / 12 条指令，fnstcw → cmp → fistp qword → mov eax,[eax] → ret）。
- 声称「0x7c5f00 被 13 处 call 调用」是本轮要复核的数字之一。

## 要做的四件事（一次跑完）

### T1 线性扫描建真调用图
对 .text 做一次「可跳字节」的线性扫描：分块喂 disasm_lite，若某位置解码失败就前进 1 字节继续（不要整块放弃，也不要整块开 detail）。
记录所有 mnemonic 为 call 且操作数以 0x 开头的站点 (site, target)。
输出：总指令数、总 call 站点数。

### T2 复核 ftol 调用点数
统计 target == 0x7c5f00 的 call 站点个数与全部站点地址列表。与「13」比对，若不等，给出你的口径解释（例如同一块内重复计数、tail call jmp、thunk）。

### T3 12 个消费者函数的上游调用者
对 12 个入口逐个统计「直接 call 该入口」的站点列表与个数（含 call 0x4cb150、call 0x4cb1a0、call 0x4cb320 这三条重点）。
对每个调用站点再上溯一级：它自己所在的函数被谁 call（一级即可）。
判定的「所在函数」用以下规则：在 .rdata 所有指向 .text 的 dword 中，取 <= 该站点且最接近的那个（视为 vtable 槽 = 虚函数入口）；若该函数入口与站点之间出现 ret 或 int3 cc 则视为跨函数，报无归属。

### T4 所属类（MSVC RTTI）
按 32 位 MSVC RTTI 布局在 .rdata 里找出全部 CompleteObjectLocator：
- 候选 c 处 dword == 1（signature），且 dword[c+12] 指向 .rdata，且 dword[dword[c+12]+8] 处是 .?A 开头的 C 字符串。
- 类名 = 该字符串；vtable 起点 = dword[c+20] + 4。
把每个 vtable 的槽按序解析（值为 .text 指针即一槽），建 函数地址 -> (类名, vtable, 槽号) 映射。
对 T3 找到的每个上游调用者函数，报它的类名与槽号；找不到映射的报「非虚函数」并给出该函数入口到站点的字节距离。

## 输出要求（x_exec_s14.txt 必须包含）
- 每项都写实测数字，禁止预估，禁止「约」「可能是」这类措辞；无法判定的明确写 UNKNOWN 并说明卡在哪一步。
- 明确区分「我实测得到的」与「我沿用的已知前提」。
- 最后给出正面控制与反面控制各一条：例如拿一个已知虚函数入口验证 RTTI 映射正确（正控），拿一个已知非 .text 的 dword 验证不会被误判为 vtable 槽（反控）。

## 纪律
- 卡面与产物中不要出现反引号字符。
- 结论中若与「13 处 ftol 调用」冲突，直接说明冲突并给出你的实测替代值，不要为了对齐前值而改数字。
