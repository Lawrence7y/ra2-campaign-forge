# R209 第 17 段 执行卡：IID 分发器族全镜像普查独立复现

角色：exec / executor（work/cn:hy4flash-free）。可读写只在本卡指定的产物目录内。
预算：20 分钟。一次到位：把全部证据写成**一个脚本 + 一次运行**，禁止逐条命令试探。

## 环境
- 项目根 /home/t628/projects/ra2-campaign-forge
- 二进制 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 B，ImageBase 0x400000）
- PE 助手 _r185/pe185.py，导出：RAW / r2o / dw / where / cstr / SECS / B[段名]（含 lo, hi_file, hi_virt, rawptr, rawsize, vsize）
- 实测段表：.text 00401000..007e1000 / .rdata 007e1000..00812000 / .data 00812000..0087e000（rawsize 仅 0x6c000）/ .rsrc 00b7a000..00b93000 / .detour 00b93000..00b96000
- capstone 5.0.7，i686-w64-mingw32-objdump 可用

## 防 OOM 硬红线
严禁对整段 .text 开 capstone detail=True 一次性 md.disasm()。全段扫描只用 md.disasm_lite() 且按 <= 64 KB 分块、每块用完即释放。只有单地址 count 很小的切片才允许 detail=True。

## 待独立复现的六项（每项都必须给数字与地址）

T1 cmpsd 配对总量。判据：全 .text 线性 disasm_lite 扫描，遇到 mnemonic 含 cmpsd 的指令时，若「最近一次 mov edi, imm」的 imm 落在 .rdata [0x7e1000, 0x812000) 且两条指令地址差 < 24 字节，则记为一个配对。请给出：.text 指令总数、cmpsd 指令总数、合格配对数、不同 edi 常量个数。

T2 配对按函数起点分组。函数起点判据：取「填充串（连续 0x90/0xCC，长度 >= 1）的结束地址」中 <= 目标地址的最大者。请给出分组数，以及分组规模最大的 5 组的函数起点与完整 IID 序列（IID 用 16 字节按 {D1-D2-D3-XX-XXXXXXXXXX} 格式解码）。

T3 地址对齐陷阱。对 0x4142b1 与 0x4142b2 两个地址各自读 dword，判断哪一个才是 0x7e9b40。同时用 objdump 反汇编 0x4142a8..0x4142c4 给出逐条字节，说明指令边界在哪。结论要明确写出「按裸字节找 imm32 会漏报还是误报」。

T4 一份 QI 分发器的完整语义。反汇编 0x410260..0x4102ff，逐条列出。给出：函数体内 mov edi 的 4 个常量值、repe cmpsd 的 4 个站点、ret 条数与地址、HRESULT 立即数、函数末尾 nop 个数、紧随其后的下一条真实指令地址与其反汇编。

T5 消费侧真调用。反汇编 0x67d340..0x67d3a8。给出：push 0x7f7c80 的地址、QI 虚调用 call dword ptr [ecx] 的地址、随后被调函数的地址、Release 虚调用 call dword ptr [ecx+8] 的地址、以及 HRESULT 检查分支（cmp eax, edi / jl ...）的地址。这里的 edi 从哪来，请指出。

T6 IAT 槽解析。自行解析 PE 导入目录（不要照抄我的说法），给出 0x7e15f4 / 0x7e15f8 / 0x7e15f0 / 0x7e15fc 四个槽各自的 DLL 与函数名。

## 自测要求（正反控）
- 正控：0x4102b0 处确实是 mov edi, 0x7f7c70，你的 T1 扫描必须能命中它；若未命中说明判据写错。
- 反控 1：把 T1 判据里的「edi 常量必须落在 .rdata」去掉，重新统计配对数，必须显著变大，否则说明你的区间判断形同虚设。
- 反控 2：把地址差阈值从 24 改成 2，配对数必须变小而不为 0。
- 反控 3：T3 的两个 dword 必须不相等，否则你的读取偏移写错。

## 产物
写到 _r209/exec_s17/ 目录下：脚本、stdout 日志、结论 md（含六项数字与地址，逐项标注 PASS/FAIL 自测结果）。
脚本必须带 timeout 守卫，运行结束确认无残留 python 进程。

## 纪律
- 数字先实测再填，禁止预估或照抄本卡里的任何数字。
- 做不到的项写 not_determined，并说明卡在哪一步。
- 不改动 lead/ 下任何文件，不改 R14_COMMON.md、GOAL、LEAD_LOCK、STATUS_BOARD、FACT_INDEX。
