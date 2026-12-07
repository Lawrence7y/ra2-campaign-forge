# S502-R502-A 取证结论：全局槽 0x887314 写入者反查

## 输入与锚点

- EXE: ra2bench/gamemd.exe
- SHA-256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Size: 4825360, ImageBase: 0x400000
- 目标 0x887314 落在 .data，文件偏移 0x487314，原始 4 字节 8c000e00（dword 0xe008c）
- 错锚 +1/+2 与 deadbeef 全段字面命中均为 0；错锚 dword 非零但非目标，无混淆

## 全段扫描与读写分解

- 64KB 分块 disasm_lite，region 0x401000-0x7e038d，62 块，1392706 条指令
- 对 0x887314 的字面引用合计 300：读 276，写 24，其他 0，无重复地址
- 读的字节形态：8b0d14738800（mov ecx）243、a114738800（mov eax A1）19、8b1514738800（edx）5、8b3d14738800（edi）4、8b3514738800（esi）3、8b1d14738800（ebx）1、8b2d14738800（ebp）1
- 写的字节形态：89 reg 到 mem 16 处、a3 eax moffs 8 处
- R501 报 273，本轮 300，差异来自本轮把 A1/A3 moffs 及所有 modrm reg 形态统一计入；不影响写站点结论

## 写站点与来源

24 个写站点，13 个宿主函数入口；写入来源两类（eax_from_memory、reg_other），imm32 立即数 0 个，无 mov [0x887314],offset 固定初始化。

前 12 个写站点：
- 0x4b7696 a314738800 dword ptr [0x887314], eax | 来源=eax_from_memory(dword ptr [0x88730c]) | 宿主=0x4b6c30
- 0x4c3e42 a314738800 dword ptr [0x887314], eax | 来源=eax_from_memory(dword ptr [0x887310]) | 宿主=0x4c3e35
- 0x4c42bd 891514738800 dword ptr [0x887314], edx | 来源=reg_other(edx) | 宿主=0x4c3e35
- 0x4f4374 890d14738800 dword ptr [0x887314], ecx | 来源=reg_other(ecx) | 宿主=0x4f4320
- 0x4f438b 891d14738800 dword ptr [0x887314], ebx | 来源=reg_other(ebx) | 宿主=0x4f4320
- 0x4f4492 a314738800 dword ptr [0x887314], eax | 来源=eax_from_memory(dword ptr [0x88731c]) | 宿主=0x4f4480
- 0x4f459d 892d14738800 dword ptr [0x887314], ebp | 来源=reg_other(ebp) | 宿主=0x4f4480
- 0x52c6ce a314738800 dword ptr [0x887314], eax | 来源=eax_from_memory(dword ptr [0x88730c]) | 宿主=None
- 0x52eafb a314738800 dword ptr [0x887314], eax | 来源=eax_from_memory(dword ptr [0x88730c]) | 宿主=0x52ea11
- 0x56101e 891514738800 dword ptr [0x887314], edx | 来源=reg_other(edx) | 宿主=0x560dd9
- 0x56131b 891514738800 dword ptr [0x887314], edx | 来源=reg_other(edx) | 宿主=0x56122f
- 0x56133e a314738800 dword ptr [0x887314], eax | 来源=eax_from_memory(dword ptr [0x88730c]) | 宿主=0x56132a

完整 24 站点的来源分布：
- eax_from_memory 8 处：值来自 0x88730c（5 处）、0x887310（1 处）、0x88731c（1 处）、栈槽（2 处）
- reg_other 16 处：edx 6、ecx 4、ebx 3、esi 2、ebp 1
- 典型互换模式：0x4f4374 mov [slot],ecx 紧接 0x4f438b mov [slot],ebx，且 ebx 来自先前读 slot；0x6d4076-0x6d4934 在 0x6d3d10 函数内多次以 ebx/edx/eax/ecx 交替写入
- 无一处写入 imm32 或 .rdata/.data 固定对象地址

## 初始化点判定

不存在单一初始化函数。最早写站点 0x4b7696（宿主 0x4b6c30），但同一槽在 0x4c3e35、0x4f4320、0x4f4480、0x52ea11、0x560dd9、0x56122f、0x56132a、0x6a6c30、0x6bd9c7、0x6d3d10、0x73b470、0x73c5f0 等 13 个函数内被反复覆盖。写入值多为其他全局槽（0x88730c/0x887310/0x88731c/0x887300/0x8872fc）或栈槽，呈现"取当前值-交换-写回"结构，而非构造时固定赋值。

## 0x4aed70 调用者中的 mov ecx,[0x887314]

- 普通形式唯一站点 7 个：0x4233dd、0x4236e9、0x423821、0x423897、0x43e8df、0x468366、0x468415
- 另有 fs 段前缀形式 0x423896（64 8b 0d 14 73 88 00），与 0x423897 字节重叠；R501 记的 6 个普通形式核心站点均在本集合中
- 全部 7 个站点的最近静态前驱写站点均为空：全段最早写站点 0x4b7696 远在这些早期调用者之后；这些读点取的是运行期此前某处写入的最新值

## 候选判定

- H1 单一全局单例：否。写站点 24、宿主函数 13、来源 2 类，且无单一固定 imm32。
- H2 多实例共享最新指针：成立。多函数、多来源写入同一槽，读方无静态前驱约束，只能取最新写入值；多处出现保存-恢复交换模式。
- H3 非指针用途（小立即数计数器/标志）：否。写入值无 imm32，读方把 ecx 作为 this 传入 0x4af277 的经典虚调用 mov eax,[ecx] / call [eax]。
- H4 静态不可判定：部分。结构证据足以否定 H1/H3 并支持 H2；但同一写入值是否始终指向同一物理对象需运行期别名分析，t628 静态不可决。

## 结论

0x887314 是"最新对象指针"共享槽，被 13 个函数的 24 条指令反复写入不同来源的指针值，读取方总取最近一次写入的值。它不是单一全局单例的固定 this 指针，也不是计数器/标志。

## 正反控自测

- 正控非零 3 项：字面引用总数 300、写站点数 24、写入来源类别数 2，全部非零。
- 负控为 0：错锚 +1 命中 0、错锚 +2 命中 0、deadbeef 命中 0。

## 仍缺证据（留 win-main）

- 运行期 ecx/this 的真实对象地址、虚表首槽函数地址、各写站点写入值的运行期别名关系。
- 需启动 gamemd.exe 并动态采样，t628 静态无法提供。

## 产物

- forensic.py：一次性取证脚本（本轮仅运行一次产出 raw_results.json）
- raw_results.json：脚本原始输出
- evidence.json：机器可读证据与判定
- summary.md：本文件
