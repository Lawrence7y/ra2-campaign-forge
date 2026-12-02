# R293AD 静态本体取证证据

轮次：R293 压缩接力第 AD 段
工作目录：/home/t628/projects/ra2-campaign-forge

## 目标问题与区分观察

问题一：0x42ac00 两个直接调用者引用的 .data 常量地址 0x87e8b8 与 0x87f8d4，能否在静态镜像中找到初始化写入链或上层对象构造路径？
区分观察：全 TSV 按指令分类扫描 this 装载、参数压栈、内存写入、内存读取；若某地址只有 this 装载而无任何写入，则静态初始化链未决，不得推断类型或字段名。

问题二：调用者 1 的 esi 从入口 ecx 得到，其两个上层直接调用点能否把入口 ecx 收敛到具体来源？
区分观察：逐指令重放 ecx/ebx 最近定义并做 E8 rel32 回算；若只能追到 caller-provided ecx，则 [esi+0xec] 的上层对象身份静态未闭合。

## 权威输入

- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行
- ImageBase 0x400000，.text 线性映射 VA 减 0x400000 等于文件偏移
- capstone 5.0.7，detail 仅用于单点或不超过 64 字节窗口；无整段 .text detail 展开；无孤儿进程

## 一、两个 .data 常量地址的引用与写入归属

- 全 TSV 扫描：含 87e8b8 的指令 28 条，全部是 mov ecx,0x87e8b8 的 this 装载，无任何内存写入；含 87f8d4 的指令 2 条，分别是 0x685197 push 0x87f8d4（参数压栈）与 0x68554f mov dword ptr [0x87f8d4],eax（唯一内存写）。
- 裸字节独立口径：小端 b8e88700 在 EXE 中出现 28 次，d4f88700 出现 2 次，均落在 .text，与 TSV 指令引用一一对应，口径不混用。
- PE 节表：两个地址都落在 .data 虚拟范围（VA 0x812000..0xb79be4），raw 覆盖止于 0x87e000；0x87e8b8 与 0x87f8d4 分别超出 raw 末尾 0x8b8 与 0x18d4，属零填充区。静态只能确认地址值，不可附着类型或字段名。
- 0x68554f 所在函数入口 0x685120、出口 0x685663，与调用者 0x685120 同函数；eax 最近定义为 0x685542 xor eax,eax，即写入值为 0，紧随 0x685554/0x68555a/0x685560 对相邻 dword 同样清零。
- 结论：0x87e8b8 静态镜像内无初始化写链，明确记静态未决；0x87f8d4 只有同函数内的清零写，不证明运行期对象类型。

## 二、上层调用链与对象源链

- 0x567110 的直接 E8 call 恰为 0x567092（e879000000，rel32 0x79）与 0x5670e2（e829000000，rel32 0x29），回算均命中 0x567110；0x685120 的直接 E8 call 恰为 0x67e685。
- 两个上层调用点的最近 ecx 定义均为 0x567090 / 0x5670e0 的 mov ecx,ebx；ebx 回溯到函数入口的 mov ebx,ecx，源头是 caller-provided ecx。按 Win32 非易失寄存器约定 ebx 跨中间 call 保持不变，但这是 ABI 约定而非镜像字节级证明；无论哪条成立，[esi+0xec] 的上层对象身份都静态未闭合，不得写成具体对象。
- 上层函数 0x565c03..调用点内，[reg+0xec] 写 2 条（0x565e79 mov [edi+0xec],ecx，0x56668b mov [esi+0xec],ecx）、[reg+8] 写 0 条、[reg+0xc] 写 4 条，任意 mov 写内存 282 条作正控。
- 函数标签订正：0x565c03..0x565c0f 是 13 个 90 nop 填充，实际 prologue 从 0x565c10 sub esp,0x50 开始；审计采纳此标签订正，语义结论不变。

## 三、正反控与复算

- 正控：0x5671a0 与 0x68519c 字节 b9b8e88700；0x685197 字节 68d4f88700；0x68554f 字节 a3d4f88700；0x567196 实测字节 8d8eec000000，单点精解 lea ecx,[esi+0xec]；0x42ac52 字节 8b44240c；0x5a0fff 真实 imul eax,[0x89c2dc]。
- 负控：0x87e8bd 操作数在 TSV 零命中；0x42ac75 字节 57 是 push edi 非 call；0x567197 不是独立指令起始。
- 卡面笔误订正：卡 A/B 与审计卡的 0x567196 期望值写作 8d8dec000000（对应 [ebp+0xec]），实测与 capstone 一致为 8d8eec000000（对应 [esi+0xec]）。卡 B 如实自报该控制 FAIL，卡 A 的 pos_control 未覆盖该项，审计判 C6 PARTIAL；主会话复算确认实测值，采纳订正。
- 主会话 lead_recalc.json：29 PASS / 1 FAIL，唯一 FAIL 是上述期望值笔误本身，数据侧无 FAIL。
- 主会话 audit_recalc.json：26 PASS / 0 FAIL，含审计 C1..C6 全部独立重算、13×0x90 nop、上层写计数 2/0/4 与正控 282。
- 门禁现态：C16_FLOORS 由 378 项重钉为 391 项，把 391..403 全部纳入，规范化 sha256 由 1b94303b 改为 db5ea861；check_disc.py 复跑 exit 0，PASS structure/paths/sections/self all ok，live checks 31，C16b 清零。

## 四、子代理交付与轮次

- 免费执行卡 A，任务 1248，申请 80 轮，实跑 2 轮，无 OVERTIME；产物 _r293/r293ad/cardA/report.txt 与 summary.json，5/5 正控 PASS。交付：两地址引用分类计数、写函数归属、裸字节口径、上层调用链。
- 免费执行卡 B，任务 1249，申请 80 轮，实跑 11 轮，无 OVERTIME；产物 _r293/r293ad/cardB/report.txt（164927 B）与 summary.json（4743 B），B6 自报 1 FAIL 为卡面笔误。交付：上层调用者 ecx/ebx 重放、+0xec 写计数、capstone 单点精解。
- 跨家族审计卡，任务 1250，申请 50 轮，实跑 16 轮，无 OVERTIME；产物 _r293/r293ad/audit/report.txt（22006 B）与 report.json（19085 B）。判定 C1..C5 CONFIRMED、C6 PARTIAL，指出卡面笔误与卡 A 正控覆盖缺失、函数标签与正控计数两处订正，均由主会话复算确认。
- 所有子代理均未启动 gamemd.exe、未做动态采样、未开整段 detail 反汇编，无孤儿进程。

## 五、未取得项

- 0x87e8b8 与 0x87f8d4 的运行期对象类型、[obj+8]/[obj+0xc] 字段名与字段值：静态不可判，须 win-main。
- 上层 caller-provided ecx 来自哪个全局对象或构造路径：静态不可收敛，须 win-main。
- dim 运行期数值、四个 4×dim² 数组内容、网格槽运行期值：须 win-main。
- F23/F35/F24/F29 台账裁定：次优先，coverage.tsv/function_atlas.tsv 不可读，禁止预估回填，86.19% 原值维持。
