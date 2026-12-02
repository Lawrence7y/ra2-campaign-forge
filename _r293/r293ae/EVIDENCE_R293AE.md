# R293AE 静态本体取证证据

轮次：R293 压缩接力第 AE 段
工作目录：/home/t628/projects/ra2-campaign-forge

## 目标问题与区分观察

问题一：0x87e8b8 的 28 条 `mov ecx,0x87e8b8` this 装载按后继调用聚类后，能否追到具体函数/虚调用点？
区分观察：若按直接后继 4 条指令聚类，4 处落在 push 参数序列而无 call；放宽到同一基本块（10 条内无分支）后，这 4 处均有直接 E8 call。窗口口径是结论性差异，必须订正。

问题二：0x685120 的上层调用者 0x67e685 的对象源与 eax 值能否静态收敛？
区分观察：eax@0x67e685 若来自 call 0x6cf230 的返回值，而该函数以 `xor eax,eax; ret 4` 结尾，则 eax 是静态常量 0；若来自栈参数则静态未决。实测是前者，cardB 的"caller-provided 栈参"标注被审计推翻。

## 权威输入

- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行
- ImageBase 0x400000，.text 线性映射；capstone 单点/<=64 字节窗口，无整段 detail；无孤儿进程

## 一、0x87e8b8 的 28 处 this 装载聚类（订正后）

流式复算（lead_recalc.py，20 PASS / 0 FAIL）：

| 后继调用目标 | 数量 | 装载地址 |
|---|---|---|
| call 0x42d170 | 18 | 4d3c97 4d43fc 4d4722 4d4823 4d48de 4d4903 4d4a59 4d6799 4d6845 4dcda3 504b61 52230f 64d646 7460d8 587e76 587efc 587f6c 587fe4 |
| call 0x42c1c0 | 4 | 56721a 581f77 584d86 584e2b |
| call 0x42ac00 | 2 | 5671a0 68519c |
| call 0x42c900 | 2 | 4cbc2c 504da9 |
| call 0x42a6d0 | 1 | 40afa0 |
| jmp 0x42a900 | 1 | 40afc0 |

注：4d4903 是 TSV 地址 4d48fe 装载后的 E8 站点？实测该簇中 4d48fe 的后继 call 在 4d4907，复算脚本按基本块归到 0x42d170；装载地址列表以脚本输出为准。裸字节 `b9b8e88700` 在 EXE 出现 28 次，全部在 .text，与 TSV 28 条一一对应。

### 0x42d170 与 0x42c1c0 函数体静态文本证据

- 0x42d170：到 `ret 0x18` 共 245 条指令，含 12 处直接 call 与 2 处 `ff /2` 间接调用：
  - 0x42d18e `call [eax+0xc]`，前置 `mov ecx,esi`
  - 0x42d204 `call [edx+0x84]`，前置 `mov ecx,edi`
  - 可读 `[esi+2]`。这些是静态字节级证据，未推断运行期对象类型。
- 0x42c1c0：到 ret 共 77 条指令，入口 `lea esi,[ecx+0x4c]`，6 处对 `[esi]`/`[esi+0xc]` 的写，无间接虚调用。
- 裸字节口径：0x42d170 前 16 字节与 0x42c1c0 前 16 字节已记录于 cardA/report.txt；capstone 单点精解与 TSV 一致。

## 二、0x685120 上层链与清零语义（含审计订正）

- 全 TSV E8 扫描：直接调用 0x685120 恰一处 0x67e685，字节 `e8966a0000`，rel32 回算 0x685120。
- 0x67e678 字节 `ff5110`，capstone 精解 `call dword ptr [ecx+0x10]`，是虚调用；紧随 0x67e67b push 0xb0c110、0x67e680 call 0x6cf230、0x67e685 call 0x685120。
- 审计订正 C7：0x6cf230 函数体 `mov ecx,[esp+4]; call 0x6cf350; xor eax,eax; ret 4`，故 0x67e685 处 eax 是静态常量 0。cardB 原标注"eax 来自 [esp+0x14] caller-provided"错误——该栈槽只是 0x67e677 push eax 的对象指针实参，且 0x68512b（`mov eax,[0xa8b230]`）是进入 0x685120 后首个 eax 使用点，属重定义。
- 清零写序列：0x68554f `mov [0x87f8d4],eax`、0x685554/55a/560 对 0x87f8d8/dc/e0 共 4 条连续 dword 零值写，源分别是 0x685542 xor eax,eax 及 ecx/edx/esi 清零（非 imm32 0）。0x87f8d4 在 .data BSS，raw_end_va=0x87e000 之外，静态只记地址与写链，不推断对象类型。
- 裸字节 imm32 出现次数（字节串口径，非引用数）：d4=2、d8=1、dc=54、e0=26；多为巧合子串，不作为引用计数。

## 三、正反控与复算

- 正控：0x40afa0=b9b8e88700、0x40afa5 E8→0x42a6d0、0x5671a5 E8→0x42ac00、0x67e685 E8→0x685120、0x68554f=a3d4f88700、0x685542=33c0，全 PASS。
- 负控：0x87e8bd 操作数 TSV 零命中、0x87f8d5 零命中、0x40af26 字节 c3（ret，非 call），全 PASS。
- 主会话 lead_recalc.py：20 PASS / 0 FAIL；初次以 4 条窗口聚类得 14/无调用 4 处，审计指出基本块口径后改为 10 条窗口，得 18/无调用 0 处，20/20 PASS。
- 审计卡（deepseek，任务 1254，申请 50 实跑 18 轮，无 OVERTIME）：C1/C2/C4/C5/C6/C8/C9 CONFIRMED，C3/C7 PARTIAL 并给出两处实质订正，均由主会话复算确认并采纳。

## 四、子代理交付与轮次

- 免费执行卡 A，任务 1252，申请 80 轮，实跑 4 轮，无 OVERTIME；产物 _r293/r293ae/cardA/report.txt（236 行）与 summary.json（417 行）。交付：28 处引用验证、E8/E9 聚类、0x42d170/0x42c1c0 函数体清单、正反控。C3 聚类窗口被审计订正。
- 免费执行卡 B，任务 1253，申请 80 轮，实跑 10 轮，无 OVERTIME；产物 _r293/r293ae/cardB/report.txt 与 summary.json。交付：0x685120 唯一调用者、清零写序列、虚调用对照、正反控。C7 eax 链被审计订正。
- 跨家族审计卡，任务 1254，申请 50 轮，实跑 18 轮，无 OVERTIME；产物 _r293/r293ae/audit/report.txt 与 report.json。
- 所有子代理未启动 gamemd.exe、未做动态采样、未开整段 detail 反汇编，无孤儿进程。

## 五、未取得项

- 0x87e8b8/0x87f8d4 运行期对象类型、[obj+8]/[obj+0xc] 字段名与值：静态不可判，须 win-main。
- 0x42d170 两处 `ff /2` 虚调用的目标函数地址与对象身份：静态仅见调用点与前置 ecx 装载，运行期值须 win-main。
- 0x68512b 的 [0xa8b230] 全局对象来源：静态未决，须 win-main。
- F23/F35/F24/F29 台账裁定：次优先；coverage.tsv/function_atlas.tsv 不可读，禁止预估回填，86.19% 原值维持。
