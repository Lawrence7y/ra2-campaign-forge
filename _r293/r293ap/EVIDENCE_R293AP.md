# R293AP 证据 · 0xb78bc0/0xb78bbc 数组端点静态画像与 0x7e1964 九槽零复核

## 待答问题与区分观察

问题一：0x40d1b0 经 0x7c978a 登记到 0xb78bc0/0xb78bbc 界定数组后，消费点能否在静态 TSV 中定位为操作数级 call/jmp？
区分观察：若两端点全部操作数级引用均为 push/mov/sub/cmp/add，无 call/jmp 操作数，且无法由装载链唯一确定间接调用点，则只能定性为静态登记去向可见、消费点静态不可定位；若出现 call [端点] 或唯一 ff /2 消费点则须列出完整链。

问题二：0x7e1964 起 16 个 dword 中九槽零直接 E8 caller，是否仍可静态归类为代码入口？
区分观察：若九槽零同时无 E9、无操作数级 imm32 装载、无 vtable 基址间接调用点，则只能归类为静态数据槽；小窗口反汇编出的序言/ret 只是启发式，不是运行期虚调用证据。

## 实测（主会话先复算，后与执行卡、审计三方交叉核对）

基线：EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。ImageBase 0x400000；VA 到文件偏移按 RawPtr + (VA - ImageBase - SectionVA)：0x7e1964 → 0x3e1964 (.rdata)，0xb78bc0 → 0x778bc0 (.data)、0xb78bbc → 0x778bbc (.data)。错误公式 VA - 0x400000 + 0x1000 会使三者各偏 0x1000。

### 一、0xb78bc0/0xb78bbc 端点引用

- TSV 操作数级引用：0xb78bc0 共 10 条（mov 6 / push 2 / sub 1 / cmp 1），0xb78bbc 共 6 条（mov 5 / add 1）。全部 16 条为带方括号的内存操作数，裸立即数形式 0 条，call/jmp 操作数 0 条。
- 逐条 VA：0xb78bc0 = 7c9712/7c971d/7c973f/7c975b/7c9761/7c97a9/7c97b7/7c97c0/7cbe56/7cbe78；0xb78bbc = 7c9724/7c9755/7c976c/7c9778/7c97c5/7cbe5f。
- .text 原始字节 LE32 disp32 出现次数同为 10/6，字节串 c08bb700 与 bc8bb700，逐条与 TSV 指令地址对齐（字段偏移不同）；.data/.rdata 内 0 次。调度卡 A 原写 b78cbc00/bcb78b00 是字节序笔误，已由卡 A 与审计独立发现并订正；“裸 imm32”措辞亦订正为 LE32 disp32 字段。
- 0x7c970c 区间 0x7c9712 push dword ptr [0xb78bc0]、0x7c9718 call 0x7d107d（e860790000）、0x7c9761 mov [0xb78bc0],eax、0x7c9776 mov [ecx],eax、0x7c9778 add dword ptr [0xb78bbc],4（8305bc8bb70004）；栈帧核算 0x7c9772 mov eax,[esp+8] 取 arg1，push_back 语义静态可证。
- 端点 RVA 位于 .data VirtualSize 内但超出 SizeOfRawData，为 BSS 式未初始化区，文件内无对应字节。
- 背景规模：TSV 中带方括号的间接 call/jmp 共 23547 行，但无任何一行操作数含 0xb78bc0/0xb78bbc。结论：静态登记去向可见，具体消费点静态不可定位，须 win-main。
- 正控：0x7c978a 直接 E8 caller 336（TSV 操作数与裸 E8 rel32 两法一致）；负控：0xdeadbeef 裸字节 0。

### 二、0x7e1964 起 16 槽

- 16 个 dword：0x4f4240/0x40d230/0x40d240/0x5656d0/0x40d290/0x5bdf30/0x4f42b0/0x5bdf50/0x40d270/0x4f4320/0x5bddc0/0x4f43f0/0x4f4410/0x4f4450/0x4f42f0/0x4f4480，16/16 落 .text。
- 直接 E8 call 计数依次为 0,0,0,0,0,1,0,2,0,4,0,0,10,7,113,26，合计 163；E9 全 0；操作数级引用计数逐槽与 E8 相同，无任何 push/mov imm32 装载。七槽非零、九槽零。
- 九槽零 = 0x4f4240/0x40d230/0x40d240/0x5656d0/0x40d290/0x4f42b0/0x40d270/0x5bddc0/0x4f43f0。卡 B 对每槽仅开 16 字节 capstone 小窗口：1 槽有 push ebp/mov ebp,esp 类序言启发式、2 槽有 ret 启发式，不作为函数定名或运行期入口证据。未对整段 .text 开 detail 反汇编。
- 0x7e1964 的四处装载点：0x40d1b2 mov [0x87f7e8],0x7e1964；0x40d295 mov [ebx],0x7e1964；0x5bda4a mov [esi],0x7e1964；0x5be0ad mov [ebp],0x7e1964。未找到以 0x7e1964 为基址的静态间接调用点。
- 结论：九槽可静态反汇编为字节窗口，但只能称数据槽；运行期虚分派未决，留 win-main。“首 vptr / 16 槽边界”命名维持 UNDETERMINED，不改既有事实项定性。

### 三、子代理与跨家族审计

- free 卡 1297（R293AP-A）申请 80 轮：独立复算哈希、段表、10/6 引用与助记分布、16 条 disp32 字节串、0x7c970c 区间、23547 间接调用背景、336 正控与 0 负控；纠正卡面字节序笔误。
- free 卡 1298（R293AP-B）申请 80 轮，实跑 10 轮并带 [OVERTIME: 11.2 分 vs 预算 8 分]：独立复算 16 槽、E8 序列合计 163、E9 全 0、九槽零、capstone 16 字节小窗口与负控。
- audit 1299（deepseek）申请 50 轮：14 项 CONFIRMED、1 项 REFUTED（“消费点已静态定位”主张不成立）、1 项 UNDETERMINED（首 vptr/16 槽命名）、3 项 NO_OVERCLAIM、2 项卡面缺陷。审计报告写于执行卡落盘前的中间快照，其“cardA/cardB 目录为空”描述是时点效应，实际两卡最终均有 report.txt 与 summary.json。
- 主会话按规则 D 用修正后的单条 here-doc 独立复算：所有数值 CONFIRMED；审计自带最小复算命令存在 `0x41, al` 形式操作数解析缺陷，已用 fullmatch 修正后复算通过，不是证据本身错误。
- 三卡报告末尾均有 DONE；无显式 [OVERTIME] 记录。

## 未决项

1. 0xb78bc0/0xb78bbc 数组的具体间接消费点与触发时机：须 win-main。
2. 0x7e1964 九槽零的运行期用途与间接 ff /2 分派：须 win-main。
3. 卸载点 0x7c97a9/0x7c97c5/0x7cbe56 等 vs 登记点的双语义、以及 0xb78bc0/0xb78bbc 对象宿主：须 win-main。
4. F23/F35/F24/F29 维持未收口；coverage.tsv/function_atlas.tsv 不可读禁止预估回填；86.19% 原值维持。

### 四、审计附加边界发现（主会话复算）

- 0x7e1964 起 16 槽窗口与另外八个同族表共九张：槽 0/1/2/6/9/11/12/13/14/15 十项九表全同，槽 3/4/5/7/8/10 六项随表变化，形似基类/派生类覆写结构。0x7e1964 = 0x7e195c + 8，是 0x7e195c 表的槽 [2]；从 0x7e195c 起算 18 dword 的槽 [1]=0x7fab38 落 .rdata，非代码目标。静态无符号佐证，故“首 vptr / 16 槽边界”维持 UNDETERMINED，建议仅称“0x7e1964 起连续 16 个 dword”。
- 主会话按严格寄存器形式统计 TSV 中 call [reg+disp] 且 disp<=0x3c 共 6032 条；该口径与审计的 9165 条不同（匹配规则范围不同），本证据只采用可复算的 6032 作为机件规模旁证，不将 9165 记为事实。
