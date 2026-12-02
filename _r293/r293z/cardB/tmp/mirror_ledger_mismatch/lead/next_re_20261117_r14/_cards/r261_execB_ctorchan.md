# R261 执行卡 B：177 个静态槽「构造通道」的独立复核（与主会话 m13 用不同方法）

机器 t628 本机静态只读。只写两个文件：
- /home/t628/projects/ra2-campaign-forge/_r261_r17/B_ctorchan.json
- /home/t628/projects/ra2-campaign-forge/_r261_r17/B_ctorchan.txt

## 已成立的前提（不必重测）
- gamemd.exe ImageBase 0x400000；.text VA 0x401000 大小 0x3df38d；.data VA 0x812000 大小 0x367be4（磁盘只有 0x6c000，其余是 BSS）。
- 177 个 .data 绝对地址槽（每个都是静态对象地址）见 _r260_r17/exec/A_absmap.json 的 slots[].target。
- CRT 启动表：0x812004 起 3944 个代码指针，到 0x815da0 结束；0x815dac/0x815db0/0x815db4/0x815db8 另有 4 个（合 3948 项）。表内每一项都是 .text 内地址。
- 1214 条虚表记录在 _r255_r17/m7.json（V=表 VA、voff、slots、bcdnames）。

## 本轮要回答的问题
主会话用「mov ecx,imm 紧邻 call/jmp ⇒ 该入口的唯一入参 this」做过一次构造通道判定，结论是 177 个槽全部由 CRT 启动表项对应的代码块完成 vptr 写入。你这一轮不要复用该判据，改用下面两条完全不同的证据链，看结论是否一致：

### 证据链 1：从启动表正向走
对 3948 个启动表项 F 逐一：从 F 开始沿 objdump 指令顺序线性前进，直到遇到 ret 或「jmp 后跟 >=3 条 nop/int3」。在这段代码里，找所有
  a) mov DWORD PTR ds:<imm32>, <imm32 属于 1214 张表>   （绝对形）
  b) mov <reg>, <imm32=某槽地址> 之后 mov DWORD PTR [reg+disp], <表 imm32>；（相对形）
记录 (F, 写点, 生效地址 = 槽地址或 reg 基址+disp, 表)。
然后统计：177 个槽里有多少个被这样命中（至少一次）。列出未被命中的槽。

### 证据链 2：从写点反向走
对 341 个绝对形写点（A_absmap 的 slots[].writes[].addr），向回走到最近的「起始边界」：前一条是 ret，或前一条是 jmp 且其后 >=3 条 nop/int3。得到块起点 B。
然后检查 B 是否在 3948 个启动表项中；若不在，检查 B 是否被 push <B> ; call 0x7c978a（atexit 注册）注册过；两者皆无则记为 other。
输出：写点按 (INIT / atexit / other) 的计数，以及槽级组合（每个槽的写点涉及哪些种类）。

## 必须一次命令完成的取证
脚本 _r261_r17/b_ctorchan.py，一次 objdump 全 .text 反汇编（timeout 900，结果读到内存），然后全部统计一次跑完。

自测（全部打印，任一失败 exit 1）：
- 正控：0x812004 处 4 字节解出的指针在 .text 内；0x815da0 处也在 .text 内。
- 正控：绝对形写点 0x4e7e58 的 6 字节是 c7 05 24 3d a8 00（其 imm32 = 0xa83d24）。
- 正控：0x40d1b2 的 imm32 = 0x87f7e8。
- 反控：随机取 200 个 .data 4 对齐地址，统计它们出现在 341 个写目标里的个数（期望 0）。

## 输出
- B_ctorchan.json：{"selftest":..., "chain1":{...}, "chain2":{...}, "uncovered":[...], "per_slot":{...}}
- B_ctorchan.txt：<=120 行纯数字摘要，带计数。
- 末尾一行 VERDICT: 两条证据链是否给出同一结论；若不一致，给出不一致的槽清单。

## 纪律
- 单次全 .text objdump，禁止逐地址反复调用。禁止对整段 .text 开 capstone detail=True。
- 每个统计都要打计数，不要写形容词或推测。
- 卡面与输出不要出现反引号。
