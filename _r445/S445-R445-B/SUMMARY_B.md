# S445-R445-B SUMMARY_B（executor=hy4 / 静态只读 / 家族内独立复核）

- 轮次：`ACTUAL_ROUNDS: 39`
- 加班：`OVERTIME: 39`
- 输入：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`；SHA256 实测=`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，`SHA256_MATCH=True`。
- PE：ImageBase=0x400000，VA→raw=`VA-0x400000`（`.text` 段 `map_ok=True`）；未启动 gamemd.exe，未做运行期推断，未猜符号名/类名。
- 方法：全文件字面原始字节扫描（4 槽同口径）+ 仅 `.text` 命中窗口 Capstone `detail=True` 回退解码（每命中回退 0..10 字节、窗口 ≤32 字节）+ FF15/FF25/LEA 绝对取址模式扫描。
- 产物：`EVIDENCE.md`（182 行）、`evidence.py`、`result.txt`（26 行，sha256=`b34c17372e8960e2da02dad08467b8770b935ddab8ad8038fe375bc44a81e582`）、本文件。

## 判定（可区分观察）

**VERDICT = H1 (state-slot) STRENGTHENED (+3 zero-clear writes, no indirect use)**

- 0xB78B90 写者 VA：`['0x7cf79c', '0x7cfb03', '0x7cfe08', '0x7d0387']`
- 0xB78B88 写者 VA：`['0x7cfb08']`
- R444 已记录写者：`0x7CFB03`、`0x7CFB08`；第二写者集合 = `['0x7cf79c', '0x7cfe08', '0x7d0387']`。
- FF15/FF25/LEA_ABS 引用（两目标槽合计）非零 = `False`。
- 原始逐起点回退解码歧义 = `True`；两种方法（回退唯一解码 / 32 字节顺序窗口唯一覆盖）均无法唯一归因的命中 = `False`（detail=[]）。

## 解释边界
- 所有 `ABS_MEM` 命中均按 moffs(A1/A3)/modrm-disp32(8B/89 0D/15) 绝对槽读写归类；`IMM32_DATA` 仅表示立即数数值等于槽 VA，属数据等价，**不得升格为函数指针或回调槽语义**。
- 零 `FF 15`/`FF 25`/`lea [abs]` 命中意味着静态证据不支持“槽值为间接调用/跳转目标”或“取槽地址作指针”的解释；不能据此证明运行期不存在其它写入路径。
- 顺序窗口解码额外定位到 0xB78B90 的 3 处 modrm 写：`and dword ptr [0xB78B90], 0` @ `0x7CF79C`/`0x7CFE08`/`0x7D0387`；均为清零写，未伴随 call/jmp 或 `lea [abs]`，不足以支持 H2 的“另一条对象初始化链/函数指针槽”解释。
- 原始“回退歧义”来自 disp32 同时可被解释为更长指令的 imm32；对 13 个回退歧义命中，以命中前 8 字节为锚点的顺序窗口解码与回退候选取交集后均只保留一条 ABS_MEM 覆盖指令（多数为 R，3 处为 `and ...,0` 清零写），故不升级为 H3。
- 正控 SHA / R444 四处字节 / `0xB78B8C` 四命中与反控 `0xB78B8E` 零命中均同一次运行输出，见 `EVIDENCE.md` §1/§5。
- 若主会话回填后出现跨段指针使用证据，应重新评估 H3；本卡不越界推断上游对象身份。

