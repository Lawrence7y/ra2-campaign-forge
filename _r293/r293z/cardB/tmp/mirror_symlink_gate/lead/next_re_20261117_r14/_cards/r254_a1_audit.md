# R254-A1 — 只读跨家族审计：vtable/RTTI 结构面 10 条断言独立复算

## 环境与硬约束
- 目录 /home/t628/projects/ra2-campaign-forge，目标 ra2bench/gamemd.exe（4825360 B，sha256 73201cc0...）。
- 只读。仅可写 _r254_r17/a1/。python3 + pefile + capstone。
- 防 OOM：禁止 md.detail=True 用于整段 .text；线性扫描只用 md.disasm_lite() 且切片 <=64KB。
- **一次到位**：把 10 条断言全部写进一个脚本，一条命令跑完。禁止逐条磨命令、禁止逐条试探。
- 命令带 timeout。最后打印 VERDICT 行：每条断言一行 CONFIRMED / REFUTED / PARTIAL 加实测数字。

## 已知上下文（可自行复算质疑）
- .text VA 0x401000 vsize 0x3df38d；.rdata VA 0x7e1000；.data VA 0x812000。
- 上一轮（R253）认定的 1214 个 vtable 起点清单在 _r253_r17/m/extent.json 的 lawA 键（hex 字符串 -> 槽数）。
- MSVC RTTI：vtable 起点 V 之前 4 字节是 COL 指针；COL 布局 +0 signature(0)、+4 vtable 在对象内偏移（本文称 voff）、
  +8 cdOffset(0)、+0xC TypeDescriptor 指针、+0x10 ClassHierarchyDescriptor 指针。
  **TypeDescriptor 结构体本身位于 .data 段**（不在 .rdata）；名字字符串在 TD+8。

## 待审 10 条断言（逐条独立复算，不要引用我的产物数字，自己算）
A1 在 .rdata 里，凡是「该 dword 指向一个合法 COL（COL+0==0 且 COL+0xC 指向 .data 或 .rdata 且该 TD+8 字符串以 .?A 开头）」
   的位置，恰好有 1214 个；其 +4 得到 1214 个 vtable 起点；这 1214 个起点与 extent.json lawA 键集合的对称差为 0。
   另外：随机取 200 个非命中位置，被判为合法 COL 的个数为 0。
A2 若把 TD 的段限定为只允许 .rdata（不许 .data），可解析出名字的表个数为 0（即 TD 全在 .data）。给出实测计数。
A3 每个表槽数 = 从 V 起连续为 .text 段内地址的 dword 个数（不设窗口）。1214 张表槽数总和 14044；
   最大值 344 且该表 V=0x7f5c70；槽数=0 的表 0 张。
A4 14044 个槽域 dword 位置（V+4*i）互不重叠：去重后位置数也是 14044。
A5 终止词（V+4*slots[V] 处 dword）：等于 0 的有 186 个；等于某个 COL 指针位置所指 dword（即下一张表的 COL 地址）的有 979 个；
   落在 .text 的 0 个；落在 .rdata 的 979 个；落在 .data 的 4 个；数值去重后 1025 种。
A6 每个表的「槽域结束位置」到「.rdata 里下一个 COL 指针位置」的字节距离，距离==0 的有 979 个。
   另：把每个表槽数一律 +1 后，A5 的「等于下一张 COL」计数从 979 掉到个位数（给出实测值）。
A7 用 A1 的 COL 解析法，能解析出以 .?A 开头名字的表 1214 个；不同名字 954 个；出现 >=2 次的名字 94 个（共占 354 张表）。
A8 COL+4（voff）取值：全部是 4 的倍数；只有 954 张表的 voff==0（即所有单表类 voff 全 0）；
   voff 的取值集合（给出全集）里 21784 出现 3 次。
A9 对 94 个多名组：组内 voff 两两不同（94/94）；按地址升序排列后 voff 严格降序的组 91 个；
   每一个组的「内存地址最后一张表」的 voff 都是 0（94/94）。
A10 构造函数证据：在 .text 中，形如 mov dword ptr [reg+disp], <vtable VA 立即数>（reg 不是 esp/ebp、无 index）
   的存点共 4394 条，覆盖 1171 张表；其中 disp 恰等于该表 voff 的 3737 条（85.05%）；
   把 voff 随机打乱 1000 次后该比例约 0.49（给出你算出的数）；
   把目标换成 voff+4 后命中 5 条（约 0.11%）。

## 你还要额外报告（不复算，只要你自己的观察）
B1 你用什么方法确认一条 imm 存点确实是一条指令的立即数（而不是字节巧合）；给出你的认证方法与你得到的存点总数。
B2 你在复算中发现的、与上面 10 条之一相反或数字不同的地方，逐条列出（这条最重要，不要客套）。

## 输出
先打印每条断言的实测数字，最后打印 VERDICT 行。不要写长散文。
