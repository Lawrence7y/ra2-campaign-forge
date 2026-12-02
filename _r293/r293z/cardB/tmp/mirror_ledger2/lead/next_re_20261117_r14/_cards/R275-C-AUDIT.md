# 卡 R275-C —— 跨家族只读复核：COL/vtable 配对与多重继承槽位律（逐条复算，禁止采信主会话结论）

只读审计。项目根 /home/t628/projects/ra2-campaign-forge。目标 ra2bench/gamemd.exe 只读（SHA-256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节，ImageBase 0x400000）。
环境：python3 + capstone + pefile。禁 venv、禁 pip、禁改任何共享文件，写域仅 _r275/c_* 前缀。禁 git commit。禁止写台账、R14_COMMON.md、LEAD_LOCK、STATUS_BOARD.md、FACT_INDEX。

## 任务性质
主会话本轮从字节侧独立重建了 gamemd.exe 的 MSVC RTTI 虚表总体，得到下面 8 条结论。请**逐条独立复算**，每条给出「成立 / 不成立 / 无法判定」以及你自己测到的数字。**不要引用主会话给的数字当证据，必须自己从 exe 字节重测**。允许你自己写实现，不必复用我的脚本（但可以读 _r275/common.py 了解段表口径）。

## 段表口径（必须用这一份，否则会读错）
.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000 vsize 0x30074 raw 0x3e1000；.data VA 0x812000 vsize 0x367be4 raw 0x412000；.rsrc VA 0xb7a000 vsize 0x18128 raw 0x47e000；.detour VA 0xb93000 vsize 0x2718 raw 0x497000。
注意 .data 的 vsize 远大于 raw 尺寸 0x6c000，越过 raw 末端的 VA 不可读，必须跳过（这是主会话第一版脚本读串段的 bug，已修）。type_info vftable 常量 0x7f9594。

## 待复核的 8 条结论
A1 全镜像 4 字节对齐扫描可得 1216 个 MSVC COL（判据：dword[c]==0 且 dword[c+0xc] 指向一个 dword==0x7f9594 的 type_info，且该 type_info 的 +8 处是 .?AV 或 .?AU 开头的可打印名字）。同时可得 1214 个「vtable 候选」（判据：dword[V] 落在 .text，且 dword[V-4] 是上面某个 COL）。这两个数请自行复测。

A2 这 1214 个 vtable 按 type_info 名字归并后是 954 个不同的类名，每类 vtable 数的直方图为 1:860, 2:10, 3:6, 4:76, 5:1, 7:1。请复测。

A3 out/reverse/symbols.json 的 954 个 vtable_va 是这 1214 个的子集，一个不多（集合差为 0），且 954 个的 vfuncs 列表与文件字节 dword[vt+4*i] 逐个相等（0 反例）。请复测，并给反控（把 vt 平移 4 字节应失配）。

A4 symbols.json 的 col_va 有 88 个不满足 dword[vt-4]==col_va。这 88 个的 col_va **全部**是「同一类名家族里地址最小/偏移字段最大」的那个 COL（偏移字段取值分布 12:76, 24:6, 21784:3, 1728:1, 4:1, 44:1），而它们的 dword[vt-4] 是家族里偏移字段为 0 的那个 COL。即 symbols.json 记的是「primary COL」，不是「与 vtable 相邻的那个 COL」。请复测并给反控（如果这个解释对，那 954 条里应该有 954 条 col_va 等于家族最小地址 COL）。

A5 MSVC COL 的 +4 字段（MFC 里叫 offset）在同一类名家族内部，随 vtable 地址递增而单调递减、且最大地址那个家族的 vtable 对应偏移 0。反例应当很少；主会话测到 3 个反例（OverlayClass / SmudgeClass / TerrainClass）。请复测反例个数与类名。

A6 关键律（本轮主结果）：「COL 的 +4 偏移字段 == 该 vtable 在对象里的槽位位移」。证据是构造器把家族内多个 vtable 写进同一对象的不同位移，位移取值与偏移字段一致。请自行找至少 3 个类的构造器逐条指令核对（建议 AbstractClass 0x410180 附近、InfantryClass 0x517ab0 附近、BuildingClass 0x43b700 附近），给出每条 c7 指令的地址、目标位移、写入的 vtable 立即数，以及被写 vtable 的 COL 偏移字段。主会话测到 1076 个被存过至少一次的 vtable 里 1000 个满足该律，76 个不满足；这 76 个请重点核查是不是「基址寄存器被预先加了位移」（例如 add eax,4 之后再用 [eax] 存），若是则律成立、只是测量口径问题。这一条是本轮最重要的一条，请务必给出你自己的判定。

A7 次要 vtable（1214 减 954 得 260 个）全部被 .text 里的 32 位立即数引用（260/260 命中，合计 1113 处站点）。请复测，并说明「被立即数引用」这一判据本身有没有区分力（反控：随便挑 260 个 .rdata 里的非 vtable 地址，看命中率）。

A8 .detour 节：全镜像按字节搜小端 4 字节 0x727444 只有 1 处，fileoff 0x497004，位于 .detour 内；.detour 前 16 字节是 40 00 00 00 44 74 72 00 c0 25 00 00 c0 25 00 00；从 fileoff 0x497040 起是内嵌 MZ 载荷，e_lfanew=0x108，该处签名为 01 00 00 80。请复测这四项。

## 交付
_r275/c_AUDIT.txt，逐条 A1..A8 给「成立/不成立/无法判定 + 你自己的实测数字 + 你的复算脚本名」。最后给一节「主会话结论中被你证伪或需要降级的部分」，如果没有就明写没有。
卡面与报告禁反引号。地址一律 0x 小写十六进制。

## 禁止
- 禁对整段 .text 开 detail=True 一次性 disasm（防 OOM）；用 disasm_lite 或 <=64KB 分块。
- 禁把主会话给出的任何数字当作证据。
- 禁修改任何非 c_ 前缀文件。
