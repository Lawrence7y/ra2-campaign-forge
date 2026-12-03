# R297DA — 六个 mode 类构造函数字节级字段写入与 vptr 安装对照

身份：exec，family hy4，provider magpie-anthropic，model work/cn:hy4flash-free。
申请 80 轮；取得可复算证据即交付，禁止逐条命令磨预算。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex地址 p1=字节 p2=助记符 p3=操作数，1392706 行）
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA 0x1000）
符号：out/reverse/symbols.json（sha 4446f4f6）
工具：python3 + pefile + capstone 5.0.7

防 OOM 红线：全段只读 insn.tsv 文本；detail=True 仅对命中函数入口各 <=64 字节窗口开启；禁止对整段 .text 开启 detail=True 后 md.disasm。后台命令带 timeout。

## 待回答问题与判据

问：六个 mode 派生对象（Battle/ManBattle/Siege/UnholyAlliance/FreeForAll/Cooperative）的构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470 在字段写入与 vptr 安装上是否同构？
H1：六体结构同构，差异仅在分配尺寸或调用参数；H2：MPCooperative 0x5c1470 是异质大构造（15 call/26 写），五薄壳另有结构，六体不可能归为同一实现。
区分观察：逐体枚举首个 ret 内全部写型指令的 [reg+off] 偏移集合、写立即数 vptr 值、直接 call 去重集合；若 0x5c1470 的写偏移集合/call 集合与五薄壳任一均不同，则 H2。

## 上游锚点（仅定位，不重复验证）

- 六 slot1 工厂薄壳 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 各 22 指令，分别 call 六构造函数。
- 五薄壳各 20 指令/1 内存写，写 [esi]=0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424；MPCooperative 0x5c1470 159 指令/15 call/26 写。
- 六派生 vt 0x7eeebc/b0/a4/98/8c/80 与六主 vt 0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424 语义不同；运行期对象身份留 win-main。

## 一次脚本完成并输出

T1. 从 insn.tsv 对六构造函数入口各自线性扫至首个 ret（记录入口、所有 ret 地址、指令条数）。逐条输出写型指令（mov [reg+disp],reg/imm、mov [imm],reg/imm 等按操作数语法判定）地址+字节+指令+目标偏移+写入值；按 body 汇总写偏移多重集去重排序、直接 call 目标去重排序、间接 call 数、ret 数。正控：0x5c1470 必须含至少 1 条写型指令；反控：对随机五个同尺寸函数做同样扫描，写偏移集合不应恒等于任一 mode 构造体。

T2. 对六体的 vptr 写站点分类：立即数写入 0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424 的指令地址+字节逐条列出；检查是否存在写 0x7eeebc/b0/a4/98/8c/80（slot1 派生 vt）的指令，标明出现/未出现。

T3. 对 0x5c1470 的 15 个直接 call 目标逐个在 symbols.json 查名（若查不到写未命名），并统计每个目标的调用次数；对五个薄壳的直接 call 做同样处理。

T4. PE 原始字节复核：六入口各 32 字节窗口，输出 hex 串并 capstone detail 反汇编，与 insn.tsv 前 6 条逐条比对是否一致。

T5. 给 H1/H2 裁决，列出可复算的差异清单（写偏移集合差集、call 集合差集、vptr 写差异）。禁止把静态地址称为运行期对象身份。

## 纪律

- 一次脚本完成 T1..T5，脚本存 _r297/r297da/cardA.py，输出 _r297/r297da/cardA.txt；含正反控与脚本自测。
- 卡面与报告禁止反引号；数字先实测再填；不碰门禁脚本；不做动态取证；不追查 harness/server.py/re_guardian.py/re-tool 源码。
