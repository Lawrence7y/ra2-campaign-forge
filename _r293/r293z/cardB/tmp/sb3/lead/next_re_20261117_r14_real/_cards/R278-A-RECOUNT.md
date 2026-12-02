# 卡 R278-A —— 独立重算三批历史计数，判定 R277 标定的「skipdata 缺陷」是否真的波及它们

只读静态取证。项目根 /home/t628/projects/ra2-campaign-forge。目标 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节）。
环境 python3 + capstone 5.0.7 + pefile。禁 venv、禁 pip、禁改共享文件，写域仅 _r278/a_ 前缀。禁 git commit。
**最多 80 轮**。一个事实只允许一次脚本运行拿全（检索+统计+反控同一命令）。不要读主会话脚本，自己写。卡面与产物禁反引号。

## 段表口径（必须照此）
.text VA 0x401000 vsize 0x3df38d raw 0x1000 rawsz 0x3e0000。

## 要回答的问题
R277 标定：capstone disasm_lite 默认 skipdata=False 时遇不可解码字节即终止迭代，导致历史「全段线性扫描」覆盖不足。它据此主张三批历史计数「须按 skipdata 口径重跑」：
- M1 装表站点：总 4951 条、其中 esp 基址 1112 条（R275 原始口径）；
- M1b 装表站点修正口径：总 5724、esp 基址 1188（R276 修正正则后）；
- M2 槽读写：READ 6491 / WRITE 2521，体外 2201 站点 / 327 槽 / 83 单元（R272 m15）；
- M3 IAT 消费：直接形 call/jmp [cell] 3838 处、两指令形 79 处（R272 m18）。

你的任务是**不预设结论**地判定：这三批计数是在什么覆盖条件下测出的、按满覆盖重算是否改变。候选解释互斥：
- H-A 历史扫描覆盖不足（82.8% 左右），三批数全部偏低，重算后显著变大；
- H-B 历史扫描各有自己的重同步逻辑（例如失败后前进 1 字节重扫），覆盖接近满，但会引入错位伪指令，重算后数字可能变小或结构改变；
- H-C 历史扫描本来就开了 skipdata，覆盖已是 100%，三批数无需重算。

## 必须做的取证（一次命令内完成）
1. 覆盖基准：用 skipdata=True + 64KB 分块 + disasm_lite 与 skipdata=True + detail=True 两种方式线性扫完 .text，报指令数与解码字节数、覆盖百分比、耗时。再在不设 skipdata 的情况下用同样的 64KB 分块与单次全段各扫一次，报它们的指令数、覆盖百分比、以及**停住的首个地址**。这是全卡的基准，必须自己测出来。
2. 复现 R272 m15 的扫描循环形态：pos 从 .text 起点，取 0x10000 字节窗口 disasm（detail=True），若无任何指令产出则 pos+=1 重试，否则 pos=最后一条指令末尾。报它的指令数、解码字节覆盖、以及它与第 1 步满覆盖指令数的差。这一步用来区分 H-A 与 H-B。
3. M1 装表重算（满覆盖口径，用 capstone 操作数而非正则）：统计所有形如 mov dword ptr [base(+disp)], imm32 且 imm32 属于 symbols.json 的 vtable_va 集合的站点，分三种口径各报一次总数：(a) 原始正则只认十六进制位移；(b) 正则同时认十进制位移；(c) 完全用 capstone operands 解析（权威）。并分别报基址为 esp 的条数。与 4951 / 1112 / 5724 / 1188 逐个对照，给 EQUAL 或 DIFF 与差值。
4. M2 槽读写重算：读 _r271/m2_units.tsv（252 行，列 4 是以逗号分隔的 16 位槽地址列表），构造 slot 到 (unit,pos) 映射。用满覆盖 detail 扫描，只认 mem.base==0 且 mem.index==0 的绝对地址操作数且地址在 slot 集合内，按 capstone access 位分 READ / WRITE / UNKNOWN(access 为 None)。报总数与 6491 / 2521 对照。再按 R272 m15 的同一构造体排除法（构造体入口来自 .data 0x812004 处 3944 个 dword 的表，逐个线性反汇编到 ret 得 body 区间）算体外在多少站点 / 槽 / 单元，与 2201 / 327 / 83 对照。
5. M3 IAT 重算：IAT 区间取 PE DataDirectory[12] 的 RVA 与 Size（自己从 PE 头读，不要用我给的值），统计 (a) call/jmp 的操作为绝对内存且地址落在 IAT 内的站点数；(b) 两指令形：call/jmp reg，且该 reg 此前 2 条内（同一基本块，ret/jmp/条件跳转视为边界）由 mov reg,[IAT cell] 装入。与 3838 / 79 对照。负控：把 IAT 换成 .rdata 里一段非 IAT 的 0x20 字节格子，报同判据的 0/0。

## 交付
_r278/a_recount.txt：
- 节 0 结论段（先写）：H-A / H-B / H-C 哪个被支持、哪个被否证，每条给触发它的实测数字；
- 节 1 覆盖基准表（六种扫描形态的指令数/覆盖百分比/停住地址）；
- 节 2 R272 循环复现结果；
- 节 3 M1 三口径对照表；
- 节 4 M2 对照表；
- 节 5 M3 对照表与负控；
- 节 6 无法判定与仍缺证据。

## 禁止
- 禁对整段 .text 开 detail=True 一次性 disasm 并保留全部指令对象（会 OOM）。分块 64KB，块内用完即弃。
- 禁把卡面里的数字直接当结论，必须自己算。
- 禁改任何非 _r278/a_ 前缀文件；禁改四件套 / FACT_INDEX / 门禁脚本。
- 禁追查 harness / server.py / re_guardian.py / re-tool 源码，禁做元审计。
