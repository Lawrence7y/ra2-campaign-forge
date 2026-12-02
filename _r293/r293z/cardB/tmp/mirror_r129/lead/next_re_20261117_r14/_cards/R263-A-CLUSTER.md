# R263-A-CLUSTER — 0xabefc0..0xabf018 静态簇的逐槽读写普查（独立实现，主会话结果不提供）

## 待回答的问题

R262 把 0xabefd8 定性为 GenericList 对象。但同簇里 0xabefc0/0xabefc4/0xabefc8/0xabefd0/0xabeff8/0xabeffc/0xabf000/0xabf004/0xabf008/0xabf00c/0xabf010/0xabf018 共 12 个槽的字段语义未定。
本卡只做一件事：把 [0xabefc0, 0xabf018] 这 0x58 字节窗口内的每一个 4 字节槽，逐槽给出全部引用点（读/写分类）、所在函数的入口、以及该函数入口是否在 CRT 启动表内。

## 判别观察

如果整个窗口是同一个对象（List 对象 + 内嵌节点），那么所有访问点都应该能被「基址 0xabefd8 + 固定偏移」覆盖，且槽之间必须按 4 字节连续无洞。
如果窗口内混有不相关静态量，那么某些槽会只以绝对地址操作数形态出现（没有任何代码把窗口内的地址当 this 或基址寄存器装载），且它们的访问函数与链表遍历函数不同。

## 输入（全部只读）

- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe（4825360 B）
- 工具：i686-w64-mingw32-objdump（PE i386）、可选 python3 + pefile

## 必须做到的步骤

1. 用 objdump 反汇编整个 .text（一次成文，写 /tmp 下的临时文件，不要进仓库）：i686-w64-mingw32-objdump -d ra2bench/gamemd.exe > /tmp/r263a_text.txt。注意 objdump 长指令有纯字节续行（地址 + tab + 仅十六进制字节、无助记符），必须把这类续行并入上一条指令，不要当独立指令计数。
2. 逐指令解析，对每条指令的操作数文本里的 0xXXXXXXXX 立即数做匹配，收集落在 [0xabefc0, 0xabf018] 的地址；同一指令同一地址只计一次。
3. 对每个命中槽，给出：槽地址、命中条数、逐条 (指令地址, 指令文本)、读写分类（目的操作数里含该地址=写 / 仅在源操作数=读 / fstp、fdiv 等 FPU 目的=写）。
4. 函数归属：把「call/jmp 直接目标」「.text 内 ret 之后非 90/cc 对齐点」「CRT 启动表项」三类地址并成函数起点集；对每个命中点取不大于它的最大起点，作为所在函数入口。启动表边界用 0x812004 起、到 0x815da0 前一个 dword 为止的第一张表，加 0x815dac 起 4 项的第二张表（用 pefile 直读 .data）。
5. 负控两项：
   (a) 把窗口整体平移到 0xabefc0+0x1000 重复同一普查，报命中条数（应为 0 或极小）。
   (b) 随机取 200 个 .data 内 4 字节对齐地址，统计「有引用」的比例，作为基线密度。
6. 正控：槽 0xabefd8 必须至少命中 2 条 c7 05 形态的写（值分别是 0x7edf38 与 0x7e1b04）；槽 0xabf008 必须命中 byte 形态的读与写各至少 1 条。若任一不成立，说明普查脚本本身有 bug，必须修好再交付。

## 输出（只写 _r263/A_cluster/）

- census.json：{ slot -> {count, kind, sites:[{insn_va, text, rw, fn_va, fn_in_startup}]} }
- census.txt：人类可读表，一行一槽，附函数入口与是否启动表项
- negatives.json：两项负控数字
- REPORT.md：≤60 行，写清「窗口内是否只有一个对象」的判定与依据，以及每个槽的读/写点计数

## 纪律

- 只读二进制与 /tmp 临时文件；不改仓库任何既有文件；只写 _r263/A_cluster/。
- 禁止对整段 .text 开 capstone detail=True；用 objdump 文本流即可。后台命令带 timeout。
- 数字必须实测，不许预估；若某项做不出来，写「未取得」并说明卡在哪一步。
- 预算 80 轮，一次命令输出全部证据，不要逐条试。
