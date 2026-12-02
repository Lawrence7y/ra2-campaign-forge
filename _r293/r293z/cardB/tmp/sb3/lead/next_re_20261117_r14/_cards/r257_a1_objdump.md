# R257 卡 A1：用 objdump 独立重算「成员子对象表 → 宿主类」三个数（独立方法交叉验证）

## 背景（只读，不要改任何归档文件）
工作目录 /home/t628/projects/ra2-campaign-forge
目标二进制 ra2bench/gamemd.exe（PE32，ImageBase 0x400000）

输入清单 _r255_r17/m7.json：JSON 数组，每个元素含
  V (整数，vtable VA), col, voff (整数), n, slots (整数), md (整数数组，该表自身 COL 记录的 mdisp 集合), bcdnames (字符串数组)
共 1214 个元素。

## 你的任务：只用 i686-w64-mingw32-objdump（禁止用 capstone/python-pefile 反汇编），算四个数

1. .text 段内可解码指令总数。
2. 形如 mov dword ptr [reg + disp], imm32 且 imm32 恰好等于 m7.json 某个 V 的**存点**条数，分别统计 reg==esp 与 reg!=esp 两个数。
   注意 objdump 一律用十六进制输出位移，capstone 对小于 10 的位移输出十进制，这是不同口径，正好交叉验证。
3. 令 T = m7.json 全部 1214 张表。对每张表 V，收集「非 esp 存点」的位移集合 D(V)。
   统计满足 D(V) 不是 md(V) 子集的表数（这些表被称为「成员子对象候选」）。
4. 对第 3 步得到的每张表 V：取它那些 disp != 0 的存点，逐条在**同一条指令流**中向前回溯最多 4096 字节，
   只看同一个基址寄存器，若遇到「对该寄存器的写」（mov reg,... / lea reg,... / pop reg / xor reg,reg / add/sub/and/or/inc/dec/shl/shr/imul 等任何改写该寄存器全部或部分的操作）则停止；
   若在停止前遇到 mov dword ptr [同一寄存器 + 0], imm32 且 imm32 属于 T 且 imm32 != V，则记该表为「找到宿主」，宿主 = 该 imm32。
   统计「找到宿主」的表数。
5. 负控：把第 4 步的存点地址换成 .text 范围内固定随机种子的伪随机地址（寄存器不变），重跑同一回溯逻辑，
   统计命中率百分比（分母 = 参与试探的存点条数，请直接报告实际分母）。

## 输出（必须写文件）
- _r257_r17/a1_objdump.json，键名：instrs, stores_esp, stores_non_esp, viol_tables, viol_with_host, ctrl_random_hit_pct, ctrl_random_tot, viol_table_vas (数组，十六进制字符串)
- 末尾打印该 JSON。并报告 objdump 解析器的一段正反控自测结果（例如展示 3 条真实被计入的存点原始行）。

## 纪律
- 一次性跑完，命令带 timeout 600。不要逐条试探。不要修改 m7.json、R14_COMMON.md、STATUS_BOARD.md、LEAD_LOCK、FACT_INDEX。
- 防 OOM：不要把整个 .text 的 objdump 文本 + 解析结果重复复制多份；用流式读取。
- 若某步无法完成，如实报告卡在哪一步与原因，不要编造数字。
