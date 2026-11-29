# R219 执行卡 B（hy4 免费）：%U/%W 周数进位修正 + %Y 年份折算链 全周/跨世纪验证

角色：exec。只读加自写脚本，禁止修改仓库内既有文件（只能写 _r219_r17/s2_exec/ 下你自己的文件），禁止运行 gamemd.exe。
工作目录 /home/t628/projects/ra2-campaign-forge。目标二进制 ra2bench/gamemd.exe
（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，先自行复算确认）。

## 方法约束（硬性）
- python3 + capstone + pefile。可 import _r219_r17/lib_r219.py（cfg / stats / find_e8_calls_all_text / refs_dword / cstr / dword / u8 / u16 / bytes_at）。
- 严禁对整段 .text 开 md.detail=True 一次性 disasm；用 disasm_lite 或 <=64KB 分块，命中地址再开 detail。
- 命令全带 timeout，禁止留孤儿进程；一次命令输出全部证据。
- 必须含正反控：正控复现 stats(0x7ccb2e) == 329 条 / 1007 B / 1 ret（F5 strftime 引擎），stats(0x7ccf44) == 51/111/1 ret；反控至少两条（例如对一个填充地址取 stats 必须不等于已知值；把 %U 的分派落点扫成不存在的地址必须得 0）。

## 背景（R218 已发布，作为对照基线；冲突以你的实测为准并写明）
F5 = 0x7ccb2e，说明符分派落点：S->0x7cccf4，U->0x7cccb4，W->0x7ccc96，X->0x7ccc77，Y->0x7ccc37。
R218 待办指出：%U/%W 的进位修正分支在 0x7ccccf..0x7ccce3（含 idiv 7 与 cmp edx,esi / jl / inc edi）；%Y 年份折算链在 0x7ccc4a..0x7ccc69。

## 任务 T1：%S / %U / %W 三条分支逐条定体
T1.1 反汇编并逐条列出 0x7ccc90..0x7ccd20 区间的全部指令（地址 + 字节 + 指令文本）。这是 S / U / W 三条分支与共用尾部的现场。
T1.2 精确给出三个分派落点的第一条指令：0x7cccf4 / 0x7cccb4 / 0x7ccc96，并给出它们各自到共用尾部（call 数字引擎 0x7ccf44 或回到 0x7ccd2x）的指令序列。
T1.3 判定 %U 与 %W 的算术形态：找出全部 idiv / div / imul / sar / shr / and / add / sub 的立即数，说明 %U（以周日为首日的周数）与 %W（以周一为首日）在常量上的差异（例如 +6 / +7 / 不同的模基数）。给地址与字节。
T1.4 进位修正：找出 cmp/jl/jg/inc/dec 构成的修正序列，逐条列出地址与指令，并说明被修正的量是 tm_yday 的副本还是周数本身（给寄存器名）。

## 任务 T2：%Y 年份折算链
T2.1 反汇编并逐条列出 0x7ccc30..0x7ccc80 区间的全部指令。
T2.2 给出 %Y 分支 0x7ccc37 起到写调用 0x7ccf44 的完整指令序列，标明 tm_year（tm+0x14）在这条链上被读几次、加了什么立即数（1900 或别的值）、是否有 cmp 100 / cmp 0 / 负数分支。
T2.3 反控：tm_year 若为负值（如 -1900），链上是否有任何分支会把它变成 0 或产生回绕；给依据。
T2.4 列出 0x7ccb2e 体内全部 call 0x7ccf44（数字引擎）的站点地址与它们各自前一条把 eax/ecx 设为哪个 tm 偏移的指令，证明 Y/U/W/S 四者各走哪条通道。

## 任务 T3：全周数值验证（符号级，不运行 exe）
T3.1 用纯 Python 重实现你从字节推出的 %U / %W / %Y 算法，与 C 库 strftime 语义对拍：对 2020-01-01 起连续 400 天（每天构造 tm 的 yday/wday/year），以及跨世纪点（1899-12-31、1900-01-01、1999-12-31、2000-01-01、2100-02-28、2100-03-01），输出 %U %W %Y 三者与标准 strftime 的结果，逐日比对。
T3.2 报告不一致天数；若为 0，写明 0。这是数值判据，不是猜测。
T3.3 反控：故意把你的实现改错一处（例如 %W 用 %U 的常量），必须出现 >0 天不一致，用于证明对拍脚本有分辨力。

## 输出
写 _r219_r17/s2_exec/report.txt：分 T1..T3 小节，逐条给地址 + 字节 + 指令文本或数值。末尾汇总行：
ASSERT_PASS=n ASSERT_FAIL=m CONTROL_PASS=k CONTROL_FAIL=j
同时保留 _r219_r17/s2_exec/run.py 与 _r219_r17/s2_exec/stdout.txt。
