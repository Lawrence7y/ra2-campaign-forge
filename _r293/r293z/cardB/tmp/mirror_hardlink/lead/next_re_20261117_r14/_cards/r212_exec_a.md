# R212 执行卡 A（hy4 执行员）：CRT locale/console 族独立取证与交叉核对

工作目录：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）
可用助手：/home/t628/projects/ra2-campaign-forge/_r211/s0/pe_x.py（提供 RAW / r2o / sec_of / B / IAT / md_d / md_l / cstr_at）
产物目录：/home/t628/projects/ra2-campaign-forge/_r212/exec_a/（新建）

## 硬约束
1. 一次性取证：把全部 7 组证据写在同一个 Python 脚本里，一条命令跑完并把完整输出存 exec_a/report.txt，禁止逐条命令试探。
2. 禁止对整段 .text 开 detail=True 一次性 disasm（会 OOM）；全段线性扫描只用 md_l.disasm_lite 且按 64KB 分块。
3. 所有数字必须实测，不得预估；每个数字要能从输出里直接看到出处。
4. 卡面与本卡产物中禁止出现反引号字符。

## 取证清单（一次性输出）
T1 IAT 名字解析：打印 0x7e1144 / 0x7e11b4 / 0x7e1278 / 0x7e12d4 / 0x7e12d8 / 0x7e12dc / 0x7e1384 / 0x7e14ac / 0x7e15d0 / 0x7e15d8 / 0x7e15dc 的 iatn 结果，并用 .rdata 原始 dword 说明该槽是延迟绑定还是直填（打印 dword 值 + 是否 0x8000xxxx 形式）。

T2 表 0x87c958：按 0x30 步长逐项打印 0x87c958 起 5 项的 12 个 dword（十六进制），并单独打印每项的第 0 个 dword（代码页 id）；再打印 0x87ca48 处 16 字节，说明表上界。核对上界 0x87ca48 是否等于 0x87c958 + 5*0x30（打印减法结果）。

T3 函数 0x7d3679 定体：用 CFG 法（从函数入口展开，遇 ret/尾部 jmp 停）给出体字节数与指令条数，并列出全部 (cmp 常量 -> 返回值) 对；顺便用 i686-w64-mingw32-objdump -d -w --start-address=0x7d3679 --stop-address=0x7d36ac ra2bench/gamemd.exe 复核条数，两个数字都打印。

T4 函数 0x7d3482 定体：同上给体字节数/条数/ret 数；打印全部 call 站点（含间接 call 及其 IAT 槽地址）；打印它引用的表地址常量（立即数形式的 0x87c958 / 0x87ca48 / 0x30 等）出现位置。

T5 站点统计（全 .text 线性 disasm_lite 64KB 分块）：分别统计 call 目标等于 0x7d3482 / 0x7d386a / 0x7d36ac / 0x7d36d5 / 0x7d3679 / 0x7d5f31 / 0x7dc1aa / 0x7d9fac / 0x7d9fbd / 0x6be0cb 的站点数与地址列表；并报告全 .text 线性解码总条数。

T6 CRT 初始化指针表定位：在 .data 段内找连续 dword 对 (函数VA, 0) 的指针表，函数 VA 落在 .text 内且集合里包含 0x7d36ac 与 0x7d36d5；打印该表的起始 VA、项数、以及是否包含 0x7d3374 / 0x7d9fac / 0x6be0cb。

T7 0x6be0cb 可达性：说明它有没有 E8 直接调用者；若无，在整文件里找 dword 等于 0x6be0cb 的位置（打印文件偏移与所在段）以及相对跳转（E9 rel32）命中，给出结论：是否只经指针表进入。

## 交付
- 写 exec_a/report.txt 全量输出 + exec_a/run.py 脚本。
- 最后用不超过 30 行中文总结：每条结论附上所依据的输出行号或地址，明确写出任何与上面提示不一致之处（不要为了对齐而改数字）。
