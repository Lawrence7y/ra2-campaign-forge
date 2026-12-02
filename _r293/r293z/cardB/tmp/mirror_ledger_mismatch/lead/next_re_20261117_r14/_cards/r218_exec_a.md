# R218 执行卡 A（独立复算 8 条数值断言）

角色：exec。只做静态取证，绝不运行 gamemd.exe。工作目录 /home/t628/projects/ra2-campaign-forge。

## 环境与方法约束（必须遵守）
- 用 python3 + capstone + pefile。目标文件 ra2bench/gamemd.exe。
- 严禁对整段 .text 开 md.detail=True 全量 disasm（会 OOM）。用 <=64KB 分块或 disasm_lite 线扫，仅对命中地址开 detail。
- 所有命令带 timeout；收尾不得留孤儿进程。
- 已提供的共享库可用：_r218_r17/lib_r218.py（含 cfg/stats/find_e8_calls_all_text/bytes_at/dword/u16/off_of/cstr）。
- 必须一条命令一次输出全部 8 条断言结果 + 退出码，不要拆成多条单点命令。

## 要复算的 8 条断言（逐条输出 PASS/FAIL 与实测值）
A1. 函数 0x7cca34 用有界 CFG 得：指令数 96、字节跨度 250、ret 条数 2、ret 地址 0x7ccb29 与 0x7ccb2d。
A2. 函数 0x7ccb2e 用有界 CFG 得：指令数 329、字节跨度 1007、ret 条数 1、ret 地址 0x7ccf1c。
A3. 函数 0x7cca19：指令数 8、字节跨度 27、ret 1 个在 0x7cca33；其第 1 条指令是 push 0。
A4. dword 槽 0xb78bb0 在 .text 中的 4 字节小端出现次数恰为 20；其中写 19、读 1，唯一读是 cmp dword ptr [0xb78bb0], eax 落在 0x7ccf4b。
A5. dword 槽 0xb78bac 在 .text 中出现次数恰为 19；写 5 条，指令地址集合恰为 {0x7ccac8, 0x7ccad5, 0x7ccc7a, 0x7ccd8c, 0x7cce9d}。
A6. dword [0x87c590] 的值为 0x87c59a；以 word 步长读该表 256 项，bit15（0x8000）置位的项数恰为 0；bit7（0x80）置位的项恰为 22 个，且集合等于 {0x30..0x39} 并 {0x41..0x46} 并 {0x61..0x66}。
A7. 函数 0x7d4ce0：指令数 13、字节跨度 46、ret 1 个；全 .text 中 E8 直接调用它的站点恰为 3 个：0x7cce4c、0x7cd2de、0x7d29f1。
A8. 全 .text 中 E8 直接调用 0x7ccffc 的站点恰为 2 个：0x7ccdb6、0x7cceb4。

## 反控（必须一起输出）
N1. 上面用来判定写出/读入的分类器若把 cmp 当作写，A4 的写数会变 20、读数变 0，必须显示这一差异证明分类器真的有效。
N2. 0xb78bb0 这个 4 字节串在 .rdata 段中出现次数必须是 0（证明只出现在 .text 代码里，不是数据表）。
N3. 静态 pctype 表 bit15 置位数为 0 必须被显式打印（用来否证「静态表用 bit15 标记前导字节」这一说法）。

## 交付
把脚本写成 _r218_r17/s1_exec/run.py，输出写到 _r218_r17/s1_exec/stdout.txt，另写 _r218_r17/s1_exec/report.txt 用中文列出 8 条断言的实测值与 PASS/FAIL 及 3 条反控值。最后一行打印 VERDICT PASS 或 VERDICT FAIL。
