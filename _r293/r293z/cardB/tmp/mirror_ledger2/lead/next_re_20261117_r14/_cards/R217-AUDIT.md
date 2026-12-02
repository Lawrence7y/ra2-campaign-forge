# R217 卡 C（跨家族审计员·deepseek 只读复核）

## 角色与纪律
只读复核。**禁止修改任何文件**，只允许在 /home/t628/projects/ra2-campaign-forge/_r217/audit/ 下写你自己的脚本与结论文件。
禁止使用反引号。禁止动态运行 gamemd.exe。禁止追查 harness/server.py/re_guardian.py/re-tool 源码。
禁止对整段 .text 开 detail=True 一次性 disasm（OOM 红线）；线性扫描必须 disasm_lite <=64KB 分块。
每条结论必须给出你自己的复算命令与实测输出，不得直接采信下列"待验清单"里的数字。

## 待验清单（逐条独立复算，判定 TRUE / FALSE / 与卡面不符）
被验对象：gamemd.exe = /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe（imagebase 0x400000，.text = 0x401000..0x7DF38D 虚拟/0x7E1000 raw 端）。

A 组 · locale TIME 族四个消费者与 strftime 引擎
- A1 F1 = 0x7cc6c3：CFG 61 条、143 字节、1 个 ret@0x7cc751。
- A2 F2 = 0x7cc752：CFG 62 条、149 字节、1 个 ret@0x7cc7e6。
- A3 F3 = 0x7cc7e7：CFG 166 条、562 字节、1 个 ret@0x7cca18。
- A4 F4 = 0x7cca34：CFG 96 条、250 字节、2 个 ret@0x7ccb29 与 0x7ccb2d。
- A5 F5 = 0x7ccb2e：CFG 329 条、1007 字节、1 个 ret@0x7ccf1c。
- A6 F6 = 0x7ccf44：CFG 51 条、111 字节、1 个 ret@0x7ccfb2。
- A7 F7 = 0x7cca19：CFG 8 条、27 字节、1 个 ret@0x7cca33，且其第 1 条指令为 push 0（向 F4 传的第 5 个实参为 0）。
- A8 七个入口在**全部节的 4 字节小端立即数扫描**中 dword 引用数**均为 0**。
- A9 F5 的说明符字符集大小 = 23，且集合恰为 %A B H I M S U W X Y Z a b c d j m p w x y z（有序去重后共 23 个字符）。
- A10 F5 的 je 叶字符 19 个，jne 落体字符 4 个，两者交集为空。
- A11 F1 循环次数 = 7、F2 = 12、F3 四段循环次数按执行序为 7, 12, 7, 12。
- A12 F1 与 F2 的结构偏移（排除 ebp 栈帧）：F1 恰为 {0x1c}；F2 恰为 {0x30, 0x38}，且 0x38 + 0x30 = 0x68。
- A13 F3 的结构偏移覆盖 {0x1c,0x30,0x38,0x68,0x98,0x9c,0xa0,0xa4,0xa8,0xac} 共 10 项。
- A14 F1/F2 的分配尺寸表达式含 + 2；F3 的分配尺寸表达式含 + 0xac（站点 0x7cc8cd）。
- A15 F1 与 F2 都写入字节立即数 0x3a（冒号）各 2 次；F3 内 byte 立即数写 0 次。

B 组 · LC_TIME 静态结构 0x87c1e0
- B1 dword[0x87c1e0] == 0x87c1e8。
- B2 以 0x87c1e8 为基址逐 4 字节解引用 45 项（偏移 0x000..0x0b0）。
- B3 偏移 0x00..0x18 共 7 个 dword 依次指向字符串 Sun/Mon/Tue/Wed/Thu/Fri/Sat。
- B4 偏移 0x1c..0x34 共 7 个 dword 依次指向 Sunday..Saturday 全名。
- B5 偏移 0x38..0x64 共 12 个 dword 依次指向 Jan..Dec。
- B6 偏移 0x68..0x94 共 12 个 dword 依次指向 January..December。
- B7 偏移 0x98 = 'AM'、0x9c = 'PM'。
- B8 偏移 0xa0 = 'M/d/yy'、0xa4 = 'dddd, MMMM dd, yyyy'、0xa8 = 'H:mm:ss'。
- B9 偏移 0xac 与 0xb0 均为 0。
- B10 'May' 的缩写槽 (+0x48) 与全名槽 (+0x78) 指向**同一个** .rdata 地址。

C 组 · 三个 helper 身份（只做字节级判据）
- C1 0x7d15a0 含魔数 0x7efefeff 与 0x81010100，且 CFG 44 条 / 0x7b 字节 / 4 个 ret（0x7d15fc, 0x7d1606, 0x7d1610, 0x7d161a）。
- C2 0x7d0a20 含 rep movsd 指令，且含 7 个不同基址的 jmp dword ptr [reg*4 + BASE] 分派表。
- C3 0x7d4bf0 的 CFG 为 52 条 / 134 字节 / 4 个 ret（0x7d4cc1, 0x7d4cce, 0x7d4cd7, 0x7d4cdf）。
- C4 0x7c8e17 的 CFG 为 6 条 / 0xe 字节 / 1 个 ret@0x7c8e24，且全 .text 对它的 E8/E9 调用者数 >= 2000。
- C5 0x7cca19（F7）在全 .text 的 E8/E9 调用者恰 4 个：0x77a50a, 0x77a528, 0x77a6ad, 0x77a6d8。
- C6 0x7ccb2e（F5）在全 .text 的 E8/E9 调用者恰 2 个：0x7ccaf1, 0x7cd2c1。

## 交付
- 脚本：_r217/audit/a1.py（一条命令跑完，timeout 900）
- 结论：_r217/audit/a1.txt，逐条打印 "C<n> <TRUE|FALSE|DIFF> | 实测值 | 卡面值"
- 末尾打印汇总：TRUE=n FALSE=n DIFF=n，以及所有非 TRUE 条目的实测值与你的复算依据（含具体地址与字节）。
- 若某条无法复算（例如需要你无法获得的中间产物），记 SKIP 并写明原因，不得猜。
