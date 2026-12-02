# 卡 R275-D —— 只读复核 4 条（小范围，一次到位，禁止逐条命令磨预算）

只读审计。项目根 /home/t628/projects/ra2-campaign-forge。目标 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节）。
环境 python3 + capstone + pefile。禁 venv、禁 pip、禁改共享文件，写域仅 _r275/d_* 前缀。禁 git commit。
**最多 25 轮**，每条只允许一次脚本运行；不要读主会话的其它脚本，自己写。

## 段表口径（必须照此，否则读串段）
.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000 vsize 0x30074 raw 0x3e1000；.data VA 0x812000 vsize 0x367be4 raw 0x412000；.rsrc VA 0xb7a000 vsize 0x18128 raw 0x47e000；.detour VA 0xb93000 vsize 0x2718 raw 0x497000。
注意 .data 的 vsize 远大于 raw 0x6c000，越过 raw 末端的 VA 不可读。

## 待复核的 4 条（每条给 成立/不成立/无法判定 + 你自己的实测数字 + 脚本名）

A1 census：4 字节对齐扫 .rdata 与 .data，COL 判据 = dword[c]==0 且 dword[c+0xc] 指向 td 且 dword[td]==0x7f9594 且 td+8 起是编译期名字；vtable 判据 = dword[V] 落 .text 且 dword[V-4] 是上面某个 COL。主会话测到 COL 1216、vtable 1214、不同类名 954。反控：把 0x7f9594 换成 0x7f9598 应该 0 命中。

A2 配对律：对 out/reverse/symbols.json 的 954 条（有 vtable_va 的那些），检查 dword[vt-4] 是否等于 col_va。主会话测到 866 相等、88 不等；并称 954 条的 col_va 恒等于「同类名家族里地址最小的那个 COL」，88 条不等的 col_va 偏移字段分布为 {12:76, 24:6, 21784:3, 1728:1, 4:1, 44:1}，其 dword[vt-4] 偏移字段分布为 {0:82, 4:6}。请自行复测这五组数字，并给反控：若该解释成立，则「col_va 等于家族最小地址 COL」的命中数应为 954/954。

A3 位移律（最重要）：构造器把同一家族的多个 vtable 写进同一对象的不同位移，位移应等于该 vtable 的 COL 偏移字段（COL+4）。请自己找 3 个类的构造器核对：AbstractClass（约 0x410180..0x4101b6）、BuildingClass（约 0x43b71f..0x43b736）、InfantryClass（约 0x517acc..0x517ae5）。逐条给出 c7 指令地址、字节、目标位移、写入的立即数，以及被写 vtable 的 COL 偏移字段。注意有的类会用 lea 预先偏置基址寄存器（例如 lea edi,[esi+4] 后又用 [edi] 存），这种情况位移要加上预偏置量，请如实报告你见到的形态。

A4 .detour 描述符：主会话称 .detour 前 64 字节是 16 个 dword 的描述符，值为 0x40 / 0x727444 / 0x25c0 / 0x25c0 / 0x40f0e0 / 0x140 / 0 / 0 / 0x3e1000 / 0x608 / 0x793000 / 0x108 / 0 / 0 / 0 / 0；且全镜像按字节搜小端 4 字节 0x727444 只有 1 处（fileoff 0x497004）；fileoff 0x497040 起是 MZ 开头、e_lfanew=0x108、该处 4 字节为 01 00 00 80。请复测这四项。

## 交付
_r275/d_AUDIT.txt：逐条 A1..A4 写「成立/不成立/无法判定 + 你的实测数字 + 你的脚本名」，最后写一节「被证伪或需降级的部分」（没有就明写没有）。
卡面与报告禁反引号。地址一律 0x 小写十六进制。

## 禁止
- 禁对整段 .text 开 detail=True 一次性 disasm；本轮只需读少数窗口。
- 禁引用主会话给的数字当证据。
- 禁改任何非 d_ 前缀文件。
