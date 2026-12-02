# 卡 R276-C —— 跨家族只读复核 5 条（一次到位，禁止逐条命令磨预算）

只读审计。项目根 /home/t628/projects/ra2-campaign-forge。目标 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节）。
环境 python3 + capstone + pefile。禁 venv、禁 pip、禁改共享文件，写域仅 _r276/c_ 前缀。禁 git commit。
**最多 50 轮**。每条只允许一次脚本运行拿全；不要读主会话的脚本，自己写。卡面与产物禁反引号。

## 段表口径（必须照此，否则读串段）
.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000 vsize 0x30074 raw 0x3e1000；.data VA 0x812000 vsize 0x367be4 raw 0x412000；.rsrc VA 0xb7a000 vsize 0x18128 raw 0x47e000；.detour VA 0xb93000 vsize 0x2718 raw 0x497000。ImageBase 0x400000。
.data 的 vsize 远大于 raw 0x6c000，越过 raw 末端的 VA 不可读。
**注意**：.detour 的描述符在**文件偏移** 0x497000（不是 VA），读它必须直接按文件偏移读原始字节。

## 待复核的 5 条（每条给 成立 / 不成立 / 部分成立 + 你自己的实测数字 + 脚本名）

C1 描述符 [0x10]/[0x14]：主会话称 0x40f0e0 与 0x140 是**相对 ImageBase 的 RVA**，因此目标 VA 是 0x80f0e0（落在 .rdata），长度 0x140 = 16 x 20 字节；该处是一个 IMAGE_IMPORT_DESCRIPTOR 数组（每项 20 字节：OriginalFirstThunk / TimeDateStamp / ForwarderChain / Name / FirstThunk），其中 15 条能读出 ASCII DLL 名、第 16 条为全零终止项。请自己解析这 16 条并列出每条的 5 个 dword 与读出的 DLL 名。

C2 同上数组与 PE 活动导入表的对应：主会话称这 15 条 DLL 的 FirstThunk 与 pefile 解析出的活动导入描述符（DD[1]）逐条相同、且活动表比它多一条 xyr.dll（活动表共 16 条命名记录 + 终止项）。请复测：活动表条数、命名条数、两边 DLL 名集合差、FirstThunk 是否逐条相等。

C3 描述符 [0x20]/[0x24]：主会话称 0x3e1000 与 0x608 恰好等于 PE 可选头数据目录第 12 项（IMAGE_DIRECTORY_ENTRY_IAT）的 RVA 与 Size。请复测 DD[12] 的 RVA/Size 并与描述符比对。

C4 描述符 [0x08]/[0x0c]/[0x28]/[0x2c]：主会话称 0x25c0 是「.detour 内导入描述符表的偏移」（因为 DD[1] 的 RVA 0x7955c0 减 .detour 的 RVA 0x793000 得 0x25c0，且 DD[1] 的 Size 0x154 = 17 x 20），而 0x793000 / 0x108 分别是 .detour 的 RVA 与载荷存根 DOS 头里的 e_lfanew。请复测这四项：DD[1] 的 RVA 与 Size、0x7955c0 是否落在 .detour 内、该处前两条记录的 Name 字段能否读出 xyr.dll 与 KERNEL32.dll、0x793000 是否等于 .detour 的 RVA。

C5 未解项：主会话称描述符 [0x04] = 0x727444 尚未定性，并已排除：整镜像内该 4 字节小端只出现 1 次（即描述符自身）；它不是文件大小（0x727444 > 文件 0x49a110）；按 RVA 解读落在 .data 虚拟尾（不可读）；按 VA 解读落在 .text 0x727444（可读但无可识别结构）；不是 crc32/adler32/sum32/xor32 对 whole file / 原始前置区 0x497000 / .text / .rdata / .data 任一取值。请复测这五条排除项，并额外试两种解释：(a) 0x727444 是否是 .data 区某结构或数组的 VA（在 .data 里找以它为起点、至少 8 个 dword 都落在 .text 或 .rdata 的位置）；(b) 它是否等于某个节的 VA 或 vsize 组合（列全部 5 节的 VA/vsize/raw/rsz 与之比对）。

## 交付
_r276/c_audit.txt：逐条 C1..C5 写「成立/不成立/部分成立 + 你的实测数字 + 脚本名」，最后写一节「被证伪或需降级的部分」（没有就明写没有）。

## 禁止
- 禁对整段 .text 开 detail=True 一次性 disasm。
- 禁引用主会话给的数字当证据，必须自己算。
- 禁改任何非 _r276/c_ 前缀文件。
