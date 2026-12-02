# R209S18 执行卡 A：资源段 CLSID 字符串表普查 + 0xa8e8c8 静态工厂对象类型鉴定

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 目标文件 ra2bench/gamemd.exe (4825360 B, sha256 前缀 73201cc0)
- PE 段表（由头解析得出，勿硬编码覆盖）：.text VA 0x401000 文件长 0x3e0000；.rdata VA 0x7e1000 长 0x31000；.data VA 0x812000 长 0x6c000；.rsrc VA 0xb7a000 长 0x19000；.detour VA 0xb93000 长 0x3000
- 已有公共映射 _r185/pe185.py：RAW / r2o(va) / dw(va) / sec_of(va) / cstr(va,maxlen)
- 资源数据目录 index 2 的 RVA = 0x77a000（即 .rsrc 段 RVA），子目录偏移按「相对资源目录起点」解释，绝对 RVA = 0x77a000 + off

## 任务（一次性一条命令跑完，输出全部证据）
1. 资源解析：从数据目录 2 起步遍历 3 层（Type / Name / Lang），统计各 Type 的叶子数与总字节。对 RT_STRING(6) 全部块按 Word 长度前缀解码 UTF-16LE 字符串，输出：字符串总数、含 "CLSID"（不分大小写）的字符串数。
2. 对 RT_STRING 全集合与其它可能含文本的 Type 做正则抽取 \{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX\}，输出唯一 GUID 数。
3. 用反汇编（disasm_lite 全段/小片）在注册函数 0x6bb9a0 体内（0x6bc43f..0x6bd7a6）复现 78 段模板：push 1 / push 1 / push pUnk / push rclsid / call esi，其中 esi 由 mov esi,[0x7e15d8] 装入。输出 78 个 rclsid 的 VA 与 GUID 文本（用 {8-4-4-4-12} 格式）。
4. 把 78 个 rclsid GUID 与步骤 2 的字符串表 GUID 集合求交：输出命中数、未命中数，并对命中项输出其原始字符串（用于取类名）。
5. 0xa8e8c8 鉴定：读该 VA 的 dword，判断它是否等于 77 张 TClassFactory 表之一（表族 vt 0x7f3768..0x7f3e88 步长 0x18）；若是，用 COL = dw(vt-4) 取名。再扫 .text 与 .rdata 中等于 0xa8e8c8 的 dword 指针，输出全部站点。并输出注册首段（call esi 首站点 0x6bc445 附近）pUnk 的实际 push 来源（静态立即数还是 eax）。

## 自测（必须写进脚本并输出结果）
- 正控：资源遍历字符串总数 >= 100；步骤 3 得到的 rclsid 数 == 78 且 GUID 文本互不相同。
- 反控：对 .data 段（0x812000..0x87e000）按 16 字节对齐窗口做「形似 GUID」字节扫描（data1<=0xffffffff 任意、data2/data3 任意、data4 第 3 字节 == 0x00 且第 4 字节 in {0x00,0x10,0x2c,0x50,0x80,0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0}），输出候选数与唯一数，说明为何单靠 .data 字节扫描无法区分真实 CLSID 表。
## 纪律
- 每步数字必须实测；不确定就写 not_determined。禁止预估。
- 禁止对整段 .text 开 md.detail=True；全段只用 disasm_lite 或 <=64KB 分块。
- 所有命令带 timeout。脚本与输出写 _r209/exec_s18/（脚本 res_clsid.py、stdout res_clsid.out、结论 CONCLUSION.md）。
- 结论里明确列出：命中/未命中 GUID 各多少个，未命中的 GUID 是否为有意义 CLSID（列出前 10 个），以及资源串表是否可作为「注册顺序 = 字符串表顺序」的证据（能就给出对齐方式的实测依据，不能就直说不能）。
