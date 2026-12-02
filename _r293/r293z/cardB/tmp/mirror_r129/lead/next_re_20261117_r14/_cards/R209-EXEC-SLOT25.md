# R209 执行卡 B（hy4，静态实测，只读二进制，只写 _r209/exec_slot25.json|txt）

工作目录 /home/t628/projects/ra2-campaign-forge
二进制 ra2bench/gamemd.exe（sha256 前 8 位 73201cc0）
公共映射 _r185/pe185.py：RAW / SECS / r2o / dw / cstr / where。节表 .text [0x401000,0x7e1000)、.rdata [0x7e1000,0x812000)、.data [0x812000,0x87e000)。
反汇编 capstone Cs(CS_ARCH_X86,CS_MODE_32)。

## 红线
1. 只读二进制，只写 _r209/exec_slot25.json 与 _r209/exec_slot25.txt。
2. 禁止整段 .text 开 detail=True 或一次性 md.disasm() 全段；用 disasm_lite 64KB 分块（必须逐字节重同步：消费字节 < 块长时 cur += consumed+1）或 count=1 单条。
3. 所有数字实测，禁止预估，禁止把卡里的数字当答案。一条命令输出全部证据，禁止逐条磨轮次。
4. 卡面与产物禁止出现反引号。

## 任务
T1. 从 0x511850 起做线性解码（不是递归可达），一直解到第一条 ret 为止。报告：条数、首条地址、ret 的地址与字节（是否 c20400）、以及 ret 前后 10 条指令。再用 count=1 递归可达口径（遇 ret 停、jcc/jmp 目标落在 [0x511850, 0x511850+0x1000) 内入队）解一次，报告条数。两个口径若不同，逐条列出差异地址（差在哪几条）。

T2. 递归可达体内引用的全部 .rdata/.data 字符串（操作数里出现的 0x8xxxxx 立即数，用 cstr 读，长度>=2 且全可打印才计入）：按出现地址升序列出 地址 -> 字符串。特别报告是否含 Suffix / ParentCountry / Color / Prefix / Firepower / Groundspeed / Airspeed / Armor / ROF / Cost / BuildTime / Multiplay / MultiplayPassive / WallOwner / SmartAI 这 15 个键。

T3. 虚表 0x7eab58 的连续 .text 槽全表：逐槽读 dword，遇到第一个不在 [0x401000,0x7e1000) 的值即停。报告槽数与每个槽地址，并单独指出 slot[25] 与 slot[26] 各是什么地址。同时报告 0x7eab3c / 0x7eab34 / 0x7eab2c 三张次虚表的槽数与槽表。

T4. 0x5113f0 体内对 [esi+0xc8] 到 [esi+0xf8] 的写点：逐个列出地址/位移/写入值。判断这 7 组 (低位 0, 高位 0x3ff00000) 是否构成 7 个 IEEE754 double 1.0。再统计对 [esi+0x100]..[esi+0x148] 的写点个数与写入值（应为 0x3f800000 = float 1.0），逐个列地址。

T5. 全局容器 0xa83c98 的字段表：读静态初始化函数 0x4e6fe0（条数/跨度/ret）与静态析构函数 0x4e7020（条数/跨度/ret）的完整体，逐条列出对 0xa83c98/0xa83c9c/0xa83ca0/0xa83ca4/0xa83ca5/0xa83ca8/0xa83cac 的写点与写入值。报告 0x7ea064 与 0x7ea084 两张虚表的 -4 处 COL 的 +0xc 处 TD，以及 TD+8 起的 C++ 修饰名（用 cstr，长度不设上限但要报告实际读到多少字节）。给出 TD+0x10 处是否是可解析 CHD（写出 CHD+8 的 numBase 与首个基类 TD+8 名字）。

T6. 0x6832c0（0a8b230 单例的构造器）：报告条数/跨度/ret 列表；列出体内所有 mov dword ptr [reg + 0x1180] 形式以外的 +0x1180 引用（应为 0）；列出体外对 0x11e4 的读点（任意基址），报告地址与操作数。

T7. 全段逐字节重同步扫描（声明 ins 总数与重同步次数）：统计 call/jmp 直接目标站点数：0x6f2070、0x510ed0、0x510f60、0x5113f0、0x511850、0x68c030、0x6832c0、0x52ba60。再统计 imm32 引用：0xa8b230、0xa83c98、0xa83ca0、0xa83cac。

T8. 反控（必须做）：
  T8a. 0x511850 体内是否对 [esi+0x1180] 有任何引用 —— 报告实际条数。
  T8b. 0x5113f0 体内是否对 [esi+0x1180] 有任何引用 —— 报告实际条数。
  T8c. 0xa83ca0 是否只有 3 处引用（2 写 1 读），逐条列出。
  T8d. 把 0x5115xx 区域的 vtable 安装四条（0x7eab58/0x7eab3c/0x7eab34/0x7eab2c）与 [esi]/[esi+4]/[esi+8]/[esi+0xc] 的对应关系写成表，并反控：核对 0x5113f0 体内是否还存在写 [esi+0x10] 或 [esi+0x14] 的地方。

## 输出
先写 _r209/exec_slot25.json（键 T1..T8），再写 _r209/exec_slot25.txt（每项一行摘要，末行 FAILS=<n>）。回复里 <=40 行摘要全部实测数字。
