# S511-R511-B · 0x6d3d10 第三栈参模式分支与 0x887 全局交换语义独立验证

角色 executor，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。仅 t628 本机静态取证，未启动 gamemd.exe，未做动态注入。产物：forensic.py、evidence.json、raw_results.json、run.log、summary.md。

## 样本与取证方法

- EXE：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size 4825360，ImageBase 0x00400000。
- 节表：.text 0x00401000 vs 0x003DF38D raw 0x003E0000 @ 0x00001000；.rdata 0x007E1000 vs 0x00030074 raw 0x00031000 @ 0x003E1000；.data 0x00812000 vs 0x00367BE4 raw 0x0006C000 @ 0x00412000；.rsrc 0x00B7A000；.detour 0x00B93000。
- 脚本一次运行完成全部取证，耗时 72 秒。全 .text 使用 64KB 分块共 62 块；只做字节预筛与命中点单条 detail 解码，未对整段 .text 开 md.detail=True。
- raw_results.json 的 SHA256 digest 为 3b11b2286eced71f70edc623f1792e762e6c8711e5a566b1fe7bdea341755e00。

## 地址映射核验

- 0x004f4480 落 .text 文件偏移 0x000F4480，入口字节 83 EC 08 A1 1C 73 88 00 55 8B 2D 14 73 88 00 56。
- 0x006d3d10 落 .text 文件偏移 0x002D3D10，入口字节 81 EC F4 00 00 00 53 55 56 57 8B E9 83 EC 10 8B。
- 0x0088731c、0x00887324、0x008872fc、0x0088732c 均落 .data 虚拟区，但 RVA 0x004872FC 至 0x0048732C 已超出 .data SizeOfRawData 0x0006C000，属未初始化尾部，文件无对应字节，非零值须由运行期写入。
- 负控：错锚加 1、加 2 与加 deadbeef 的 E8 入站计数均为 0，文件内锚点附近无 DE AD BE EF 模式。

## 结论一：第三栈参确为 push 0/1/2，callee 的 esp+0x110 驱动多分支且不被覆盖

0x004f4480 函数体从 0x004f4480 到 0x004f45a8，共 95 条指令。三处 E8 调用 0x006d3d10 及参数布局如下。

- 0x004f44df：序列含 push edi、push 0、push edi、push eax，call 前 ecx 由 mov ecx, dword ptr [0x887324] 装入。压栈逆序给出 arg1=eax、arg2=edi、arg3=0。
- 0x004f44f4：序列含 push 1、push edi、push ecx，call 前 ecx 同样由 [0x887324] 装入。arg1=ecx、arg2=edi、arg3=1。
- 0x004f4515：序列含 push 2、push edi、push ecx，call 前 ecx 同样由 [0x887324] 装入。arg1=ecx、arg2=edi、arg3=2。

callee 0x006d3d10 到 0x006d4b48 共 1004 条指令。序章 sub esp,0xF4 后 push ebx/esi/edi/ebp 并 sub esp,0x10，合计下移 0x108 字节；返回地址之上第一个栈参为 esp+0x108，故 esp+0x110 正好是第三栈参。脚本在 callee 中找到 9 处对 [esp+0x110] 的读取：0x006D3D67、0x006D3F75、0x006D3FB3、0x006D3FBF、0x006D3FF4、0x006D4020、0x006D4047、0x006D411A、0x006D457B。这 9 处全部是 mov 寄存器, [esp+0x110]，没有任何 mov [esp+0x110], reg 或算术写回该栈槽，脚本检测到的是寄存器重定义而非槽覆盖。

经对实测 nearby 窗口逐条复核，确认 6 组真正依赖该栈参的多目的地分支簇：

1. 0x006D3F75 载入 eax 后 test eax,eax / je 0x6d3f8f / cmp eax,3 / jne 0x6d407e。0 走 0x6d3f8f，3 顺序下落，其他非零走 0x6d407e。
2. 0x006D3FBF 后 test eax,eax / je 0x6d3fcf / cmp eax,3 / jne 0x6d3ffb。0 走 0x6d3fcf，3 顺序下落，其他非零走 0x6d3ffb。
3. 0x006D3FF4 后 test eax,eax / je 0x6d4004 / cmp eax,3 / jne 0x6d4027。
4. 0x006D4020 后 test eax,eax / je 0x6d4030 / cmp eax,3 / jne 0x6d404e。
5. 0x006D4047 后 test eax,eax / je 0x6d4057 / cmp eax,3 / jne 0x6d407e。
6. 0x006D411A 后 cmp eax,1 / je 0x6d412f / cmp eax,3 / jne 0x6d457b。1 走 0x6d412f，3 顺序下落，其他值走 0x6d457b。

需要说明的是，脚本自动相邻窗口算法只把 0x006D3F73 test al,al 到 je 0x6d407e 计为 1 个相邻 cmp/jcc 对，因为多数分支在载入 eax 后隔了数条指令才做 test/cmp。正控分支数以人工复核实测指令序列为准，记为 6 组；原始自动计数 1 也保留在 evidence.json 中以便复算。

## 结论二：0x88731c 与 0x8872fc 在 0x6d4057..0x006d4069 真实互换

0x006d4050..0x006d4080 区间及扩展 0x006d4020..0x006d40b0 的逐条实测命中：

- 0x006D4057 mov ecx, dword ptr [0x88731c]
- 0x006D405D mov ebx, dword ptr [0x8872fc]
- 0x006D4063 mov dword ptr [0x88731c], ebx
- 0x006D4069 mov dword ptr [0x8872fc], ecx

ecx 先保存旧 [0x88731c]，ebx 保存旧 [0x8872fc]，随后各自写入对面槽位。存在两个中间寄存器 ecx 与 ebx，是成对互换，不是单向覆盖，也与 R510 cardC 所述 0x006d405d/63/69 三处写入点一致，另多出 0x006d4057 的源读取。callee 内另有相关读取 0x006D3FCF、0x006D3FE3、0x006D40FF、0x006D4110、0x006D45C2。

全 .text 字节预筛扫描四全局命中数：0x0088731c 13 处，0x00887324 24 处，0x008872fc 9 处，0x0088732c 0 处。

## 结论三：静态调用链

- 0x004f4480 的 E8 入站共 26 个，站点为 0x004C7B0E、0x0053B66B、0x0055D84F、0x0055D8F2、0x0055DBBE、0x0055E271、0x005F0AD2、0x006485D5、0x0064926A、0x00649440、0x00649848、0x006498E2、0x0064998A、0x006499EF、0x00649A72、0x00649AFA、0x00649B7D、0x00649C07、0x00683F9A、0x00685D9A、0x006863B9、0x0068655D、0x006DEF16、0x006DEF87、0x006E28BF、0x006E2937。
- 0x006d3d10 的 E8 入站只有 3 个，正是 0x004F44DF、0x004F44F4、0x004F4515，全部在 0x004f4480 函数体内。
- 两集合的直接交集为空，因为不存在同一 E8 站点同时调用两个目标。但静态包含链成立：26 个直接调用者到达 0x004f4480，后者再以第三参 0/1/2 三次直接调用 0x006d3d10。
- 更上游调用者在本次 lite 扫描中未能通过 int3/ret 边界可靠切分函数，caller_chain 启发式把每个入站站点本身当作边界入口，未再解析出上层 E8 调用者，这是静态证据的明确缺口。

## 正反控自测

正控实测非零：0x004f4480 指令数 95；三处 push 站点 3；esp+0x110 分支簇 6（自动相邻对 1）；E8 入站 0x006d3d10 为 3；E8 入站 0x004f4480 为 26。负控实测为零：错锚 0x006d3d11、0x006d3d12、0x6d3d10+deadbeef 的 E8 入站均为 0，锚点附近 deadbeef 模式为 0。

## 判定表

| 假设 | 支持 | 依据 |
| --- | --- | --- |
| H1 枚举分支 | 是 | 第三栈参 0/1/2/3 由 esp+0x110 载入 eax，六组 test/cmp 与 jcc 产生不同目的地，槽位从未被写入 |
| H2 透传或索引 | 否 | 不是单纯数组索引或单标志位；有多条不同控制流路径 |
| H3 交换对 | 是 | ecx 与 ebx 双暂存，跨写 0x88731c 与 0x8872fc，构成真实互换 |
| H4 静态不可判 | 部分支持 | 四全局落在 .data 未初始化尾部，26 个入站之上的调用者与运行期值静态不可判 |

## 静态结论与仍缺动态证据

R510 cardC 的三项主张均获独立静态确认：push 0/1/2 确为第三栈参；callee 从 esp+0x110 读取并形成 0/1/2/3 多目的地分支且不被覆盖；0x88731c 与 0x8872fc 经 ecx/ebx 真实互换。26 与 3 个入站构成包含式静态调用链，无双目标直调站点。

仍需 win-main 动态证据：各 arg3 取值下 0x0088731c 与 0x008872fc 交换前后的运行期值；26 个上游调用者中哪些在具体游戏场景真正执行；运行期 esp+0x110 是否始终保留压入常量。以上静态取证未修改 EXE、FACT_INDEX、check_disc.py 或任何判据，也未触碰 R14_COMMON、LEAD_LOCK、LEDGER、STATUS_BOARD、BOARD_ARCHIVE。
