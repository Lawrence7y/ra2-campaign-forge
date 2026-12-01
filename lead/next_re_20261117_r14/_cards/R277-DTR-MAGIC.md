# R277-DTR-MAGIC — 独立复核 .detour 记录头的魔数/布局/入口可达性

## 背景（主会话已取得、你要独立复算，不要照抄）

gamemd.exe 的 .detour 节（VA 0x793000 raw 0x497000 vsz 0x2718）开头 0x40 字节是 16 个 dword：
0x40 / 0x727444 / 0x25c0 / 0x25c0 / 0x40f0e0 / 0x140 / 0 / 0 / 0x3e1000 / 0x608 / 0x793000 / 0x108 / 0 / 0 / 0 / 0

主会话主张（待你独立验证，逐条给 CONFIRM/REFUTE + 你自己的地址与字节）：

C1 第二个 dword 0x727444 不是校验和，而是 ASCII 魔数，字节序列 44 74 72 00 即 "Dtr" 加 NUL。验证方法：读 .detour 起始 8 字节原始字节，按小端解释与按 ASCII 解释各给一次。

C2 该魔数被 xyr.dll 与 xwis.dll 的读取器用即时数比较。xyr.dll 里出现两次：文件偏移 0x24e83 与 0x250fd 附近，形如 81 7x 04 44 74 72 00（cmp dword ptr [reg+4], imm32）。你要给出两处完整指令字节与反汇编文本。xwis.dll 对应两处也给出。

C3 记录头布局：dword0 = 头长度（读取器要求 >= 0x40 否则拒绝），dword1 = 魔数，dword2 = 条目数组起点偏移，dword3 = 条目数组终点偏移。依据是 xyr.dll 0x10025c80 函数的循环：它把 rec+dword2 与 rec+dword3 当循环上下界，每条目步长取条目首 dword，并在条目 +8 处比较 16 字节 GUID。请给出这段循环的反汇编与你的读法。

C4 两个宿主的 dword2 与 dword3 都等于 0x25c0（相等），所以条目数组为空，读取器走拒绝分支并只调用 SetLastError(0xc0)，零副作用返回；因此更深一层的 0x10026000（其中调用 VirtualProtect 两次）在本镜像上不可达。

C5 GUID 模板常量在 xyr.dll 与 xwis.dll 各出现一次，16 字节相同，紧接着 16 字节填充后是 ASCII 串 .detour。xyr.dll 里该常量实际地址是 0x1003f3c8（文件偏移 0x3dfc8），串地址 0x1003f3e8。

C6 可达性：xyr.dll 0x1000bb90（形如 cmp dword ptr [ebp+0xc],1 / jne / call 0x10025fc0 / call 0x1000ba80 / mov al,1 / ret 0xc 的函数）在全镜像中既无 call rel32 命中、也无任何 dword 等于 0x1000bb90 的位置，因此该 .detour 消费链在 xyr.dll 内静态不可达。请独立复扫确认或否证（给出你的扫描方式与命中数）。

## 交付要求

- 只用 t628 本机只读命令（python3 + capstone/pefile），不要写盘到 _r277 之外的目录，不要修改任何已有文件。
- 一条命令输出全部证据：不许把一个事实拆成多条单点命令。
- 结果写成纯文本，每条给 CONFIRM/REFUTE/无法判定 + 关键字节 + 地址。
- 卡面不得出现反引号。禁止修改四件套、FACT_INDEX、门禁脚本。
- 不要追查 harness/server.py/re_guardian.py/re-tool 源码，不要做元审计。
