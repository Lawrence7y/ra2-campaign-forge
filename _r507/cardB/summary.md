# S507-R507-B 取证结论

## 基本锚点

- EXE: ra2bench/gamemd.exe, size 4825360, ImageBase 0x00400000, 5 节。
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 0x4b6c30 入口字节 16 字节来自实测；0x8872fc 字节 fc728800，0x88732c 字节 2c738800。
- 负控：错锚 +1、+2 与 deadbeef 字面命中均为 0。
- 正控：ecx 站点 4、ebx 站点 5、0x7e2104/0x7e2070 首槽写各 5，均非零。

## 函数边界说明

对 0x4b6c30 自入口起以 detail 解码 23235 条指令，覆盖至 0x004c8114（128 KB 上限），期间出现大量 ret 分支而无连续 int3 边界，说明该地址段包含多个并列子例程。所有九个目标站点与全部首槽写均落在 0x004b6c30 至 0x004b8f5f 窗口内，故以该窗口作为本卡的观察域。全段 .text 扫描使用 64KB disasm_lite，detail 仅用于函数体和命中地址。

## 九站点来源表

| 站点 | 寄存器 | 所在基本块 | 最近定义 | 来源类别 |
| --- | --- | --- | --- | --- |
| 0x004b85eb | ecx | 0x004b8556-0x004b85fd | 0x004b85c9 mov ecx,[0x88730c] | global_88730c |
| 0x004b8984 | ecx | 0x004b894b-0x004b8989 | 0x004b897e mov ecx,[0x88730c] | global_88730c |
| 0x004b89f5 | ecx | 0x004b8989-0x004b8a07 | 0x004b89ef mov ecx,[0x88730c] | global_88730c |
| 0x004b8e1b | ecx | 0x004b8d75-0x004b8e65 | 0x004b8de1 mov ecx,[0x88730c] | global_88730c |
| 0x004b7741 | ebx | 0x004b76c3-0x004b7759 | 块内无定义 | modified_or_clobbered |
| 0x004b865f | ebx | 0x004b85fd-0x004b8671 | 块内无定义 | modified_or_clobbered |
| 0x004b8b5c | ebx | 0x004b8aea-0x004b8b66 | 块内无定义 | modified_or_clobbered |
| 0x004b8d66 | ebx | 0x004b8cf1-0x004b8d75 | 0x004b8d26 xor ebx,ebx | modified_or_clobbered |
| 0x004b8f55 | ebx | 0x004b8ed1-0x004b8f5f | 块内无定义 | modified_or_clobbered |

四个 ecx 站点的最近定义均为 mov ecx,dword ptr [0x88730c]，可归一到同一全局槽。五个 ebx 站点无一追到 0x88730c：四个在基本块内没有定义（入口前或调用破坏），一个是 xor ebx,ebx 清零。按静态可达定义，两族不同源。

## 虚表写槽位表

- 宽口径：在 0x4b6c30 观察域内，写入 0x7e**** 立即数的 mov [mem],imm 共 73 处；c7 06 形式写 esi 相关槽共 43 处。
- 卡面关心的两个 immediates 成对出现：0x7e2104 与 0x7e2070 各 5 次，共 10 条，均在对象首槽 esi+0，写入字节形态 c70604217e00 / c70670207e00。

| 写 0x7e2104 | 写 0x7e2070 | 对象槽 |
| --- | --- | --- |
| 0x004b6dd0 | 0x004b6de2 | esi+0 |
| 0x004b7a09 | 0x004b7a1b | esi+0 |
| 0x004b8120 | 0x004b813d | esi+0 |
| 0x004b819f | 0x004b81bc | esi+0 |
| 0x004b830e | 0x004b832b | esi+0 |

这些写入目标寄存器是 esi，而不是四个 ecx 全局槽对象或五个 ebx 站点对象，因此不能判为同源。esi 的最近定义在当前块内未收敛，属于运行期传入对象或跨块来源，已列入待 win-main 证据。

卡面所称 14 处与实测 73 处宽口径、10 处严格配对口径不一致：实测数字已分别列出，未为了贴合 14 而裁剪判据。

## 两模式分开建账

| 槽 | 期望字节 | 全文件命中 | 0x6d3d10 内绝对内存引用 |
| --- | --- | --- | --- |
| 0x008872fc 正确模式 | fc728800 | 31 | 7 |
| 0x0088732c 错锚 | 2c738800 | 16 | 0 |

0x6d3d10 内对 0x8872fc 的指令地址为 0x006d3fe3、0x006d405d、0x006d4069、0x006d40ff、0x006d4110、0x006d45c2、0x006d5f36；其中 0x006d4069 为 mov [0x8872fc],ecx 写，其余为读取。0x88732c 在函数体内无任何绝对地址读写。错锚 16 次是纯字节模式命中，不能当作正确模式计数。两种口径差异来自字节搜索包含数据、重定位、立即数和指令编码，而 disasm 引用只计解码后的绝对内存操作数。

## 0x6d3d10 上层调度者

全 .text 64KB 分块 disasm_lite 扫描得到 3 个 E8 直接调用站点：0x004f44df、0x004f44f4、0x004f4515。三者最近函数入口候选均为 0x004f4480，计数 3。上层调度者判为 0x004f4480。

## 判定

- H1 单对象族：不成立。四个 ecx 同源全局 0x88730c，五个 ebx 不同源，首槽写目标是 esi 对象。
- H2 多对象族：成立。ecx 全局族、ebx 栈或调用破坏族、esi 虚表写族至少三类。
- H3 状态机切换：部分成立。0x8872fc 与 0x88732c 计数已分开，0x6d3d10 仅交换正确槽；运行期互斥性尚不能静态确认。
- H4 静态不可判定：局部成立，仅限运行期对象身份和间接调用落点。

综合判定：H2 为主，H3 为辅，H4 限定在运行期对象身份与间接调用落点。

## 仍缺证据给 win-main

- 运行期 ecx、ebx、esi 的实际对象身份，需要启动进程后取样确认。
- 间接调用和虚调用落点，需要运行期追踪。
- 0x8872fc 与 0x88732c 是否互斥，需要动态读槽时间序列。

## 产物

- forensic.py：单遍主取证脚本，输出 raw_results.json。
- supplemental.py：有界补充脚本，输出 supplemental_results.json。
- raw_results.json、supplemental_results.json：实测原始数据。
- evidence.json：汇总证据。
- summary.md：本文件。

未修改 EXE、FACT_INDEX、check_disc.py 或任何判据；未启动 gamemd.exe；未动态注入。
