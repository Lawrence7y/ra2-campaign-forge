# S505-R505-A 取证总结

## 任务范围

本轮只做 t628 本机静态取证，未启动 gamemd.exe，未做动态注入。全部数字来自一次性脚本 forensic.py 的实测输出，未手工假定。

- 输入：ra2bench/gamemd.exe，大小 4825360 字节，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- ImageBase：0x400000
- 分析区间：0x4aed70 至 0x4af2a0，使用 detail 反汇编，共 379 条指令、42 个基本块、21 个直接分支、2 个间接调用。
- 整段 .text 的 0x7c8e17 交叉引用扫描使用 64KB 分块 disasm_lite，得到 2532 处调用引用。

## 锚点与负控

工作项指定的 11 个字节锚点全部命中（11/11）：0x4aedb3、0x4aef52、0x4aef59、0x4aef5e、0x4aef7c、0x4aefbc、0x4aefca、0x4aefee、0x4af26e、0x4af277、0x4af27b。

负控结果全部为零：错锚 +1/+2 命中 0 次，deadbeef 在目标区间 0 次，在锚点上下文窗口 0 次，在整文件 0 次。

## 四写者来源表

| 写者地址 | 指令 | 源寄存器 | 最近定义 | 到 0x4af26e 可达 | 判空控制 | 块号 |
|---|---|---|---|---|---|---|
| 0x4aef7c | mov [esp+0x14],eax | eax | 0x4aef71 call 0x69e740 | 是 | 否 | 14 |
| 0x4aefbc | mov [esp+0x14],esi | esi | 0x4aef5e mov esi,eax，eax 来自 0x4aef59 call 0x7c8e17 | 是 | 否 | 15 |
| 0x4aefca | mov dword [esp+0x14],0 | 无 | 立即数 0 | 是 | 是，0x4aef65 je 0x4aefc6 | 18 |
| 0x4aefee | mov dword [esp+0x14],0 | 无 | 立即数 0 | 是 | 是，0x4aef22 je 0x4aefd4 | 20 |

五个可达写者（含 0x4aefc0 的 esi 恢复）全部能到达 0x4af26e，实测写者可达数为 5。

## eax 链与 esi 链的关键发现

0x4aef7c 的 eax 最近定义并非 0x4aef59 的 0x7c8e17 调用返回，而是 0x4aef71 的 call 0x69e740 返回值。该调用位于 0x4aef5e mov esi,eax 之后，与 0x7c8e17 返回对象不同源。

完整链条：

- eax 链：0x4aedb3 mov eax,[ebx] 起始，经过 0x4aef28 mov eax,[esp+0xd4]、0x4aef37 call 0x69e7e0、0x4aef52 mov eax,[eax+0xc]、0x4aef55 mov [esp+0x3c],eax、0x4aef59 call 0x7c8e17、0x4aef71 call 0x69e740，最后写入 0x4aef7c。0x4aef80 的重写发生在写点之后，不影响写点。
- esi 链：0x4aed80 mov esi,edx 起始，中间有 0x4aee60、0x4aeead、0x4aeecc、0x4aef11 等定义，关键构造是 0x4aef5e mov esi,eax，使 esi 取得 0x7c8e17 调用返回值。其后直到 0x4aefbc 没有新的 esi 写定义；0x4aefc0 和 0x4aefc6 的 mov esi,[esp+0x50] 发生在写点之后，属于恢复路径。

支配关系：0x4aef59 调用支配 0x4aef5e、0x4aef7c、0x4aefbc、0x4aefca（均为 true），但不支配 0x4aefee（false）。

## 虚表证据

区间内发现两处固定虚表首槽写入，均在块 14，目标都是 esi 对象：

- 0x4aef92 mov dword ptr [esi],0x7e2104
- 0x4aefb6 mov dword ptr [esi],0x7e2070

这两处写入目标为 0x7c8e17 返回的 esi 对象，不是 0x4aef7c 写入的 eax 对象。因此 esi 对象有静态可见的虚表常数，eax 对象在本函数内没有对应的虚表首槽写入。符号化类名需 win-main 运行期证据。

## 写 0 分支与虚调用跳过

两个写 0 站点均受上游判空控制：

- 0x4aefca：0x4aef63 test esi,esi 后 0x4aef65 je 0x4aefc6，进入块 17 再到块 18 写 0。该站点支配链上有 7 个条件跳转。
- 0x4aefee：由 0x4aef22 je 0x4aefd4 引入块 19 再到块 20 写 0。该站点支配链上有 6 个条件跳转，且 0x4aef59 调用不支配此站点。

两条写 0 路径最终都汇合到 0x4af26e mov ecx,[esp+0x14]，随后 0x4af273 test ecx,ecx 与 0x4af275 je 0x4af27d 在 ecx 为零时跳过 0x4af277 mov eax,[ecx] 和 0x4af27b call [eax] 的虚调用。

## 假设判定

判定结果：H2_different_objects 成立。

- H1 同源单对象：不成立。0x4aef7c 的 eax 来自 0x4aef71 call 0x69e740，与 0x4aef59 call 0x7c8e17 的 esi 返回值不同源。
- H2 不同对象选择：成立。eax 链沿 ebx 字段与 0x69e740 返回形成新对象；esi 链来自 0x7c8e17 返回且具有固定虚表写入 0x7e2104 和 0x7e2070；两个写 0 分支为受判空控制的另一条条件路径，静态不唯一。
- H3 参数透传：不成立。esi 由函数内调用返回构造，不是入参对象直接透传。
- H4 静态不可判定：不成立。两个非零写者可由不同调用源静态区分；esi 对象有可见虚表常数写入。

## 正反控自测

正控三项均非零：写者可达数 5、非零写者定义链长度 30、条件分支数 18。负控全部为零：错锚 +1/+2 命中 0、deadbeef 区间命中 0、锚点窗口命中 0。

## 仍缺证据（交 win-main）

- 0x7c8e17 内部分配与对象构造需要动态跟踪。
- ebx 派生的 eax 链与 0x7c8e17 返回的 esi 之间的运行期对象别名无法静态闭合。
- 0x4af27b 虚调用落点取决于 0x4af26e 处 [esp+0x14] 对象的运行期虚表槽。
- 虚表常数 0x7e2104 和 0x7e2070 的符号化类名需要运行期类型证据。

## 产物

产物均在 _r505/cardA/：forensic.py、evidence.json、summary.md、raw_results.json、run_stdout.txt。未修改 EXE、FACT_INDEX、check_disc.py 或任何判据。
