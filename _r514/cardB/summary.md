# S514-R514-B 取证摘要

## 执行范围

- 角色：R17 executor，家族 hy4。
- 仅做 t628 本机静态取证，未启动 gamemd.exe，未做动态注入。
- 单一取证脚本 forensic.py 生成 raw_results.json 与 forensic_stdout.txt；evidence.json 和本摘要只从最终 raw_results.json 派生。
- 目标 SHA256：73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，大小 4825360，ImageBase 0x400000。

## 1. 锚点与负控

六个锚点均映射到合法节区：0x6d407e、0x6d4b48、0x6d4556、0x6d455c、0x6d455e 位于 .text，0x887314 位于 .data。全部入口字节与卡面描述一致。错锚加 1、错锚加 2 与 deadbeef 三项负控均为 0。

## 2. 七处栈槽读取

| 地址 | 栈槽 | 指令 | 用途类别 | 结论 |
|---|---|---|---|---|
| 0x6d407e | esp+0x108 | mov ebx, dword ptr [esp + 0x108] | direct_consumed | 隐式首参装入 ebx，后续参与调用参数链 |
| 0x6d411a | esp+0x110 | mov eax, dword ptr [esp + 0x110] | cmp_test,mov_or_addrcalc | 第三栈参，随后 cmp eax,1 与 cmp eax,3，模式选择 |
| 0x6d445d | esp+0x10c | mov esi, dword ptr [esp + 0x10c] | push_param | 门控字节装入 esi，0x6d446e push esi |
| 0x6d4565 | esp+0x108 | mov ebx, dword ptr [esp + 0x108] | direct_consumed | 写全局后重装隐式首参 |
| 0x6d457b | esp+0x110 | mov edi, dword ptr [esp + 0x110] | cmp_test | 第三栈参重读，0x6d45a0 cmp edi,1 |
| 0x6d4758 | esp+0x108 | mov ebx, dword ptr [esp + 0x108] | direct_consumed | 后段分支重装隐式首参 |
| 0x6d490b | esp+0x108 | mov ebx, dword ptr [esp + 0x108] | direct_consumed | 函数尾段重装隐式首参 |

交叉表：esp+0x108 四处 direct_consumed；esp+0x110 两处 cmp_test、一处 mov_or_addrcalc；esp+0x10c 一处 push_param。用途类别共 4 类，足以区分三类栈参分工：隐式首参、第三参模式选择、门控字节调用参数。

## 3. 0x6d4b48 合流分析

0x6d4b48 字节为 ret 0xc，是默认路径的首个 ret。详细反汇编的 0x6d3f7c 至 0x6d4d00 函数体中，直接跳向 0x6d4b48 的分支数为 0，落入该地址的 fall-through 前驱也为 0。函数体共有 61 处条件分支，但没有任何一条以 0x6d4b48 为直接目标。因此不能静态确认默认路径与六组模式分支在 0x6d4b48 合流；本轮按证据如实判定 H2 不成立。

## 4. 0x887314 初始化链与调用目标

- 0x887314 位于 .data，文件偏移 0x487314，静止字节 8c000e000f050000，按 dword 读取为 0xe008c。
- .text 按 64KB 分块 disasm_lite 线性扫描后逐命中 detail 解码，共 571 处精确引用，其中读 561、写 10。
- 关键体内写点：0x6d456c，字节 a314738800，指令 mov dword ptr [0x887314], eax，来源寄存器 eax，函数入口 0x6d4146。说明该全局在运行期由寄存器写入，而不是静态立即数初始化。
- 未找到写入值落在可执行段、可作为对象地址与 vtable 候选的静态链；vtable_candidates 为 0。
- 0x6d4556 mov ecx,[0x887314]、0x6d455c mov edx,[ecx]、0x6d455e call [edx+0x60] 构成运行期对象到 vtable 再到 +0x60 槽的间接调用。静态上只能确定调用形态，不能确定函数指针数值；需要 win-main 在初始化后读取 0x887314 指向的对象、其 vtable 与 +0x60 槽。

## 5. 正反控与判定表

正控：7 处栈读取、4 类用途、571 处全局引用、6 个锚点命中，共 4 项正控通过。合流分支数为 0，该项正控不通过，正是 H2 的排除证据。负控：错锚加 1 为 0、错锚加 2 为 0、deadbeef 映射为 0，三项全通过。

| 假设 | 支持 | 依据 |
|---|---|---|
| H1 栈参分工 | 是 | 7 处读取覆盖 4 类用途，三种栈槽角色可区分 |
| H2 模式合流 | 否 | 0x6d4b48 无直接入边、无 fall-through 前驱，未确认共同 ret |
| H3 .data 初始化可追 | 否 | 写点来自寄存器，未解析出可执行段 vtable 候选与 +0x60 槽 |
| H4 静态不可判 | 是 | 运行期间接初始化，需 win-main 动态证据 |

## 6. 仍缺的动态证据

1. 初始化完成后读取 0x887314 保存的对象指针。
2. 读取该对象首字段 vtable 与 vtable + 0x60 的函数指针。
3. 动态确认六组模式分支最终是否到达 0x6d4b48 或其它共同 ret。

## 产物

- forensic.py
- raw_results.json
- forensic_stdout.txt
- evidence.json
- summary.md
