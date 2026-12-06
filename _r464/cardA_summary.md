# S464-R464-A cardA_summary.md

## EXE 实测
- 长度 4825360；SHA-256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（匹配期望）。
- ImageBase 0x400000；.text VA 0x401000 raw 0x1000 size 0x3e0000；.rdata VA 0x7e1000 raw 0x3e1000 size 0x31000。

## 结论：H2（栈参数派生的全局数组索引），H1 排除，H3 不适用
0x7cde2b 的 esi 不是对象虚表派生成员，而是函数 0x7cdd5a 栈参数经算术派生的字节偏移：
- 0x7cdd66 mov edi,[ebp+8]（栈参数）；
- 0x7cddac lea esi,[edi+edi*2]；0x7cddb6 shl esi,2，故 esi=edi*12；
- 最近 esi 定义点为 0x7cddb6；到 0x7cde2b 之间 esi 写数量=0，控制流无覆盖；
- 窗口内无 [reg+imm] 对象/虚表读取流入 esi；0x7cdb72 的 mov esi,[eax*4+0x87c484] 属另一函数 0x7cdb14。

字段语义：0x87c484 是 .data/BSS 全局数组基址，esi=index*12 是元素偏移，步长 0xc（0x7cddac + 0x7cddb6 的 ×12；兄弟循环 0x7cdcc a add edi,0xc / 0x7cdd08 cmp edi,0x87c4c0）。0x87c484（元素 +0）与 0x87c488（元素 +4）为同一 12 字节元素的相邻字段：
- 0x7cddf7 mov [esi+0x87c484],eax（eax 来自 0x7d4bf0 返回）；
- 0x7cde2b call dword ptr [esi+0x87c488]（无显式实参，随后 test eax,eax）；
- 0x7cde3b mov [esi+0x87c484],eax（eax=[ebp+8]，即 0x7cddc1 保存的旧 +0 值，调用成功时回滚）；失败分支 0x7cde6a 重读该字段。
三处共用同一 esi，故相邻写与调用属于同一数组元素生命周期，不是别名巧合。

## 交叉引用与反控（全镜像实测）
- ff9688c48700（call [esi+0x87c488]）：1 处 @0x7cde2b。
- 写模板 898684c48700：2 处 @0x7cddf7、@0x7cde3b。
- 错锚 0x7cde2c（9688c4870085）：1 处 @0x7cde2c；随机锚 0x7cde2a（00ff9688c487）：1 处 @0x7cde2a；deadbeef：0 处。

## 支持/反对/边界
- 支持 H2：栈参数 → 数值派生 → 全局数组索引；最近定义点无歧义；call 指令本身按函数指针调用相邻槽。
- 反对 H1：无对象/虚表读取进入目标 esi；0x87c488 为全局基址+偏移+4，不是对象+大偏移。
- 反对 H3：单函数内线性无覆盖。
- 仍缺：0x87c488 槽运行期目标 VA 与函数名；+0 字段的确切类型。禁止把数据等价升格为函数指针语义。

## 轮次记录
实际 Bash 轮次：8（含最终校验轮）；申请 80；失败或修正轮：3；OVERTIME=否；无本卡启动的后台/孤儿进程。
