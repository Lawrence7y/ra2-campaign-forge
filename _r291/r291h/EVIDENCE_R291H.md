# R291H 证据：共享基类 0x5d5b60 的 +0x28 源、七构造路径与 0xabfd70/0xabfdb0 写入方

轮次：R291H（第 291 轮第二次静态本体推进）
开局问题：R291G 已把 +0x28 对象写闭合到共享基类 0x5d5b60 的 0x5d5bba。本轮问两件事：
1. 六个游戏模式工厂传入 0x5d5b60 的第 4 栈参数究竟来自何处，能否静态定名为 C++ 类型；
2. 0x5d7ce0 前置循环读取的 0xabfd70 标志位与 0xabfdb0 计数由谁写入，元素是向量还是标量。
区分观察：
- 若工厂体内直接 call 0x5d5b60 且栈参数来自入口实参，则 H1 成立；若工厂体内无此调用而经派生构造中转，则原 H1 需修正。
- 若 0x5d7ce0 自身写入 0xabfd70/0xabfdb0，则两全局属同一初始化流程内部状态；若只有外部写入则为纯消费者。
- 若 0xabfdb0 有 inc dword ptr 形式访问，则它是标量计数，不是向量长度字段。

## 基准实测（主会话与 cardA/cardB 一致）

| 项 | 实测值 |
|---|---|
| gamemd.exe sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| ImageBase | 0x400000 |
| .text RVA / 文件偏移 | 0x1000 / 0x1000 |
| insn.tsv 指令数 | 1392706 |
| 全库 call 0x5d5b60 | 7 处 |
| 主会话 lead_recalc.py | 62 项检查全 PASS（EXIT=0） |
| cardA（hy4flash-free，task 1136） | 19/80 轮，438 行输出，自测 8/8 PASS |
| cardB（hy4flash-free，task 1137） | 18/80 轮，397 行输出，自测 6/6 PASS |

## 事实 1：卡面前提证伪 —— 工厂不直接调用共享基类

六个工厂 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 体内直接 call 0x5d5b60 为 0 条。它们先调用派生构造函数，再由派生构造函数调用共享基类。

全库 call 0x5d5b60 恰 7 处，均为构造函数体内：
| 调用点 | 所属构造 | 后续安装的虚表 |
|---|---|---|
| 0x5c0df3 | 0x5c0dd0 | 0x7ee184 |
| 0x5c6173 | 0x5c6150 | 0x7ee50c |
| 0x5ca653 | 0x5ca630 | 0x7ee6fc |
| 0x5cb3c3 | 0x5cb3a0 | 0x7ee814 |
| 0x5c5d03 | 0x5c5ce0 | 0x7ee424 |
| 0x5c1494 | 0x5c1470 | 0x7ee27c |
| 0x5c9403 | 0x5c93e0 | 0x7ee5f4 |

第 7 条路径（0x5c9403）为 R291E/F/G 六构造集合之外的新增构造，安装虚表 0x7ee5f4。其 RTTI 归属尚未核验，不得推断为已知六种游戏模式之一。

## 事实 2：+0x28 源操作数与栈深推算

共享基类 0x5d5b60 入口序列（capstone detail，Intel 语法）：
    0x5d5b60 8b442404  mov eax, dword ptr [esp + 4]
    0x5d5b64 83ec6c    sub esp, 0x6c
    0x5d5b67 53        push ebx
    0x5d5b68 55        push ebp
    0x5d5b69 56        push esi
    0x5d5b6a 8bf1      mov esi, ecx
    0x5d5b6c 57        push edi
    0x5d5b6d 33db      xor ebx, ebx
    0x5d5b6f 50        push eax
    0x5d5b91 e88a0b1e00 call 0x7b6720
    0x5d5b96 8b8c2484000000 mov ecx, dword ptr [esp + 0x84]
    0x5d5b9d 51        push ecx
    0x5d5ba1 e87a0b1e00 call 0x7b6720
    0x5d5ba6 8b842488000000 mov eax, dword ptr [esp + 0x88]
    0x5d5bad 8b942494000000 mov edx, dword ptr [esp + 0x94]
    0x5d5bba 895628    mov dword ptr [esi + 0x28], edx
栈深推算：入口 esp 为 0；sub 0x6c + 4 次保存寄存器 + 1 次 push eax = -0x80；第一次 call 的返回使 esp 复原；读 [esp+0x84] 对应入口 +0x04（实参 1）；push ecx 后 esp = -0x84，读 [esp+0x88] 对应入口 +0x04（实参 1 再取），读 [esp+0x94] 对应入口 +0x10（第 4 栈参数）。因此 +0x28 源为基类的第 4 栈参数，即入口 +0x10，与 R291G 结论一致但本轮给出完整栈深推导。

0x5d5bba 原始 7 字节：895628e8ceea1d（注意末字节 1d，R291G 摘要中的 895628e8ceea 是前 6 字节截断）。

## 事实 3：七构造的第 4 参数均来自入口实参，类型未定

cardA 逐条回溯六个工厂对应的构造：前五个构造的入参链为 mov edx,[esp+0x10]、mov eax,[esp+0x14]、mov ecx,[esp+0x18] 等入口槽，第六个 0x5c1470 使用 [esp+0xc]/[esp+0x14]/[esp+0x20]。全 7 条路径均未出现栈局部、全局地址或常量作为第 4 参数源。

裁决：原 H2（工厂计算或读全局写入）不成立；原 H1（源为调用者入口实参）经“工厂 → 派生构造 → 共享基类”一层中转后成立。C++ 类型无法从静态字节确定，7 行全部标注未定。

## 事实 4：0xabfd70 / 0xabfdb0 的引用与写入方

全文本扫描结果：
- 0xabfd70：33 条引用，其中 17 条为写（mov byte ptr [0xabfd70], reg/al/cl/dl）。
- 0xabfdb0：29 条引用，其中 17 条为写/增（mov dword ptr [0xabfdb0], reg 或 inc）。
- 错位地址 0xabfd71 / 0xabfdb1：0 条命中。

0x5d7ce0 自身既写也读：
    0x5d7cec mov al, byte ptr [0xabfd70]      ; 读重入守卫
    0x5d7cfd mov byte ptr [0xabfd70], cl      ; 置位
    0x5d7d1a cmp esi, dword ptr [0xabfdb0]    ; 循环边界
    0x5d7d22 call 0x5d5ac0                    ; 取容器
    0x5d7d27 mov eax, dword ptr [eax + 4]     ; 元素数组基址
    0x5d7d2a mov ecx, dword ptr [eax + esi*4] ; 取元素
    0x5d7d37 call dword ptr [edx]             ; 调元素槽 0
裁决 H1 成立：0xabfd70/0xabfdb0 属 0x5d7ce0 同一初始化流程内部状态，且 0x5d7ce0 是写入方之一。

关键订正：0xabfdb0 是标量计数而非向量。证据 0x5d7c14 为 inc dword ptr [0xabfdb0]；循环以 cmp esi, dword ptr [0xabfdb0] 为边界。cardB 报告中把 0xabfdb0 称为“向量长度”的一处表述不严谨，应以本证据为准：0xabfdb0 保存计数，元素实际存放在 0x5d5ac0 返回对象的 +4 数组指针中。

## 事实 5：六 Initializer 链复核（一致性检查，非新事实）

0x5d7ce0 内 call 0x5d7590 恰 6 处：0x5d7d5a/0x5d7d86/0x5d7db2/0x5d7dde/0x5d7e0a/0x5d7e36；对应虚表常量写点 0x5d7d45/0x5d7d6c/0x5d7d98/0x5d7dc4/0x5d7df0/0x5d7e1c。错误起点 0x5d7d00 起 0xc0 范围内仅 3 条 call 0x5d7590，不能对齐六常量。此批只作一致性检查，不作为新事实计入。

## 正反控汇总

- 正控：PE sha256/ImageBase/.text 映射一致；7 条 call 0x5d5b60 与 7 个虚表写点一致；+0x28 原始字节 895628e8ceea1d 与 capstone 一致；33/29 引用计数与错位 0 命中；六调用点/六常量 6/6 对齐；主会话 62/62 PASS；cardA 自测 8/8；cardB 自测 6/6。
- 反控：六工厂体内直接 call 0x5d5b60 为 0；错误起点 0x5d7d00 仅 3 条 call；错位地址 0xabfd71/0xabfdb1 零命中；0x5d5bba+1 错位 dword 不等于 0x1deacce8。

## 未取得 / 仍缺证据

1. 第 7 个构造 0x5c9403 所装虚表 0x7ee5f4 的 RTTI 归属与工厂来源未核验。
2. 第 4 栈参数的 C++ 静态类型不可由字节层确定，需结合调用者类型信息或 win-main 动态验证。
3. 0xabfd70/0xabfdb0 其余写站点（除 0x5d7ce0 外）的运行期语义未定；本轮只确认静态存在，不做运行时断言。

## 子代理用量

- 卡 1136 hy4flash-free/exec：实跑 19/80 轮，交付 cardA.py/cardA.txt（438 行），自测 8/8 PASS。
- 卡 1137 hy4flash-free/exec：实跑 18/80 轮，交付 cardB.py/cardB.txt（397 行），自测 6/6 PASS。
- 卡 1138 deepseek/audit：超过 8 分预算仍无 audit.txt 落盘，wait 进程已按精确 PID 终止，记为未交付；按 §2.12 规则 D 不采纳任何未经复算的审计结论，全部主张以主会话 lead_recalc.py 62/62 PASS 为准。

均为相对 1 分 wait 预算的 OVERTIME 提示，相对 80 轮申请未超时。
