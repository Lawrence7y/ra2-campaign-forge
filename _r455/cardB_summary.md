# S455-R455-B cardB_summary (hy4 executor, static only)

## 结论：H2（异源 / 布局等价）

0x7CF7BD **不是构造函数**，而是一次全局数组查找（lookup）：它返回数组中已存在元素的地址，函数体内对目标对象 **零写入**。因此 H1 的「构造并初始化 +0xC / +0x10」被实测否定；本路径只见读、无初始化证据，支持 H2。未升格运行期身份，未把数据等价升格为函数指针语义。

## 函数体实测（0x7CF7BD .. 0x7CF7E7，43 字节）

```
0x007CF7BD: a1 94 8b b7 00    mov eax, [0xb78b94]        ; 元素数量/计数
0x007CF7C2: 8d 0c 80          lea ecx, [eax+eax*4]       ; = count*5
0x007CF7C5: a1 98 8b b7 00    mov eax, [0xb78b98]        ; 数组基址(全局)
0x007CF7CA: 8d 0c 88          lea ecx, [eax+ecx*4]       ; = base + count*20  == 尾指针
0x007CF7CD: 3b c1            cmp eax, ecx               ; 循环: 遍历数组
0x007CF7CF: 73 14            jae 0x7cf7e5               ; 越界 -> eax=0 -> ret
0x007CF7D1: 8b 54 24 04       mov edx, [esp+4]           ; 查找键(入参)
0x007CF7D5: 2b 50 0c          sub edx, [eax+0xc]         ; 唯一一处 [+0xC] 访问 = READ
0x007CF7D8: 81 fa 00 00 10 00 cmp edx, 0x100000          ; 容差 1MB
0x007CF7DE: 72 07            jb 0x7cf7e7                ; 命中 -> ret eax=当前元素指针
0x007CF7E0: 83 c0 14          add eax, 0x14              ; 步进 20 字节/元素
0x007CF7E3: eb e8            jmp 0x7cf7cd
0x007CF7E5: 33 c0            xor eax, eax
0x007CF7E7: c3               ret
```

- 步长 0x14 = 20 字节/元素，[+0xC] 与 [+0x10] 均落在同一 20 字节对象内。
- 数组基址来自全局 [0xb78b98]，元素数来自全局 [0xb78b94]；0x7CF7BD 只在已有元素上做匹配与读取。

## 每条实测数字

| 项 | 实测 |
|---|---|
| 入口字节锚 (8B) a1 94 8b b7 00 8d 0c 80 全镜像命中 | 1 |
| 其中正确 VA=0x7CF7BD / 错锚 | 1 / 0 |
| 首 ret 位置 / 字节 | 0x7CF7E7 / c3 55 |
| 函数体长度（入口到首 ret 含 ret） | 43 字节 |
| 函数体内内存写指令数 | 0 |
| 函数体内 [+0xC] 访问 | 1 次，READ（0x7CF7D5），无写 |
| 函数体内 [+0x10] 访问 | 0 次 |
| 写锚 89 48 0c（mov [eax+C],ecx）体内命中 | 0（全镜像 54） |
| 写锚 89 40 10（mov [eax+10],eax）体内命中 | 0（全镜像 0） |
| 写锚 89 48 10（mov [eax+10],ecx）体内命中 | 0（全镜像 54） |
| 写锚 c7 40 .. imm32 体内命中 | 0 |
| 全镜像 E8 直接 call 到 0x7CF7BD 总数 | 3 |
| call 地址列表 | 0x7C93F9, 0x7D0F88, 0x7D108A |
| 三 E8 调用点 E8 锚命中 | 3/3（0x7C9406/0x7D0FD8/0x7D101C） |
| 正控：入口锚命中>=1 | PASS（1） |
| 反控：随机偏移 0xDEADBEEF（va2off=None, 读长 0）；伪模式 DE AD BE EF DE AD BE EF 全镜像命中 | 0 / PASS |

## 三调用点对象来源（背景复核，不重复 R454 结论）

- 0x7C9406：`call 0x7CF7BD` @0x7C93F9 -> `push eax` @0x7C9405 -> `call 0x7CF7E8`。对象直接取自 BD 返回 eax。
- 0x7D0FD8：`call 0x7CF7BD` @0x7D0F88 -> `mov [ebp+0xC], eax` @0x7D0F8E -> `push dword [ebp+0xC]` @0x7D0FD5 -> `call 0x7CF7E8`。
- 0x7D101C：复用同一 `mov [ebp+0xC], eax`（来自 0x7D0F88）-> `push dword [ebp+0xC]` @0x7D1019 -> `call 0x7CF7E8`。

三处传给 0x7CF7E8 的对象同源（均来自 0x7CF7BD 返回值），与 R454 一致；但 BD 返回的是查表命中的既有元素，非新建对象。

## 判定依据

调度卡区分观察：若 0x7CF7BD 内无任何对该对象内存写、仅计算/查找地址返回，则否定 H1 构造初始化，支持 H2。实测函数体内存写=0、写锚全为 0、[+0xC] 唯一访问为 READ、[+0x10] 零访问，完全落在 H2 分支。H1 被否定；证据足以区分，故不判 H3。

## 仍缺证据

- 第 3 个 BD 调用点 0x7D108A 的后续消费者未追（不在本轮三 E8 调用点范围内），故 0x7CF7BD 的全部下游用途未穷尽。
- +0xC / +0x10 的实际初始化位置（全局数组 [0xb78b98] 元素在别处写入，可能运行时外部填充）不在本路径，本轮未定位，静态无法给出写入点。
- 不做动态取证（未启动 gamemd.exe），不升格运行期对象身份；数组元素结构语义仅到「20 字节步长、[+0xC] 作查找键比较基准」为止，不额外推断函数指针语义。

## 产物

- 证据原文：_r455/cardB_evidence.txt
- 本摘要：_r455/cardB_summary.md
