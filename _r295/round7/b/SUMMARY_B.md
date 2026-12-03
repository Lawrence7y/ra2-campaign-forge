# R295F-B SUMMARY

## 裁决

H1 CONFIRMED（限定表述）：两个 callee 都把 shared esi 作为对象指针消费。该对象的 [0] 偏移字段被
0x7b5440 读取并作为以 NUL 结尾的字符串使用（repne scasb 求长后连同长度压栈传给 0x4a1de0）。
shared esi 不是裸 INI section/key 字符指针；INIClass 这一具体类型名未取得，禁止外推。

## 关键证据

- 0x526d90：shared esi 是 arg2=[esp+8]，在 0x526d9b 读入 ecx 后直送 0x7b5440；ret 0xc。
- 0x528c00：shared esi 是 arg1=[esp+4]，在 0x528c28 读入 ecx 后直送 0x7b5440；ret 0x10。
- 0x7b5440 仅 5 条指令：读 [ecx]，为空时改用全局 0x889f64，随后返回该指针。
- 两个 callee 内直接 E8 目标共 10 个，均为字符串/容器辅助函数；零 FF 间接调用；无 INI API。
- 符号表中两 callee 及全部直接 E8 目标均无命名符号；缺失仅记录为 not found。

## 实测数值

| 项 | 0x526d90 | 0x528c00 |
|---|---|---|
| 指令数 | 84 | 146 |
| 直接 E8 | 6 | 11 |
| FF 间接调用 | 0 | 0 |
| ret | ret 0xc | ret 0x10 |
| 全程序 E8 调用者 | 3 | 67 |

0x5d766b 属于 0x526d90 调用者集合；0x5d76a9 属于 0x528c00 调用者集合。

## 产物

- evidence_b.py：一次脚本完成 T1..T5，含正反控与自测
- result_b.txt：完整反汇编、ESP 深度表、E8 链、符号与调用者清单、裁决
- SUMMARY_B.md：本文件

数字均来自本次实测，可用 python3 _r295/round7/b/evidence_b.py 复算。
