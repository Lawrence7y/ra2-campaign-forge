# S436-R436-A 0x47ADA0 紧邻调用对 ecx/全局槽的静态影响取证

- 实际轮次: 4
- OVERTIME: 0

========================================================================
S436-R436-A 静态取证（单次运行 / 全部证据）
========================================================================
EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
SHA256 实测: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256 期望: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256 一致: YES

## 1. 函数边界
入口 VA: 0x0047ADA0  首字节: a1
真实出口 VA: 0x0047ADB0  指令: ret  size=1
区间长度: 0x11 (17 bytes)
依据: 从 0x0047ADA0 线性反汇编，首条 ret/int3/hlt 落在 0x0047ADB0

## 2. 完整反汇编（入口 -> 出口）
0x0047ADA0: a114e48900           mov      eax, dword ptr [0x89e414]
0x0047ADA5: 890d14e48900         mov      dword ptr [0x89e414], ecx
0x0047ADAB: a318e48900           mov      dword ptr [0x89e418], eax
0x0047ADB0: c3                   ret      

## 3. 写 ecx 指令 / 保存恢复 / 抽象轨迹
(区间内无任何 ecx 写 / push / pop 事件)
抽象轨迹（仅 ecx 值变化）:
  (无变化)
分支指令数: 0
出口 ecx 抽象值: ENTRY@0x47ADA0

## 4. 对 0x89e414 / 0x89e418 / 0x7e1668 的读写指令
0x0047ADA0: slot=0x0089E414 [R] mov eax, dword ptr [0x89e414]
0x0047ADA5: slot=0x0089E414 [W] mov dword ptr [0x89e414], ecx
0x0047ADAB: slot=0x0089E418 [W] mov dword ptr [0x89e418], eax

## 5. 0x4A837A / 0x4A837F 的 E8 / rel32 / 目标
0x004A837A: bytes=e8212afdffe83c27
  E8 rel32=-185823 (0xFFFD2A21) -> target 0x0047ADA0
0x004A837F: bytes=e83c27fdff8b5c24
  E8 rel32=-186564 (0xFFFD273C) -> target 0x0047AAC0

## 6. 0x47AAC0 入口前 0x20 字节 (0x47AAA0..0x47AAC0)
raw(32): b80100000081c448010000c3909090908b44240450e8b674fbffc20400909090
模式 14e48900 命中: (无)
模式 a114e48900 命中: (无)

## 7. 正反控
正控A: 0x0047ADA0 首字节=a1，期望 a1 -> PASS
正控B: 0x4A837A rel32=-185823，期望 -185823 -> PASS
反控: 0x47ADA1 bytes=14e48900890d14e4 -> 首条 adc al, 0xe4; mov eax,[0x89e414]=False -> PASS

## 8. H1/H2/H3 判定
判定: H1
理由: 0x47ADA0 从入口到 ret 全程无 ecx 写 / push / pop，出口 ecx 保持入口值
统计: WRITE=0, RESTORE(pop)=0, SAVE(push)=0, 分支=0
出口 ecx 抽象值: ENTRY@0x47ADA0

仍缺证据:
- 0x4A837F 清表调用的 this 取值语义（本卡仅证 0x47ADA0 是否写 ecx，不解调用约定）
- 全局槽突变与清表动作之间的因果方向，静态不可判，需动态断点
- 线性出口按 ret/int3 最近边界取；若区内有未展开跳转表，出口可能非唯一

========================================================================
证据已同步写入: /home/t628/projects/ra2-campaign-forge/_r436/S436-R436-A/EVIDENCE.md
