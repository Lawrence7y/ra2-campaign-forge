# R398 主会话独立复算与裁决

日期：2026-12-06
对象：gamemd.exe 静态取证（R397 待办 1、2）

## 固定基准（主会话直接实测，字节优先）
- SHA256 ra2bench/gamemd.exe = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- ImageBase 0x400000；.text VA 0x401000 raw 0x1000 rsize 0x3e0000；.data VA 0x812000 raw 0x412000 rsize 0x6c000
- 10 个指定字节串全部命中（见 _r398/lead/lead_precheck.json）
- 3 个 E8 位移均解析到 0x7d06e8；raw e882720000 全 .text 仅 1 处（0x7c9461）
- raw 83e6f0 全 .text 共 5 处：0x7c94a7、0x7cffe5、0x7d0fee、0x7d1040、0x7d3391
- 符号表中以下 token 全部 0 命中：7c9430、7c945d、7c9461、7d1040、7d3391、7d06e8、b782c4、b782c8、ZZZ_NO_SUCH_398_A、ZZZ_NO_SUCH_398_B

## 裁决 1：0x7c9430 wrapper 的 [esp+4] 来源
skipdata 对齐从 0x7c9400 播种，逐指令实测（地址 字节 反汇编）：

    0x7c9430 ff35c482b700 push dword ptr [0xb782c4]
    0x7c9436 ff742408     push dword ptr [esp+8]
    0x7c943a e803000000   call 0x7c9442
    0x7c943f 59           pop ecx
    0x7c9440 59           pop ecx
    0x7c9441 c3           ret
    0x7c9442 837c2404e0   cmp dword ptr [esp+4], -0x20
    0x7c9447 7722         ja 0x7c946b
    0x7c9449 ff742404     push dword ptr [esp+4]
    0x7c944d e81c000000   call 0x7c946e
    0x7c9452 85c0         test eax, eax
    0x7c9454 59           pop ecx
    0x7c9455 7516         jne 0x7c946d
    0x7c9457 39442408     cmp dword ptr [esp+8], eax
    0x7c945b 7410         je 0x7c946d
    0x7c945d ff742404     push dword ptr [esp+4]
    0x7c9461 e882720000   call 0x7d06e8
    0x7c9466 85c0         test eax, eax
    0x7c9468 59           pop ecx

栈深复算（以 0x7c9430 入口 ESP 为 0）：
- 0x7c9430 push 后 -4；0x7c9436 push 后 -8。
- 0x7c943a 调用 0x7c9442；callee 在 0x7c943f/0x7c9440 两次 pop ecx 清掉两个参数，ret 后 ESP 回到入口值 0。
- 0x7c9449 push 后 -4；0x7c944d call；0x7c9454 pop ecx 后回到 0。
- 因此 0x7c945d 执行前 ESP = 入口 ESP，[esp+4] = 调用者入参槽 entry_ESP+4。

结论：裁决 H2（incoming-slot）。Card A 的字节/反汇编列表正确、栈深推导错误（把 0x7c943a 的两个 pop 误放在调用方路径）。0xb782c4 全局值仅经 0x7c9430 push 传给 0x7c9442 的 cmp，不进入 0x7c945d 的 thunk 实参。0x7c9436 的 push [esp+8] 同样读取调用者入参（此时 ESP=entry-4，[esp+8]=entry+4），供 0x7c9442 的 cmp [esp+4],-0x20 检查。

## 裁决 2：两处 and esi,0xfffffff0 的上游 esi 生产者
- 0x7d103d 83c60f add esi,0xf；紧随 0x7d1040 83e6f0 and esi,0xfffffff0
- 0x7d338e 83c60f add esi,0xf；紧随 0x7d3391 83e6f0 and esi,0xfffffff0
- 两处均先 test esi,esi；若为 0 则 push 1 / pop esi（置 1），再 add esi,0xf，再 and esi,0xfffffff0。
- 这是典型“向上取整到 16 字节边界，0 特殊映射到 16”的模式；两处指令序列一致，但窗口内更早来源不同（0x7d0f41 pop esi vs 0x7d329e inc esi），且都不引用全局 VA。

结论：按卡片定义的 H1（相同上游指令模式 add esi,0xf）成立；但更精确的说法是“相同的 16 字节对齐局部 idiom”，而非同一全局生产者。Card B 的字节和指令序列经主会话抽样复算一致。

## 给 FACT_INDEX 的事实项建议（待走版本目录+指针+门禁流程，未在本轮写入）
- 新事实项候选：0x7c9430 wrapper 采用 cdecl 平衡调用 0x7c9442；0x7c945d 传入 thunk 0x7d06e8 的实参是调用者入参（entry_ESP+4），不是 0xb782c4 全局副本。
- 新事实项候选：0x7d1040/0x7d3391 两处 add esi,0xf + and esi,0xfffffff0 为相同的 16 字节向上对齐模式，前置 test esi,esi 将 0 映射为 16。

## 控制
- 未启动 gamemd.exe；未对 .text 整段开 detail=True；无运行期值推断。
- 所有 VA→文件偏移往返校验通过。
- 所有字节数字先实测再写入；无预估。
