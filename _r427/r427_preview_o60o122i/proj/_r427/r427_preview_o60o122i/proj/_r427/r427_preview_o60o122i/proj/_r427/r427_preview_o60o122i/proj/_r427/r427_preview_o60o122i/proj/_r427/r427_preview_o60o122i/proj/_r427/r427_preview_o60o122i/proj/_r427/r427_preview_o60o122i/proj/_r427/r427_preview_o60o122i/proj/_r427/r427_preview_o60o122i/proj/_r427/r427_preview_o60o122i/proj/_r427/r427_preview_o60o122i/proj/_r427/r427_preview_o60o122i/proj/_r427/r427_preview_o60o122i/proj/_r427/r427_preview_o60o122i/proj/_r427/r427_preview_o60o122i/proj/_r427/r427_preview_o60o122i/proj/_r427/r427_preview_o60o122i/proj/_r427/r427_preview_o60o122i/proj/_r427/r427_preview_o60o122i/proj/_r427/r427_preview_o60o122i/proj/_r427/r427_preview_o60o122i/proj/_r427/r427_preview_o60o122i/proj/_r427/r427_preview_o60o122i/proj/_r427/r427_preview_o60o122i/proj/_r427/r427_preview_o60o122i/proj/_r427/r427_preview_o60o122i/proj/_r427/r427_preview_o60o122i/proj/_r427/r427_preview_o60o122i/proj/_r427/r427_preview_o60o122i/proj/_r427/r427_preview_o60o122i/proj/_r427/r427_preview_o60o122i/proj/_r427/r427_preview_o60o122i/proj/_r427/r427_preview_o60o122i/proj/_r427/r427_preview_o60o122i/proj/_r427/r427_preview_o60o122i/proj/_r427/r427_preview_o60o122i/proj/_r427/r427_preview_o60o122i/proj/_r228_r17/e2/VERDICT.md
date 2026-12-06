# R228 e2 · VERDICT（十进制转换链 + 扫描器定体）

工作目录：/home/t628/projects/ra2-campaign-forge
目标：ra2bench/gamemd.exe，PE32，ImageBase 0x400000，.text VA 0x401000 raw 0x1000 rawsz 0x3e0000。
文件 SHA256：73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（4825360 B）。
方法：lib_r228 的 cfg/extent（disasm_lite，detail=False）+ build_endmap 流式 E8 扫描；仅对命中地址用 one() 开 detail。全程未运行 gamemd.exe，未对 .text 整段开 detail=True。

## 结论汇总表

| 项 | 入口 | 条数 | 区间 | ret | call | 全局引用 |
|---|---|---|---|---|---|---|
| F1 十进制包装 | 0x7d468c | 18 | [0x7d468c, 0x7d46b9) | 1 @ 0x7d46b8 | 1 @ 0x7d46ac -> 0x7d46b9 | 无 |
| F2 核心转换 | 0x7d46b9 | 47 | [0x7d46b9, 0x7d4715) | 1 @ 0x7d4714 | 0 | 无 |
| F3 集合扫描器A | 0x7d6cf0 | 32 | [0x7d6cf0, 0x7d6d2a) | 1 @ 0x7d6d29 | 0 | 无 |
| F4 集合扫描器B | 0x7cd790 | 35 | [0x7cd790, 0x7cd7ce) | 1 @ 7cd7cd | 0 | 无 |

主会话初值核验：18 条 / [0x7d468c,0x7d46b9) / 1 ret 0x7d46b8 —— 独立复算完全一致。

## 1. F1 0x7d468c 定体

栈参槽访问（读次数 / 读点）：
- [ebp+8]：2 次访问，均读 —— 0x7d4695 cmp，0x7d46a9 push（待转换值/有符号量）。
- [ebp+0xc]：2 次访问 —— 0x7d46a6 push，0x7d46b1 mov eax（已写入的输出缓冲区指针，函数返回该值）。
- [ebp+0x10]：2 次访问 —— 0x7d468f cmp，0x7d46a3 push（基数）。
- [ebp+0x14]：0 次访问。
- [ebp+0x18]：0 次访问。

调用点 0x7d46ac call 0x7d46b9，参数按 push 顺序还原（最后一个 push = cdecl 第一参）：
- 公共尾三段：push [ebp+0x10]（base）、push [ebp+0xc]（outbuf）、push [ebp+8]（value）。
- 特殊分支（base==0xa 且 value<0，见下）：先 push 1、push 0xa，再 jmp 0x7d46a6 接公共尾三段。
- 默认分支：push 0、push [ebp+0x10] 接公共尾三段。
- 故 F2 的 cdecl 签名为 F2(value=[ebp+8], outbuf=[ebp+0xc], base=[ebp+0x10], negative_flag=栈顶)，共 4 个参数（16 字节），与 0x7d46b1 mov eax,[ebp+0xc] 及 0x7d46b4 add esp,0x10 相符。

关键比较语义：
- 0x7d468f cmp dword ptr [ebp+0x10], 0xa（字节 837d100a）：检测基数是否恰好为十进制 10。
- 0x7d4695 cmp dword ptr [ebp+8], 0（字节 837d0800）后 0x7d4699 jge 0x7d46a1：仅当 base==10 且 value<0 时走特殊分支 push 1/push 0xa；否则 push 0/push base。
- 结论：0x7d468f 是基数判定（判断是否十进制），0x7d4695 是符号判定（是否负数）。二者共同决定传给 F2 的 negative_flag：仅十进制负号场景置 1，其余基数（十六进制等）不做 F2 内的符号处理，由调用方另行处理。

## 2. F2 0x7d46b9 定体

- 47 条，区间 [0x7d46b9,0x7d4715)，ret 0x7d4714，体内 0 call、0 全局引用。
- 这是实际做除法取余的数字转换核心：0x7d46dc / 0x7d46e5 两次 div [ebp+0x10]；0x7d46cb mov byte [ecx],0x2d 写负号（仅 negative_flag!=0 时）；0x7d46ef add bl,0x57 与 0x7d46f4 add bl,0x30 将余数转字符；0x7d4702-0x7d470e 反转字符串。
- 谁调用谁：F1 在 0x7d46ac 调用 F2（嵌套，非反向）。F2 体内无任何 call 回 F1。
- 全 .text E8 站点（build_endmap + e8_targets，只保留合法 call 起点）：
  - 0x7d468c：5 站 —— 0x4602df, 0x4603d4, 0x528e4b, 0x7cbcbf, 0x7d6e94。
  - 0x7d46b9：3 站 —— 0x7d46ac, 0x7d4732, 0x7d474d。
  - 0x7d6cf0：2 站 —— 0x7cdbb6, 0x7cdc7e（与 R227 给定站点一致）。
  - 0x7cd790：4 站 —— 0x7b6651, 0x7b669e, 0x7cdc24, 0x7ce0bd。

## 3. F3 0x7d6cf0 定体（R227 判为 list 分隔器 —— 本轮实测推翻该判定）

- 32 条，区间 [0x7d6cf0,0x7d6d2a)，ret 0x7d6d29，体内 0 call、0 全局引用。
- 分隔符常量：无。体内没有任何立即数字符常量、没有 .rdata 串引用。唯一的位操作立即数是 8 次 push eax（eax=0）构造的 32 字节 = 256 位零初始化位图。
- 实际语义（逐指令）：
  - 0x7d6cf4 xor eax,eax 后 8 次 push eax（0x7d6cf6-0x7d6cfd）在栈上开 256 位位图。
  - 0x7d6cfe mov edx,[ebp+0xc]（参数2：字符集 C 串），0x7d6d04-0x7d6d0f 逐字符 bts dword ptr [esp], eax（字节 0fab0424）把字符集每个字节号置位。
  - 0x7d6d11 mov esi,[ebp+0xc] 实为 [ebp+8]（参数1：待扫描串 S），逐字符 bt dword ptr [esp], eax（字节 0fa30424）测成员。
  - 命中即 0x7d6d21 lea eax,[esi - 1] 返回指向该字符的指针；扫到 NUL 则跳 0x7d6d24，此时 eax 仍为 0x7d6cf4 xor eax,eax 的零值（中途 8 次 push eax 不改 eax），故返回 NULL；0x7d6d24 add esp,0x20 回收位图。
- 字节锚点：0x7d6d11 为 8b7508（mov esi,[ebp+8]），0x7cd7b1 同为 8b7508；已加入 m2.py 断言。
- 判定：不是 list 分隔器，不切分、不返回数组/链表/计数。它是 strpbrk 风格扫描器：返回 S 中第一个属于字符集 C 的字符指针，或 NULL。
- 返回值写点：0x7d6d21 lea eax,[esi-1]（唯一显式 eax 写）；零路径由 0x7d6cf4 xor eax,eax 提供。0x7d6d27 pop esi / 0x7d6d28 leave 不改 eax。

## 4. F4 0x7cd790 定体（字符集扫描器）

- 35 条，区间 [0x7cd790,0x7cd7ce)，ret 0x7cd7cd，体内 0 call、0 全局引用。
- 体内未读取 [0x87c59a]、[0x87c590]、[0x87c79c] 中任何一个：全表 global_refs 为空，逐指令扫描这三个地址零命中（详见 probe.out 的 CHARSET ADDR HITS 段）。原因：字符集由参数2 [ebp+0xc] 指向的串在栈位图中动态构造，而非引用固定全局地址。
- 语义：与 F3 同构的位图成员扫描器，但返回索引而非指针：0x7cd794 xor eax,eax + 8 push 构造位图，0x7cd7ab bts [esp],eax 置位字符集，0x7cd7b4 or ecx,0xffffffff（ecx=-1），0x7cd7c0 bt [esp],eax 测成员，命中退出后 0x7cd7c6 mov eax,ecx 返回第一个匹配字符的下标（从 0 计），未命中返回 -1。
- 返回值写点：0x7cd7c6 mov eax,ecx（唯一）；索引递增点 0x7cd7b8 inc ecx。
- 与 F3 的差异：F3 用 [ebp+8] 扫描并在命中时 lea eax,[esi-1] 返回指针；F4 同样用 [ebp+8] 扫描但维护 ecx 计数器返回下标。二者共享 strpbrk/strcspn 式位图技巧，区别仅在返回值形式。

## 5. 自测

- 脚本：_r228_r17/e2/m2.py；输出：_r228_r17/e2/out.txt。
- 共 61 条断言（含正控与负控）：如 F1 条数==18、[ebp+0x14] 读次数==0、负控断言其 !=1、[ebp+0x18]!=2、F1 站点数==5 且 !=4、各 cmp 字节锚点等。
- 结果：TOTAL 61 PASS 61 FAIL 0。退出码 0。收口 pgrep 无孤儿进程。

## 不确定项 / UNKNOWN

- F1 参数 [ebp+8] 的精确数据类型（32 位有符号整数 vs 指针）仅从负值判定 jge 推断为有符号标量，UNKNOWN 其上层调用语义。
- F3 被 R227 称为 list 分隔器，但其体内无分隔常量且返回指针而非列表结构；本轮判定为字符集扫描器。R227 判定的依据（站点 0x7cdbb6/0x7cdc7e 的上层用法）未在本卡范围复核，UNKNOWN 该命名来源。
- F3/F4 的字符集串由 [ebp+0xc] 运行时指向，具体字符集内容取决于调用点传入的 .rdata 串，本卡未要求解析，UNKNOWN。
