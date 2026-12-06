# S458-R458-AUDIT 跨卡审计结论

角色 auditor 家族 hy4 provider magpie-anthropic model work/cn:hy4flash-free
任务 IAT 0x7E1278 身份与三调用点栈账本一致性
对象 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
产物仅写本文件，只读审计，未改 EXE 与任何门禁文件，未启动 gamemd.exe，未做整段 .text detail 扫描。

## 0 文件指纹与解析环境

EXE SHA-256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
LEN 4825360
IMAGEBASE 0x400000
PE 解析 pefile 2024.8.26 fast_load=False
反汇编 capstone 5.0.7 CS_MODE_32
.text VA 0x401000 .. 0x7E038D RawOff 0x1000 RawSize 0x3E0000
.rdata VA 0x007E1000 VSize 0x30074 RawOff 0x3E1000
0x7E1278 落 .rdata RawOff 0x3E1278
两卡 SHA 与长度均与实测一致。

## 1 IAT 0x7E1278 真实身份（决定性发现）

pefile 完整遍历 IMPORT 目录结果：
- 描述符数 = 1，DLL = xyr.dll
- FirstThunk = 0x793758（VA 0xB93758），OriginalFirstThunk = 0x793148
- 该 DLL 导入项数 = 1
- 唯一导入项：IAT VA 0xB93758，按序号导入 ordinal 1，无函数名
- OFT 首项 thunk = 0x80000001，ordinal_flag=True，ordinal=1，再次确认只有一个按序号导入
- BOUND IMPORT 不存在，DELAY IMPORT 不存在

按 FirstThunk 精确枚举：不存在任何以 0x7E1278 为 IAT VA 的导入项。0x7E1200..0x7E1300 区间内导入项计数 = 0。EXACT_0x7E1278 = 空，EXACT_0x7E127C = 空，NEAREST_IAT_ENTRIES = 空。

IAT 区间原始槽扫描 0x7E1268..0x7E1288（每槽 4 字节小端）：
- 0x7E1268 = 0x410CA6
- 0x7E126C = 0x41100C
- 0x7E1270 = 0x41101E
- 0x7E1274 = 0x410C7C
- 0x7E1278 = 0x410C70
- 0x7E127C = 0x410C64
- 0x7E1280 = 0x410CB2
- 0x7E1284 = 0x410C96
- 0x7E1288 = 0x410CC4

边界扫描 0x7E1200..0x7E1400：0x7E1200..0x7E1354 是长度 86 的连续区间，每个槽值都落在 .text（0x401000..0x7E038D），0x7E1278 属于该区间。这是一个由编译器生成的 .text 代码指针表，不是标准 PE IAT（标准 IAT 应指向 KERNEL32 等 DLL 的 thunk/函数名）。

结论：0x7E1278 在导入表中查不到，无法给出 DLL 与函数名。按 IAT 区间最近条目给候选也无法给出，因为 pefile 解析出的唯一导入项在 0xB93758，距离 0x7E1278 极远且区间内无任何导入项。cardA_summary 第 24 行的 KERNEL32.dll HeapAlloc 断言和 cardA_evidence 第 276/285 行的 IAT_SYMBOL 解析结果，无法由本 EXE 的导入目录支持。cardA_evidence 第 257 行 IMPORT_WALK_ERR 出现在 cardA 自己的输出中（AttributeError），说明其 pefile 遍历本身失败，HeapAlloc 结论没有有效取证链。卡 A 违反不臆造原则。

## 2 0x410C70 与 0x7E1270..0x7E1280 字节与反汇编

IAT 槽 0x7E1278 的值 = 0x410C70（RVA 0x10C70，位于 .text）。
BYTES_0x7E1270_0x7E1280 = 1e1041007c0c4100700c4100640c4100

0x410C70 字节（24 字节）：
003bc17d23493bc1890d78e9a8007d188b0d6ce9a800408b

局部反汇编：
- 0x410C70 add byte ptr [ebx], bh
- 0x410C72 sar dword ptr [ebp + 0x23], 0x49
- 0x410C76 cmp eax, ecx
- 0x410C78 mov dword ptr [0xA8E978], ecx
- 0x410C7E jge 0x410C98
- 0x410C80 mov ecx, dword ptr [0xA8E96C]
- 0x410C86 inc eax

对照上下文 0x410C40..0x410CA0 的反汇编，可见 0x410C70 处在一个连续函数体中：0x410C63 call dword ptr [edx+0x10] 之后有 0x410C6B mov ecx、0x410C71 cmp eax,ecx、0x410C75 dec ecx、0x410C76 cmp eax,ecx、0x410C78 mov [0xA8E978]、0x410C7E jge。0x410C70 处是 add byte ptr [ebx], bh 的指令中间位置（0x410C6B mov ecx,[0xA8E978] 的字节 8b0d78e9a800 跨过 0x410C70）。往前 0x40 字节内未发现 c3/c2 函数边界。

jmp stub 判定：0x410C70 首两字节 = 00 3b，不是 FF25（jmp [imm32]），不是 FF15，不是 EB/E9，也不是 6A。IS_JMP_STUB_FF25 = False。0x410C70 不是 jmp import thunk。cardA 承认槽值不按 jmp stub 解码，这一点表述诚实；但据此仍断言 HeapAlloc 身份则无证据支持。

## 3 三调用点栈账本（0x7D0F45..0x7D1024）

函数入口 0x7D0F45 = push ebp / mov ebp,esp，其下 push ebx(0x7D0F48) / push esi(0x7D0F4C) / push edi(0x7D0F4D)。以入口净深计，实测三处 E8 调用点目标：
- 0x7C9406 e8dd630000 rel +25565 目标 0x7CF7E8（match True）
- 0x7D0FD8 e80be8ffff rel -6133 目标 0x7CF7E8（match True）
- 0x7D101C e8c7e7ffff rel -6201 目标 0x7CF7E8（match True）

callee 首 ret 唯一性：
- 0x7CF7E8 窗口 0x7CF7E8..0x7CFB40 唯一 ret = 0x7CFB12 字节 c3（ret imm16 False）
- 0x7D0A20 窗口 0x7D0A20..0x7D0B80 唯一 ret = 0x7D0B7E 字节 c3

栈账本一（0x7D0FD8，基线深度 4 at 0x7D0FCC）：
- push eax/ebx/edi @0x7D0FCC..0x7D0FCE → 深度 7
- call 0x7D0A20 @0x7D0FCF，ret C3 自清 0 → 深度 7
- push ebx @0x7D0FD4 → 8；push [ebp+0xC] @0x7D0FD5 → 9
- call 0x7CF7E8 @0x7D0FD8，入口深度 9（2 实参在基线 7 之上），ret C3 → 9
- add esp,0x14 @0x7D0FDD → 4，与基线 delta 0

栈账本二（0x7D101C，从 0x7D0FDD 之后的深度 4 起算）：
- push esi @0x7D0FF1 → 5；push 0 @0x7D0FF2 → 6；push [0xB78B9C] @0x7D0FF4 → 7
- 0x7D0FFA call dword [0x7E1278]：前序 push 数 = 3，后续无立即 add esp,0xC（0x7D1000 是 mov edi,eax）
- 若该间接调用 stdcall ret imm16 0xC：返回深度 4；随后 push eax/ebx/edi @0x7D1010..12 → 7；call 0x7D0A20 ret C3 → 7；push ebx @0x7D1018 → 8；push [ebp+0xC] @0x7D1019 → 9；call 0x7CF7E8 @0x7D101C 入口深度 9；add esp,0x14 @0x7D1021 → 4，与 0x7D0FD8 对称，delta 0
- 若该间接调用 cdecl ret C3：返回深度 7；后续到 call 0x7CF7E8 入口深度 12；add esp,0x14 后深度 7，与 0x7D0FD8 不对称，差 3 dword

栈账本三（0x7C9406 与 0x7C9428）：
- 0x7C9404 push esi → 深度 2；0x7C9405 push eax → 3；call 0x7CF7E8 入口深度 3（2 实参在基线 1 之上）；0x7C940B push 9；call 0x7CDA56；0x7C9412 add esp,0xC 清 3 dword → 基线 1；0x7C9415 pop esi → 0；0x7C9416 ret
- 0x7C9428 是另一处间接调用：call dword [0x7E127C]，前序 push esi(0x7C941F) / push 0(0x7C9420) / push [0xB78B9C](0x7C9422) = 3 个 push，后续 0x7C942E pop esi，未见 add esp,0xC。0x7E127C = 0x410C64，与 0x7E1278 同属 .text 指针表，同样不是导入项。
- 两卡主战场是 0x7D101C；0x7C9428 属邻近同型间接调用，不能替代 0x7E1278 的取证。

## 4 对 A/B 两卡逐项裁定

以下标注实测或推断。

E8 rel32 三处目标：
- 0x7D0FD8 → 0x7CF7E8、0x7D101C → 0x7CF7E8、0x7C9406 → 0x7CF7E8。实测。A、B 两卡均一致且正确。

ret C3 地址：
- 0x7CF7E8 唯一 ret 0x7CFB12 c3；0x7D0A20 唯一 ret 0x7D0B7E c3。实测。两卡一致且正确。

callee ret 唯一性：
- 窗口扫描唯一 ret，无 ret imm16。实测。两卡一致且正确。B 卡 CFG 277 状态 30 边 1 ret 站点 issues=0 属于静态推断，与实测一致。

栈账本偏移：
- A 卡以 0x7D1010 为基线，按 HeapAlloc stdcall 自清把基线记作 -12，进入 callee -32。实测部分：原始 push/pop 序列与 0x7D101C 之前无 add esp,0xC；推断部分：HeapAlloc stdcall 自清 3 dword。A 的栈账本算术在“若 0x7E1278 为 stdcall”条件下自洽，但前提未被导入表证实。
- B 卡从入口 0x7D0F45 到 0x7D101C 净深 +12 dword，未对间接调用做自清模型。实测部分：+12 dword 的 push/pop 累计正确；推断部分：隐含该间接调用不清栈，导致 0x7D1021 add 0x14 后深度 +7 dword，与 0x7D0FD8 的 +4 dword 不对称。B 未把不对称当作问题，属于遗漏。
- 裁定：两卡对同一事实给出互斥叙述，根源是 0x7E1278 调用约定未知。静态证据无法判定函数身份，因此两卡各自栈账本都带未证实前提。需要动态采样才能定论，但按卡片边界不升格运行期身份。

锚点 0x7D0FD5 错一位：
- 实测 0x7D0FD5 处字节 = ff750ce80b，0x7D0FD4 处 = 53ff750ce8。卡片声称 53ff750ce8 在 0x7D0FD5 是错一位，正确地址 0x7D0FD4。实测。A 卡已指出并纠正，B 卡在栈账本中把 push [ebp+0xC] 记在 0x7D0FD5（指令地址正确，但 53 前缀在 0x7D0FD4）。这是描述粒度问题，不影响 call 目标。

IAT 身份：
- 实测：pefile 仅一个导入描述符 xyr.dll，唯一 ordinal 1 导入在 0xB93758；0x7E1278 无导入项；槽值 0x410C70 指向 .text 指令中间，非 jmp stub。
- 裁定：A 卡 HeapAlloc 身份断言不成立（实测反证）；B 卡未对 IAT 身份作断言，无此项错误，但 B 的栈账本缺少对间接调用约定的显式处理。

锚点计数（实测）：
- 53ff750ce8 text/all 4/4，0x7D0FD5 错位 1/1
- 505357e8 text/all 7/7，0x7D1010 命中
- e8c7e7ffff text/all 1/1，0x7D101C 命中
- 83c414 text/all 600/600，0x7D1021 命中但通用
- e8dd630000 text/all 2/2，0x7C9406 命中，另一处 0x6BCF5E
- 83c40c text/all 2399/2399，0x7C9412 命中但通用
- ff1578127e00 text/all 5/5，0x7D0FFA 命中
- 反控 deadbeef text/all 0/0

## 5 结论与 H1 裁定

H1 是否被反证：否，未被反证，但必须限定成立范围。

可确认的事实（实测）：三处 E8 调用目标都是 0x7CF7E8；0x7CF7E8 与 0x7D0A20 都唯一 ret C3 自清 0；add esp,0x14 位于 0x7D0FDD 与 0x7D1021，分别清 5 个 dword；0x7C9412 add esp,0xC 清 3 个 dword；0x410C70 不是 jmp stub；0x7E1278 不是可解析的导入项。

不可确认的事实（推断或未证实）：0x7E1278 的函数身份（HeapAlloc 断言无导入表支持）；0x7D0FFA 调用约定；0x7D1010 基线的绝对栈深；两栈账本的对称性。

H1 的稳健部分：callee 自清 0、ret C3、无隐藏实参、caller 侧延迟清栈，这些都由静态实测支持，不依赖 0x7E1278 身份。H1 的脆弱部分：两调用点进入 callee 深度相等这一说法，只在 0x7E1278 为 stdcall 时成立；若为 cdecl，第二调用点进入深度多 3 dword。

必须写入本轮摘要的纠偏措辞：
1 删除或标注 cardA 的 KERNEL32.dll HeapAlloc 身份断言为无证据支持；导入表仅含 xyr.dll 的一个 ordinal 导入，0x7E1278 在导入表中不存在。
2 0x410C70 不是 jmp import thunk，它是 .text 函数中间的字节；以此推断 IAT 目标函数身份无效。
3 A 卡栈账本以 HeapAlloc stdcall 自清为前提，该前提静态不可证；B 卡栈账本未对间接调用建模，导致与 A 卡叙述互斥。两卡都应改为条件式表述：若 0x7D0FFA 为 stdcall 则两调用点进入 0x7CF7E8 深度相同（9 dword），否则相差 3 dword。
4 H1 应表述为：callee 0x7CF7E8 与 0x7D0A20 自清 0、caller 侧 add esp,0x14 与 add esp,0xC 为 cdecl 延迟清栈，此结论成立；两调用点对称性依赖 0x7E1278 调用约定，静态证据不足，不升格为定论。
5 锚点 0x7D0FD5 错一位纠正为 0x7D0FD4，两卡均应在栈账本中把 push ebx 记作 0x7D0FD4。

反控（脚本判定均为 False，确认不会误判）：
- 错误 IAT 地址 0x7E1279：exact 匹配列表空，判定 False
- 错误 SHA 全零：与实测 sha 不等，判定 False
- 错误 E8 目标 0x7D0A20：0x7D101C+5+rel 实为 0x7CF7E8，判定 False
- 错误 0x410C70 前缀 FF25：实测 00 3b，判定 False
- 反控 deadbeef：text/all 0/0，扫描链正常

轮次记录：本轮实际消耗 5 轮（1 读调度卡与侦察、1 综合取证、1 导入表修复、1 IAT 边界与栈账本、1 写产物），未 OVERTIME（预算 65 轮）。
