# R296-B — GameMode 五宿主的语义类名与入口来源独立取证

## 身份与任务

你是 gamemd.exe 静态逆向执行员。输出实测地址、字节和计数，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。只读语料：_r281_lead/insn.tsv（4 列制表符，p0=hex 地址 p1=字节 p2=助记符 p3=操作数，1392706 行）；二进制 ra2bench/gamemd.exe（ImageBase 0x400000，.text 0x401000..0x7e038d）；out/reverse/symbols.json 可用。工具 python3 + pefile + capstone。

防 OOM 硬红线：严禁对整段 .text 开 detail=True 后 md.disasm；全段口径只用 insn.tsv；只对命中地址的小窗口（每个 <=64 字节）用 objdump 或 capstone detail；后台命令带 timeout。

## 开局问题与判据

问题：R295 已证五处 GameMode 字面量 0x83efd0 宿主 0x697f10/0x698f90/0x6990a0/0x6994f0/0x69a3b0 不同源，但语义类名未定名。本轮追问：能否用独立静态证据（RTTI 名、局部字符串、直接 callee 名、虚表槽引用）给五个宿主各自一个可证的子系统归属？

候选 H1：至少三个宿主有可证的语义名（例如来自所在类的 RTTI COL、调用序列中唯一字符串常量或已命名导出符号）；H2：只能给出地址/调用链，不能安全定名。区分观察：若宿主函数地址落在某个已命名虚表槽区间，或函数体内唯一 push 的字符串常量能指向明确子系统，且反控随机同量宿主无同等命中，则 H1 成立。

## 上游锚点（不要重复验证，仅作定位）

- 字面量 0x83efd0 引用 6 处：0x697f31 / 0x698413 / 0x698fa6 / 0x6991b1 / 0x699822 / 0x69a62b；0x83efcf/0x83efd1 为 0。
- 0x698413 是唯一已知 +0x04 绑定站点（经 0x5d5f30），本卡聚焦另五处。
- 0x697f10 有 0x697f24 call 0x5d5e10 → 0x697f29 mov eax,[eax+0x28] → push 0x83efd0，ecx 来自外部 ebx=[esp+0x1c]。
- 0x6991b1 走 0x6991a0 mov eax,[esi+4] → 0x6991a9 mov ecx,[eax+0x28] → 0x6991bb mov ecx,0x8870c0 → 0x6991c0 call 0x5275c0，不经查表。
- 0x7eed20 虚表属 DynamicVectorClass<MultiplayerGameMode>，七槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]。

## 需要一次脚本算完并输出的事项

T1. 对每个宿主函数给出函数边界（用 ret 定界，给出入口、全部 ret 地址、指令条数），并列出函数体内所有 push 的 32 位立即数常量，按出现次数排序；标记其中可在 PE 读出为可打印 ASCII 字符串的地址及内容（只列长度 4..40 的可打印串）。正控：0x698413 与 0x698418 的 GameMode/MultiPlayer 常量必须能被扫描捕获。

T2. 对每个宿主函数，列出所有直接 call 目标（地址去重）和所有 mov ecx,imm / lea reg,[imm] 的 imm；查这些 imm 和 call 目标是否落在已知 RTTI COL（0x806f18/0x806f28 等）、虚表槽（0x7eed20 起）或 symbols.json 的命名符号中。给出命中与未命中清单，不得臆测符号名。

T3. 对每个宿主函数给出全部静态调用者地址、调用前 ecx/参数来源；若某宿主被调用者为 0，明确写 0 并说明其入口可能是消息处理或间接调用。

T4. 从 PE 原始字节独立复核五个字面量 push 站点各 12 字节和五个宿主入口各 16 字节，给十六进制字节串与 capstone 反汇编（detail 只对这十段开）。

T5. 给每个宿主一个归属裁决：有可证语义名（给证据）或不可定名（给缺失证据类型），最后给 H1/H2 裁决。反控：随机选五个同等大小但不含 0x83efd0 的函数做同样 RTTI/字符串扫描，比较命中率。

## 纪律

- 一次脚本完成全部取证，脚本写 _r296/cardB.py，输出写 _r296/cardB.txt；报告必须含正反控、脚本自测。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
