# R336 静态取证证据

日期：2026-12-05。范围：t628 本机静态取证，未启动 gamemd.exe，未做动态推断，未修改门禁或 FACT_INDEX。

## 语料与工具

- PE：ra2bench/gamemd.exe，大小 4825360，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 段表换算：.text 虚拟起点 0x401000，VirtualSize 0x3df38d，RawSize 0x3e0000，PointerToRawData 0x1000。
- 工具：pefile 解析导入表和 IAT；capstone x86 32 位反汇编。全段只用 disasm_lite 或原始字节扫描；所有严格体为小范围 disasm，不对整段 .text 开 detail。
- 免费执行卡报告：_r336/CARD_A_HEAP_USER.md，907 行，sha256 75b6d613e43b9edfc797ee7a186555c5027439bbf22aff2c346e0d80fff1f9b0；_r336/CARD_B_VERSION_STORE.md，186 行，sha256 ddb63d0e23c2569738303b6412c6eac46fded0268c7d531fd8c753f981a2bf0b0。两报告 0 反引号、0 CR。

## Q1：0x7cf77f 的 HeapAlloc 返回值去向

问题：返回值是否由调用者转存到 0xb78b9c，还是包装函数内部写入独立结果槽。

裁定 H2：包装函数内部写结果槽。0xb78b9c 是 HeapCreate 产生的堆句柄，作为 hHeap 参数传给 HeapAlloc；调用者没有把 EAX 转存到 0xb78b9c。

指令证据：
- 0x7cf77f push 0x140，字节 6840010000。
- 0x7cf784 push 0，字节 6a00。
- 0x7cf786 push dword ptr [0xb78b9c]，字节 ff359c8bb700。
- 0x7cf78c call dword ptr [0x7e1278]，字节 ff1578127e00；PE 导入解析 0x7e1278 为 KERNEL32.dll HeapAlloc。
- 0x7cf794 mov dword ptr [0xb78b98], eax，字节 a3988bb700。严格体 0x7cf77f..0x7cf795 共 5 行。
- 0x7cf6b1..0x7cf6ed 共 20 行；0x7cf6c2 call dword ptr [0x7e1298] 解析为 HeapCreate，0x7cf6ca mov dword ptr [0xb78b9c], eax，字节 a39c8bb700。
- 0x7cf6d1 call 0x7cf77f，字节 e8a9000000，是解码后指向 0x7cf77f 的唯一调用点。
- 0x7cf6ed..0x7cf762 共 38 行；0x7cf6ff mov eax, dword ptr [0xb78b98]，字节 a1988bb700；0x7cf70c lea esi, [eax+0xc]，字节 8d700c；0x7cf735 add esi, 0x14，字节 83c614；0x7cf739 cmp ebx, dword ptr [0xb78b94] 控制循环。
- 0x7cf743 push dword ptr [0xb78b98]，0x7cf74b push dword ptr [0xb78b9c]，0x7cf751 call ebp，其中 ebp 来自 0x7cf6f7 mov ebp, dword ptr [0x7e127c]，导入解析为 HeapFree；0x7cf753 与 0x7cf759 继续把 0xb78b9c 交给 HeapDestroy。

结构解释：0xb78b98 指向一块 0x140 字节堆块。消费者从 +0xc 起，以 0x14 字节步长遍历记录；偏移 +0xc 处作为 VirtualFree 或 HeapFree 类调用参数出现，+0x10 处作为第二参数出现。该结论只到字段偏移与步长，不推定记录类型。

正反控：Positive 0x7cf78c 原始字节 ff1578127e00 出现在 PE；Negative 0x401000 起始处不出现对 0xb78b98 或 0xb78b9c 的引用。原始字节 e8a9000000 在 .text 中有 2 处，但 0x7d28ae 解码为 call 0x7d295c，不是 0x7cf77f；按解码口径调用点为 1。

## Q2：GetVersion 派生全局是否直连 HeapCreate flags 或 0x7d1386

问题：0x7cd80f..0x7cd869 内写出的 0xb781d0、0xb781cc、0xb781c8 是否进入 0x7cf6b1 的 HeapCreate 参数区或 0x7d1386 初始化体。

裁定 H2：否定严格体到严格体的直接关联。三个全局由 GetVersion 返回值拆分得到，但在 0x7cf6b1 严格体与 0x7d1386 起始 29 行中均没有被读取。

指令证据：
- 0x7cd835 call dword ptr [0x7e1288]，字节 ff1588127e00；PE 导入解析为 KERNEL32.dll GetVersion。
- 0x7cd83b xor edx, edx；0x7cd83d mov dl, ah；0x7cd83f mov dword ptr [0xb781d4], edx。
- 0x7cd845 mov ecx, eax；0x7cd847 and ecx, 0xff；0x7cd84d mov dword ptr [0xb781d0], ecx，字节 890dd081b700。
- 0x7cd853 shl ecx, 8；0x7cd856 add ecx, edx；0x7cd858 mov dword ptr [0xb781cc], ecx，字节 890dcc81b700。
- 0x7cd85e shr eax, 0x10；0x7cd861 mov dword ptr [0xb781c8], eax，字节 a3c881b700。严格体 0x7cd80f..0x7cd869 共 26 行。
- 0x7cf6b1..0x7cf6ed 对三个全局的严格体引用计数为 0；0x7d1386..0x7d13d7 共 29 行对三个全局的引用计数为 0。
- 原始字节扫描：890dd081b700、890dcc81b700、a3c881b700 在 .text 原始字节中各出现 1 次，分别位于 0x7cd84d、0x7cd858、0x7cd861。

正反控：Positive 0x7cd84d 原始字节 890dd081b700 真实存在；Negative 0x401000 起始 16 字节不是 GetVersion 调用序列。主会话对三全局的按 64KB 分块 disasm_lite 全段扫描出现跨块对齐漂移，得到 0 命中，不作为独立引用集证据；直接数据流的否定只依据严格体与原始字节唯一性。

## 主会话规则 D 复算

- strict 行数：0x7cf77f..0x7cf795 = 5；0x7cf6b1..0x7cf6ed = 20；0x7cf6ed..0x7cf762 = 38；0x7cd80f..0x7cd869 = 26；0x7d1386..0x7d13d7 = 29。全部 PASS。
- PE 导入：0x7e1278 HeapAlloc，0x7e1298 HeapCreate，0x7e1190 HeapDestroy，0x7e127c HeapFree，0x7e1290 VirtualFree，0x7e1288 GetVersion。全部 PASS。
- 关键字节：ff1578127e00、a3988bb700、a39c8bb700、8d700c、83c614、890dd081b700、890dcc81b700、a3c881b700。全部 PASS。
- 64 字节窗口 sha256：0x7cf6b1 6ad6a9689ce7e598ba3fbd9d5e240c3636fb9cd8433f064bfd8241c5445b3eb5；0x7cf6ed c9c3d709ff3ed6d16a6401f150c02b8d9893802fed6d7d4b966e35614bb5d8f3；0x7cf77f 371cb7225de55b7692d0724d80840446f4f747816bc199b2e2190811dd74cf89；0x7cd80f 3c323faa888e8eac1f69bb690557bdfa4098316fce5bfbcbfc51fa4e3c2f8b9b；0x7d1386 eeb718552dd33c84c1b47c6b167f4fbc703f1067ccada85d18f87704687618bc。

## 调度与限制

- 免费 HY4 执行任务 2095：20 轮，5.7 分钟，申请 80 轮，无 OVERTIME，交付 CARD_A_HEAP_USER.md。
- 免费 HY4 执行任务 2096：15 轮，5.98 分钟，申请 80 轮，无 OVERTIME，交付 CARD_B_VERSION_STORE.md。
- 跨家族审计 2097 使用 deepseek 只读审计，wait_subagents 超过 10 分钟转后台；其子进程仍运行时按精确 PID 终止，终止后子代理状态为失败且无结论采信。
- 未排除：0x14 字节记录的语义类型、运行期 0xb78b94 计数来源、三个版本全局经更宽函数边界的间接影响。这些不做动态推断，留待 win-main 或后续静态证据。
