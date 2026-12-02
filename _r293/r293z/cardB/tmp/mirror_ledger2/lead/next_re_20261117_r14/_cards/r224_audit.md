# R224 AUDIT · 只读复核（deepseek，禁执行类动作）

## 环境与红线
- 工作目录 /home/t628/projects/ra2-campaign-forge；二进制 ra2bench/gamemd.exe，sha256 应为 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 只读：可写脚本到自己被分配的目录，禁止写 R14_COMMON.md / GOAL_THREE_TARGETS_20261018.md / lead/LEAD_LOCK / STATUS_BOARD.md / BOARD_ARCHIVE.md / FACT_INDEX*。
- 严禁对整段 .text 开 detail=True 一次性 disasm()；只用逐地址解码（sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17'); import lib_r220 as L）与流式字节扫描。命令带 timeout 300。
- 已读产物：_r224_r17/v1_out.txt（主会话 62 站点全表）、_r224_r17/e1/out.txt（执行员 E1）、_r224_r17/e2/out.txt（执行员 E2）、_r224_r17/m0_recon.txt、_r224_r17/m2_b8.txt。请以镜像实测为准，不要照抄这些产物。

## 待复核断言（逐条给 TRUE / FALSE / PARTIAL，并附你自己的实测数字与命令）
C1. 0x7daf28 有界 CFG = 123 条 / 312 B / 唯一 ret 0x7dafd4。
C2. 0x7dc5dc = 101 条 / 286 B / 唯一 ret 0x7dc6f9；0x7dc4c9 = 98 条 / 275 B / 唯一 ret 0x7dc5db（两者体内各另有一处 SEH 尾里的 pop eax;ret，不计入 CFG 唯一 ret）。
C3. 全 .text 中 E8 指向 0x7daf28 的站点恰 62 个；指向 0x7daf29 的恰 0 个。
C4. 这 62 个站点分属 4 个宿主函数：0x7d6146(43 站点)/0x7d6624(3)/0x7d68fb(15)/0x7d6aa2(1)。
C5. 62 个站点的 LCType 立即数互不相同（62 个 distinct），集合为 0xe,0xf,0x10,0x14..0x1a,0x1f,0x20,0x28..0x57,0x1003,0x1004。
C6. 站点第 1 实参（wide/string 标志）取值只出现 0 与 1；取 0 的恰 8 个站点，其 LCType 集合为 {0x19,0x1a,0x52,0x53,0x54,0x55,0x56,0x57}。
C7. 0x7daf28 体内 call dword ptr [0x7e1200] 的槽位解析为 KERNEL32.dll!GetLastError，紧随其后 cmp eax,0x7a（122）分支；且体内对 0x7dc5dc 的 E8 调用恰 3 个（0x7daf56 / 0x7daf78 / 0x7dafa3），对 0x7dc4c9 的 E8 调用恰 1 个（0x7db004）。
C8. 0x7dc5dc / 0x7dc4c9 体内各自第一次调用的 IAT 槽是 0x7e1338(GetLocaleInfoW) 与 0x7e130c(GetLocaleInfoA)，状态字全局分别是 0xb7859c 与 0xb78598，静态值均为 0，且每个全局在全镜像里恰 2 处 dword 引用（写/读各 1 站点：0x7dc603/0x7dc637 与 0x7dc4f0/0x7dc524）。
C9. 0x7dc5dc 的 ANSI 臂用 0x7e124c(WideCharToMultiByte)、宽字臂直接返回；0x7dc4c9 的宽字臂直接返回、ANSI 臂用 0x7e11c4(MultiByteToWideChar)。
C10. 0x7d0afc 起 8 个 dword 全落 .text 体内，依次为 0x7d0b5f,0x7d0b4c,0x7d0b44,0x7d0b3c,0x7d0b34,0x7d0b2c,0x7d0b24,0x7d0b1c；0x7d0b68 起 4 个 dword 为 0x7d0b78,0x7d0b80,0x7d0b8c,0x7d0ba0，对应 0/1/2/3 字节尾拷贝后统一 mov eax,[ebp+8]; pop esi; pop edi; leave; ret。
C11. 0x7db030 分支读 [0x87c590] 作表基（静态值 0x87c59a），and eax,4 判定数字位；0x87c79c 静态值 1，比较方向为 cmp dword ptr [0x87c79c],1 + jle。
C12. 0x7d461e（上一轮已定：CP 恒 1）与 0x7daf28 之间不存在 E8 调用关系（互相都不是对方调用者）。
C13. 0x7cf7e8/0x7cfb13/0x7cffc8 三者 CFG 分别为 264/275/259 条、唯一 ret 分别为 0x7cfb12/0x7cfe1b/0x7d02bd；三函数体内 call dword ptr [slot] 型调用仅 1 处（0x7cfaac → 0x7e127c = KERNEL32.dll!HeapFree）。
C14. 0xb78b80..0xb78bb0 簿记槽在 0x7cf7e8 体内命中 20 个站点、0x7cfb13 体内 7 个、0x7cffc8 体内 0 个（按 4 字节对齐的 dword 引用计）。

## 输出要求
- 每条断言一行：C<n> = TRUE/FALSE/PARTIAL | 你自己的实测数字 | 复现命令摘要。
- 再给 3 条「主会话可能漏掉的增量」+ 3 条「最可能被误读的口径」。
- 结论段不得直接改写任何主文档，只输出判定表与建议。
