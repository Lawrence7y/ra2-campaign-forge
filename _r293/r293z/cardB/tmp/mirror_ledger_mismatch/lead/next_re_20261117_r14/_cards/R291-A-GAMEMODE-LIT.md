# R291-A · GameMode 字面量 0x83efd0 全语料引用闭包与 game-mode 表消费者定位

## 待回答的问题（单一命题）
R291 初判：0xa8b238 单例对象 +0x04 保存 [MultiPlayer] GameMode 的整数，0x5d5f30 从 vtable 0x7eed20 的 DynamicVectorClass<MultiplayerGameMode> 中按元素 +0x28 匹配该整数。本卡只回答：除 0x698413 的载入点外，字面量 0x83efd0（"GameMode"）在全镜像还有哪些引用点，哪些函数消费 game-mode 表，是否存在与 +0x04 相矛盾的第二个存储位置。

## 已实测起点（勿重扫 .text，只读 _r281_lead/insn.tsv 与 gamemd.exe 字节窗口）
- 0x698413 push 0x83efd0，0x698418 push 0x82642c（"MultiPlayer"），0x698422 call 0x7c8e17 一类 INI read，0x698430/0x69843a 存到 [ebp+4]。
- 0x5d5f30 载 vtable 0x7eed20（RTTI = DynamicVectorClass<MultiplayerGameMode>），0x5d5fxx cmp dword ptr [eax+0x28],ecx。
- 0x5d5e10 是 Items[0] 回退路径。
- 反控已有：mov ecx,0xa8b237 = 0、push 0xa8b238 = 0。

## 必须交付（一次脚本跑完全部证据，不要逐条命令试探）
1. 全语料扫描立即数 0x83efd0 的每一处引用，按地址升序列出：地址、原始字节、完整反汇编文本、宿主函数（用跳跃闭合或前后 ret 定界，给出入口/终点/条数）。特别标注哪些是 push 字面量、哪些是 cmp/其他用途。
2. 对每个宿主函数，列出其中的字面量清单（push 立即数解析 ASCII）、直接 call 目标清单、以及访问 0xa8b238 或 [ebp+4]/this+4 的站点。
3. 查 0x5d5f30 与 0x5d5e10 的所有直接调用者（call 目标恰等入口，排除 jmp），给出调用者地址、字节、所在函数入口与字面量。断言这两个方法是否只从单例对象方法集调用。
4. 全语料统计对 0xa8b238 单例对象 +0x04 偏移的所有访问（mov/cmp 均列），区分读/写，去重宿主，并与 R294 字段偏移并集 {0,0x15c,0x160,0x174,0x178,0x688,0x2840,0x284c,0x292c,0x3074,0x30d8} 比对：+0x04 是否为新发现的偏移。
5. 反控三条：0x83efd1/0x83efcf 两处相邻地址引用计数（预期 0）；0x83efd0 解析出的 ASCII 必须精确等于 GameMode；全语料 push 0x83efd0 的计数与引用总计数必须自洽。

## 输出与硬约束
- 报告写 _r291/A_REPORT.md，脚本 _r291/a_*.py，证据 _r291/a_*.txt；禁止反引号。
- 只读 _r281_lead/insn.tsv 与 gamemd.exe 少量字节窗口（objdump 合计 <=512 字节）；禁止整段 .text detail=True、禁止全段线性反汇编；脚本 300 秒内完成。
- 每条结论必须有 地址 + 原始字节 + 反汇编文本；正反自测 PASS/FAIL 计数必须写在报告末尾。
