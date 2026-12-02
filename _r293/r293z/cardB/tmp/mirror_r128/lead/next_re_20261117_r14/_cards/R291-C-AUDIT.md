# R291-C · 跨家族只读审计：GameMode 常量与 MultiplayerGameMode 虚表证据链

## 角色
只读审计员（deepseek-v4.1-flash）。不运行新取证脚本，不改任何文件，只读取 _r291/A_REPORT.md、_r291/B_REPORT.md、_r281_lead/insn.tsv 与 _r291/r295_m16_verify_repro.py 相关输出。

## 审计命题（逐条给 CONFIRMED / PARTIAL / REJECTED 与理由）
1. 字面量 0x83efd0 的唯一有效用途是否为 0x698413 的 GameMode INI 读取；若有其他引用，是否都有合理语义。
2. 0x698430/0x69843a 是否确实把读出的整数写入 0xa8b238 单例对象 +0x04，而不是栈上临时变量。
3. 0x7eed20 是否确为 DynamicVectorClass<MultiplayerGameMode> 主视图，槽数判定是否排除了下一张表 COL 混入。
4. 0x5d5f30 的 [eax+0x28] 比较是否足以证明 +0x28 是 MultiplayerGameMode 元素的 game-mode 数值字段；若不足，缺哪条证据。
5. 0x5d5e10 的 Items[0] 回退是否独立于 0x5d5f30 的匹配路径。
6. A/B 卡是否各自满足一条命令输出全部证据、含正反控、每条结论带地址+字节+反汇编三项要求。
7. 是否存在任何把 0xa8b238 当成值压栈或取地址的证据（预期 0）。

## 输出
最终回复中按 1..7 编号逐条给裁决；对 PARTIAL/REJECTED 给可执行的订正建议。禁止改文件，禁止反引号。
