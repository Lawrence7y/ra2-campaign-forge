# R454 交付摘要：三调用点对象入参链纠正与字段只读定论

## 本轮可区分问题
调用点 0x7C9406 / 0x7D0FD8 / 0x7D101C 把对象传给 0x7CF7E8 时，0x7CF7FB 读取的 [ecx+0xC] 是调用者本函数初始化，还是外部对象字段？观察 cdecl 最后一次 push、callee 参数装载与支配写者。

## 实测结论
- 三处 call 到 0x7CF7E8 均为真实 E8 rel32：0x7C9406 bytes e8dd630000，0x7D0FD8 bytes e80be8ffff，0x7D101C bytes e8c7e7ffff；全映射镜像扫描精确命中 3 处，错锚 VA+1/VA+0x10 均 0 命中。
- Callee 0x7CF7E8 内唯一对象级 [ecx+0xC] 访问是 0x7CF7FB `2b710c sub esi,[ecx+0xC]`，为读；ecx 由 0x7CF7F1 `8b4d08 mov ecx,[ebp+8]` 建立，即 cdecl 最后一次 push 的对象实参。[ebp+0xC] 在 callee 中是第二栈参数 mov edx 读取，不是对象字段写。
- A1 0x7C9406：最后一次 push 为 0x7C9405 push eax，eax 来自 0x7C93F9 call 0x7CF7BD 的返回值；0x7CF7BD 窗口内对 [reg+0xC] 写者 0 条，仅读数组项 +0xC 做边界比较。A1 属外部派生对象（H2），本函数无 +0xC 写者。
- A2/A3（审计纠正）：0x7D0F88 call 0x7CF7BD 后，0x7D0F8E `89450c mov [ebp+0xC],eax` 支配后续两个调用点；0x7D0FD5 / 0x7D1019 最后一次 push [ebp+0xC]，因此传给 0x7CF7E8 的对象是 0x7CF7BD 返回值，而非原始 [ebp+8] 入参。CFG 去写者块后 0x7D0FD5 与 0x7D1019 均不可达。Card A 表格中 A2/A3 的“本函数入参”描述被纠正，H2 的外部传入裁定不变但对象来源更正。
- 0x7CF7BD 返回对象是读/筛选 [eax+0xC] 得到的数组项指针，未写对象 +0xC；该字段在静态窗口内仍只读。

## 主会话复算
- `_r454/verify_final.txt` 13/13 PASS（call 目标、错锚、全局命中、字节、callee 字段访问）。
- `_r454/verify_corrected.txt` 7/7 PASS（cdecl 参数序、0x7D0F8E 支配性、callee 只读、A1 写者计数）。
- 反证闭环：审计卡 2501 的 A2/A3 反对意见成立，主会话脚本复算确认；未采信 Card A/B 的原始描述，给出订正后的对象建立链。

## 子代理账目
- 2499 Card A（HY4-free，请求 80 轮/实际 8 轮，1.43min，无 OVERTIME）：产物 cardA_evidence.txt / cardA_summary.md，三调用点反汇编与初裁。
- 2500 Card B（HY4-free，请求 80 轮/实际 11 轮，1.9min，无 OVERTIME）：产物 cardB_evidence.txt / cardB_summary.md，字节锚定独立复核。
- 2501 审计卡（HY4-free，请求 80 轮/实际 15 轮，2.5min，无 OVERTIME）：产物 audit_recheck.md，指出 A2/A3 0x7D0F8E 写者；主会话已复算采纳。

## 边界与合规
- 未改 gamemd.exe、FACT_INDEX、DISC_RECHECK、门禁常量。
- 未运行 gamemd.exe；未整段 .text detail 扫描；无孤儿进程。
- 未把数据等价升格为运行期身份；A2/A3 与 A1 同源 0x7CF7BD 是静态事实，不推断运行期对象寿命。
