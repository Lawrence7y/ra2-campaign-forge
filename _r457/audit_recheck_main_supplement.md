# R457 主会话审计补充（规则 D 复算）

审计任务 2514 运行期间，主会话已独立复算以下关键量，脚本 _r457/main_recompute.py 输出 64 PASS / 0 FAIL：

- EXE SHA-256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；.text 按 VirtualSize 口径 SHA-256 bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e，按 SizeOfRawData 口径 c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738。两者是口径差异，不是文件变化。
- 0x7CF980..0x7CFA10 内 5 条跳转，0x7CF99E jne 0x7CFA03 直接跳过四个 dword OR；四个 OR 在 0x7CF9C4/0x7CF9D3/0x7CF9EA/0x7CF9FE，byte 计数在 0x7CF9A0/0x7CF9AC。卡A门控事实成立，但相等原因仍 H3。
- 到 0x7CF7E8 的 E8 rel32 候选 3 处，局部对齐解码全部确认为 call：0x7C9406/0x7D0FD8/0x7D101C。disasm_lite 从 64K 任意起点扫描会漏报，必须以候选局部对齐为准。
- C11 gap 12 与 C11_FROZEN 交集为空；12 个产物全部存在；最小合法窗口逐 id 复算与卡B一致：3/4 R038，11/12 R039，13/14/15 R040，17/22 R043，26/27/28 R047。
- tempfile 构造行 12/12 通过 verify_recheck_line，36/36 反控被拒；C17a 六条集合与 SHA d89488c62756629e51a81290550044922f04ef885ecad23b43af4b470b3f6781 复算一致；C17b 复用 at 为 13:24:25→2、15:25:10→3。
- 结论：卡A H3 未被反证；卡B H2（结构阻塞）未被反证，且其初稿关于 gap 与 frozen 重叠的说法已由卡B自我更正为空集，最终摘要一致。
