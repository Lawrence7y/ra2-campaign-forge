# R454 跨家族审计卡：复核 R454 静态主攻结论

目标：只读审计 /home/t628/projects/ra2-campaign-forge/_r454/cardA_evidence.txt、cardB_evidence.txt、cardA_summary.md、cardB_summary.md 以及主会话 verify_final.txt（若存在）。不要运行 gamemd.exe，不要改文件。

审计点：1) 三个调用点 0x7C9406/0x7D0FD8/0x7D101C 的 call 字节与相对偏移是否真能落到 0x7CF7E8；2) 0x7CF7E8 内 [ecx+0xC] 是否只读，是否存在写者；3) 卡 A/B 对 H1/H2/H3 的判定是否由证据支持，有无把数据等价升格为函数指针语义；4) 是否遗漏调用前对 ecx 的写者或 push 实参。输出 /home/t628/projects/ra2-campaign-forge/_r454/audit_recheck.md，列 PASS/FAIL/UNKNOWN 与可复算命令。所有结论主会话会亲自复算。
