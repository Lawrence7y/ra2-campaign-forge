# S455-R455-AUDIT deepseek 跨家族只读复核：H1 地址链与 H2 叶子非构造结论反证

只读复核，禁止修改任何文件，产物只写 _r455/audit_recheck.md。工作目录 /home/t628/projects/ra2-campaign-forge，目标 ra2bench/gamemd.exe（PE32, ImageBase 0x400000）。

前序两卡结论（待你独立反证，不要默认采信）：
- 卡A：0x7CF7E8 中 0x7CF805 shr esi,0xf → 0x7CF808 mov ecx,esi → 0x7CF80D imul ecx,ecx,0x204 → 0x7CF817 lea ecx,[ecx+eax+0x144] 构成单基址地址合成链，判 H1。
- 卡B：叶子 0x7CF7BD 函数体 43 字节内内存写=0，[+0xC] 仅一次 READ（0x7CF7D5），[+0x10] 零访问，判 H2（非构造）。

你的任务：以独立脚本一次取证（一条命令输出全部证据），尝试反证上述两条结论。具体检查：
1. 精确解码 0x7CF7E8..0x7CF82d，确认 0x7CF80D imul 的目的寄存器 ecx 是否确实在 0x7CF817 lea 中被用作源，且中间 0x7CF813 dec ebx、0x7CF814 mov [ebp-4],edi 未改 ecx；若 lea 实际源寄存器不是 imul 目的，卡A的 H1 被反证。
2. 检查 0x7CF7F6 mov eax,[ecx+0x10] 到 0x7CF817 lea 之间是否存在任何对 eax 的隐含改写（如 pushad/popad、call、rep 串指令、栈操作别名）；若存在，H1 的单基址被反证。
3. 精确解码 0x7CF7BD 到首 ret，确认函数体内所有指令；特别核对是否存在被 capstone 漏解码的写内存指令，或对 [eax+0xC]/[eax+0x10] 等价基址的写。若有内存写，卡B H2 被反证。
4. 独立复算三条字节锚（8b4110@F6 / 69c904020000@80D / 8d8c0144010000@817）与叶子入口锚、E8 直调 0x7CF7BD 的地址列表，给全镜像命中数与错锚数。
5. 统计口径核对：imul 6b??04 在 .text 内为 7 处、全文件为 8 处（主会话已实测），确认该差异是否仅统计窗口不同，不影响 H1。

输出：把全部证据与你的独立结论（卡A/B 结论是否被反证、H1/H2 是否维持、仍存疑点）写入 _r455/audit_recheck.md。数字先实测再填，禁止预估。只读，不改 EXE/FACT_INDEX/门禁/四件套。禁止启动 gamemd.exe、禁止整段 .text detail 扫描、禁止留孤儿进程。
