# S456-R456-AUDIT deepseek 跨家族只读复核：H3 链表语义边界与 H1 同源数组结论反证

只读复核，禁止修改任何文件。产物只写 /home/t628/projects/ra2-campaign-forge/_r456/audit_recheck.md。工作目录 /home/t628/projects/ra2-campaign-forge，目标 ra2bench/gamemd.exe（PE32, ImageBase 0x400000）。

前序两卡结论（待你独立反证，不要默认采信）：
- 卡A：0x7CF97A/0x7CF986 的二次索引写 [edx+4]/[edx+8] 不构成严格交叉写，判 H3 静态不足区分 prev/next 语义；同函数 0x7CF89A/0x7CF8A8 与 0x7CF959/0x7CF965 确认为成对交叉写；0x7CFA0C dec [eax] 仅为字节层引用计数/对象头递减证据。
- 卡B：0x7CF97A/0x7CF986 的 ecx 确来自 0x7CF821 mov [ebp-0x10],ecx 的合成地址；edi=clamp((ebx>>4)-1,0x3f)；8d0cf9 全 .text 仅 4 处；判 H1（同源数组），但承认“8 字节节点槽”仅为静态结构推断。

你的任务：以独立脚本一次取证（一条命令输出全部证据），尽力反证上述结论，特别核对卡A的 H3 与卡B的 H1 是否逻辑冲突。具体检查：
1. 用独立 PE 映射与 capstone 局部解码 0x7CF7E8..0x7CFA20（禁止整段 .text detail），打印全部相关指令、字节；按控制流列出 0x7CF821 到 0x7CF97A 之间所有对 [ebp-0x10] 的读写、所有对 ecx/edi 的写，确认是否存在被卡B漏报的覆盖路径（包括 jne 跳入、 push/pop 别名、call 返回值）。
2. 精确复算锚：894df0@0x7CF821、8b4df0@0x7CF97A/0x7CF986、8d0cf9@0x7CF97D/0x7CF989、891a@0x7CFA06、ff08@0x7CFA0C，给全镜像与 .text 命中数、错锚（VA+1、VA+0x10）数；确认卡B报告 8d0cf9=4、8b4df0=31 是否与你的统计一致。
3. 对卡A所称“严格交叉写”独立判定：详细列出 0x7CF89A/0x7CF8A8、0x7CF959/0x7CF965、0x7CF983/0x7CF98C、0x7CF98F/0x7CF995 这四组的地址/字节/寄存器或栈槽来源，判断前两组是否 x+4=y 且 y+8=x，后两组为何不满足；尝试给出卡A遗漏的等价交叉写路径。若发现目标链也构成严格互链，卡A H3 被反证。
4. 对卡B H1 反证：检查 0x7CF97A 的 ecx 是否真由 [ebp-0x10] 装载；检查 0x7CF8AE..0x7CF8BB 的 edi 链是否被中间分支改写；检查 0x7CF980 mov ecx,[ecx+4] 后 0x7CF98F mov [ecx+4],edx 是否把读出的值当作指针节点（这会让 +4 同时承担数据和链指针两种语义），若是，指出卡B“槽内含可读 +4 字段”表述的风险。
5. 统计口径核对：卡A称全 .text 模式 A（89 4?04 后 0..12 字节内 89 4?08）有 665 处，ff08=151、891a=35；卡B称 8d0cf9=4、8b4df0=31。请只核对这些数字是否自洽，不把所有字节模式升格为语义。
6. 输出明确结论：卡A H3 是否被反证、卡B H1 是否被反证、两者是否可同时成立；仍存疑点。数字先实测再填，禁止预估。

输出：全部证据与独立结论写入 _r456/audit_recheck.md。只读，不改 EXE/FACT_INDEX/门禁/四件套。禁止启动 gamemd.exe、禁止整段 .text detail 扫描、禁止留孤儿进程。
