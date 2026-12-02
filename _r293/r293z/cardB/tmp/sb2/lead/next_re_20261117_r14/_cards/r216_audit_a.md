# R216 审计卡 A：locale 装载器/释放器 偏移集闭合与分配三入口（跨家族只读复核）

## 环境（严格）
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 目标 ra2bench/gamemd.exe
- 复用助手：sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
- 硬红线：禁止整段 .text 一次开 detail=True；全段扫描只用 X.md_l.disasm_lite 按块不超过 64KB；只对命中地址开 detail；脚本 timeout 300。
- 你是只读复核角色：把每条结论写成断言，判 TRUE 或 FALSE，不得修改任何既有文件。

## 输出
目录 _r216/audit/：a1.py + a1.txt。脚本打印每条结论的 TRUE/FALSE 与实测值，末尾打印 TRUE=n FALSE=m，并列 与卡面不符 条目。

## 待验结论（逐条判 TRUE 或 FALSE，必须给实测值）
C1 0x7d68fb 有界 CFG 可达 124 条指令、字节和 290、唯一 ret 位于 0x7d6a1c。
C2 0x7d68fb 体内 call 0x7daf28 的站点为 15 个。
C3 0x7d6146 有界 CFG 可达 334 条指令、字节和 846、唯一 ret 位于 0x7d6493。
C4 0x7d6146 体内 call 0x7daf28 的站点为 43 个。
C5 0x7daf28 有界 CFG 可达 123 条指令、字节和 312、唯一 ret 位于 0x7dafd4。
C6 0x7daf28 的实参语义：参数 1 是模式开关（取值 1 或 0），参数 4 是目的指针，目的指针在 0x7dafbd 被写入。
C7 0x7daf28 体内把参数 1 改写两次：0x7daf50 写 0、0x7daf96 写 1。
C8 0x7daf28 体内调用 0x7dc5dc 三次，站点为 0x7daf56、0x7daf78、0x7dafa3。
C9 0x7daf28 体内调用 0x7c9430 两次，站点为 0x7daf87、0x7dafb2。
C10 0x7daf28 的非字符串路径使用固定缓冲 0xb7858c 取 4 字节，并以上界 0xb78594 结束循环；0xb78594 减 0xb7858c 等于 8。
C11 0x7d6a54 有界 CFG 可达 24 条指令、字节和 78、唯一 ret 位于 0x7d6aa1；体内 call 0x7c93e8 为 7 次。
C12 0x7d6a54 在取 [esi+0xc] 后与立即数 0xb78594 比较，相等则直接返回；体内只有这一处 0xb78594 比较。
C13 0x7d6494 有界 CFG 可达 95 条指令、字节和 400、唯一 ret 位于 0x7d6623；体内 call 0x7c93e8 为 43 次。
C14 0x7d6494 的 43 个 free 源偏移集合 与 0x7d6146 的 43 个指针偏移集合 完全相同。
C15 0x7d6a54 的 7 个 free 源偏移集合 与 0x7d68fb 的指针偏移集合 不相等，前者是后者的真子集。
C16 0x7c9430 有界 CFG 可达 6 条指令、字节和 18、唯一 ret 位于 0x7c9441；它先 push [0xb782c4]，再 push [esp+8]，再 call 0x7c9442。
C17 0x7c9442 有界 CFG 可达 16 条指令、字节和 44、唯一 ret 位于 0x7c946d；它在入口把 [esp+4] 与立即数 -0x20 比较。
C18 0x7c946e 有界 CFG 可达 30 条指令、字节和 78、唯一 ret 位于 0x7c94bb。
C19 两处 HeapAlloc 调用的零化标志不同：0x7c94b3 的对应压栈值为 0，0x7d33c9 的对应压栈值为 8。
C20 0x7d06e8 有界 CFG 可达 13 条指令、字节和 27、两条 ret 位于 0x7d06ff 与 0x7d0702；它读取全局槽 0xb782c8 并间接调用该值。
C21 全 .text 中 0xb782c4 的站点恰 3 个，地址为 0x7c9430、0x7d1059、0x7d33d5。
C22 全 .text 中 0xb782c8 的站点恰 4 个，且全部落在 0x7d06ca 到 0x7d06e8 之间。
C23 0xb78514 的全部站点恰 6 个，且都落在 0x7d6830 体内；0xb78504 的全部站点恰 6 个，且都落在 0x7d60b5 体内。
C24 地址 0x7db060 起解出两条指令：mov eax, dword ptr [0x87d620] 与 ret，合计 6 字节。
C25 全文件中 dword 立即数 0x7db060 出现 0 次，且全 .text 中以 0x7db060 为目标的分支或调用为 0 条。
C26 0x7d6a1d 有界 CFG 可达 27 条指令、字节和 55、唯一 ret 位于 0x7d6a3c；体内比较 0x30 与 0x39 两个界；全 .text 中它的唯一调用者是 0x7d696b。
C27 0x7c9442 的调用者恰为 0x7c8e1d 与 0x7c943a 两处；0x7c946e 的调用者恰为 0x7c944d 一处。

## 纪律
- 每条独立判 TRUE 或 FALSE，不许因某条 FALSE 跳过后续。
- 数字全部实测，禁止照抄卡面数字当答案。
- 一条命令跑完，a1.txt 纯文本、每行不超过 200 字符、全文不得出现反引号。
