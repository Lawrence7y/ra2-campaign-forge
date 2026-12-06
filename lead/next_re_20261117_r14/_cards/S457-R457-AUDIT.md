# S457-R457-AUDIT HY4-free 跨卡只读反证：门控位图写入与 C11 补写结构阻塞

只读复核，禁止修改任何文件；产物只写 /home/t628/projects/ra2-campaign-forge/_r457/audit_recheck.md。申请 65 轮，一次取证纪律：用一条 Python 命令输出全部证据。

工作目录 /home/t628/projects/ra2-campaign-forge，目标 EXE 为 ra2bench/gamemd.exe（PE32, ImageBase 0x400000）。已有两执行卡结论（不要默认采信，尽力反证）：
- 卡A（2512）：判 H3。确认 0x7CF99B cmp ecx,[edx+8] / 0x7CF99E jne 0x7CFA03 门控 0x7CF9A0/0x7CF9AC 字节计数与 0x7CF9C4/0x7CF9D3/0x7CF9EA/0x7CF9FE 四个 dword OR 位图写入；不等分支跳过四个 OR。拒绝把相等升格为双向链自洽或函数指针。还发现 .text 中直接 E8 到 0x7CF7E8 的调用点共 3 处：0x7C9406/0x7D0FD8/0x7D101C。
- 卡B（2513）：判 H2。gap 12 个 id 与 C11_FROZEN 交集为空；12/12 最小自述行在 tempfile 副本中通过 verify_recheck_line；真产物返回 R1 缺行；补写后 C11 不 FAIL 而 c11_ok 0→12；但 C17/C18/C11b 钉漂移。22/26/27/28 因产物路径含 R84/R78/R81/R88 超过窗口表上限 R065，结构性无法避开 C17a。最小最紧窗口 13/14/15 为 R040（630 秒）。

必须独立反证：
1. 用 pefile+capstone 局部 detail 解码 0x7CF980..0x7CFA10（禁止整段 .text detail），逐条给地址、字节、助记符、操作数；独立判断 0x7CF99B 相等门控与 0x7CF99E 跳转目标、四个 OR 的位置和旧计数字节二级条件。尝试找出不等路径仍执行 OR 的路径，或相等路径跳过 OR 的路径；若不存在，确认卡A的门控事实。
2. 独立统计锚点：8b4904、894a04、8b4df0、8d0cf9、895104、895108、8b4a04、3b4a08、8a4c0704、884c0704、0919、0918、095904、0938、891a、ff08 的 .text 与全镜像命中数；正反控 deadbeef、894f05；错锚 VA+1。
3. 独立复算 E8 rel32 到 0x7CF7E8 的候选与指令边界确认；不要用 disasm_lite 从任意 64K 起点直接扫描，应逐候选局部对齐解码，或说明口径差异。
4. 独立读取 DISC_RECHECK.tsv、recheck_verify.py 的 ROUND_WINDOWS/_load_establish/verify_recheck_line，复算 12 个 id 与 C11_FROZEN 的交集、每个 id 的最小合法窗口、tempfile 构造行的 12/12 True 与 36/36 反控 False。
5. 独立复算 C17a 集合与 SHA：3/4/22/26/27/28 六条；SHA 预期 d89488c62756629e51a81290550044922f04ef885ecad23b43af4b470b3f6781；C17b 复用 at 为 13:24:25→2、15:25:10→3。
6. 尝试反证卡B的关键论断：是否存在某个 id 可用更晚窗口避开 C17a；22/26/27/28 是否真的结构性无法避开；C18 结构断言 claims-有 集合等于冻结档集合是否必须解除。
7. 明确给出两卡结论是否被反证、哪些需风险注记。所有数字先实测再填，禁止预估。

产物：/home/t628/projects/ra2-campaign-forge/_r457/audit_recheck.md，禁止反引号。记录实际轮次与 OVERTIME 字段。
