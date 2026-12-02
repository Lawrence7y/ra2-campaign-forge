# R294-A-GAMETYPE-VALUES（执行卡 · 只读静态取证）

## 环境
项目根：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（1392706 行，列：地址/字节/助记符/操作数）。禁止对 .text 开 capstone detail 全段 disasm。
镜像：ra2bench/gamemd.exe（sha256 73201cc0...）。ImageBase 0x400000。
可复用助手：_r293/lib293.py（Corpus / Strings / window / fbody / fbody_tbl），用法见 _r293/m13_mode5.py。
如需 objdump 只允许 <=512 字节窗口：i686-w64-mingw32-objdump -d --start-address=0xA --stop-address=0xB ra2bench/gamemd.exe。

## 已确立前提（不要重新论证）
1. 全局 dword [0xa8b238] = 存档属性 GameType（提示格式属性 id 0x66）。值集实测 {0,1,2,3,4,5}。
2. 消费方类 = LoadOptionsClass：虚表 0x7ED2E4，TypeDescriptor 0x829E80 名 .?AVLoadOptionsClass@@。
   槽：+0x00 0x55A0D0 / +0x04 0x559D60 / +0x08 0x559E40 / +0x0C 0x559EB0 / +0x10 0x559ED0 / +0x14 0x55A050 / +0x18 0x55A070 / +0x1C 0x55A090。
3. mode 立即数比较站点全语料 130 条，4 占 117；5 仅少量。

## 本卡唯一待答问题
GameType 的 6 个值 0..5 各自对应哪一个具体游戏流程入口（对话框/载入流程），并为每个值给出至少一条可复算锚点（字符串 VA + 字面量文本，或 call 目标 + 其字面量）。

## 必做步骤（每步一条命令输出全部证据，禁止逐点试探）
1. 用 fbody_tbl 取 0x55A0D0（slot0，44 条）与 0x55DACB（宿主 0x55DACB..0x55DEC7，入口无调用者）完整指令体，输出到 A_body.txt。统计其中对 [0xa8b238] 的读、cmp 立即数、jcc 分支、每条分支内的 push 字面量（用 Strings.cstr 解析为文本）。
2. 对 LoadOptionsClass 八个槽各取 fbody_tbl，列出每槽内全部 push 到 .rdata 的字符串字面量（VA + 文本），判定每槽对应的对话框/流程（例如 LOADING GAME / SAVING GAME / Skirmish Session.Options）。
3. 全语料扫描 cmp dword ptr [0xa8b238], IMM 与 mov eax, dword ptr [0xa8b238] 后紧跟 cmp eax, IMM 的两类站点，按 IMM 取值分组，对每组给出前 3 个站点的宿主函数起始地址与其体内唯一字符串字面量（用作该值的流程名锚点）。
4. 对 0x55DEC7 之外，检查 0x55DACB 宿主是否为某对话框过程；用 4 字节小端常量在镜像中搜索 0x55DACB 与 0x7ED2E4 的出现位置，报告是否落在虚表或函数指针表中（若有，给表 VA 与相邻 4 字节项）。
5. 汇总表：值 0..5 | 证据类型（字面量/调用点）| 地址 | 文本或目标 | 置信度（高/中/低）。值为低置信度的写明缺什么证据。

## 交付
写 _r294/A_REPORT.md（结论 + 汇总表 + 每条证据的地址），脚本写 _r294/a_*.py，输出写 _r294/a_*.txt。
脚本必须自带正反控（至少 2 条正向断言 + 2 条反向断言，反向断言要能在判据写错时 FAIL）。
所有数字必须实测填入，禁止预估。若某值确实无任何可区分证据，明确写「无锚点」而不是猜。
轮末报告实际使用轮次。
