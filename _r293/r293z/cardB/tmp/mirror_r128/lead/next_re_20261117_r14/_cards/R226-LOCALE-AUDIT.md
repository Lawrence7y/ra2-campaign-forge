# R226-AUDIT · 只读复核 locale setlocale 核心与 0x87d620 缓存指针模型

## 你的角色

你是跨家族只读审计员（deepseek）。你**不写代码库任何文件**，只做只读复核并写报告到指定目录。你的任务是对两个执行员（hy4 家族）的结论做独立复核，重点抓**口径错、地址错位、语义越界**三类问题。不要替他们辩护，也不要为了抓错而硬判 FAIL。

## 自校验（必须先做，不等就停）

- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 期望 SHA256：73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 期望文件长度：4825360 字节（0x49a110）
- 现成 lib：sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17'); import lib_r220 as L，提供 bytes_at/dword/u16/u8/cstr/sec_of/off_of/_insn/cfg/stats/find_e8_calls_all_text/refs_dword/TLO/THI。

## 待复核结论（逐条给 TRUE / PARTIAL / FALSE + 你自己实测的地址字节）

### 组 C1：setlocale 核心 0x7cdb14

- C1.1 0x7cdb14 的 stats 为 196 条指令 / 582 字节 / 唯一 ret 0x7cdd59。
- C1.2 函数有 2 个参数：[ebp+8] 是类别索引（0..5 界，越界跳 0x7cdd54 返回 0），[ebp+0xc] 是 locale 字符串指针（首 3 字节比较 0x4c/0x43/0x5f 即 "LC_"）。
- C1.3 体内 call 站点共 18 个（E8 十七个 + FF15 间接一个），FF15 目标槽 0x7e11f0 导入名是 KERNEL32!Sleep。
- C1.4 表行走器 0x7cdbe8 mov ebx,0x87c48c 起、步长 0xc、上界 cmp ebx,0x87c4bc 配 jle，故覆盖 5 个地址 0x87c48c/0x87c498/0x87c4a4/0x87c4b0/0x87c4bc，每轮只读 [ebx]（每组第 0 个 dword，即 name 指针）。
- C1.5 表共 6 行 stride 12：0x87c480(LC_ALL, default 0, fn 0x7ce046) / 0x87c48c(LC_COLLATE, 0x87c370, 0x7d6ce7) / 0x87c498(LC_CTYPE, 0x87c370, 0x7d6aa2) / 0x87c4a4(LC_MONETARY, 0x87c370, 0x7d6830) / 0x87c4b0(LC_NUMERIC, 0x87c370, 0x7d6624) / 0x87c4bc(LC_TIME, 0x87c370, 0x7d60b5)。
- C1.6 0x7ca610 是限定长度串比较（函数体内有 repne scasb 与 repe cmpsb），31 条 / 56 B / 唯一 ret 0x7ca647。
- C1.7 0x7d15a0 是 strlen（44 条 / 123 B / 4 个 ret：0x7d15fc、0x7d1606、0x7d1610、0x7d161a），不是返回计数。
- C1.8 0xb78ba0 与 0xb78ba4 越出文件镜像（BSS），因此不能声称其静态值为 0。

### 组 C2：0x7cde75（第二处 0x87c48c 引用者）

- C2.1 真实入口是 0x7cde75，首条字节 a1 84 c4 87 00（mov eax,[0x87c484]）；以 0x7cdea5 为入口得到的 42 条 / 137 B 是非指令边界（落在 0x7cdea4 ff 35 8c c4 87 00 这条 push 的第 2 字节）造成的伪结果。
- C2.2 0x7cde75 的 stats 是 59 条 / 185 B / 2 个 ret（0x7cdf14 与 0x7cdf2d）。
- C2.3 分配调用是 0x7cde85 push 0x351 + 0x7cde8a call 0x7c9430，随后 0x7cde90 mov [0x87c484],eax 保存对象；0x7cde95 and byte [eax],0 清零首字节。
- C2.4 循环 esi 从 0x87c490 起、步长 0xc、条件 cmp esi,0x87c4c0 配 jl，故 5 轮（0x87c490/0x87c49c/0x87c4a8/0x87c4b4/0x87c4c0），每轮调用 0x7ce049 一次（5 参）、调用 0x7d4c00 与 0x7cda90 各一次。
- C2.5 失败臂（ebp 标志被 0x7cdee5 xor ebp,ebp 清零）在 0x7cdf15 释放对象并把 [0x87c484] 清零、返回 [0x87c49c]；成功臂 0x7cdf0f 返回 [0x87c484]。两臂分支指令是 0x7cdf0d jne。
- C2.6 结论「0x7cde75 是六类别重置入口」的字节依据成立（5 行循环 + 第 0 行 LC_ALL 由 0x87c484 单槽处理）。

### 组 C3：0x87d620 / 0x87d5f0 缓存指针模型

- C3.1 0x87d5f0 起 10 个 dword 等差数列（0x87d5f0..0x87d614），槽 1..9（0x87d5f4..0x87d614）静态值全为 0xb78594；槽 0 静态值 0x87d5e8。
- C3.2 0x87d5e8 = 0x2e（小数点字符），0x87d5ec = 0，二者不在该数组内；0x87d618/0x87d61c = 0x7f7f7f7f 是数组之后的填充。
- C3.3 0x87d620 是单独 dword 全局，静态值 0x87d5f0，语义是「当前生效结构体基址指针」。
- C3.4 0x7d6830（LC_MONETARY，63 条 / 203 B / ret 0x7d684f 与 0x7d68fa）体内只写 [esi]/[esi+4]/[esi+8] 三个 dword，结构体基址来自 call 0x7d3374（参数 1 与 0x30），并把基址写入 0x87d620 与 0xb78514；**不**调用 0x7c9430，**不**写 +0xc..+0x24 或 +0x28..+0x2f。
- C3.5 0x7d6830 的 if/else 两臂互斥：0x7d6838 je 0x7d68b0 决定；0x7d686b 臂把旧三槽拷进新结构体并 0x7d6890 写 [0x87d620]=esi；0x7d68b0 臂把 [eax]/[eax+4]/[eax+8] 写回 0x87d5f0/0x87d5f4/0x87d5f8 并 0x7d68d4 写 [0x87d620]=0x87d5f0。
- C3.6 0x7d6624 体内对 0xb78508/0xb7850c/0xb78510 三个全局各写 2 次（0x7d66a7/0x7d6757、0x7d66ad/0x7d675d、0x7d66b3/0x7d6763），分属两个互斥臂；R224 任务卡所写「各 1 次」若按全函数口径不成立。
- C3.7 执行员称 refs_dword 在 0x7d68bf / 0x7d68da / 0x7db061 给出错位伪匹配，真实指令边界分别是 0x7d68bd / 0x7d68d4 / 0x7db060。请实测裁定这一说法是否成立。
- C3.8 执行员称 0x7db060 的 a1 20 d6 87 00（mov eax,[0x87d620]）在 0x7daf28 的 ret 0x7dafd4 之后、且从 0x7daf28 CFG 不可达，属紧随其后的独立例程（0x7dafd5 push esi 起）。

### 组 C4：口径类（最容易出错的地方，请重点查）

- C4.1 任何「某全局静态值为 0」的断言，是否都先断言了 off_of(addr)+4 小于等于 0x49a110。请独立列出执行员报告中出现的全部此类断言并逐个判是否为空断言。
- C4.2 执行员 e2 报告写「.data raw VA 上界 0x87c000」，而主会话与 R225 记录是 0x87e000。请用 pefile 独立算出 .data 的 VA、vsz、rawptr、rawsz 与 rawVA_end，判定哪一个数字正确，并说明 e2 的 0x87c000 从何而来（例如是否漏加 ImageBase 或用了错误字段）。
- C4.3 执行员 e1 报告把 0x7cdb4d 的 FF15 间接调用记为「调用方不清栈」，请核对 0x7e11f0 是 stdcall 还是 cdecl，以及体内是否真有 add esp 补偿。
- C4.4 执行员 e1 报告称行走器「全程无 [ebx+4] 或 [ebx+8]」访问。请实测 0x7cdbe8..0x7cdc1b 区间内是否有 [ebx+4]/[ebx+8] 形式访问。
- C4.5 执行员 e2 报告称 0x7d6830 内「未见 +0xc..+0x24 或 +0x28..+0x2f 写入」。请实测 0x7d6830 的完整 CFG（63 条）内全部 [esi+disp] 与 [eax+disp] 写，列出 disp 集合。

## 输出

- 只写到 /home/t628/projects/ra2-campaign-forge/_r226_r17/audit_ds/
- VERDICT.md：按 C1.1..C4.5 逐条给 TRUE / PARTIAL / FALSE + 你自己实测的地址与字节 + 一句话理由
- BLOCKING.md：若存在 BLOCKING 级问题（会导致结论方向错误），单列；没有就写「无」
- RECOMPUTE.tsv：表头 id	verdict	my_addr	my_bytes	note

## 纪律

- 只读。不许修改任何既有文件，不许改 R14_COMMON.md / 台账 / LEAD_LOCK / STATUS_BOARD。
- 严禁对整段 .text 开 detail=True 一次性 disasm；用 lib 的 _insn 逐地址解码或 disasm_lite 分块。
- 所有命令带 timeout（建议 timeout 300），一条命令尽量输出多项证据，禁止把一个事实拆成多次单点命令。
- 每个判定必须附你自己实测的地址与字节；引用执行员的数字要标注「引自执行员，未独立复核」。
- 结论只用 TRUE / PARTIAL / FALSE，不许「基本成立」。
- 报告用中文，不含反引号。
- 预算 50 轮，一次到位。
