# R291I-A — 第7构造 0x5c93e0 虚表 0x7ee5f4 的 RTTI 归属与 PE 字节实证

身份：exec。provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
语料：out/reverse/symbols.json；_r281_lead/insn.tsv（四列 制表符 分隔，p0=hex地址 p1=字节 p2=助记符 p3=操作数）；ra2bench/gamemd.exe。
PE 基准：ImageBase 0x400000；.text RVA/RAW 0x1000；.rdata RVA/RAW 0x3e5000；sha256 期望 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
工具：python3 + pefile + capstone。禁止整段 .text 开 detail=True 一次性反汇编；只对命中窗口开 detail。命令带 timeout。

## 问题与判据

R291H 发现共享基类 0x5d5b60 的第7条调用来自构造 0x5c93e0（调用点 0x5c9403），该构造安装虚表 0x7ee5f4，但 RTTI 未核验。问：0x7ee5f4 的类属为何，是否为已知的六 Initializer 之一。
H1：0x7ee5f4 属第七个 Initializer<...>@MultiplayerGameMode，与六工厂同类。
H2：0x7ee5f4 属其他 MultiplayerGameMode 派生类（如 Megawealth），不是 Initializer。
区分观察：vftable 地址减4处应为 COL 指针；COL 的 +0xc 应指向 pTD；pTD 的 +0xc 应为可读类名。若类名含 Initializer 且基类链含 InitializerBase@MultiplayerGameMode，H1；否则 H2。symbols.json 的 vtable_va、col_va、type_descriptor_va、bases 必须与 PE 原始字节三处一致；任一不一致必须明确报出。

## 一次脚本完成的事项

T1. 读 PE 计算 sha256 与节表，断言基准值；从 symbols.json 抽出 vtable_va 为 007EE5F4 的全部类记录，逐字段打印 name/type_descriptor_va/col_va/bases/vfunc_count/vfuncs 前十项。正控：恰好一类命中；反控：把 vtable_va 改为 007EE5F0 时应无类命中。
T2. 对 PE 字节层读 0x7ee5f0 起 8 dword，确认首 dword 是 COL 地址 0x8063f8，其后 7 dword 与 symbols.json vfuncs 前7项一致；再读 COL 0x8063f8 起 4 dword，确认 +0xc 为 pTD 0x82fce8；读 pTD 0x82fce8 起 0x40 字节，从 +0xc 解析 C 串类名。正控：vftable[-1] 与 vfuncs[0..6] 全部匹配；反控：0x7ee5f4-8 与 0x7ee5f4+4 不得给出同一 COL。
T3. 对六 Initializer 的 vtable_va 007EEEBC/007EEEB0/007EEEA4/007EEE98/007EEE8C/007EEE80 做同样 vftable[-1] 到 pTD 名串解析，输出六行名字与 bases；与 0x7ee5f4 的名字、bases 做逐字段差异表。正控：六行名字全部包含 Initializer；反控：0x7ee5f4 不得被强行匹配为 Initializer。
T4. 在 insn.tsv 中扫描对 0x7ee5f4 的全部操作数级引用，列出地址与指令（预期 0x5c9403 一条 mov dword ptr [esi+offset], imm），再扫 0x7ee5f0 的引用（应为 0）；单独开 detail 窗口反汇编 0x5c93f0 到 0x5c9420 并核对原始字节。正控：引用数至少1且落在构造体内；反控：错位 0x7ee5f5 引用为0。
T5. 输出裁决：H1/H2/INCONCLUSIVE，并列出仍缺证据。禁止把 symbols.json 单一来源当充分证据；必须 PE 字节层与 JSON 双重一致。

## 纪律

一次脚本写 _r291/r291i/cardA.py，输出 _r291/r291i/cardA.txt。卡面与输出禁止反引号。数字先实测再填，含正反控与自测。不改仓库既有文件，不碰门禁、不做动态取证。
