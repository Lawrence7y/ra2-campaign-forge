# R291F-C — 六 Initializer 虚表归属与 slot+4 工厂定名的只读跨家族审计

身份：audit，家族 deepseek，provider magpie-anthropic，model work/cn:deepseek-v4.1-flash。上限 50 轮，一次到位，禁止逐条命令磨预算。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv；out/reverse/symbols.json；ra2bench/gamemd.exe；_r291/r291f/cardA.txt、cardB.txt
禁止修改任何文件；禁止启动 gamemd.exe；禁止整段 .text detail 反汇编。

## 待审计命题

P1. 六个虚表 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 的 slot+4 目标分别是 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0。
P2. 这六个虚表的 [-1] 槽各指向合法 COL，COL+0xc 指向 pTD，pTD+8 是以点开头的 MSVC 类型名，依次属 Initializer 的 MultiplayerBattle / MultiplayerManBattle / MultiplayerSiege / UnholyAlliance / FreeForAll / MPCooperative 六种派生。
P3. symbols.json 的 vtable_va/col_va/type_descriptor_va 与 PE 读值三重一致，bases 均含 InitializerBase@MultiplayerGameMode。
P4. 六个 slot+4 目标均为同构工厂：首条 push 立即数、call 0x7c8e17、六个参数压栈、mov ecx,eax、call 各自构造函数、ret 0x18；前五个 push 0x40，0x5d82b0 push 0x344。
P5. 0x5d79d0 的 ff5204 在语料中唯一，call dword ptr [edx+4] 共 187 处；六个虚表常量各仅 1 次操作数级引用，地址为 0x5d7d45/0x5d7d6c/0x5d7d98/0x5d7dc4/0x5d7df0/0x5d7e1c。
P6. 正控 0x7eed20 的 [-1]=0x806f28；反控 0x5d8110 不在六目标集合；pTD 操作数级 0 次不能推断运行时不用。

## 输出要求

一次脚本或一组只读命令完成全部复核，输出每条命题的 CONFIRMED / PARTIAL / REFUTED 及关键数字；列出任何订正。卡面与输出禁止反引号。审计结论仅供主会话参考，主会话将独立复算。
