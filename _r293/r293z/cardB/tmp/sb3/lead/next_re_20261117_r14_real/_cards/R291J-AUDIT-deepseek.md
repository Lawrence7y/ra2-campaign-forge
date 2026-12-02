# R291J 跨家族只读审计卡

轮次：R291J
任务号：1145
角色：audit（deepseek，<=50 轮，一次到位）

审计对象：_r291/r291j/cardA.txt 与 _r291/r291j/cardB.txt（若未落盘则如实记未交付）。

审计要求：只读，不改任何文件。用一条命令完成全部检查并输出 audit.txt：
1. 复核两卡中每条直接引用计数的来源是否可复算（给出 insn.tsv 行号或 PE 偏移）。
2. 复核字节 hex dump 是否与 PE 原始文件 sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 的版本一致。
3. 复核结论是否把静态推断写成运行时事实（重点：虚调用落点、对象类型、new size）。
4. 复核 cardB 是否独立于 cardA 的判据（是否存在直接照抄）。
5. 逐条给出 PASS/FAIL/UNDETERMINED 与证据定位；不得凭空添加未实测事实。
6. 末尾输出 SUMMARY 与 PASS/FAIL 数。

交付文件：_r291/r291j/audit.txt。禁止反引号出现在输出文件。
