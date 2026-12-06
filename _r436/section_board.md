## R436 · 2026-12-06 · 0x47ADA0 零 ecx 写 H1 与 0x43AE50/0x6D0270 释放解耦 H2；复算 39/39 PASS
- 2444 Card A（HY4-free 请80/实4轮2.55min）：0x47ADA0 17B 叶子，入口→ret 0x47ADB0 零 ecx 写/push/pop，ecx 保持；写全局 0x89e414/0x89e418；0x4A837F this 跨调用链成立 H1，因果方向静态不可判。
- 2445 Card B（HY4-free 请80/实5轮1.73min）：0x43AE50→0x7C8B3D、0x6D0270→0x6A5BF0 两释放调用方无 0x431b80 构造族、无 eax 栈槽传播、无同对象重读，判 H2 解耦。
- 主会话规则 D 复算 _r436/verify_cards.py 39/39 PASS；四件套写入 wx 备份+sha/CR 断言；C16 floor724 重钉；门禁 exit=0；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
