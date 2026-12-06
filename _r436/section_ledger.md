## §1771（2026-12-06 R436）0x47ADA0 ecx 保持与 0x43AE50/0x6D0270 释放路径异族解耦
- Card A（任务2444，HY4-free 请80/实际4轮2.55min无OVERTIME）：0x47ADA0 是 17B 叶子函数（a1 89 0d a3 c3），入口到 ret 0x47ADB0 全程不写 ecx、无 push/pop/分支，出口 ecx=入口值；动作是把 ecx 写入全局 0x89e414 并把旧值搬到 0x89e418，与 0x47AAC0 共享对象族。R435 跨调用 this 链未被打破，H1；全局槽突变与清表的因果方向静态不可判。
- Card B（任务2445，HY4-free 请80/实际5轮1.73min无OVERTIME）：0x43AE50（mov esi,ecx→call 0x7C8B3D，rel32=3726555）与 0x6D0270（call 0x6A5BF0，rel32=-173703；循环内 call 0x7C8B3D）两调用方均在调用前 0x100 内无 0x431b80 构造族、无 eax→栈槽传播，调用后未重读同一对象；判 H2 构造族与释放 thunk 调用方解耦。
- 主会话规则 D 复算 39/39 PASS（初版两期望按实测改正，证据无反例）；未改 EXE/FACT_INDEX、未动态取证、无孤儿进程；四件套 CR 保持 1081/337/137/0，看板 254 行。
