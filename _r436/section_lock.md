## ABY · R17 第 436 轮（2026-12-06）· 0x47ADA0 ecx 保持 H1 与释放路径两调用方 H2
- 任务2444（Card A，HY4-free 请80/实际4轮2.55min无OVERTIME）：0x47ADA0 17B 叶子函数入口到 ret 0x47ADB0 零 ecx 写/push/pop/分支，出口 ecx=入口值；把 ecx 写入全局 0x89e414、旧值搬 0x89e418；R435 的 0x4A837F this 跨调用链未被打破（H1），因果方向静态不可判。0x4A837A rel32=-185823→0x47ADA0，0x4A837F rel32=-186564→0x47AAC0。
- 任务2445（Card B，HY4-free 请80/实际5轮1.73min无OVERTIME；卡内自报3轮）：0x43AE50 mov esi,ecx→call 0x7C8B3D（rel32=3726555）、0x6D0270 call 0x6A5BF0（rel32=-173703）后循环清零 [esi]；两函数前 0x100 内 0x431b80 直调=0、无 eax→栈槽传播、call 后未重读同对象，判 H2 解耦/异族。
- 主会话规则 D 复算 39/39 PASS（脚本初版两期望按实测改正）；五文件 CR 1081/337/137/0/2952 OK；C16 floor724 新节重钉 sha；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。
