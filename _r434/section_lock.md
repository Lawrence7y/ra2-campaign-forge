## ABW · R17 第 434 轮（2026-12-06）· 清表函数调用方 H2、片段同构与 C11 可修缺口
- 任务2436（HY4-free 请80/实际7轮3.4min无OVERTIME）：0x47AAC0/0x47ADC0 各仅一 E8 直接调用点 0x4A837F/0x6BEA61，rel32 -186564/-2374822 验算 OK；前 0x40 无 0x431b80 构造族参数准备，FF15/FF25 间接命中 0；H2 独立算法复用。
- 任务2437（HY4-free 请80/实际7轮2.22min无OVERTIME）：R433 逐字节同构收窄为清表主干同构；字段集与释放序列一致，A 尾 mov ecx,0x89E41C+jmp+nop、B 尾 mov [head],edi+ret，归一后 18 差异；H2 片段同构。
- 任务2438（HY4-free 请80/实际21轮5.47min无OVERTIME）：C11 十二 id 12/12 可修缺行，为改「无」为「有」加补一行即摘帽的反向入口；R137 5 FAIL 过期；5 处永远通过中 C7 bytes=N 死分支保留，C9/C10 仍可漏。
- 主会话规则 D 复算 20/20 PASS；四件套 wx 备份+sha/CR 断言写入；C16 floor721 随新节重钉；看板 266 行先归档两节至 259 行；门禁 exit=0 FAIL=0；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
