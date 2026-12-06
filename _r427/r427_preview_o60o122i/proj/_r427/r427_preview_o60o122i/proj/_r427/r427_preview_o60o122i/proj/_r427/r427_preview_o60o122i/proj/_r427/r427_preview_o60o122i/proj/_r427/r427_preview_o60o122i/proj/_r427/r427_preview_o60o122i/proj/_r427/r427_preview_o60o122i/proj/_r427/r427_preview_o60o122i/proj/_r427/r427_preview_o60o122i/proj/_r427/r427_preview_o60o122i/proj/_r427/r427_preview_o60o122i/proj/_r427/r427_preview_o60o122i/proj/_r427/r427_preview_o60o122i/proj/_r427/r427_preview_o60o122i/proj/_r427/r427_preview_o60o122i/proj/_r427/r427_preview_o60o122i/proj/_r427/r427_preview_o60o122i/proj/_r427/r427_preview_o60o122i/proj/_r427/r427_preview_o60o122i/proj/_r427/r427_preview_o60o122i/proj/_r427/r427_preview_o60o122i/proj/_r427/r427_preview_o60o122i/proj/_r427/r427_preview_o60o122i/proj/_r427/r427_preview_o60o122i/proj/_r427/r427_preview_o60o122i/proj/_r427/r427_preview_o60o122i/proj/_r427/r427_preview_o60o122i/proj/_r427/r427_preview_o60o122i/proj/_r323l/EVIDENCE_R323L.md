# R323L 静态本体证据

轮次：R323L（主会话第 323 轮内第 L 批）
日期：2026-12-05
语料：TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688。

## 待回答问题与区分观察

问题一：三个 MapSeedClass 精确 vfunc 体（0x597760 至 0x5979f4，0x597a30 至 0x597cf1，0x597d60 至 0x597f31）在 dominant helper 之外是否存在字节级参数形态和 helper 字段偏移差异。区分观察是每体 E8 直接调用目标、调用点前的栈参数来源、helper 入口首个字段偏移。

问题二：三个精确虚表安装点（0x5956cb，0x5c1024，0x5c1067）所在的严格 ret 界体，能否由自身直接调用集和字符串或字段锚点区分。区分观察是严格体边界、E8 目标集合、push-immediate 与 symbols.json 命名地址，排除虚表写入地址本身。

## 执行卡

- 1962，r323l_a，免费 HY4 执行员，申请 80 轮，wait 28 轮，7.40 分，无 OVERTIME。产物 cardA/evidence.py、cardA/result.txt、cardA/SUMMARY_A.md。
- 1963，r323l_b，免费 HY4 执行员，申请 80 轮，wait 8 轮，1.78 分，无 OVERTIME。产物 cardB/evidence.py、cardB/result.txt、cardB/SUMMARY_B.md。
- 两卡语料哈希断言全部 PASS，各自 5/5 正反控 PASS。
- 格式偏差：cardB/evidence.py 内部自测代码含 3 个反引号字符常量；cardB/result.txt、cardB/SUMMARY_B.md、cardA 全部产物和两张派单卡本身均为零反引号。此偏差已记录，不据此改变字节裁决。

## 关键证据

1. 三个 vfunc 严格体行数 185、185、120，E8 直接调用数 25、25、14。四个 helper 的精确调用点计数为 0x5275c0 十六次（0x597838 起每 0x18 一次至 0x5979a0）、0x5276d0 十六次（0x597b23 起至 0x597ca9）、0x40e320 两次（0x597dce、0x597dd7）、0x7c8d20 两次（0x597d92、0x597da8）。
2. helper 入口首个字段证据：0x5275c0 在入口读 esp+0x10；0x5276d0 在 0x5276d7 读 esp+0x18；0x40e320 在 0x40e324 写 eax+4；0x7c8d20 在 0x7c8d26 读 ebp+0xc。
3. 三体参数形态分布互异：体一 lea_stack 16、push_immediate 32、register_push 32、call_setup_other 16；体二 lea_stack 16、push_immediate 32、register_push 16、call_setup_other 32；体三 lea_stack 4、push_immediate 2、register_push 3、mov_stack 5、call_setup_other 8、unknown 2。栈偏移集合也互异：体一 esp+32，体二 esp+12/24，体三 esp+16/20/28/40/80/448。
4. 三个 vfunc 体均未引用 0x82bb0c；体一与体二的 push-immediate 包含 0x82bb24，体三包含 0x82bc24 和 0x82bc30。此差异只用于字节形态区分，不上升为字段语义。
5. 安装体边界与调用集：0x595674 至 0x59570b 共 55 行，目标 0x558740、0x734fd0、0x734e60、0x7ca489，并在 0x5956ec 有 push 0x82ba48；PE 0x82ba48 字节为字符串 D:\ra2mdpost\MapGen.cpp，0x82ba60 为 SED。0x5c1004 至 0x5c102d 共 24 行，唯一目标 0x5d8c50，栈偏移 0x8/0xc。0x5c1030 至 0x5c1087 共 34 行，目标 0x7c8e17、0x7b7dd0、0x5d8c50、0x7b6760，栈偏移 0xc/0x14。
6. 安装体调用集两两对称差 5、8、3；symbols.json 的 9395 个范围内命名地址除 vtable 写入本身外零命中。B/C 体共享 0x5d8c50，但整体调用集和栈偏移不同。

## 裁决

- 卡 A：H1。三个 vfunc 体两两均满足参数形态分布不同、栈偏移不同和 helper 字段偏移不同。只证明字节级可区分，不证明运行时值、动态派发、对象身份或字段语义。
- 卡 B：H1。三个安装体两两均有非空且相异的 E8 调用集，并有非 vtable 字符串或栈偏移锚点区分；不恢复被上一批否定的 installer 直接入边，不把间接分派当作直接调用。
- 主会话规则 D 独立复算：_r323l/lead/verify.py，_r323l/lead/verify.txt，27/27 PASS，涵盖语料哈希、体行数、helper 调用计数、PE 正控、TSV 正反控、安装体边界、调用集、对称差、push 锚点以及产物 CR 和反引号检查。复算中两次订正主会话预期写法：40e320 的 PE 正控是 24 字节前缀而非完整行；installer 写入字节是 TSV 12 个十六进制字符而非 14 个。
- 未启动 gamemd.exe，未做整段 detail 反汇编，未做动态取证，未修改门禁或 FACT_INDEX，无遗留扫描进程。
